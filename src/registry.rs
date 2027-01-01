//! The set of child slots of the active profile. Slots are created lazily on first use;
//! a changed connection spec (url, headers, command, args, env) or a removed server retires
//! the old slot (new generation) while in-flight calls finish on it.
//!
//! Only a caller whose snapshot is the current one (the one last passed to [`Registry::sync`])
//! may create or replace a slot. A call that still works on an older snapshot reuses a
//! matching slot or gets a private slot that is closed when the call ends; it never retires
//! the newer generation.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::child::{ChildSlot, ConnSpec, Deps, InflightGuard};
use crate::config::Snapshot;
use crate::updates::LossReason;

#[derive(Default)]
struct Inner {
    slots: HashMap<String, Arc<ChildSlot>>,
    /// The snapshot the registry was last synced to.
    current: Option<Arc<Snapshot>>,
    /// Servers whose slot was retired. The slot that replaces it starts with a loss: what
    /// was subscribed through the old one is gone.
    retired: HashSet<String>,
}

pub struct Registry {
    deps: Arc<Deps>,
    inner: Mutex<Inner>,
    next_generation: AtomicU64,
}

impl Registry {
    pub fn new(deps: Arc<Deps>) -> Self {
        Self {
            deps,
            inner: Mutex::new(Inner::default()),
            next_generation: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Retire slots whose server vanished from the snapshot or whose connection spec changed.
    /// A policy-only change keeps the slot (and its connection and caches).
    ///
    /// `still_current` is evaluated under the registry lock: a snapshot that is no longer the
    /// reloader's current one is ignored (a slower caller must not roll the registry back).
    pub fn sync(&self, snap: &Arc<Snapshot>, still_current: impl FnOnce() -> bool) {
        let mut g = self.lock();
        if !still_current() {
            return;
        }
        g.current = Some(snap.clone());
        let stale: Vec<String> = g
            .slots
            .iter()
            .filter(|(name, slot)| match snap.server(name) {
                Some(cfg) => ConnSpec::from_config(cfg) != slot.spec,
                None => true,
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in stale {
            if let Some(slot) = g.slots.remove(&name) {
                slot.retire();
                g.retired.insert(name);
            }
        }
    }

    /// The live slot of a visible server, created on first use, with an in-flight guard.
    pub fn acquire(&self, snap: &Snapshot, name: &str) -> Option<(Arc<ChildSlot>, InflightGuard)> {
        let cfg = snap.server(name)?;
        let mut g = self.lock();
        let spec = ConnSpec::from_config(cfg);
        let is_current = g.current.as_ref().is_none_or(|c| c.key == snap.key);
        // An older snapshot whose connection spec for this server equals the current one's
        // may share (and create) the registered slot: nothing would be retired wrongly.
        let same_as_current = g
            .current
            .as_ref()
            .and_then(|c| c.server(name))
            .is_some_and(|c| ConnSpec::from_config(c) == spec);
        let may_register = is_current || same_as_current;
        let reuse = g.slots.get(name).filter(|s| s.spec == spec).cloned();
        let slot = match reuse {
            Some(s) => s,
            None if !may_register => {
                // An older snapshot: do not touch the registered (newer) generation. The
                // call gets a private slot that closes when it ends.
                let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
                let s = ChildSlot::new(name, generation, cfg, self.deps.clone());
                let guard = s.begin();
                s.retire();
                return Some((s, guard));
            }
            None => {
                if let Some(old) = g.slots.remove(name) {
                    old.retire();
                    g.retired.insert(name.to_string());
                }
                let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
                let s = ChildSlot::new(name, generation, cfg, self.deps.clone());
                if g.retired.contains(name) {
                    s.updates.lost(LossReason::ConnectionLost);
                }
                g.slots.insert(name.to_string(), s.clone());
                s
            }
        };
        let guard = slot.begin();
        Some((slot, guard))
    }

    /// An existing slot, without creating one (state queries never connect).
    pub fn peek(&self, name: &str) -> Option<Arc<ChildSlot>> {
        self.lock().slots.get(name).cloned()
    }

    /// Close stdio children idle for longer than `idle`.
    pub async fn idle_sweep(&self, idle: Duration) {
        let slots: Vec<Arc<ChildSlot>> = self.lock().slots.values().cloned().collect();
        for s in slots {
            s.idle_close(idle).await;
        }
    }

    /// Close every connection (shutdown), all at once: a child that is slow to close, or a
    /// connect in flight, does not delay the close of the others.
    pub async fn close_all(&self) {
        let slots: Vec<Arc<ChildSlot>> = self.lock().slots.drain().map(|(_, s)| s).collect();
        let mut closing = tokio::task::JoinSet::new();
        for s in slots {
            closing.spawn(async move { s.retire_and_close().await });
        }
        while closing.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::child::Knobs;
    use crate::config::{parse_snapshot, ChangeKey, LoadOptions};
    use crate::log::ProfileLog;
    use crate::scrub::Scrubber;

    fn snap(url: &str, inode: u64) -> Arc<Snapshot> {
        let text =
            format!(r#"{{"servers":{{"a":{{"transport":"http","url":"{url}","allow":["x"]}}}}}}"#);
        let key = ChangeKey {
            mtime_ns: 0,
            size: 0,
            inode,
        };
        let opts = LoadOptions::default();
        Arc::new(parse_snapshot(&text, None, key, "test", opts).unwrap())
    }

    fn registry() -> Registry {
        let scrubber = Arc::new(Scrubber::new());
        let deps = Arc::new(Deps {
            log: Arc::new(ProfileLog::discard(scrubber.clone())),
            scrubber,
            knobs: Knobs::default(),
            audit: Arc::new(crate::audit::NoopAudit),
        });
        Registry::new(deps)
    }

    #[tokio::test]
    async fn older_snapshot_does_not_retire_the_new_generation() {
        let reg = registry();
        let old = snap("https://one.example.com/mcp", 1);
        let new = snap("https://two.example.com/mcp", 2);
        reg.sync(&old, || true);
        let (s_old, g_old) = reg.acquire(&old, "a").unwrap();
        // a reload swaps in the new snapshot: the old slot is retired, a new one is made
        reg.sync(&new, || true);
        let (s_new, _g_new) = reg.acquire(&new, "a").unwrap();
        assert_ne!(s_old.generation(), s_new.generation());
        // a straggler on the old snapshot must not replace or retire the new slot
        let (s_late, _g_late) = reg.acquire(&old, "a").unwrap();
        assert_ne!(s_late.generation(), s_new.generation());
        assert!(!s_new.is_retired());
        assert_eq!(reg.peek("a").unwrap().generation(), s_new.generation());
        // and the private slot of the straggler is retired from the start
        assert!(s_late.is_retired());
        drop(g_old);
    }

    #[tokio::test]
    async fn stale_sync_is_ignored() {
        let reg = registry();
        let old = snap("https://one.example.com/mcp", 1);
        let new = snap("https://two.example.com/mcp", 2);
        reg.sync(&new, || true);
        let (s_new, _g) = reg.acquire(&new, "a").unwrap();
        // a slow caller still holding the old snapshot syncs late: ignored
        reg.sync(&old, || false);
        assert_eq!(reg.peek("a").unwrap().generation(), s_new.generation());
        assert!(!s_new.is_retired());
    }

    #[tokio::test]
    async fn older_snapshot_with_equal_spec_shares_the_slot() {
        let reg = registry();
        // same url, only the inode (change key) differs: the spec is equal
        let old = snap("https://one.example.com/mcp", 1);
        let new = snap("https://one.example.com/mcp", 2);
        reg.sync(&new, || true);
        // no slot yet: the straggler on the older snapshot creates the shared one
        let (s_late, _g1) = reg.acquire(&old, "a").unwrap();
        assert!(!s_late.is_retired());
        let (s_new, _g2) = reg.acquire(&new, "a").unwrap();
        assert_eq!(s_late.generation(), s_new.generation());
    }
}
