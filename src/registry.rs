//! The set of child slots of the active profile. Slots are created lazily on first use;
//! a changed connection spec (url, headers, command, args, env) or a removed server retires
//! the old slot (new generation) while in-flight calls finish on it.
//!
//! Only a caller whose snapshot is the current one (the one last passed to [`Registry::sync`])
//! may create or replace a slot. A call that still works on an older snapshot reuses a
//! matching slot or gets a private slot that is closed when the call ends; it never retires
//! the newer generation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::child::{ChildSlot, ConnSpec, Deps, InflightGuard};
use crate::config::{ChangeKey, Snapshot};

#[derive(Default)]
struct Inner {
    slots: HashMap<String, Arc<ChildSlot>>,
    /// Key of the snapshot the registry was last synced to.
    current: Option<ChangeKey>,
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
    pub fn sync(&self, snap: &Snapshot) {
        let mut g = self.lock();
        g.current = Some(snap.key);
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
            }
        }
    }

    /// The live slot of a visible server, created on first use, with an in-flight guard.
    pub fn acquire(&self, snap: &Snapshot, name: &str) -> Option<(Arc<ChildSlot>, InflightGuard)> {
        let cfg = snap.server(name)?;
        let mut g = self.lock();
        let is_current = g.current.is_none_or(|k| k == snap.key);
        let spec = ConnSpec::from_config(cfg);
        let reuse = g.slots.get(name).filter(|s| s.spec == spec).cloned();
        let slot = match reuse {
            Some(s) => s,
            None if !is_current => {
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
                }
                let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
                let s = ChildSlot::new(name, generation, cfg, self.deps.clone());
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

    /// Close every connection (shutdown).
    pub async fn close_all(&self) {
        let slots: Vec<Arc<ChildSlot>> = self.lock().slots.drain().map(|(_, s)| s).collect();
        for s in slots {
            s.retire();
            s.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_snapshot;
    use crate::child::Knobs;
    use crate::log::ProfileLog;
    use crate::scrub::Scrubber;

    fn snap(url: &str, inode: u64) -> Snapshot {
        let text = format!(
            r#"{{"servers":{{"a":{{"transport":"http","url":"{url}","allow":["x"]}}}}}}"#
        );
        let key = ChangeKey {
            mtime_ns: 0,
            size: 0,
            inode,
        };
        parse_snapshot(&text, None, key, "test").unwrap()
    }

    fn registry() -> Registry {
        let scrubber = Arc::new(Scrubber::new());
        let deps = Arc::new(Deps {
            log: Arc::new(ProfileLog::discard(scrubber.clone())),
            scrubber,
            knobs: Knobs::default(),
        });
        Registry::new(deps)
    }

    #[tokio::test]
    async fn older_snapshot_does_not_retire_the_new_generation() {
        let reg = registry();
        let old = snap("https://one.example.com/mcp", 1);
        let new = snap("https://two.example.com/mcp", 2);
        reg.sync(&old);
        let (s_old, g_old) = reg.acquire(&old, "a").unwrap();
        // a reload swaps in the new snapshot: the old slot is retired, a new one is made
        reg.sync(&new);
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
}
