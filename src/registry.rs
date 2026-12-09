//! The set of child slots of the active profile. Slots are created lazily on first use;
//! a changed connection spec (url, headers, command, args, env) or a removed server retires
//! the old slot (new generation) while in-flight calls finish on it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::child::{ChildSlot, ConnSpec, Deps, InflightGuard};
use crate::config::Snapshot;

pub struct Registry {
    deps: Arc<Deps>,
    slots: Mutex<HashMap<String, Arc<ChildSlot>>>,
    next_generation: AtomicU64,
}

impl Registry {
    pub fn new(deps: Arc<Deps>) -> Self {
        Self {
            deps,
            slots: Mutex::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<ChildSlot>>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Retire slots whose server vanished from the snapshot or whose connection spec changed.
    /// A policy-only change keeps the slot (and its connection and caches).
    pub fn sync(&self, snap: &Snapshot) {
        let mut g = self.lock();
        let stale: Vec<String> = g
            .iter()
            .filter(|(name, slot)| match snap.server(name) {
                Some(cfg) => ConnSpec::from_config(cfg) != slot.spec,
                None => true,
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in stale {
            if let Some(slot) = g.remove(&name) {
                slot.retire();
            }
        }
    }

    /// The live slot of a visible server, created on first use, with an in-flight guard.
    pub fn acquire(&self, snap: &Snapshot, name: &str) -> Option<(Arc<ChildSlot>, InflightGuard)> {
        let cfg = snap.server(name)?;
        let mut g = self.lock();
        let reuse = g
            .get(name)
            .filter(|s| s.spec == ConnSpec::from_config(cfg))
            .cloned();
        let slot = match reuse {
            Some(s) => s,
            None => {
                if let Some(old) = g.remove(name) {
                    old.retire();
                }
                let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
                let s = ChildSlot::new(name, generation, cfg, self.deps.clone());
                g.insert(name.to_string(), s.clone());
                s
            }
        };
        let guard = slot.begin();
        Some((slot, guard))
    }

    /// An existing slot, without creating one (state queries never connect).
    pub fn peek(&self, name: &str) -> Option<Arc<ChildSlot>> {
        self.lock().get(name).cloned()
    }

    /// Close stdio children idle for longer than `idle`.
    pub async fn idle_sweep(&self, idle: Duration) {
        let slots: Vec<Arc<ChildSlot>> = self.lock().values().cloned().collect();
        for s in slots {
            s.idle_close(idle).await;
        }
    }

    /// Close every connection (shutdown).
    pub async fn close_all(&self) {
        let slots: Vec<Arc<ChildSlot>> = self.lock().drain().map(|(_, s)| s).collect();
        for s in slots {
            s.retire();
            s.close().await;
        }
    }
}
