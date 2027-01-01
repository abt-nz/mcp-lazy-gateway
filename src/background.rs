//! The store of background calls: an `mcp_call` with `background=true` that is answered
//! with a task. It keeps the running calls and, for a while, their results, in memory only,
//! and holds the gateway's own texts for such a call. No protocol type appears here.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::child::CancelFuture;
use crate::hash::{format_rfc3339_ms, now_ms};

/// Background calls that may run at once in the gateway.
pub const MAX_RUNNING: usize = 16;
/// Background calls that may run at once on one server (fewer when it has fewer places).
pub const MAX_RUNNING_PER_SERVER: usize = 3;
/// How long a result is kept after the end of its call.
pub const KEEP_FINISHED: Duration = Duration::from_secs(3600);
/// Finished results kept at once.
pub const MAX_KEPT: usize = 64;
/// Serialized size of all kept results together.
pub const MAX_KEPT_BYTES: usize = 32 * 1024 * 1024;
/// The poll interval the gateway proposes to the client.
pub const POLL_INTERVAL_MS: u64 = 1000;

/// Added to the label when `background=true` came from a client without task support.
pub const FOREGROUND_SUFFIX: &str =
    "; not run in the background: the client declared no task support";

const TOOL_CAP: usize = 100;

#[derive(Debug, Clone)]
pub enum State {
    Working,
    Completed(Arc<Value>),
    /// The gateway's text, which becomes the status message of the task.
    Cancelled(String),
}

/// A background call as seen from outside.
#[derive(Debug, Clone)]
pub struct View {
    pub id: String,
    pub server: String,
    pub tool: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339; changes at a cancel request and at the end.
    pub updated_at: String,
    /// Counted from the creation: the call's own limit plus the retention.
    pub ttl_ms: u64,
    /// What the label of the result adds; made once, when the call is accepted.
    pub suffix: String,
    pub state: State,
}

/// How a background call ended.
#[derive(Debug)]
pub enum End {
    Completed(Value),
    Cancelled(String),
}

#[derive(Debug)]
struct Entry {
    view: View,
    /// Counts against the limit of its server.
    takes_place: bool,
    cancel: watch::Sender<bool>,
    finished: Option<Instant>,
    /// Order of the ends: two of them may share one instant.
    seq: u64,
    bytes: usize,
}

#[derive(Debug)]
pub struct Store {
    inner: Mutex<HashMap<String, Entry>>,
    per_server: usize,
    ends: AtomicU64,
}

impl Store {
    /// `permits`: the concurrent calls one child takes; one of them stays free of background
    /// calls when there is more than one.
    pub fn new(permits: usize) -> Arc<Self> {
        let below_permits = MAX_RUNNING_PER_SERVER.min(permits.saturating_sub(1));
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            per_server: below_permits.max(1),
            ends: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take a place for a new call. `Err` is the text saying which limit is reached.
    /// `limit_s` is the call's own time limit.
    pub fn reserve(
        self: &Arc<Self>,
        server: &str,
        tool: &str,
        takes_place: bool,
        limit_s: u64,
    ) -> Result<Reserved, String> {
        // Count and insert under one lock.
        let mut map = self.lock();
        drop_expired(&mut map);
        let running = map.values().filter(|e| e.finished.is_none());
        if running.clone().count() >= MAX_RUNNING {
            return Err(format!(
                "not sent: {MAX_RUNNING} background calls are already running; wait for one to \
                 end or stop one"
            ));
        }
        let here = running
            .filter(|e| e.takes_place && e.view.server == server)
            .count();
        if takes_place && here >= self.per_server {
            return Err(format!(
                "not sent: {} background calls already run on this server; wait for one to end \
                 or stop one",
                self.per_server
            ));
        }
        let id = loop {
            let id = format!("bg-{}", &crate::gateway::nonce()[..12]);
            if !map.contains_key(&id) {
                break id;
            }
        };
        let now = format_rfc3339_ms(now_ms());
        let view = View {
            id: id.clone(),
            server: server.to_string(),
            tool: tool.to_string(),
            created_at: now.clone(),
            updated_at: now,
            ttl_ms: limit_s
                .saturating_add(KEEP_FINISHED.as_secs())
                .saturating_mul(1000),
            suffix: String::new(),
            state: State::Working,
        };
        let (cancel, rx) = watch::channel(false);
        map.insert(
            id.clone(),
            Entry {
                view: view.clone(),
                takes_place,
                cancel,
                finished: None,
                seq: 0,
                bytes: 0,
            },
        );
        drop(map);
        Ok(Reserved {
            id,
            store: self.clone(),
            cancel: rx,
            view,
            fallback: None,
            done: false,
        })
    }

    /// `None`: unknown, expired or evicted.
    pub fn get(&self, id: &str) -> Option<View> {
        let mut map = self.lock();
        drop_expired(&mut map);
        map.get(id).map(|e| e.view.clone())
    }

    /// Ask a running call to stop. False: unknown id. No effect on a finished call.
    pub fn cancel(&self, id: &str) -> bool {
        let mut map = self.lock();
        drop_expired(&mut map);
        let Some(entry) = map.get_mut(id) else {
            return false;
        };
        // `send_replace`: `send` keeps the old value when there is no receiver.
        if entry.finished.is_none() && !entry.cancel.send_replace(true) {
            entry.view.updated_at = format_rfc3339_ms(now_ms());
        }
        true
    }

    /// Drop the results that ended [`KEEP_FINISHED`] ago or earlier.
    pub fn purge(&self) {
        drop_expired(&mut self.lock());
    }

    fn complete(&self, id: &str, end: End, fallback: Option<Value>) {
        let (state, bytes) = match end {
            End::Completed(mut reply) => {
                let mut bytes = reply.to_string().len();
                if bytes > MAX_KEPT_BYTES {
                    if let Some(f) = fallback {
                        reply = f;
                        bytes = reply.to_string().len();
                    }
                }
                (State::Completed(Arc::new(reply)), bytes)
            }
            End::Cancelled(text) => {
                let bytes = text.len();
                (State::Cancelled(text), bytes)
            }
        };
        let mut map = self.lock();
        drop_expired(&mut map);
        let Some(entry) = map.get_mut(id) else {
            return;
        };
        entry.view.state = state;
        entry.view.updated_at = format_rfc3339_ms(now_ms());
        entry.finished = Some(Instant::now());
        entry.seq = self.ends.fetch_add(1, Ordering::Relaxed);
        entry.bytes = bytes;
        evict(&mut map, id);
    }
}

/// Running calls never expire.
fn drop_expired(map: &mut HashMap<String, Entry>) {
    let fresh = |t: Instant| t.elapsed() < KEEP_FINISHED;
    map.retain(|_, e| e.finished.is_none_or(fresh));
}

/// Drop the oldest finished results, never `keep`, until both bounds hold.
fn evict(map: &mut HashMap<String, Entry>, keep: &str) {
    loop {
        let (count, bytes) = map
            .values()
            .filter(|e| e.finished.is_some())
            .fold((0usize, 0usize), |(n, sum), e| {
                (n + 1, sum.saturating_add(e.bytes))
            });
        if count <= MAX_KEPT && bytes <= MAX_KEPT_BYTES {
            return;
        }
        let oldest = map
            .iter()
            .filter(|(id, e)| e.finished.is_some() && id.as_str() != keep)
            .min_by_key(|(_, e)| e.seq)
            .map(|(id, _)| id.clone());
        let Some(oldest) = oldest else {
            return;
        };
        map.remove(&oldest);
    }
}

/// The place of one background call. Dropped before [`Reserved::start`], it leaves no
/// trace; dropped after it without [`Reserved::finish`], it ends the call with the fallback.
#[derive(Debug)]
pub struct Reserved {
    pub id: String,
    store: Arc<Store>,
    cancel: watch::Receiver<bool>,
    view: View,
    fallback: Option<Value>,
    done: bool,
}

impl Reserved {
    /// Resolves when a cancel of this call was asked for.
    pub fn cancelled(&self) -> CancelFuture {
        let mut rx = self.cancel.clone();
        Box::pin(async move {
            let gone = rx.wait_for(|v| *v).await.is_err();
            if gone {
                // Nobody can ask any more: that is not a cancel.
                std::future::pending::<()>().await;
            }
        })
    }

    pub fn cancel_requested(&self) -> bool {
        *self.cancel.borrow()
    }

    pub fn view(&self) -> View {
        self.store
            .lock()
            .get(&self.id)
            .map_or_else(|| self.view.clone(), |e| e.view.clone())
    }

    /// Keep the label suffix of this call: made again later, it could differ, as a secret
    /// registered in between is scrubbed from the tool name.
    pub fn set_suffix(&mut self, suffix: &str) {
        self.view.suffix = suffix.to_string();
        if let Some(entry) = self.store.lock().get_mut(&self.id) {
            entry.view.suffix = suffix.to_string();
        }
    }

    /// The call passed the pre-check. `fallback` is the reply stored when the real one
    /// cannot be kept (too large) or is lost (panic).
    pub fn start(&mut self, fallback: Value) {
        self.fallback = Some(fallback);
    }

    pub fn finish(mut self, end: End) {
        self.done = true;
        let fallback = self.fallback.take();
        self.store.complete(&self.id, end, fallback);
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        match self.fallback.take() {
            Some(f) => self.store.complete(&self.id, End::Completed(f), None),
            None => {
                self.store.lock().remove(&self.id);
            }
        }
    }
}

/// What the label of a background result adds: the task id and the tool, JSON-quoted.
pub fn task_suffix(id: &str, tool: &str) -> String {
    let tool: String = tool.chars().take(TOOL_CAP).collect();
    format!("; background task {id}, tool {}", Value::String(tool))
}

/// Append `suffix` to the first line of `content[0].text` and to
/// `structuredContent.gateway.label` when present, unless the line already ends with it.
pub fn tag_first_line(reply: &mut Value, suffix: &str) {
    for path in ["/content/0/text", "/structuredContent/gateway/label"] {
        if let Some(Value::String(text)) = reply.pointer_mut(path) {
            let end = text.find('\n').unwrap_or(text.len());
            if !text[..end].ends_with(suffix) {
                text.insert_str(end, suffix);
            }
        }
    }
}
