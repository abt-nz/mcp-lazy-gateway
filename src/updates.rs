//! What the gateway knows about the resource updates of one child server, for
//! `resources/wait`: its subscriptions, the updates it remembers, the state of the
//! notification stream and the losses after which an update may have been missed. One
//! [`Updates`] per child slot, in memory only.
//!
//! Its lock is a leaf: it is never held over an await, and no other lock is taken under it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;

/// URIs whose latest update is remembered.
pub const MAX_REMEMBERED: usize = 256;
/// Size of the remembered URIs and `_meta` values together.
pub const MAX_REMEMBERED_BYTES: usize = 256 * 1024;
/// Subscriptions the gateway keeps in one child session.
pub const MAX_SUBSCRIPTIONS: usize = 200;
/// Longest wait for a notification stream that is being opened.
pub const STREAM_OPEN_WAIT: Duration = Duration::from_secs(10);
/// Longest wait for the answer to `resources/subscribe`.
pub const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a parked wait looks whether the connection is closed.
pub const LIVENESS_TICK: Duration = Duration::from_secs(1);

/// The stream on which the notifications of the current connection arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Being opened.
    Pending,
    Open,
    /// The server has none.
    Absent,
    /// It failed and is not opened again.
    Down,
}

/// Why updates may have been missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossReason {
    FirstWait,
    ConnectionLost,
    Overflow,
}

/// The `_meta` of an update.
#[derive(Debug, Clone, PartialEq)]
pub enum Meta {
    None,
    Json(Value),
    /// Above [`MAX_REMEMBERED_BYTES`]: only its size is kept.
    TooLarge(usize),
}

/// How a wait for a URI starts.
#[derive(Debug, Clone, PartialEq)]
pub enum Begin {
    /// An update nobody was told about yet.
    Remembered(Meta),
    /// The URI is subscribed: wait.
    Subscribed(Ticket),
    /// Subscribe first, then [`Updates::confirm`].
    New(Ticket),
}

/// What holds once the child has accepted a subscription.
#[derive(Debug, Clone, PartialEq)]
pub enum Confirm {
    Updated(Meta),
    Check(LossReason),
    Park,
}

/// What ends a parked wait.
#[derive(Debug, Clone, PartialEq)]
pub enum Seen {
    Updated(Meta),
    Lost(LossReason),
}

/// The point from which one wait watches its URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    uri: String,
    seq: u64,
    losses: u64,
}

impl Ticket {
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// How a GET of the notification stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetResult {
    Ok,
    NoSse,
    Terminal,
    Retry,
}

#[derive(Debug)]
struct Entry {
    seq: u64,
    meta: Meta,
    bytes: usize,
    /// A wait was told; a later one is not.
    taken: bool,
}

#[derive(Debug)]
struct Inner {
    /// The number of the latest connect attempt; reports of older ones are ignored.
    conn: u64,
    /// `initialize` requests sent on it.
    inits: u32,
    /// Counts the updates.
    seq: u64,
    losses: u64,
    last_loss: LossReason,
    /// A call has finished in this child session.
    call_finished: bool,
    stream: StreamState,
    /// What the child session holds, least recently waited first; only a new session
    /// empties it.
    held: VecDeque<String>,
    /// Those of `held` whose subscription counts: none was lost since it was accepted.
    subs: HashSet<String>,
    /// Given up; the `resources/unsubscribe` is still out.
    leaving: HashSet<String>,
    seen: HashMap<String, Entry>,
}

impl Inner {
    fn lose(&mut self, why: LossReason) {
        self.losses += 1;
        self.last_loss = why;
        self.subs.clear();
        self.seen.clear();
        self.call_finished = false;
    }

    /// Count a subscription the child accepted; returns the one that has to make room
    /// ([`MAX_SUBSCRIPTIONS`]).
    fn hold(&mut self, uri: &str) -> Option<String> {
        self.held.retain(|u| u != uri);
        self.held.push_back(uri.to_string());
        if self.held.len() <= MAX_SUBSCRIPTIONS {
            return None;
        }
        let old = self.held.pop_front()?;
        self.subs.remove(&old);
        self.leaving.insert(old.clone());
        Some(old)
    }

    /// Why a subscription confirmed now may have missed an update.
    fn doubt(&self) -> Option<LossReason> {
        if self.losses > 0 {
            Some(self.last_loss)
        } else {
            (!self.call_finished).then_some(LossReason::FirstWait)
        }
    }

    /// The `_meta` of an update of `uri` later than `seq`, marked as told.
    fn take_after(&mut self, uri: &str, seq: u64) -> Option<Meta> {
        let entry = self.seen.get_mut(uri).filter(|e| e.seq > seq)?;
        entry.taken = true;
        Some(entry.meta.clone())
    }
}

#[derive(Debug)]
pub struct Updates {
    inner: Mutex<Inner>,
    wake: watch::Sender<()>,
}

impl Default for Updates {
    fn default() -> Self {
        Self::new()
    }
}

impl Updates {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                conn: 0,
                inits: 0,
                seq: 0,
                losses: 0,
                last_loss: LossReason::FirstWait,
                call_finished: false,
                stream: StreamState::Pending,
                held: VecDeque::new(),
                subs: HashSet::new(),
                leaving: HashSet::new(),
                seen: HashMap::new(),
            }),
            wake: watch::channel(()).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `f` under the lock, then wake everybody who waits for a change.
    fn change<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        let out = f(&mut self.lock());
        self.wake.send_replace(());
        out
    }

    /// A report about connection `conn`; ignored when that is not the current one.
    fn report(&self, conn: u64, f: impl FnOnce(&mut Inner)) {
        self.change(|i| {
            if i.conn == conn {
                f(i);
            }
        });
    }

    /// A connect attempt; returns the connection number. Not a loss by itself: a connect
    /// that is retried after a 401 must not count as one.
    pub fn open(&self, stdio: bool) -> u64 {
        self.change(|i| {
            i.conn += 1;
            i.inits = 0;
            i.held.clear();
            i.stream = if stdio {
                StreamState::Open
            } else {
                StreamState::Pending
            };
            i.conn
        })
    }

    /// The child reported an update of `uri`; the latest `_meta` wins.
    pub fn update(&self, conn: u64, uri: &str, meta: Option<Value>) {
        let (meta, len) = match meta {
            None => (Meta::None, 0),
            Some(v) => {
                let len = v.to_string().len();
                if len > MAX_REMEMBERED_BYTES {
                    (Meta::TooLarge(len), 0)
                } else {
                    (Meta::Json(v), len)
                }
            }
        };
        self.report(conn, |i| {
            i.seq += 1;
            let entry = Entry {
                seq: i.seq,
                meta,
                bytes: uri.len() + len,
                taken: false,
            };
            i.seen.insert(uri.to_string(), entry);
            let bytes: usize = i.seen.values().map(|e| e.bytes).sum();
            if i.seen.len() > MAX_REMEMBERED || bytes > MAX_REMEMBERED_BYTES {
                i.lose(LossReason::Overflow);
            }
        });
    }

    /// A call of the child has finished: it may have started what is waited for.
    pub fn call_finished(&self) {
        self.change(|i| i.call_finished = true);
    }

    /// Subscriptions and updates may be gone: forget them and wake the waiters.
    pub fn lost(&self, why: LossReason) {
        self.change(|i| i.lose(why));
    }

    /// Start a wait: the look for a remembered update and the ticket are one step.
    pub fn begin(&self, uri: &str) -> Begin {
        self.change(|i| {
            // The URI waited on last is given up last.
            if let Some(at) = i.held.iter().position(|u| u == uri) {
                if let Some(u) = i.held.remove(at) {
                    i.held.push_back(u);
                }
            }
            let subscribed = i.subs.contains(uri);
            if let Some(entry) = i.seen.get_mut(uri).filter(|e| !e.taken) {
                entry.taken = true;
                return Begin::Remembered(entry.meta.clone());
            }
            let ticket = Ticket {
                uri: uri.to_string(),
                seq: i.seq,
                losses: i.losses,
            };
            if subscribed {
                Begin::Subscribed(ticket)
            } else {
                Begin::New(ticket)
            }
        })
    }

    /// The child accepted the subscription of `t`. The string is a URI to unsubscribe, the
    /// one that made room ([`MAX_SUBSCRIPTIONS`]).
    pub fn confirm(&self, t: &Ticket) -> (Confirm, Option<String>) {
        self.change(|i| {
            let old = i.hold(&t.uri);
            if i.losses != t.losses {
                // Accepted by a session that may be gone: it does not count.
                return (Confirm::Check(i.last_loss), old);
            }
            i.subs.insert(t.uri.clone());
            let confirm = match i.take_after(&t.uri, t.seq) {
                Some(meta) => Confirm::Updated(meta),
                None => i.doubt().map_or(Confirm::Park, Confirm::Check),
            };
            (confirm, old)
        })
    }

    /// A subscribe of `uri` was sent and not answered: the child may hold it, so it takes a
    /// place, but it does not count. The string is a URI to unsubscribe, as in
    /// [`Updates::confirm`].
    pub fn hold(&self, uri: &str) -> Option<String> {
        self.change(|i| i.hold(uri))
    }

    /// The `resources/unsubscribe` of `uri` is over.
    pub fn unsubscribed(&self, uri: &str) {
        self.change(|i| i.leaving.remove(uri));
    }

    /// Resolves when no `resources/unsubscribe` of `uri` is out: a subscribe sent before
    /// that could be overtaken by it.
    pub async fn settled(&self, uri: &str) {
        let mut rx = self.wake.subscribe();
        loop {
            rx.mark_unchanged();
            if !self.lock().leaving.contains(uri) {
                return;
            }
            let _ = rx.changed().await;
        }
    }

    fn seen_since(&self, t: &Ticket) -> Option<Seen> {
        let mut i = self.lock();
        if let Some(meta) = i.take_after(&t.uri, t.seq) {
            return Some(Seen::Updated(meta));
        }
        if i.losses != t.losses {
            return Some(Seen::Lost(i.last_loss));
        }
        // Given up for a newer subscription.
        let gone = !i.subs.contains(&t.uri);
        gone.then_some(Seen::Lost(LossReason::Overflow))
    }

    /// Resolves at the first update after the ticket, or when one may have been missed.
    /// An update is taken in the same poll that returns it.
    pub async fn wait(&self, t: &Ticket) -> Seen {
        let mut rx = self.wake.subscribe();
        loop {
            // Marked as seen before the look, so that a later change wakes `changed`.
            rx.mark_unchanged();
            if let Some(seen) = self.seen_since(t) {
                return seen;
            }
            // The sender lives as long as `self`.
            let _ = rx.changed().await;
        }
    }

    /// The state of the stream, waiting up to `max` while it is being opened.
    pub async fn stream(&self, max: Duration) -> StreamState {
        let mut rx = self.wake.subscribe();
        let opened = async {
            loop {
                rx.mark_unchanged();
                let state = self.lock().stream;
                if state != StreamState::Pending {
                    return state;
                }
                let _ = rx.changed().await;
            }
        };
        tokio::time::timeout(max, opened)
            .await
            .unwrap_or(StreamState::Pending)
    }

    /// Whether the current connection has begun a second session.
    pub fn reinitialised(&self) -> bool {
        self.lock().inits > 1
    }

    /// An `initialize` request is about to be sent. A second one on a connection is a new
    /// session: the subscriptions are gone.
    pub fn on_initialize(&self, conn: u64) {
        self.report(conn, |i| {
            i.inits = i.inits.saturating_add(1);
            if i.inits > 1 {
                i.lose(LossReason::ConnectionLost);
                i.held.clear();
                i.stream = StreamState::Pending;
            }
        });
    }

    /// The answer to `initialize`: the notification stream is opened only for a session.
    pub fn on_session(&self, conn: u64, has_session: bool) {
        self.report(conn, |i| {
            if !has_session {
                i.stream = StreamState::Absent;
            }
        });
    }

    /// A GET of a stream ended in `r`; `resumed`: it carried a Last-Event-ID.
    pub fn on_get(&self, conn: u64, resumed: bool, r: GetResult) {
        self.report(conn, |i| match r {
            // A resumed stream is replayed by the server: nothing is lost.
            GetResult::Ok if resumed => {}
            GetResult::Ok => {
                // Reopened without Last-Event-ID: a gap without replay.
                if i.stream == StreamState::Open {
                    i.lose(LossReason::ConnectionLost);
                }
                i.stream = StreamState::Open;
            }
            GetResult::NoSse => {
                if i.stream == StreamState::Open {
                    i.lose(LossReason::ConnectionLost);
                }
                i.stream = StreamState::Absent;
            }
            GetResult::Terminal => {
                i.lose(LossReason::ConnectionLost);
                i.stream = StreamState::Down;
            }
            GetResult::Retry => {
                // rmcp gives up on any error of the first GET of a session.
                if !resumed && i.stream == StreamState::Pending {
                    i.stream = StreamState::Down;
                }
                i.lose(LossReason::ConnectionLost);
            }
        });
    }
}
