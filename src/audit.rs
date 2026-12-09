//! Audit hook points. PR2 only defines the sink trait and call sites; the hash-linked
//! audit file is plugged in by a later change. Records never carry argument values:
//! only key names and the serialized size.

use std::sync::Mutex;
use std::time::Duration;

/// What is known about a call when it starts (also used for policy denials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    /// Unique per call within the process (correlates started and finished).
    pub call_id: u64,
    pub server: String,
    pub prod: bool,
    pub profile: Option<String>,
    pub tool: String,
    pub arg_keys: Vec<String>,
    pub arg_bytes: usize,
}

/// How a call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The child returned a result (also `isError` results; see `child_error`).
    Ok { child_error: bool },
    /// The child answered with a JSON-RPC error.
    ChildRpcError,
    /// Nothing was sent (queue wait, connect failure, validation, header command).
    NotSent(String),
    /// Sent, then the transport failed: outcome unknown.
    TransportError(String),
    /// Gateway timeout_s elapsed: outcome unknown.
    Timeout,
    /// Upstream cancelled the call.
    Cancelled,
    /// Gateway shutdown (stdin EOF) while the call was in flight.
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadRecord {
    /// True if the new config was applied.
    pub applied: bool,
    /// The (scrubbed) reason when it was rejected.
    pub error: Option<String>,
}

/// Called at the audit points. Implementations must not block for long and must not panic.
pub trait AuditSink: Send + Sync {
    /// Before the call is handed to the transport.
    fn call_started(&self, rec: &CallRecord);
    /// After the call ended, whatever the outcome (not called for denials).
    fn call_finished(&self, rec: &CallRecord, outcome: &Outcome, elapsed: Duration);
    /// The policy refused the call; nothing was connected or sent.
    fn policy_deny(&self, rec: &CallRecord);
    /// Config reload checked and applied or rejected.
    fn reload(&self, rec: &ReloadRecord);
}

/// The default sink: does nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAudit;

impl AuditSink for NoopAudit {
    fn call_started(&self, _rec: &CallRecord) {}
    fn call_finished(&self, _rec: &CallRecord, _outcome: &Outcome, _elapsed: Duration) {}
    fn policy_deny(&self, _rec: &CallRecord) {}
    fn reload(&self, _rec: &ReloadRecord) {}
}

/// One recorded event (for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Started(CallRecord),
    Finished(CallRecord, Outcome),
    Denied(CallRecord),
    Reload(ReloadRecord),
}

/// A sink that remembers events in memory.
#[derive(Debug, Default)]
pub struct RecordingAudit {
    events: Mutex<Vec<Event>>,
}

impl RecordingAudit {
    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn push(&self, e: Event) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(e);
    }
}

impl AuditSink for RecordingAudit {
    fn call_started(&self, rec: &CallRecord) {
        self.push(Event::Started(rec.clone()));
    }
    fn call_finished(&self, rec: &CallRecord, outcome: &Outcome, _elapsed: Duration) {
        self.push(Event::Finished(rec.clone(), outcome.clone()));
    }
    fn policy_deny(&self, rec: &CallRecord) {
        self.push(Event::Denied(rec.clone()));
    }
    fn reload(&self, rec: &ReloadRecord) {
        self.push(Event::Reload(rec.clone()));
    }
}
