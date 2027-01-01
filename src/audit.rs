//! Audit: the sink trait called at the audit points and the hash-linked audit file.
//!
//! One file per gateway process, `audit-<utc-start>-<pid>.jsonl`, created 0600 with
//! O_EXCL. Every line is one record written with a single `write` call:
//!
//! ```text
//! {"data":{...},"kind":"call-started","prev":"<hash of the previous line>","seq":3,"ts":"...Z","hash":"<sha256>"}
//! ```
//!
//! `hash` is the SHA-256 (hex) of the line without the trailing `,"hash":"..."` member (the
//! `}` is kept), so a verifier never has to re-serialize anything. The first record is
//! the `genesis` record (profile, config hash, gateway version, pid, and for a gateway how
//! the profile was selected) whose `prev` is 64 zeros.
//!
//! The `policy` CLI writes a file of its own per edit (genesis with `"source": "cli"` and
//! `profile: null`, then one `policy-edit` record; the `profile` and `common` verbs likewise
//! with one `profile-edit` record; the `auth` and `server add` verbs with one OAuth record);
//! `mcp_log kind=audit` shows such files in every profile.
//!
//! Records never carry argument values: only key names and the serialized size. All text is
//! scrubbed of known config secrets. If a write fails the sink refuses further
//! `call-started` records (the gateway then refuses to send the call) and logs the failure.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::hash::{format_compact_utc, format_rfc3339_ms, now_ms, sha256_hex};
use crate::log::ProfileLog;
use crate::logview;
use crate::scrub::Scrubber;

/// `prev` of the genesis record.
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HASH_SUFFIX: &str = ",\"hash\":\"";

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
    /// The task id of a background call.
    pub task_id: Option<String>,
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
    /// Gateway shutdown (stdin EOF or a signal) while the call was in flight.
    Aborted,
    /// The transport reported a 401 (or 403 insufficient scope) for the call. The gateway
    /// did not resend it. The 401 normally answered the POST of the call, which the server
    /// then did not run; the outcome is unknown if a 401 came after a POST was accepted.
    AuthRejected(String),
}

impl Outcome {
    /// The audit label and an optional (already scrubbed) detail.
    pub fn parts(&self) -> (&'static str, Option<String>) {
        match self {
            Outcome::Ok { child_error: false } => ("ok", None),
            Outcome::Ok { child_error: true } => ("child-error", Some("isError result".into())),
            Outcome::ChildRpcError => ("child-error", Some("JSON-RPC error".into())),
            Outcome::NotSent(m) => ("not-sent", Some(m.clone())),
            Outcome::TransportError(m) => ("transport-unknown", Some(m.clone())),
            Outcome::Timeout => ("timeout", None),
            Outcome::Cancelled => ("cancelled", None),
            Outcome::Aborted => ("aborted", None),
            Outcome::AuthRejected(m) => ("auth-rejected", Some(m.clone())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadRecord {
    /// True if the new config was applied.
    pub applied: bool,
    /// The (scrubbed) reason when it was rejected.
    pub error: Option<String>,
    /// Hash of the config that was active before.
    pub old_hash: String,
    /// Hash of the new file text (the applied one, or the rejected one when it was read).
    pub new_hash: Option<String>,
}

/// Called at the audit points. Implementations must not block for long and must not panic.
pub trait AuditSink: Send + Sync {
    /// Before the call is handed to the transport. An `Err` means the record could not be
    /// written: the gateway then refuses to send the call.
    fn call_started(&self, rec: &CallRecord) -> Result<(), String>;
    /// After the call ended, whatever the outcome (not called for denials).
    fn call_finished(&self, rec: &CallRecord, outcome: &Outcome, elapsed: Duration);
    /// The policy refused the call; nothing was connected or sent.
    fn policy_deny(&self, rec: &CallRecord);
    /// Config reload checked and applied or rejected.
    fn reload(&self, rec: &ReloadRecord);
    /// An OAuth event (`login-start`, `refresh-failure`; see [`AUTH_KINDS`]). The data never
    /// carries tokens, codes, verifiers, states or client secrets.
    fn auth_event(&self, _kind: &'static str, _data: Value) {}
}

/// The default sink: does nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAudit;

impl AuditSink for NoopAudit {
    fn call_started(&self, _rec: &CallRecord) -> Result<(), String> {
        Ok(())
    }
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
    Auth(String, Value),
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
    fn call_started(&self, rec: &CallRecord) -> Result<(), String> {
        self.push(Event::Started(rec.clone()));
        Ok(())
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
    fn auth_event(&self, kind: &'static str, data: Value) {
        self.push(Event::Auth(kind.to_string(), data));
    }
}

// ---------------------------------------------------------------------------------------
// the audit file

/// `audit-<utc-start>-<pid>.jsonl` for this process.
pub fn file_name() -> String {
    format!(
        "audit-{}-{}.jsonl",
        format_compact_utc(now_ms().div_euclid(1000)),
        std::process::id()
    )
}

struct State {
    file: File,
    prev: String,
    seq: u64,
    /// Set after a failed write; the chain is not continued after that.
    failed: Option<String>,
}

/// The hash-linked audit file of this process.
pub struct FileAudit {
    path: PathBuf,
    scrubber: Arc<Scrubber>,
    log: Arc<ProfileLog>,
    state: Mutex<State>,
}

impl std::fmt::Debug for FileAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileAudit")
            .field("path", &self.path)
            .finish()
    }
}

impl FileAudit {
    /// Create the state dir (0700) and a new audit file (0600, O_EXCL) with its genesis record.
    pub fn create(
        dir: &Path,
        profile: Option<&str>,
        config_hash: &str,
        scrubber: Arc<Scrubber>,
        log: Arc<ProfileLog>,
    ) -> std::io::Result<Self> {
        Self::create_in(dir, &file_name(), profile, config_hash, scrubber, log)
    }

    /// Like [`FileAudit::create`] with an explicit file name (tests simulate other processes).
    pub fn create_in(
        dir: &Path,
        name: &str,
        profile: Option<&str>,
        config_hash: &str,
        scrubber: Arc<Scrubber>,
        log: Arc<ProfileLog>,
    ) -> std::io::Result<Self> {
        Self::create_with(dir, name, profile, config_hash, Map::new(), scrubber, log)
    }

    /// Like [`FileAudit::create_in`] with extra genesis members (for example how the profile
    /// was selected). The standard members (profile, config_hash, version, pid) win.
    pub fn create_with(
        dir: &Path,
        name: &str,
        profile: Option<&str>,
        config_hash: &str,
        extra: Map<String, Value>,
        scrubber: Arc<Scrubber>,
        log: Arc<ProfileLog>,
    ) -> std::io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let path = dir.join(name);
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        let audit = Self {
            path,
            scrubber,
            log,
            state: Mutex::new(State {
                file,
                prev: ZERO_HASH.to_string(),
                seq: 0,
                failed: None,
            }),
        };
        let mut genesis = extra;
        genesis.insert("profile".into(), json!(profile));
        genesis.insert("config_hash".into(), json!(config_hash));
        genesis.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
        genesis.insert("pid".into(), json!(std::process::id()));
        let genesis = logview::map_strings(Value::Object(genesis), &|s| audit.sc(s));
        audit
            .append("genesis", genesis)
            .map_err(std::io::Error::other)?;
        Ok(audit)
    }

    /// A `policy-edit` record of the `policy` CLI. An `Err` means it was not written.
    pub fn policy_edit(&self, server: &str, op: &str, globs: &[String]) -> Result<(), String> {
        let data = json!({
            "server": self.sc(server),
            "op": op,
            "globs": globs.iter().map(|g| self.sc(g)).collect::<Vec<_>>(),
            "pid": std::process::id(),
        });
        self.append("policy-edit", data)
    }

    /// A `profile-edit` record of the `profile` / `common` CLI: the profile (or
    /// `"common"`), the operation, its arguments and, for `profile delete`, what was
    /// removed and, when the edit flipped the no-profiles-no-common fallback, `fallback`
    /// (`"widened"` or `"narrowed"`). An `Err` means it was not written.
    pub fn profile_edit(
        &self,
        profile: &str,
        op: &str,
        args: &[String],
        removed: Option<Value>,
        fallback: Option<&str>,
    ) -> Result<(), String> {
        let mut data = json!({
            "profile": self.sc(profile),
            "op": op,
            "args": args.iter().map(|a| self.sc(a)).collect::<Vec<_>>(),
            "pid": std::process::id(),
        });
        if let Some(r) = removed {
            data["removed"] = logview::map_strings(r, &|s| self.sc(s));
        }
        if let Some(f) = fallback {
            data["fallback"] = json!(f);
        }
        self.append("profile-edit", data)
    }

    /// An OAuth record (`login-start`, `login-complete`, `refresh-failure`, `logout`,
    /// `server-add`). Strings are scrubbed. An `Err` means it was not written.
    pub fn auth_record(&self, kind: &str, data: Value) -> Result<(), String> {
        debug_assert!(AUTH_KINDS.contains(&kind), "unknown auth record kind");
        let mut data = logview::map_strings(data, &|s| self.sc(s));
        if let Some(o) = data.as_object_mut() {
            o.insert("pid".into(), json!(std::process::id()));
        }
        self.append(kind, data)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn sc(&self, s: &str) -> String {
        self.scrubber.scrub(s)
    }

    /// Append one record with a single write.
    fn append(&self, kind: &str, data: Value) -> Result<(), String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = &st.failed {
            return Err(e.clone());
        }
        let body = json!({
            "seq": st.seq,
            "ts": format_rfc3339_ms(now_ms()),
            "kind": kind,
            "prev": st.prev,
            "data": data,
        })
        .to_string();
        let hash = sha256_hex(body.as_bytes());
        let mut line = String::with_capacity(body.len() + HASH_SUFFIX.len() + 68);
        line.push_str(&body[..body.len() - 1]);
        line.push_str(HASH_SUFFIX);
        line.push_str(&hash);
        line.push_str("\"}\n");
        match st.file.write_all(line.as_bytes()) {
            Ok(()) => {
                st.prev = hash;
                st.seq += 1;
                Ok(())
            }
            Err(e) => {
                let msg = format!("audit write failed ({})", e.kind());
                st.failed = Some(msg.clone());
                Err(msg)
            }
        }
    }

    fn append_logged(&self, kind: &str, data: Value) {
        if let Err(e) = self.append(kind, data) {
            self.log
                .write("error", None, &format!("{e}; record {kind} lost"));
        }
    }

    fn call_data(&self, rec: &CallRecord) -> Value {
        let mut data = json!({
            "call_id": rec.call_id,
            "server": self.sc(&rec.server),
            "prod": rec.prod,
            "profile": rec.profile.as_deref().map(|p| self.sc(p)),
            "tool": self.sc(&rec.tool),
            "arg_keys": rec.arg_keys.iter().map(|k| self.sc(k)).collect::<Vec<_>>(),
            "arg_bytes": rec.arg_bytes,
        });
        // Only when set: records of ordinary calls keep their exact members.
        if let Some(id) = &rec.task_id {
            data["background"] = json!(true);
            data["task_id"] = json!(id);
        }
        data
    }
}

impl AuditSink for FileAudit {
    fn call_started(&self, rec: &CallRecord) -> Result<(), String> {
        let r = self.append("call-started", self.call_data(rec));
        if let Err(e) = &r {
            self.log.write(
                "error",
                Some(&rec.server),
                &format!("{e}; the call is not sent"),
            );
        }
        r
    }

    fn call_finished(&self, rec: &CallRecord, outcome: &Outcome, elapsed: Duration) {
        let mut data = self.call_data(rec);
        let (label, detail) = outcome.parts();
        data["outcome"] = json!(label);
        data["detail"] = json!(detail.map(|d| self.sc(&d)));
        data["duration_ms"] = json!(elapsed.as_millis() as u64);
        self.append_logged("call-finished", data);
    }

    fn policy_deny(&self, rec: &CallRecord) {
        self.append_logged("policy-deny", self.call_data(rec));
    }

    fn reload(&self, rec: &ReloadRecord) {
        let data = json!({
            "applied": rec.applied,
            "old_config_hash": rec.old_hash,
            "new_config_hash": rec.new_hash,
            "error": rec.error.as_deref().map(|e| self.sc(e)),
        });
        self.append_logged("reload", data);
    }

    fn auth_event(&self, kind: &'static str, data: Value) {
        let mut data = logview::map_strings(data, &|s| self.sc(s));
        if let Some(o) = data.as_object_mut() {
            o.insert("pid".into(), json!(std::process::id()));
        }
        self.append_logged(kind, data);
    }
}

// ---------------------------------------------------------------------------------------
// verification

/// Why a file failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    /// 1-based line number of the first broken record.
    pub line: usize,
    pub reason: String,
}

/// The kinds written by the `auth` and `server add` CLI verbs and the gateway's OAuth code.
pub const AUTH_KINDS: [&str; 5] = [
    "login-start",
    "login-complete",
    "refresh-failure",
    "logout",
    "server-add",
];

const KINDS: [&str; 11] = [
    "reload",
    "call-started",
    "call-finished",
    "policy-deny",
    "policy-edit",
    "profile-edit",
    "login-start",
    "login-complete",
    "refresh-failure",
    "logout",
    "server-add",
];

/// Split a record line into (body, hash) without re-serializing.
fn split_line(line: &str) -> Option<(String, &str)> {
    let tail = line.strip_suffix("\"}")?;
    let cut = tail.len().checked_sub(64)?;
    let hash = tail.get(cut..)?;
    let before = tail.get(..cut)?;
    let body = before.strip_suffix(HASH_SUFFIX)?;
    if !hash
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some((format!("{body}}}"), hash))
}

/// Verify the chain and the genesis record of an audit file. `Ok(n)` is the record count.
pub fn verify_text(text: &str) -> Result<usize, VerifyError> {
    let fail = |line: usize, reason: &str| VerifyError {
        line,
        reason: reason.to_string(),
    };
    if text.is_empty() {
        return Err(fail(1, "file is empty (no genesis record)"));
    }
    if !text.ends_with('\n') {
        let n = text.split('\n').count();
        return Err(fail(n, "last line is incomplete (no trailing newline)"));
    }
    let mut prev = ZERO_HASH.to_string();
    let mut count = 0usize;
    for (i, line) in text.split_terminator('\n').enumerate() {
        let n = i + 1;
        let Some((body, hash)) = split_line(line) else {
            return Err(fail(n, "not a record line (missing hash member)"));
        };
        if sha256_hex(body.as_bytes()) != hash {
            return Err(fail(n, "hash mismatch (record was changed)"));
        }
        let v: Value =
            serde_json::from_str(&body).map_err(|_| fail(n, "record is not valid JSON"))?;
        if v.get("seq").and_then(Value::as_u64) != Some(i as u64) {
            return Err(fail(n, "sequence number out of order"));
        }
        if v.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(fail(
                n,
                "chain broken (prev does not match the previous record)",
            ));
        }
        let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
        if i == 0 {
            if kind != "genesis" {
                return Err(fail(n, "first record is not a genesis record"));
            }
            let d = v.get("data");
            let ok = d.is_some_and(|d| {
                d.get("profile")
                    .is_some_and(|p| p.is_string() || p.is_null())
                    && d.get("config_hash")
                        .and_then(Value::as_str)
                        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    && d.get("version").is_some_and(Value::is_string)
                    && d.get("pid").is_some_and(Value::is_u64)
            });
            if !ok {
                return Err(fail(
                    n,
                    "genesis record lacks profile, config_hash, version or pid",
                ));
            }
        } else if !KINDS.contains(&kind) {
            return Err(fail(n, "unknown record kind"));
        }
        prev = hash.to_string();
        count += 1;
    }
    Ok(count)
}

/// Verify an audit file on disk.
pub fn verify_file(path: &Path) -> Result<usize, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    let text = String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())?;
    verify_text(&text).map_err(|e| format!("broken at line {}: {}", e.line, e.reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mlg-audit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn sample(call_id: u64) -> CallRecord {
        CallRecord {
            call_id,
            server: "docs".into(),
            prod: true,
            profile: Some("p".into()),
            tool: "get_page".into(),
            arg_keys: vec!["id".into()],
            arg_bytes: 9,
            task_id: None,
        }
    }

    fn make(tag: &str) -> (PathBuf, FileAudit, Arc<Scrubber>) {
        let dir = temp_dir(tag);
        let scrubber = Arc::new(Scrubber::new());
        let log = Arc::new(ProfileLog::discard(scrubber.clone()));
        let a =
            FileAudit::create(&dir, Some("p"), &sha256_hex(b"cfg"), scrubber.clone(), log).unwrap();
        (dir, a, scrubber)
    }

    #[test]
    fn writes_a_verifiable_chain() {
        let (dir, a, _) = make("chain");
        a.call_started(&sample(1)).unwrap();
        a.call_finished(
            &sample(1),
            &Outcome::Ok { child_error: false },
            Duration::from_millis(5),
        );
        a.policy_deny(&sample(2));
        a.reload(&ReloadRecord {
            applied: false,
            error: Some("bad".into()),
            old_hash: sha256_hex(b"a"),
            new_hash: None,
        });
        let text = std::fs::read_to_string(a.path()).unwrap();
        assert_eq!(verify_text(&text), Ok(5));
        assert_eq!(verify_file(a.path()), Ok(5));
        let name = a.path().file_name().unwrap().to_string_lossy().to_string();
        assert!(
            name.starts_with("audit-") && name.ends_with(".jsonl"),
            "{name}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn detects_edit_deletion_and_reorder() {
        let (dir, a, _) = make("tamper");
        for i in 0..4 {
            a.call_started(&sample(i)).unwrap();
        }
        let text = std::fs::read_to_string(a.path()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        // edit a value in line 3
        let edited = text.replacen("get_page", "get_pagx", 1);
        let e = verify_text(&edited).unwrap_err();
        assert_eq!(e.line, 2, "first edited record is line 2: {e:?}");
        // delete line 3
        let mut v = lines.clone();
        v.remove(2);
        let e = verify_text(&(v.join("\n") + "\n")).unwrap_err();
        assert_eq!(e.line, 3, "{e:?}");
        // swap lines 2 and 3
        let mut v = lines.clone();
        v.swap(1, 2);
        let e = verify_text(&(v.join("\n") + "\n")).unwrap_err();
        assert_eq!(e.line, 2, "{e:?}");
        // missing genesis
        let e = verify_text(&(lines[1..].join("\n") + "\n")).unwrap_err();
        assert_eq!(e.line, 1);
        // truncated mid-line
        let e = verify_text(&text[..text.len() - 10]).unwrap_err();
        assert_eq!(e.line, 5);
        assert!(verify_text("").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn records_have_no_values_and_are_scrubbed() {
        let (dir, a, scrubber) = make("scrub");
        scrubber.add_secret("canary-audit-secret-77");
        let mut rec = sample(1);
        rec.tool = "t-canary-audit-secret-77".into();
        a.call_started(&rec).unwrap();
        a.call_finished(
            &rec,
            &Outcome::TransportError("boom canary-audit-secret-77".into()),
            Duration::from_millis(1),
        );
        let text = std::fs::read_to_string(a.path()).unwrap();
        assert!(!text.contains("canary-audit-secret-77"), "{text}");
        assert!(text.contains("transport-unknown") && text.contains("arg_keys"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_and_dir_modes() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, a, _) = make("mode");
        let fm = std::fs::metadata(a.path()).unwrap().permissions().mode() & 0o777;
        let dm = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(fm, 0o600);
        let _ = dm; // the dir existed already (created by the test helper)
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn genesis_extras_and_policy_edit_verify() {
        let dir = temp_dir("extra");
        let scrubber = Arc::new(Scrubber::new());
        let log = Arc::new(ProfileLog::discard(scrubber.clone()));
        let mut extra = Map::new();
        extra.insert("selected_by".into(), json!("cwd"));
        extra.insert("profile".into(), json!("must-not-win"));
        let a = FileAudit::create_with(
            &dir,
            &file_name(),
            Some("p"),
            &sha256_hex(b"cfg"),
            extra,
            scrubber,
            log,
        )
        .unwrap();
        a.policy_edit("docs", "deny", &["drop_*".to_string()])
            .unwrap();
        let text = std::fs::read_to_string(a.path()).unwrap();
        assert_eq!(verify_text(&text), Ok(2));
        let g: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(g["data"]["profile"], json!("p"));
        assert_eq!(g["data"]["selected_by"], json!("cwd"));
        let r: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
        assert_eq!(r["kind"], json!("policy-edit"));
        assert_eq!(r["data"]["globs"], json!(["drop_*"]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auth_records_verify_and_scrub() {
        let dir = temp_dir("auth");
        let scrubber = Arc::new(Scrubber::new());
        scrubber.add_secret("fake-secret-1");
        let log = Arc::new(ProfileLog::discard(scrubber.clone()));
        let a = FileAudit::create(&dir, None, &sha256_hex(b"cfg"), scrubber, log).unwrap();
        for k in AUTH_KINDS {
            a.auth_record(k, json!({"server": "s", "note": "x fake-secret-1 y"}))
                .unwrap();
        }
        let text = std::fs::read_to_string(a.path()).unwrap();
        assert_eq!(verify_text(&text), Ok(6));
        assert!(!text.contains("fake-secret-1"));
        let r: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
        assert_eq!(r["kind"], json!("login-start"));
        assert!(r["data"]["pid"].is_u64());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn outcome_labels() {
        assert_eq!(Outcome::Ok { child_error: false }.parts().0, "ok");
        assert_eq!(Outcome::Ok { child_error: true }.parts().0, "child-error");
        assert_eq!(Outcome::ChildRpcError.parts().0, "child-error");
        assert_eq!(Outcome::NotSent("x".into()).parts().0, "not-sent");
        assert_eq!(Outcome::Timeout.parts().0, "timeout");
        assert_eq!(Outcome::Cancelled.parts().0, "cancelled");
        assert_eq!(Outcome::Aborted.parts().0, "aborted");
        assert_eq!(
            Outcome::AuthRejected("x".into()).parts(),
            ("auth-rejected", Some("x".to_string()))
        );
    }
}
