//! The serving gateway and SIGINT, SIGTERM and SIGHUP: the real binary over stdio with stdin
//! left open. A signal starts the ordered shutdown of stdin EOF, and the exit code is 0.
//! Signals go to the pid of the gateway that the test started, never to a group.

mod common;

use common::wire::{meta, Wire};
use common::*;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

/// From the first signal to the audit record and the cancel at a healthy child. The target is
/// about 300 ms; the bound leaves room for a busy runner and stays far below rmcp's 5 s drain.
const RECORD_MAX: Duration = Duration::from_secs(1);
/// From the first signal to the exit with healthy children.
const EXIT_MAX: Duration = Duration::from_secs(5);
/// From the first signal to the exit with a child that ignores the closing of its stdin.
const HUNG_EXIT_MAX: Duration = Duration::from_secs(10);

const ABORTED: &[&str] = &["aborted"];

struct Rig {
    wire: Wire,
    dir: TmpDir,
    next_id: u64,
}

impl Rig {
    /// A gateway with the stdio server `local`, which records what it receives.
    fn new() -> Rig {
        let dir = TmpDir::new("sig");
        let record = dir.path("record.jsonl").display().to_string();
        let local = stdio_server(json!({
            "env": {"FAKE_RECORD": record, "FAKE_SUBSCRIBE": "1"},
        }));
        Rig::with(dir, json!({ "local": local }))
    }

    fn with(dir: TmpDir, servers: Value) -> Rig {
        let cfg = dir.path("servers.json");
        write600(&cfg, &config_of(servers));
        let wire = Wire::start(&cfg, &dir.path("state"));
        Rig {
            wire,
            dir,
            next_id: 0,
        }
    }

    /// Send one request with the `_meta` of protocol 2026-07-28 and return its id.
    async fn send(&mut self, method: &str, mut params: Value) -> u64 {
        self.next_id += 1;
        params["_meta"] = meta(true);
        let id = self.next_id;
        self.wire
            .send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let mut answer = self.wire.recv_id(id).await;
        assert!(answer.get("error").is_none(), "{method}: {answer}");
        answer["result"].take()
    }

    /// Start a background call on `local` and return its task id.
    async fn task(&mut self, tool: &str, args: Value) -> String {
        let mut params = mcp_call("local", tool, args);
        params["arguments"]["background"] = json!(true);
        let r = self.ok("tools/call", params).await;
        assert_eq!(r["resultType"], "task", "{r}");
        r["taskId"].as_str().unwrap().to_string()
    }

    /// `initialize` of the older protocols; `initialized` ends the handshake.
    async fn initialize(&mut self, initialized: bool) {
        self.next_id += 1;
        let id = self.next_id;
        self.wire
            .send(
                json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "sig-test", "version": "0.0.1"}}}),
            )
            .await;
        let answer = self.wire.recv_id(id).await;
        assert!(answer.get("result").is_some(), "{answer}");
        if initialized {
            self.wire
                .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await;
        }
    }

    /// What the child recorded so far; a line that is still being written is left out.
    fn record(&self) -> Vec<Value> {
        json_lines(&self.dir.path("record.jsonl"))
    }

    /// The id under which the child received the call of `tool`.
    fn child_call(&self, tool: &str) -> Option<Value> {
        self.record()
            .into_iter()
            .find(|m| m["method"] == "tools/call" && m["params"]["name"] == tool)
            .map(|m| m["id"].clone())
    }

    fn child_got_cancel(&self, request: &Value) -> bool {
        self.record().iter().any(|m| {
            m["method"] == "notifications/cancelled" && &m["params"]["requestId"] == request
        })
    }

    fn child_pid(&self) -> u32 {
        let pid = self.record().first().and_then(|m| m["pid"].as_u64());
        pid.expect("the child recorded its pid") as u32
    }

    fn audit_file(&self) -> Option<PathBuf> {
        find_audit(&self.dir.path("state"))
    }

    /// The `data` of the audit records of one kind.
    fn audit(&self, kind: &str) -> Vec<Value> {
        let Some(path) = self.audit_file() else {
            return Vec::new();
        };
        json_lines(&path)
            .into_iter()
            .filter(|r| r["kind"] == kind)
            .map(|mut r| r["data"].take())
            .collect()
    }

    fn finished(&self, tool: &str, outcomes: &[&str]) -> Vec<Value> {
        self.audit("call-finished")
            .into_iter()
            .filter(|d| {
                d["tool"] == tool && outcomes.iter().any(|o| d["outcome"].as_str() == Some(o))
            })
            .collect()
    }

    /// The gateway exits with code 0 within `max` of `t0`, and its audit file verifies.
    async fn exited(&mut self, t0: Instant, max: Duration, what: &str) {
        let status = self.wire.wait_exit(max.saturating_sub(t0.elapsed())).await;
        report(what, "exit", t0.elapsed());
        assert_orderly(status, what);
        let path = self.audit_file().expect("an audit file");
        let out = Command::new(BIN)
            .arg("audit-verify")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn mcp_call(server: &str, tool: &str, args: Value) -> Value {
    json!({"name": "mcp_call", "arguments": {"server": server, "tool": tool, "args": args}})
}

fn json_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn find_audit(dir: &Path) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if let Some(found) = find_audit(&path) {
                return Some(found);
            }
        } else if name.starts_with("audit-") && name.ends_with(".jsonl") {
            return Some(path);
        }
    }
    None
}

/// Past the capture of the test harness, so that the CI log shows the times.
fn report(what: &str, event: &str, elapsed: Duration) {
    let _ = writeln!(
        std::io::stderr(),
        "signal-timing {what}: {event} after {} ms",
        elapsed.as_millis()
    );
}

fn assert_orderly(status: ExitStatus, what: &str) {
    assert_eq!(status.code(), Some(0), "{what}: {status:?}");
}

/// Send `sig` to the one process `pid`.
fn signal(pid: u32, sig: libc::c_int) {
    let pid = libc::pid_t::try_from(pid).unwrap();
    assert!(pid > 1, "never a group");
    // SAFETY: `kill` takes no pointers; `pid` is a process that this test started.
    let r = unsafe { libc::kill(pid, sig) };
    assert_eq!(r, 0, "kill: {}", std::io::Error::last_os_error());
}

/// Poll until `f` holds; the time since `t0` is reported and must stay within `max`.
async fn within<F: Fn() -> bool>(t0: Instant, max: Duration, what: &str, event: &str, f: F) {
    while !f() {
        assert!(
            t0.elapsed() < max,
            "{what}: no {event} within {max:?} of the signal"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    report(what, event, t0.elapsed());
}

/// The process is gone, or a zombie that only waits to be reaped by init.
fn gone(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z')),
    }
}

/// A background task that the child has in flight, then `signals` with their delays.
async fn background_task_and(what: &str, signals: &[(u64, libc::c_int)]) {
    let mut rig = Rig::new();
    rig.ok("server/discover", json!({})).await;
    let id = rig.task("hang", json!({})).await;
    wait_until("the call reaches the child", || {
        rig.child_call("hang").is_some()
    })
    .await;
    let request = rig.child_call("hang").unwrap();

    let pid = rig.wire.pid();
    let signals = signals.to_vec();
    let t0 = Instant::now();
    let sender = tokio::spawn(async move {
        for (delay_ms, sig) in signals {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            // Not reaped before the sender is done, so the pid is still the gateway's.
            signal(pid, sig);
        }
    });
    within(t0, RECORD_MAX, what, "aborted record", || {
        !rig.finished("hang", ABORTED).is_empty()
    })
    .await;
    within(t0, RECORD_MAX, what, "cancel at the child", || {
        rig.child_got_cancel(&request)
    })
    .await;
    sender.await.unwrap();
    rig.exited(t0, EXIT_MAX, what).await;

    let records = rig.finished("hang", ABORTED);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["task_id"], id.as_str(), "{records:?}");
    assert_eq!(records[0]["background"], true, "{records:?}");
    assert_eq!(rig.audit("call-finished").len(), 1);
    let child = rig.child_pid();
    wait_until("the child is closed", || gone(child)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigint_aborts_a_background_task_and_cancels_it_at_the_child() {
    background_task_and("task+SIGINT", &[(0, libc::SIGINT)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_aborts_a_background_task() {
    background_task_and("task+SIGTERM", &[(0, libc::SIGTERM)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_aborts_a_background_task() {
    background_task_and("task+SIGHUP", &[(0, libc::SIGHUP)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigint_then_sigterm_as_the_client_sends_them() {
    background_task_and(
        "task+SIGINT,SIGTERM",
        &[(0, libc::SIGINT), (100, libc::SIGTERM)],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_call_in_flight_is_aborted() {
    let what = "call+SIGINT,SIGTERM";
    let mut rig = Rig::new();
    rig.initialize(true).await;
    rig.wire
        .send(json!({"jsonrpc": "2.0", "id": 50, "method": "tools/call",
                     "params": mcp_call("local", "hang", json!({}))}))
        .await;
    wait_until("the call reaches the child", || {
        rig.child_call("hang").is_some()
    })
    .await;
    let request = rig.child_call("hang").unwrap();

    let pid = rig.wire.pid();
    let t0 = Instant::now();
    signal(pid, libc::SIGINT);
    tokio::time::sleep(Duration::from_millis(100)).await;
    signal(pid, libc::SIGTERM);
    within(t0, RECORD_MAX, what, "aborted record", || {
        !rig.finished("hang", ABORTED).is_empty()
    })
    .await;
    within(t0, RECORD_MAX, what, "cancel at the child", || {
        rig.child_got_cancel(&request)
    })
    .await;
    rig.exited(t0, EXIT_MAX, what).await;
    assert_eq!(rig.audit("call-finished").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_resource_wait_is_aborted() {
    let what = "wait+SIGTERM";
    let wait = "resources/wait";
    let mut rig = Rig::new();
    rig.ok("server/discover", json!({})).await;
    let args = json!({"uri": "x://job/1"});
    // The first wait answers at once and asks for a check; the second one parks.
    rig.ok("tools/call", mcp_call("local", wait, args.clone()))
        .await;
    rig.send("tools/call", mcp_call("local", wait, args)).await;
    wait_until("the second wait starts", || {
        rig.audit("call-started")
            .iter()
            .filter(|d| d["tool"] == wait)
            .count()
            == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.audit("call-finished").len(), 1, "the wait is parked");

    let t0 = Instant::now();
    signal(rig.wire.pid(), libc::SIGTERM);
    within(t0, RECORD_MAX, what, "aborted record", || {
        !rig.finished(wait, ABORTED).is_empty()
    })
    .await;
    rig.exited(t0, EXIT_MAX, what).await;
}

/// The child sleeps for ten minutes inside the call: it reads no cancel and does not see its
/// stdin close. Further signals neither kill the gateway nor start the shutdown again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_child_and_a_burst_of_signals_end_in_one_bounded_shutdown() {
    let what = "hung child+burst";
    let mut rig = Rig::new();
    rig.ok("server/discover", json!({})).await;
    rig.task("slow", json!({"secs": 600})).await;
    wait_until("the call reaches the child", || {
        rig.child_call("slow").is_some()
    })
    .await;
    let child = rig.child_pid();

    let pid = rig.wire.pid();
    let t0 = Instant::now();
    signal(pid, libc::SIGINT);
    within(t0, RECORD_MAX, what, "aborted record", || {
        !rig.finished("slow", ABORTED).is_empty()
    })
    .await;
    // The close of the child takes seconds, so these arrive during the shutdown.
    for i in 0..30 {
        let sig = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP][i % 3];
        signal(pid, sig);
        tokio::time::sleep(Duration::from_millis(if i < 10 { 2 } else { 100 })).await;
    }
    // Starting again at the last signal (about 2 s) would pass this bound.
    rig.exited(t0, Duration::from_secs(5), what).await;
    assert_eq!(rig.audit("call-finished").len(), 1);
    wait_until("the child is closed", || gone(child)).await;
}

/// A child that never answers `initialize`: the connect is in flight at the signal, both for a
/// call and for `mcp_tools`, which has no audit record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_that_never_answers_does_not_hold_up_the_exit() {
    let what = "silent child";
    let dir = TmpDir::new("sig-silent");
    let pids = dir.path("pids");
    let silent = |dir: &TmpDir| {
        let script = format!(
            "echo $$ >> '{}'; exec sleep 600",
            dir.path("pids").display()
        );
        json!({"transport": "stdio", "command": "/bin/sh", "args": ["-c", script],
               "description": "Never answers", "allow": ["*"]})
    };
    let servers = json!({"mute": silent(&dir), "dumb": silent(&dir)});
    let mut rig = Rig::with(dir, servers);
    rig.ok("server/discover", json!({})).await;
    rig.send("tools/call", mcp_call("mute", "echo", json!({})))
        .await;
    rig.send(
        "tools/call",
        json!({"name": "mcp_tools", "arguments": {"server": "dumb"}}),
    )
    .await;
    let started = || -> Vec<u32> {
        std::fs::read_to_string(&pids)
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    wait_until("both children start", || started().len() == 2).await;
    wait_until("the call starts", || !rig.audit("call-started").is_empty()).await;

    let t0 = Instant::now();
    signal(rig.wire.pid(), libc::SIGINT);
    tokio::time::sleep(Duration::from_millis(100)).await;
    signal(rig.wire.pid(), libc::SIGTERM);
    within(t0, RECORD_MAX, what, "not-sent record", || {
        !rig.finished("echo", &["not-sent", "aborted"]).is_empty()
    })
    .await;
    let children = started();
    rig.exited(t0, HUNG_EXIT_MAX, what).await;
    for child in children {
        wait_until("the child is closed", || gone(child)).await;
    }
}

/// A `/bin/sh` child that never answers `initialize` and does not look at its stdin.
fn silent_server(pids: &Path) -> Value {
    let script = format!("echo $$ >> '{}'; exec sleep 600", pids.display());
    json!({"transport": "stdio", "command": "/bin/sh", "args": ["-c", script],
           "description": "Never answers", "allow": ["*"]})
}

fn pids_in(path: &Path) -> Vec<u32> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// The signal comes after the end of stdin, while the close of a child is stuck behind a
/// connect in flight: it bounds the close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_after_stdin_eof_ends_a_stuck_close() {
    let what = "EOF, then SIGTERM";
    let dir = TmpDir::new("sig-eof");
    let pids = dir.path("pids");
    let servers = json!({"dumb": silent_server(&pids)});
    let mut rig = Rig::with(dir, servers);
    rig.ok("server/discover", json!({})).await;
    rig.send(
        "tools/call",
        json!({"name": "mcp_tools", "arguments": {"server": "dumb"}}),
    )
    .await;
    wait_until("the child starts", || pids_in(&pids).len() == 1).await;
    rig.wire.close_stdin();
    // Past rmcp's drain (5 s) and the gateway's own (3 s): only the close is left, and it
    // waits for the connect (30 s).
    tokio::time::sleep(Duration::from_secs(10)).await;

    let children = pids_in(&pids);
    let pid = rig.wire.pid();
    assert!(!gone(pid), "the close is still stuck");
    let t0 = Instant::now();
    signal(pid, libc::SIGTERM);
    rig.exited(t0, HUNG_EXIT_MAX, what).await;
    for child in children {
        wait_until("the child is closed", || gone(child)).await;
    }
}

/// Connects in flight to several silent children do not keep a healthy child from being
/// closed in order: its stdin ends and it has the time to exit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stuck_children_do_not_keep_a_healthy_one_from_its_close() {
    let what = "healthy child+stuck ones";
    let dir = TmpDir::new("sig-mixed");
    let record = dir.path("record.jsonl").display().to_string();
    let pids = dir.path("pids");
    // The slots are closed in no fixed order, so several stuck ones.
    let stuck = ["s1", "s2", "s3", "s4"];
    let mut servers = serde_json::Map::new();
    servers.insert(
        "local".into(),
        stdio_server(json!({"env": {"FAKE_RECORD": record}})),
    );
    for name in stuck {
        servers.insert(name.into(), silent_server(&pids));
    }
    let mut rig = Rig::with(dir, Value::Object(servers));
    rig.ok("server/discover", json!({})).await;
    rig.ok("tools/call", mcp_call("local", "echo", json!({})))
        .await;
    for name in stuck {
        rig.send(
            "tools/call",
            json!({"name": "mcp_tools", "arguments": {"server": name}}),
        )
        .await;
    }
    wait_until("the stuck children start", || pids_in(&pids).len() == 4).await;

    let children = pids_in(&pids);
    let t0 = Instant::now();
    signal(rig.wire.pid(), libc::SIGTERM);
    rig.exited(t0, HUNG_EXIT_MAX, what).await;
    // Written a while after the end of stdin, so a child that was killed has none.
    assert!(
        rig.record().iter().any(|m| m["eof"] == true),
        "the healthy child was not closed in order: {:?}",
        rig.record()
    );
    for child in children {
        wait_until("the child is closed", || gone(child)).await;
    }
}

/// A signal to a gateway that has nothing to do. `before` says how far the client got.
async fn idle_and(what: &str, before: Idle, sig: libc::c_int) {
    let mut rig = Rig::new();
    match before {
        // Nothing to wait for: give the process time to start serving.
        Idle::Silent => tokio::time::sleep(Duration::from_secs(1)).await,
        Idle::HalfHandshake => rig.initialize(false).await,
        Idle::Initialized => {
            rig.initialize(true).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Idle::Discovered => {
            rig.ok("server/discover", json!({})).await;
        }
    }
    let t0 = Instant::now();
    signal(rig.wire.pid(), sig);
    rig.exited(t0, EXIT_MAX, what).await;
}

enum Idle {
    Silent,
    HalfHandshake,
    Initialized,
    Discovered,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_before_the_handshake_ends_the_process() {
    idle_and("before handshake+SIGINT", Idle::Silent, libc::SIGINT).await;
    idle_and("before handshake+SIGTERM", Idle::Silent, libc::SIGTERM).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_during_the_handshake_ends_the_process() {
    idle_and("in handshake+SIGTERM", Idle::HalfHandshake, libc::SIGTERM).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_to_an_idle_gateway_ends_the_process() {
    idle_and("idle+SIGHUP", Idle::Initialized, libc::SIGHUP).await;
    idle_and("idle+SIGINT", Idle::Discovered, libc::SIGINT).await;
}
