//! Independent PR3 tests written from the DECISIONS document (audit, mcp_log,
//! import-claude, audit-verify). They use the public API and the real binary only; record
//! field names beyond `kind`, `prev`, `hash`, `data.*` are not assumed. example.com only.

mod common;

use common::fake_http::{FakeHttp, Fault};
use common::*;
use mcp_lazy_gateway::audit::{AuditSink, CallRecord, FileAudit, Outcome, ReloadRecord};
use mcp_lazy_gateway::child::{Deps, Knobs};
use mcp_lazy_gateway::config::{self, parse_snapshot, ChangeKey, Reloader};
use mcp_lazy_gateway::gateway::{CallArgs, Gateway, LogArgs, ToolsArgs};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::registry::Registry;
use mcp_lazy_gateway::scrub::{base64_encode, Scrubber};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn out_text(o: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// ------------------------------------------------------------------------ audit set-up

struct Env {
    gw: Arc<Gateway>,
    cfg: PathBuf,
    state: PathBuf,
    audit: Arc<FileAudit>,
    config_hash: String,
}

/// A gateway with a real audit file. `audit_name` None = the real per-process name.
fn start(
    root: &TmpDir,
    tag: &str,
    config: &str,
    profile: Option<&str>,
    audit_name: Option<&str>,
) -> Env {
    let cfg = root.path(&format!("{tag}.json"));
    write600(&cfg, config);
    let state = root.path("state");
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::open(&state, profile, scrubber.clone()).unwrap());
    let reloader = Reloader::new(cfg.clone(), profile.map(str::to_string)).unwrap();
    let config_hash = reloader.snapshot().hash.clone();
    let audit = Arc::new(
        match audit_name {
            None => FileAudit::create(&state, profile, &config_hash, scrubber.clone(), log.clone()),
            Some(n) => FileAudit::create_in(
                &state,
                n,
                profile,
                &config_hash,
                scrubber.clone(),
                log.clone(),
            ),
        }
        .unwrap(),
    );
    let gw = Gateway::new(reloader, log, scrubber, Knobs::default(), audit.clone());
    Env {
        gw,
        cfg,
        state,
        audit,
        config_hash,
    }
}

impl Env {
    fn text(&self) -> String {
        fs::read_to_string(self.audit.path()).unwrap()
    }
    fn recs(&self) -> Vec<Value> {
        self.text()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    fn of_kind(&self, kind: &str) -> Vec<Value> {
        self.recs()
            .into_iter()
            .filter(|r| r["kind"] == kind)
            .collect()
    }
    fn rewrite(&self, text: &str) {
        std::thread::sleep(Duration::from_millis(20));
        write600(&self.cfg, text);
    }
    async fn call(&self, server: &str, tool: &str, args: Value) -> Value {
        call(&self.gw, server, tool, args).await
    }
    async fn log(
        &self,
        kind: &str,
        server: Option<&str>,
        lines: usize,
        query: Option<&str>,
        since: Option<&str>,
    ) -> Value {
        self.gw
            .log(LogArgs {
                kind: kind.into(),
                server: server.map(str::to_string),
                lines,
                query: query.map(str::to_string),
                since: since.map(str::to_string),
            })
            .await
    }
}

async fn call(gw: &Arc<Gateway>, server: &str, tool: &str, args: Value) -> Value {
    let args = match args {
        Value::Object(m) => Some(m),
        _ => None,
    };
    gw.call(
        CallArgs {
            server: server.into(),
            tool: tool.into(),
            args,
        },
        Box::pin(std::future::pending()),
        None,
    )
    .await
}

fn web_config(fake: &FakeHttp, extra: Value) -> String {
    json!({
        "servers": {"web": http_server(&fake.url(), extra)},
        "profiles": {"p1": {"servers": ["web"]}}
    })
    .to_string()
}

fn outcomes(e: &Env) -> Vec<String> {
    e.of_kind("call-finished")
        .iter()
        .map(|r| r["data"]["outcome"].as_str().unwrap_or("?").to_string())
        .collect()
}

fn strings_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings_in(x, out)),
        Value::Object(m) => m.values().for_each(|x| strings_in(x, out)),
        _ => {}
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ------------------------------------------------------------------------ audit: file

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genesis_chain_modes_name_and_verify_ok() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-gen");
    let e = start(&root, "a", &web_config(&fake, json!({})), Some("p1"), None);
    for i in 0..2 {
        let r = e
            .call("web", "echo", json!({"text": format!("hi {i}")}))
            .await;
        assert!(!is_error(&r), "{}", text_of(&r));
    }
    let recs = e.recs();
    assert!(recs.len() >= 5, "genesis + 2x(started, finished): {recs:?}");
    // genesis
    assert_eq!(recs[0]["kind"], "genesis");
    assert_eq!(recs[0]["data"]["profile"], "p1");
    assert_eq!(recs[0]["data"]["config_hash"], e.config_hash.as_str());
    assert_eq!(recs[0]["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(recs[0]["prev"].as_str().unwrap(), "0".repeat(64));
    // links
    for i in 1..recs.len() {
        let h = recs[i - 1]["hash"].as_str().unwrap();
        assert!(is_hex64(h));
        assert_eq!(recs[i]["prev"].as_str().unwrap(), h, "record {i}");
    }
    // file name audit-<utc-start>-<pid>.jsonl in the state dir
    let name = e
        .audit
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        name.starts_with("audit-") && name.ends_with(&format!("-{}.jsonl", std::process::id())),
        "{name}"
    );
    assert_eq!(e.audit.path().parent().unwrap(), e.state);
    // modes
    let m = fs::metadata(e.audit.path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(m, 0o600);
    let dm = fs::metadata(&e.state).unwrap().permissions().mode() & 0o777;
    assert_eq!(dm, 0o700);
    // one record per line, whole lines
    assert!(e.text().ends_with('\n'));
    // verify
    let o = run(&["audit-verify", &e.audit.path().display().to_string()]);
    assert!(o.status.success(), "{}", out_text(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_audit_name_is_refused_and_left_untouched() {
    let root = TmpDir::new("p3i-excl");
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    let state = root.path("state");
    let name = "audit-20260101T000000Z-4242.jsonl";
    let a = FileAudit::create_in(&state, name, None, "h", scrubber.clone(), log.clone()).unwrap();
    let before = fs::read(a.path()).unwrap();
    let again = FileAudit::create_in(&state, name, None, "h", scrubber, log);
    assert!(again.is_err());
    assert_eq!(fs::read(a.path()).unwrap(), before);
    // a pre-existing file that is not ours is refused as well
    let foreign = state.join("audit-20260101T000001Z-1.jsonl");
    fs::write(&foreign, "x").unwrap();
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    assert!(FileAudit::create_in(
        &state,
        "audit-20260101T000001Z-1.jsonl",
        None,
        "h",
        scrubber,
        log
    )
    .is_err());
    assert_eq!(fs::read_to_string(&foreign).unwrap(), "x");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_verify_detects_tampering_deletion_and_reordering() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-tamper");
    let e = start(&root, "a", &web_config(&fake, json!({})), Some("p1"), None);
    for i in 0..3 {
        e.call("web", "echo", json!({"text": format!("t{i}")}))
            .await;
    }
    let lines: Vec<String> = e.text().lines().map(str::to_string).collect();
    assert!(lines.len() >= 7);
    let verify = |name: &str, ls: &[String]| {
        let p = root.path(name);
        fs::write(&p, ls.join("\n") + "\n").unwrap();
        run(&["audit-verify", &p.display().to_string()])
    };
    assert!(verify("ok.jsonl", &lines).status.success());

    // one byte changed in line 3 (1-based)
    let mut t = lines.clone();
    assert!(t[2].contains("web"));
    t[2] = t[2].replacen("web", "wex", 1);
    let o = verify("t.jsonl", &t);
    assert!(!o.status.success());
    assert!(out_text(&o).contains("line 3"), "{}", out_text(&o));

    // a line deleted: the first broken one is the line after the gap
    let mut d = lines.clone();
    d.remove(2);
    let o = verify("d.jsonl", &d);
    assert!(!o.status.success());
    assert!(out_text(&o).contains("line 3"), "{}", out_text(&o));

    // two lines swapped
    let mut s = lines.clone();
    s.swap(1, 2);
    let o = verify("s.jsonl", &s);
    assert!(!o.status.success());
    assert!(out_text(&o).contains("line 2"), "{}", out_text(&o));

    // genesis removed
    let g: Vec<String> = lines[1..].to_vec();
    assert!(!verify("g.jsonl", &g).status.success());

    // missing file
    assert!(!run(&[
        "audit-verify",
        &root.path("nope.jsonl").display().to_string()
    ])
    .status
    .success());
}

// ------------------------------------------------------------------------ audit: records

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn call_started_is_on_disk_before_the_child_receives_the_call_and_cancel_is_recorded() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-order");
    let e = start(
        &root,
        "a",
        &web_config(&fake, json!({"prod": true})),
        Some("p1"),
        None,
    );
    fake.push_fault(Fault::Hang);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw = e.gw.clone();
    let task = tokio::spawn(async move {
        let mut m = serde_json::Map::new();
        m.insert("text".into(), json!("CANARY-ARGVALUE-7c1e"));
        gw.call(
            CallArgs {
                server: "web".into(),
                tool: "echo".into(),
                args: Some(m),
            },
            Box::pin(async move {
                let _ = rx.await;
            }),
            None,
        )
        .await
    });
    wait_until("child receipt", || fake.received() >= 1).await;
    // the child has the call: the started record must already be in the file
    let started = e.of_kind("call-started");
    assert_eq!(started.len(), 1, "{}", e.text());
    assert!(e.of_kind("call-finished").is_empty());
    let d = &started[0]["data"];
    assert_eq!(d["server"], "web");
    assert_eq!(d["tool"], "echo");
    assert_eq!(d["prod"], true);
    assert_eq!(d["profile"], "p1");
    let mut all = vec![];
    strings_in(d, &mut all);
    assert!(all.iter().any(|s| s == "text"), "key name present: {d}");
    // the total size of the arguments is recorded
    let size = json!({"text": "CANARY-ARGVALUE-7c1e"}).to_string().len() as u64;
    assert!(
        d.to_string().contains(&size.to_string()),
        "size {size} in {d}"
    );

    tx.send(()).unwrap();
    let r = task.await.unwrap();
    assert!(is_error(&r));
    wait_until("finished record", || !e.of_kind("call-finished").is_empty()).await;
    let f = &e.of_kind("call-finished")[0]["data"];
    assert_eq!(f["outcome"], "cancelled");
    assert_eq!(f["prod"], true);
    assert!(f.to_string().contains("duration"), "{f}");
    assert!(!e.text().contains("CANARY-ARGVALUE-7c1e"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_outcomes_ok_child_error_transport_unknown_timeout_not_sent_aborted() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-out");
    let cfg = json!({"servers": {
        "web": http_server(&fake.url(), json!({"timeout_s": 1})),
        "dead": http_server("http://127.0.0.1:1/mcp", json!({})),
        "stdio": stdio_server(json!({})),
    }})
    .to_string();
    let e = start(&root, "a", &cfg, None, None);

    assert!(!is_error(
        &e.call("web", "echo", json!({"text": "x"})).await
    ));
    // child isError result
    let r = e.call("stdio", "fail", json!({})).await;
    assert!(is_error(&r));
    // transport failure after sending
    fake.push_fault(Fault::Reset);
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(
        text_of(&r).contains("outcome unknown") || text_of(&r).contains("may have executed"),
        "{}",
        text_of(&r)
    );
    // timeout
    fake.push_fault(Fault::Hang);
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    // nothing sent: connect failure
    let r = e.call("dead", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(text_of(&r).contains("mcp_log"), "{}", text_of(&r));

    let o = outcomes(&e);
    assert_eq!(
        o,
        [
            "ok",
            "child-error",
            "transport-unknown",
            "timeout",
            "not-sent"
        ],
        "{o:?}"
    );
    // sent exactly once under each fault
    assert_eq!(fake.received(), 3);

    // aborted at shutdown
    fake.push_fault(Fault::Hang);
    let gw = e.gw.clone();
    let t = tokio::spawn(async move { call(&gw, "web", "echo", json!({"text": "y"})).await });
    wait_until("receipt", || fake.received() >= 4).await;
    e.gw.shutdown();
    e.gw.drain(Duration::from_secs(3)).await;
    let r = t.await.unwrap();
    assert!(is_error(&r));
    assert_eq!(outcomes(&e).last().unwrap(), "aborted");
    e.gw.close_all().await;
    let o = run(&["audit-verify", &e.audit.path().display().to_string()]);
    assert!(o.status.success(), "{}", out_text(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_deny_is_recorded_without_connecting() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-deny");
    let e = start(
        &root,
        "a",
        &web_config(&fake, json!({"prod": true})),
        Some("p1"),
        None,
    );
    let r = e
        .call("web", "danger", json!({"secretkey": "CANARY-DENYARG-1"}))
        .await;
    assert!(is_error(&r));
    let d = e.of_kind("policy-deny");
    assert_eq!(d.len(), 1, "{}", e.text());
    assert_eq!(d[0]["data"]["server"], "web");
    assert_eq!(d[0]["data"]["tool"], "danger");
    assert_eq!(d[0]["data"]["prod"], true);
    assert!(d[0].to_string().contains("secretkey"));
    assert!(!e.text().contains("CANARY-DENYARG-1"));
    assert_eq!(
        fake.state.inits.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_applied_and_rejected_are_audited_with_hashes() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-reload");
    let e = start(&root, "a", &web_config(&fake, json!({})), Some("p1"), None);
    // applied: a policy-only change
    let new_text = web_config(&fake, json!({"allow": ["echo"]}));
    e.rewrite(&new_text);
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let new_hash = Reloader::new(e.cfg.clone(), Some("p1".into()))
        .unwrap()
        .snapshot()
        .hash
        .clone();
    assert_ne!(new_hash, e.config_hash);
    let rl = e.of_kind("reload");
    assert_eq!(rl.len(), 1, "{}", e.text());
    assert_eq!(rl[0]["data"]["applied"], true);
    let mut s = vec![];
    strings_in(&rl[0]["data"], &mut s);
    assert!(s.contains(&e.config_hash), "old hash: {}", rl[0]);
    assert!(s.contains(&new_hash), "new hash: {}", rl[0]);
    // the reload is ordered before the call it triggered
    let kinds: Vec<String> = e
        .recs()
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_string())
        .collect();
    let ri = kinds.iter().position(|k| k == "reload").unwrap();
    let si = kinds.iter().position(|k| k == "call-started").unwrap();
    assert!(ri < si, "{kinds:?}");

    // rejected: invalid file; the old config stays in force
    e.rewrite("{ not json");
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "old config keeps working: {}", text_of(&r));
    let rl = e.of_kind("reload");
    assert_eq!(rl.len(), 2, "{}", e.text());
    assert_eq!(rl[1]["data"]["applied"], false);
    let mut s = vec![];
    strings_in(&rl[1]["data"], &mut s);
    assert!(
        s.contains(&new_hash),
        "old hash of the rejected reload: {}",
        rl[1]
    );
    assert!(
        run(&["audit-verify", &e.audit.path().display().to_string()])
            .status
            .success()
    );
}

struct RefusingAudit;
impl AuditSink for RefusingAudit {
    fn call_started(&self, _: &CallRecord) -> Result<(), String> {
        Err("disk full".into())
    }
    fn call_finished(&self, _: &CallRecord, _: &Outcome, _: Duration) {}
    fn policy_deny(&self, _: &CallRecord) {}
    fn reload(&self, _: &ReloadRecord) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn call_is_not_sent_when_its_started_record_cannot_be_written() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    // swap in a refusing sink through a fresh gateway on the same config
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    let reloader = Reloader::new(h.cfg_path.clone(), None).unwrap();
    let gw = Gateway::new(
        reloader,
        log,
        scrubber,
        Knobs::default(),
        Arc::new(RefusingAudit),
    );
    let r = call(&gw, "web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(t.contains("not sent"), "{t}");
    assert!(t.contains("web"), "{t}");
    assert_eq!(fake.received(), 0);
}

// ------------------------------------------------------------------------ mcp_log

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_feed_merges_all_process_files_of_the_profile_and_hides_other_profiles() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-feed");
    let cfg = json!({
        "servers": {"web": http_server(&fake.url(), json!({}))},
        "profiles": {"p1": {"servers": ["web"]}, "p2": {"servers": ["web"]}}
    })
    .to_string();
    let a = start(
        &root,
        "a",
        &cfg,
        Some("p1"),
        Some("audit-20260101T000001Z-1001.jsonl"),
    );
    let b = start(
        &root,
        "b",
        &cfg,
        Some("p1"),
        Some("audit-20260101T000002Z-1002.jsonl"),
    );
    let c = start(
        &root,
        "c",
        &cfg,
        Some("p2"),
        Some("audit-20260101T000003Z-1003.jsonl"),
    );
    let gap = || tokio::time::sleep(Duration::from_millis(25));
    a.call("web", "echo", json!({"text": "x", "alpha_one": 1}))
        .await;
    gap().await;
    b.call("web", "echo", json!({"text": "x", "beta_one": 1}))
        .await;
    gap().await;
    c.call("web", "echo", json!({"text": "x", "gamma_one": 1}))
        .await;
    gap().await;
    a.call("web", "echo", json!({"text": "x", "alpha_two": 1}))
        .await;

    for who in [&a, &b] {
        let t = text_of(&who.log("audit", None, 200, None, None).await);
        let (x, y, z) = (t.find("alpha_one"), t.find("beta_one"), t.find("alpha_two"));
        assert!(x.is_some() && y.is_some() && z.is_some(), "{t}");
        assert!(x < y && y < z, "one feed ordered by time: {t}");
        assert!(
            !t.contains("gamma_one"),
            "another profile's records are not shown"
        );
    }
    let t = text_of(&c.log("audit", None, 200, None, None).await);
    assert!(
        t.contains("gamma_one") && !t.contains("alpha_one") && !t.contains("beta_one"),
        "{t}"
    );
    // lines = last N after filtering
    let v = json_of(&a.log("audit", None, 1, None, None).await);
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    assert!(v.to_string().contains("alpha_two"), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_log_audit_filters_server_query_since_lines_and_bad_arguments() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-filt");
    let cfg = json!({"servers": {
        "one": http_server(&fake.url(), json!({"description": "First"})),
        "two": http_server(&fake.url(), json!({"description": "Second"})),
    }})
    .to_string();
    let e = start(&root, "a", &cfg, None, None);
    e.call("one", "echo", json!({"text": "x", "k_for_one": 1}))
        .await;
    e.call("two", "echo", json!({"text": "x", "k_for_two": 1}))
        .await;

    let t = text_of(&e.log("audit", Some("one"), 50, None, None).await);
    assert!(t.contains("k_for_one") && !t.contains("k_for_two"), "{t}");
    let t = text_of(&e.log("audit", None, 50, Some("k_for_two"), None).await);
    assert!(t.contains("k_for_two") && !t.contains("k_for_one"), "{t}");
    let t = text_of(
        &e.log("audit", None, 50, None, Some("2999-01-01T00:00:00Z"))
            .await,
    );
    assert!(!t.contains("k_for_one") && !t.contains("k_for_two"), "{t}");
    let t = text_of(
        &e.log("audit", None, 50, None, Some("2000-01-01T00:00:00Z"))
            .await,
    );
    assert!(t.contains("k_for_one") && t.contains("k_for_two"), "{t}");
    let r = e.log("audit", None, 50, None, Some("yesterday-ish")).await;
    assert!(is_error(&r), "{}", text_of(&r));
    let r = e.log("nonsense", None, 50, None, None).await;
    assert!(is_error(&r), "{}", text_of(&r));
    // read-only and static: the audit file did not change by reading
    let before = e.text();
    let _ = e.log("audit", None, 50, None, None).await;
    assert_eq!(e.text(), before);
}

#[test]
fn mcp_log_description_is_static() {
    let a = serde_json::to_value(mcp_lazy_gateway::server::tool_list().unwrap()).unwrap();
    let b = serde_json::to_value(mcp_lazy_gateway::server::tool_list().unwrap()).unwrap();
    assert_eq!(a, b);
    let t = a
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "mcp_log")
        .unwrap();
    let d = t["description"].as_str().unwrap();
    assert!(!d.is_empty() && !d.contains("example.com"));
    assert!(d.contains("log") && d.contains("audit"));
    assert_eq!(
        t["inputSchema"]["properties"]["kind"]["enum"],
        json!(["log", "audit"])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_log_log_shows_header_command_and_child_stderr_scrubbed() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-log");
    let secret = "CANARY-STATIC-9d2f41";
    let cfg = json!({"servers": {
        "keyed": http_server(&fake.url(), json!({"headers": {"X-Key": secret}})),
        "hdr": http_server(&fake.url(), json!({"headers": {"Authorization": {"command": ["sh", "-c", format!("echo hdrmarker {secret} >&2; exit 3")]}}})),
        "stdio": stdio_server(json!({"env": {"FAKE_ECHO_ENV": secret}})),
    }})
    .to_string();
    let e = start(&root, "a", &cfg, None, None);

    let r = e.call("hdr", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(
        text_of(&r).contains("mcp_log(server=\"hdr\")"),
        "{}",
        text_of(&r)
    );
    assert!(!text_of(&r).contains(secret));
    let r = e.call("stdio", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let log_path = e.state.join("default.log");
    wait_until("child stderr in the log", || {
        fs::read_to_string(&log_path)
            .unwrap_or_default()
            .contains("env value")
    })
    .await;
    assert_eq!(
        fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let all = text_of(&e.log("log", None, 100, None, None).await);
    assert!(all.contains("hdrmarker"), "{all}");
    assert!(all.contains("env value"), "{all}");
    assert!(!all.contains(secret), "{all}");
    assert!(
        all.to_lowercase().contains("untrusted"),
        "child text is labelled: {all}"
    );
    // child text stays inside JSON string fields
    let v = json_of(&e.log("log", None, 100, None, None).await);
    assert!(v["entries"].as_array().is_some());

    let t = text_of(&e.log("log", Some("hdr"), 100, None, None).await);
    assert!(t.contains("hdrmarker") && !t.contains("env value"), "{t}");
    let t = text_of(&e.log("log", Some("stdio"), 100, None, None).await);
    assert!(t.contains("env value") && !t.contains("hdrmarker"), "{t}");
    let t = text_of(&e.log("log", None, 100, Some("env value"), None).await);
    assert!(t.contains("env value") && !t.contains("hdrmarker"), "{t}");
    let t = text_of(
        &e.log("log", None, 100, None, Some("2999-01-01T00:00:00Z"))
            .await,
    );
    assert!(!t.contains("hdrmarker") && !t.contains("env value"), "{t}");
    let v = json_of(&e.log("log", None, 1, None, None).await);
    assert!(v["entries"].as_array().unwrap().len() <= 1);
    e.gw.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_command_failure_is_visible_in_mcp_servers() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-hdrstate");
    let cfg = config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": {"Authorization": {"command": ["sh", "-c", "exit 4"]}}}))}),
    );
    let e = start(&root, "a", &cfg, None, None);
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    let doc = json_of(&e.gw.servers().await);
    let state = doc["servers"][0]["state"].as_str().unwrap().to_string();
    assert!(
        state.contains("header command for Authorization failed"),
        "{state}"
    );
    assert_eq!(fake.received(), 0);
}

// ------------------------------------------------------------------------ scrubbing, canaries

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_straddling_the_300_char_boundary_is_not_leaked_by_a_cut() {
    let fake = FakeHttp::start().await;
    let root = TmpDir::new("p3i-cap");
    let secret = "CANARY-CAPSECRET-5e8b17f3"; // gitleaks:allow (test canary, not a secret)
    let mut servers = serde_json::Map::new();
    // The secret is part of the URL path (and a header value), so an error text that quotes
    // the URL carries it at a position that depends on the padding in front of it.
    for pad in (150..=330).step_by(10) {
        let url = format!(
            "{}/{}/{}",
            fake.url().trim_end_matches('/'),
            "p".repeat(pad),
            secret
        );
        servers.insert(
            format!("s{pad}"),
            http_server(&url, json!({"headers": {"X-Key": secret}})),
        );
    }
    let e = start(
        &root,
        "a",
        &json!({"servers": servers}).to_string(),
        None,
        None,
    );
    let mut replies = vec![];
    for pad in (150..=330).step_by(10) {
        let name = format!("s{pad}");
        fake.push_fault(Fault::Reset);
        let r = e.call(&name, "echo", json!({"text": "x"})).await;
        replies.push(text_of(&r));
    }
    let all =
        replies.join("\n") + &text_of(&e.log("audit", None, 500, None, None).await) + &e.text();
    // no prefix of the secret of 10+ chars may appear: a cut-before-scrub leaves one
    assert!(!all.contains(&secret[..10]), "secret fragment leaked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canary_sweep_over_replies_logs_and_audit_files() {
    let fake = FakeHttp::start().await;
    let plain = FakeHttp::start().await;
    let root = TmpDir::new("p3i-canary");
    let hdr = "Bearer CANARYHDR-7731ab";
    let qry = "CANARYQRY-9902cd";
    let argv = "CANARYARG-5521ef";
    let url = format!("{}?k={qry}", fake.url());
    let cfg = json!({"servers": {
        "web": http_server(&url, json!({"headers": {"Authorization": hdr}})),
        "plain": http_server(&plain.url(), json!({})),
    }})
    .to_string();
    let e = start(&root, "a", &cfg, None, None);
    // the child rejects our credentials and echoes what it got in the 401 body
    fake.set_auth(Some("Bearer something-else"));
    let mut outputs = vec![];
    let r = e.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    outputs.push(text_of(&r));
    // arguments are never altered and never in the audit
    let r = e.call("plain", "echo", json!({"text": argv})).await;
    assert!(text_of(&r).contains(argv), "child result is unmodified");
    plain.push_fault(Fault::Reset);
    outputs.push(text_of(
        &e.call("plain", "echo", json!({"text": argv})).await,
    ));
    outputs.push(text_of(&e.gw.servers().await));
    outputs.push(text_of(
        &e.gw
            .tools(ToolsArgs {
                server: Some("web".into()),
                ..Default::default()
            })
            .await,
    ));
    outputs.push(text_of(&e.log("log", None, 500, None, None).await));
    outputs.push(text_of(&e.log("audit", None, 500, None, None).await));
    outputs.push(e.text());
    outputs.push(fs::read_to_string(e.state.join("default.log")).unwrap_or_default());
    let b64 = |s: &str| {
        vec![
            base64_encode(s.as_bytes(), false, true),
            base64_encode(s.as_bytes(), true, false),
        ]
    };
    for o in &outputs {
        for needle in [hdr, "CANARYHDR-7731ab", qry] {
            assert!(!o.contains(needle), "leaked {needle} in: {o}");
        }
        for f in b64(hdr) {
            assert!(!o.contains(&f), "leaked encoded form in: {o}");
        }
    }
    for o in &outputs[2..] {
        assert!(
            !o.contains(argv),
            "argument value reached gateway-authored output: {o}"
        );
    }
}

// ------------------------------------------------------------------------ registry nit

#[tokio::test]
async fn registry_old_snapshot_call_does_not_retire_the_new_generation() {
    let scrubber = Arc::new(Scrubber::new());
    let deps = Arc::new(Deps {
        log: Arc::new(ProfileLog::discard(scrubber.clone())),
        scrubber,
        knobs: Knobs::default(),
        audit: Arc::new(mcp_lazy_gateway::audit::NoopAudit),
    });
    let reg = Registry::new(deps);
    let snap = |url: &str, inode: u64| {
        let text =
            format!(r#"{{"servers":{{"a":{{"transport":"http","url":"{url}","allow":["x"]}}}}}}"#);
        std::sync::Arc::new(
            parse_snapshot(
                &text,
                None,
                ChangeKey {
                    mtime_ns: 0,
                    size: 0,
                    inode,
                },
                "t",
                config::LoadOptions::default(),
            )
            .unwrap(),
        )
    };
    let old = snap("https://one.example.com/mcp", 1);
    let new = snap("https://two.example.com/mcp", 2);
    reg.sync(&old, || true);
    let (s_old, _g_old) = reg.acquire(&old, "a").unwrap();
    reg.sync(&new, || true);
    let (s_new, _g_new) = reg.acquire(&new, "a").unwrap();
    assert!(s_old.is_retired());
    assert!(!s_new.is_retired());
    // a straggler still holding the old snapshot
    let (_s_late, _g_late) = reg.acquire(&old, "a").unwrap();
    assert!(!s_new.is_retired(), "the newer generation must stay alive");
    assert_eq!(reg.peek("a").unwrap().generation(), s_new.generation());
    // later calls on the new snapshot still get the same slot
    let (s_again, _g) = reg.acquire(&new, "a").unwrap();
    assert_eq!(s_again.generation(), s_new.generation());
}

// ------------------------------------------------------------------------ import-claude

const HCANARY: &str = "CANARYIMPORT-HDR-3341";
const QCANARY: &str = "CANARYIMPORT-QRY-8870";

struct Imp {
    _root: TmpDir,
    project: PathBuf,
    claude: PathBuf,
    cfg: PathBuf,
}

fn imp(extra_top: Value) -> Imp {
    let root = TmpDir::new("p3i-imp");
    let project = root.path("proj");
    fs::create_dir_all(&project).unwrap();
    let mut top = json!({
        "alpha": {"type": "http", "url": format!("https://alpha.example.com/mcp?token={QCANARY}"),
                  "headers": {"Authorization": format!("Bearer {HCANARY}")}},
        "viaplain": {"type": "streamable-http", "url": "https://plain.example.com/mcp"},
        "localstdio": {"type": "stdio", "command": "node", "args": ["x.js"]},
        "legacysse": {"type": "sse", "url": "https://sse.example.com/sse"},
        "withvar": {"type": "http", "url": "https://var.example.com/mcp",
                    "headers": {"Authorization": "Bearer ${EXAMPLE_TOKEN}"}},
        "varurl": {"type": "http", "url": "https://${EXAMPLE_HOST}/mcp"},
        "bad name!": {"type": "http", "url": "https://badname.example.com/mcp"},
    });
    if let Some(m) = extra_top.as_object() {
        for (k, v) in m {
            top[k] = v.clone();
        }
    }
    let claude_json = json!({
        "numStartups": 3,
        "mcpServers": top,
        "projects": {
            project.display().to_string(): {"mcpServers": {
                "projsrv": {"type": "http", "url": "https://proj.example.com/mcp",
                            "headers": {"X-Api-Key": "static-proj-key"}}
            }},
            "/some/other/dir": {"mcpServers": {
                "otherproj": {"type": "http", "url": "https://other.example.com/mcp"}
            }}
        }
    });
    let claude = root.path("claude.json");
    fs::write(&claude, claude_json.to_string()).unwrap();
    fs::write(
        project.join(".mcp.json"),
        json!({"mcpServers": {"fromfile": {"type": "http", "url": "https://file.example.com/mcp",
            "headers": {"X-File": "file-key"}}}})
        .to_string(),
    )
    .unwrap();
    let cfg = root.path("cfgdir/servers.json");
    Imp {
        _root: root,
        project,
        claude,
        cfg,
    }
}

impl Imp {
    fn run(&self, names: &[&str], force: bool) -> Output {
        let mut a: Vec<String> = vec![
            "--config".into(),
            self.cfg.display().to_string(),
            "import-claude".into(),
            "--claude-config".into(),
            self.claude.display().to_string(),
            "--project".into(),
            self.project.display().to_string(),
        ];
        for n in names {
            a.push("--server".into());
            a.push((*n).into());
        }
        if force {
            a.push("--force".into());
        }
        Command::new(BIN).args(&a).output().unwrap()
    }
    fn cfg_json(&self) -> Value {
        serde_json::from_str(&fs::read_to_string(&self.cfg).unwrap()).unwrap()
    }
    fn seed(&self, v: Value) {
        fs::create_dir_all(self.cfg.parent().unwrap()).unwrap();
        write600(&self.cfg, &v.to_string());
    }
}

fn seeded() -> Value {
    json!({
        "servers": {"keep": {"transport": "http", "url": "https://keep.example.com/mcp",
                              "description": "kept", "allow": ["a"], "prod": true}},
        "profiles": {"p": {"servers": ["keep"], "overrides": {"keep": {"deny": ["z"]}}}}
    })
}

#[test]
fn import_copies_url_and_headers_from_all_locations_keeping_the_rest() {
    let i = imp(json!({}));
    i.seed(seeded());
    let o = i.run(&["alpha", "viaplain", "projsrv", "fromfile"], false);
    assert!(o.status.success(), "{}", out_text(&o));
    let c = i.cfg_json();
    assert_eq!(c["servers"]["keep"], seeded()["servers"]["keep"]);
    assert_eq!(c["profiles"], seeded()["profiles"]);
    let s = &c["servers"];
    assert_eq!(
        s["alpha"]["url"],
        format!("https://alpha.example.com/mcp?token={QCANARY}")
    );
    assert_eq!(
        s["alpha"]["headers"]["Authorization"],
        format!("Bearer {HCANARY}")
    );
    assert_eq!(s["alpha"]["transport"], "http");
    assert_eq!(s["viaplain"]["url"], "https://plain.example.com/mcp");
    assert_eq!(s["projsrv"]["url"], "https://proj.example.com/mcp");
    assert_eq!(s["projsrv"]["headers"]["X-Api-Key"], "static-proj-key");
    assert_eq!(s["fromfile"]["headers"]["X-File"], "file-key");
    for n in ["alpha", "viaplain", "projsrv", "fromfile"] {
        assert_eq!(s[n]["allow"], serde_json::json!(["*"]), "{n}");
        assert!(!s[n]["prod"].as_bool().unwrap_or(false));
    }
    // another project's registration was not read
    assert!(!i.run(&["otherproj"], false).status.success());
    // the result loads with the gateway's own loader
    config::load(&i.cfg, Some("p")).unwrap();
    // file mode
    assert_eq!(
        fs::metadata(&i.cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // stdout: names and hosts only
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    for n in ["alpha", "viaplain", "projsrv", "fromfile"] {
        assert!(out.contains(n), "{out}");
    }
    assert!(out.contains("alpha.example.com"), "{out}");
    for forbidden in [
        HCANARY,
        QCANARY,
        "token=",
        "Bearer",
        "static-proj-key",
        "file-key",
        "?",
    ] {
        assert!(
            !out_text(&o).contains(forbidden),
            "{forbidden} in {}",
            out_text(&o)
        );
    }
    // no temp files left behind
    let names: Vec<String> = fs::read_dir(i.cfg.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, ["servers.json"], "{names:?}");
}

#[test]
fn import_creates_missing_config_dir_and_file_0600() {
    let i = imp(json!({}));
    assert!(!i.cfg.parent().unwrap().exists());
    let o = i.run(&["viaplain"], false);
    assert!(o.status.success(), "{}", out_text(&o));
    assert_eq!(
        fs::metadata(&i.cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    config::load(&i.cfg, None).unwrap();
    assert!(i.cfg_json()["servers"]["viaplain"].is_object());
}

#[test]
fn import_refuses_existing_name_without_force_and_overwrites_with_force() {
    let i = imp(json!({}));
    let mut seed = seeded();
    seed["servers"]["viaplain"] =
        json!({"transport": "http", "url": "https://old.example.com/mcp", "allow": ["keepme"]});
    i.seed(seed);
    let before = fs::read(&i.cfg).unwrap();
    let o = i.run(&["viaplain"], false);
    assert!(!o.status.success());
    assert!(out_text(&o).contains("viaplain"), "{}", out_text(&o));
    assert_eq!(fs::read(&i.cfg).unwrap(), before, "refused: file untouched");
    // all-or-nothing when one of several names clashes
    let o = i.run(&["projsrv", "viaplain"], false);
    assert!(!o.status.success());
    assert_eq!(fs::read(&i.cfg).unwrap(), before);

    let o = i.run(&["viaplain"], true);
    assert!(o.status.success(), "{}", out_text(&o));
    let c = i.cfg_json();
    assert_eq!(
        c["servers"]["viaplain"]["url"],
        "https://plain.example.com/mcp"
    );
    assert_eq!(c["servers"]["keep"], seeded()["servers"]["keep"]);
    assert_eq!(c["profiles"], seeded()["profiles"]);
}

#[test]
fn import_refuses_unexpanded_variables_non_http_and_unknown_names() {
    let i = imp(json!({}));
    i.seed(seeded());
    let before = fs::read(&i.cfg).unwrap();
    for (name, what) in [
        ("withvar", "${"),
        ("varurl", "${"),
        ("localstdio", "stdio"),
        ("legacysse", "sse"),
        ("not-there", "not-there"),
    ] {
        let o = i.run(&[name], false);
        assert!(!o.status.success(), "{name}");
        let t = out_text(&o);
        assert!(t.contains(name), "{name}: {t}");
        if what != name {
            assert!(
                t.to_lowercase().contains(&what.to_lowercase()),
                "{name}: {t}"
            );
        }
        assert!(
            !t.contains("EXAMPLE_TOKEN") || name == "withvar" || name == "varurl",
            "{t}"
        );
        assert_eq!(fs::read(&i.cfg).unwrap(), before, "{name}: file untouched");
    }
    // one refusable name in the list refuses the whole import
    let o = i.run(&["viaplain", "withvar"], false);
    assert!(!o.status.success());
    assert_eq!(fs::read(&i.cfg).unwrap(), before);
}

#[test]
fn import_validation_failure_leaves_the_original_and_no_temp_file() {
    let i = imp(json!({}));
    i.seed(seeded());
    let before = fs::read(&i.cfg).unwrap();
    // "bad name!" is a legal Claude Code name but not a legal gateway server name
    let o = i.run(&["viaplain", "bad name!"], false);
    assert!(!o.status.success(), "{}", out_text(&o));
    assert_eq!(fs::read(&i.cfg).unwrap(), before);
    let names: Vec<String> = fs::read_dir(i.cfg.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, ["servers.json"], "{names:?}");
    for forbidden in [HCANARY, QCANARY] {
        assert!(!out_text(&o).contains(forbidden));
    }
}

#[test]
fn import_never_prints_secrets_on_any_path() {
    let i = imp(json!({}));
    i.seed(seeded());
    let mut all = String::new();
    for names in [
        vec!["alpha"],
        vec!["alpha", "withvar"],
        vec!["alpha", "localstdio"],
        vec!["alpha"],
    ] {
        all += &out_text(&i.run(&names, false));
    }
    all += &out_text(&i.run(&["alpha"], true));
    for forbidden in [HCANARY, QCANARY] {
        assert!(!all.contains(forbidden), "{all}");
    }
}
