//! Independent PR2 tests written from the DECISIONS document; they only use the public API
//! and the shared fake children (example.com names only).

mod common;

use common::fake_http::{FakeHttp, Fault};
use common::*;
use mcp_lazy_gateway::audit::{Event, RecordingAudit};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config::Reloader;
use mcp_lazy_gateway::gateway::{CallArgs, Gateway, ToolsArgs};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

fn profile_harness(config: &str, profile: &str) -> Harness {
    let dir = TmpDir::new("pi");
    let cfg_path = dir.path("servers.json");
    write600(&cfg_path, config);
    let state_dir = dir.path("state");
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::open(&state_dir, None, scrubber.clone()).unwrap());
    let audit = Arc::new(RecordingAudit::default());
    let reloader = Reloader::new(cfg_path.clone(), Some(profile.to_string())).unwrap();
    let gw = Gateway::new(reloader, log, scrubber, Knobs::default(), audit.clone());
    Harness {
        gw,
        audit,
        dir,
        cfg_path,
        state_dir,
    }
}

// ------------------------------------------------------------------ shapes of the tools

#[test]
fn four_static_tools_and_mcp_call_declares_no_output_schema() {
    let tools = mcp_lazy_gateway::server::tool_list().unwrap();
    let v = serde_json::to_value(&tools).unwrap();
    let names: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["mcp_servers", "mcp_tools", "mcp_call", "mcp_log"]);
    for t in v.as_array().unwrap() {
        if t["name"] == "mcp_call" {
            assert!(t.get("outputSchema").is_none_or(Value::is_null));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_servers_is_one_json_document_and_child_text_stays_in_string_fields() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    // connect through a tools call so the child's instructions are known
    let r =
        h.gw.tools(ToolsArgs {
            server: Some("web".into()),
            ..Default::default()
        })
        .await;
    assert!(!is_error(&r));
    let reply = h.gw.servers().await;
    assert_eq!(reply["content"].as_array().unwrap().len(), 1);
    let raw = reply["content"][0]["text"].as_str().unwrap();
    let doc: Value = serde_json::from_str(raw).expect("one JSON document");
    let s = &doc["servers"][0];
    assert_eq!(s["state"], "connected");
    assert!(s["instructions"].is_string());
    assert_eq!(raw.matches("fake http child instructions").count(), 1);
    assert!(raw.contains("\"fake http child instructions\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_outside_the_active_profile_is_unknown_and_never_contacted() {
    let a = FakeHttp::start().await;
    let b = FakeHttp::start().await;
    let cfg = json!({
        "servers": {
            "a": http_server(&a.url(), json!({})),
            "b": http_server(&b.url(), json!({})),
        },
        "profiles": {"p1": {"servers": ["a"]}, "p2": {"servers": ["b"]}}
    })
    .to_string();
    let h = profile_harness(&cfg, "p1");
    let listed = json_of(&h.gw.servers().await);
    let names: Vec<&str> = listed["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a"]);
    let r = h.call("b", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(text_of(&r).contains("unknown server"), "{}", text_of(&r));
    let r =
        h.gw.tools(ToolsArgs {
            server: Some("b".into()),
            ..Default::default()
        })
        .await;
    assert!(is_error(&r));
    assert_eq!(b.state.inits.load(Ordering::SeqCst), 0);
    assert_eq!(b.received(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_deny_happens_before_any_connect() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let r = h.call("web", "danger", json!({})).await;
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(t.contains("web") && t.contains("Example HTTP child"), "{t}");
    assert_eq!(fake.state.inits.load(Ordering::SeqCst), 0);
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| matches!(e, Event::Denied(_))));
}

// ------------------------------------------------------------- result passthrough, labels

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn label_comes_first_and_child_results_are_unmodified() {
    let h = harness(&config_of(json!({
        "local": stdio_server(json!({"prod": true, "allow": ["fail", "echo"], "description": "Example stdio child"}))
    })));
    let r = h.call("local", "fail", json!({})).await;
    assert_eq!(r["isError"], true);
    let label = r["content"][0]["text"].as_str().unwrap();
    assert!(label.contains("local") && label.contains("Example stdio child"));
    assert!(label.contains("PROD"));
    assert!(label.contains("untrusted"));
    let nonce = r["_meta"]["mcp-lazy-gateway"]["nonce"].as_str().unwrap();
    assert!(!nonce.is_empty() && label.contains(nonce));
    assert_eq!(r["content"][1]["text"], "child says no");

    let r = h.call("local", "echo", json!({"text": "hello"})).await;
    assert!(!is_error(&r));
    assert_eq!(r["structuredContent"]["result"], json!({"text": "hello"}));
    assert_eq!(r["content"][1]["text"], "echo:hello");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validation_error_is_precise_and_nothing_is_sent() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let r = h.call("web", "echo", json!({"text": 123456})).await;
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(t.contains("text"), "names the offending property: {t}");
    assert!(t.contains("string"), "names the expected type: {t}");
    assert_eq!(fake.received(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_schema_skips_validation_and_says_so_while_ref_is_not_resolved() {
    let h = harness(&config_of(json!({
        "local": stdio_server(json!({"env": {"FAKE_BAD_SCHEMA": "1"}, "allow": ["*"]}))
    })));
    let r = h.call("local", "badschema", json!({})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let label = r["content"][0]["text"].as_str().unwrap();
    assert!(label.contains("NOT validated"), "{label}");
    assert_eq!(r["content"][1]["text"], "ran:badschema");
    // a $ref is never resolved: the referenced property is simply not checked
    let r = h.call("local", "refschema", json!({"a": 5})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
}

// ----------------------------------------------------------------------------- scrubbing

const SECRET: &str = "canary-???-secret-?>>";
const SECRET_B64: &str = "Y2FuYXJ5LT8/Py1zZWNyZXQtPz4+";
const SECRET_B64URL: &str = "Y2FuYXJ5LT8_Py1zZWNyZXQtPz4-";
const SECRET_PCT: &str = "canary-%3F%3F%3F-secret-%3F%3E%3E";

#[test]
fn scrubber_removes_raw_base64_base64url_and_percent_forms() {
    let s = Scrubber::new();
    s.add_secret(SECRET);
    let text = format!("a {SECRET} b {SECRET_B64} c {SECRET_B64URL} d {SECRET_PCT} e");
    let out = s.scrub(&text);
    for f in [SECRET, SECRET_B64, SECRET_B64URL, SECRET_PCT] {
        assert!(!out.contains(f), "{f} survived in {out}");
    }
    assert!(out.starts_with("a ") && out.ends_with(" e"));
    assert_eq!(s.scrub("nothing to see"), "nothing to see");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_command_output_and_its_encodings_never_appear_in_gateway_text() {
    let fake = FakeHttp::start().await;
    let script = r#"printf '%s\n' "$1"; printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >&2"#;
    let headers = json!({"X-Api-Key": {"command":
        ["sh", "-c", script, "sh", SECRET, SECRET_B64, SECRET_B64URL, SECRET_PCT], "ttl_s": 3600}});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut outs = vec![
        r.to_string(),
        h.gw.servers().await.to_string(),
        h.gw.tools(ToolsArgs::default()).await.to_string(),
        h.log_text(),
    ];
    // provoke a gateway-authored error too
    outs.push(h.call("web", "nope", json!({})).await.to_string());
    for t in outs {
        for f in [SECRET, SECRET_B64, SECRET_B64URL, SECRET_PCT] {
            assert!(!t.contains(f), "{f} leaked in {t}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canary_in_args_reaches_the_child_and_echoed_results_are_not_altered() {
    let fake = FakeHttp::start().await;
    let headers = json!({"Authorization": "Bearer canary-passthrough-9"});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h
        .call("web", "echo", json!({"text": "canary-passthrough-9"}))
        .await;
    assert!(!is_error(&r), "{}", text_of(&r));
    assert_eq!(r["content"][1]["text"], "echo:canary-passthrough-9");
    assert_eq!(
        r["structuredContent"]["result"],
        json!({"text": "canary-passthrough-9"})
    );
    // Claude Code shows only structuredContent when present: the label must be inside it.
    let label = r["structuredContent"]["gateway"]["label"].as_str().unwrap();
    assert_eq!(label, r["content"][0]["text"].as_str().unwrap());
    assert!(label.contains("untrusted output"), "{label}");
}

// --------------------------------------------------------------------- header command

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_command_trailing_newline_is_stripped() {
    let fake = FakeHttp::start().await;
    fake.set_auth(Some("Bearer tok-nl-5555"));
    let headers = json!({"Authorization": {"command": ["printf", "Bearer tok-nl-5555\\n"]}});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let seen = fake.state.init_auth.lock().unwrap().clone();
    assert_eq!(seen, ["Bearer tok-nl-5555"]);
}

// ------------------------------------------------------------------------- no replay

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_death_mid_call_is_one_receipt_and_outcome_unknown() {
    let h = harness(&config_of(json!({"local": stdio_server(json!({}))})));
    let r = h.call("local", "die", json!({})).await;
    assert!(is_error(&r));
    assert!(
        text_of(&r).contains("outcome unknown, may have executed; do not blindly retry"),
        "{}",
        text_of(&r)
    );
    // the dead child was not asked again: after a restart its counter shows only this call
    let r = h.call("local", "count", json!({})).await;
    assert_eq!(r["content"][1]["text"], "calls:1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hanging_child_is_one_receipt_after_timeout() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"timeout_s": 1}))}),
    ));
    let _ = h.call("web", "echo", json!({"text": "warm"})).await;
    let before = fake.received();
    fake.push_fault(Fault::Hang);
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(text_of(&r).contains("may still be running on the child; do not blindly retry"));
    assert_eq!(fake.received() - before, 1);
}

// ------------------------------------------------------------------ paused-clock timeout

#[tokio::test]
async fn timeout_s_is_wall_clock_on_the_paused_clock() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"timeout_s": 5}))}),
    ));
    // warm up with real time, then pause
    let r = h.call("web", "echo", json!({"text": "warm"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    tokio::time::pause();
    fake.push_fault(Fault::Hang);
    let gw = h.gw.clone();
    let task = tokio::spawn(async move {
        gw.call(
            CallArgs {
                server: "web".into(),
                tool: "echo".into(),
                args: json!({"text": "x"}).as_object().cloned(),
            },
            Box::pin(std::future::pending()),
            None,
        )
        .await
    });
    let real = std::time::Instant::now();
    while fake.received() < 2 {
        assert!(
            real.elapsed() < Duration::from_secs(20),
            "call never arrived"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    let t0 = tokio::time::Instant::now();
    let r = task.await.unwrap();
    assert!(is_error(&r));
    assert!(text_of(&r).contains("may still be running on the child"));
    let virt = t0.elapsed();
    assert!(virt >= Duration::from_secs(4), "virtual elapsed {virt:?}");
    assert!(virt < Duration::from_secs(10), "virtual elapsed {virt:?}");
}

// ------------------------------------------------------------------------- hot reload

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_added_by_reload_is_usable_on_the_next_call() {
    let a = FakeHttp::start().await;
    let b = FakeHttp::start().await;
    let h = harness(&config_of(json!({"a": http_server(&a.url(), json!({}))})));
    let r = h.call("b", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    h.rewrite_config(&config_of(json!({
        "a": http_server(&a.url(), json!({})),
        "b": http_server(&b.url(), json!({})),
    })));
    let r = h.call("b", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    assert_eq!(r["content"][1]["text"], "echo:x");
}

// ------------------------------------------------------------------------- isolation

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_failing_child_does_not_affect_another() {
    let good = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "good": http_server(&good.url(), json!({})),
        "bad": http_server("http://127.0.0.1:1/mcp", json!({})),
    })));
    let r = h.call("bad", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    assert!(text_of(&r).contains("bad"));
    let r = h.call("good", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let listed = json_of(&h.gw.servers().await);
    let state = |n: &str| {
        listed["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == n)
            .unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(state("good"), "connected");
    assert!(state("bad").starts_with("error: "), "{}", state("bad"));
}
