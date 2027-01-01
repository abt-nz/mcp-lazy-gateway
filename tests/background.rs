//! Background calls through the gateway (`call_background`): the result and its label,
//! refusals, the limits, cancel, time limit, shutdown and the audit records.

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::{link, FakeOAuth};
use common::*;
use mcp_lazy_gateway::audit::{AuditSink, CallRecord, Event, Outcome, ReloadRecord};
use mcp_lazy_gateway::background::State;
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config::Reloader;
use mcp_lazy_gateway::gateway::{CallArgs, Gateway};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LONG_MS: u64 = 60_000;

/// A config with one HTTP server `web` that allows every tool but `danger`.
fn web_config(fake: &FakeHttp, extra: Value) -> String {
    let mut server = http_server(&fake.url(), json!({"allow": ["*"], "deny": ["danger"]}));
    for (k, v) in extra.as_object().unwrap() {
        server[k.as_str()] = v.clone();
    }
    config_of(json!({"web": server}))
}

async fn web() -> (FakeHttp, Harness) {
    let fake = FakeHttp::start().await;
    let h = harness(&web_config(&fake, json!({})));
    (fake, h)
}

fn local() -> Harness {
    harness(&config_of(json!({"local": stdio_server(json!({}))})))
}

fn sleep_args() -> Value {
    json!({"ms": LONG_MS})
}

fn suffix(id: &str, tool: &str) -> String {
    format!("; background task {id}, tool \"{tool}\"")
}

fn first_line(reply: &Value) -> &str {
    let text = reply["content"][0]["text"].as_str().unwrap();
    text.lines().next().unwrap()
}

fn nonce_of(reply: &Value) -> &str {
    reply["_meta"]["mcp-lazy-gateway"]["nonce"]
        .as_str()
        .unwrap()
}

/// The first line ends with the suffix of this task, which is there once.
fn assert_labelled(reply: &Value, id: &str, tool: &str) {
    let line = first_line(reply);
    assert!(line.ends_with(&suffix(id, tool)), "{reply}");
    assert_eq!(line.matches("background task").count(), 1, "{line}");
}

fn finished(events: Vec<Event>) -> Vec<(CallRecord, Outcome)> {
    events
        .into_iter()
        .filter_map(|e| match e {
            Event::Finished(r, o) => Some((r, o)),
            _ => None,
        })
        .collect()
}

fn outcomes(h: &Harness) -> Vec<Outcome> {
    finished(h.audit.events())
        .into_iter()
        .map(|(_, o)| o)
        .collect()
}

async fn received(fake: &FakeHttp, n: usize) {
    wait_until("the calls reach the child", || fake.received() >= n).await;
}

async fn stop(h: &Harness) {
    h.gw.shutdown();
    h.gw.drain(Duration::from_secs(5)).await;
}

// ------------------------------------------------------------------------- the result

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_view_is_working_at_once_while_the_child_works() {
    let (fake, h) = web().await;
    let view =
        h.gw.call_background(CallArgs {
            server: "web".into(),
            tool: "sleep".into(),
            args: json!({"ms": 1500}).as_object().cloned(),
        })
        .unwrap();
    assert!(matches!(view.state, State::Working), "{view:?}");
    assert_eq!((view.server.as_str(), view.tool.as_str()), ("web", "sleep"));
    assert!(view.id.starts_with("bg-"), "{}", view.id);
    assert_eq!(view.ttl_ms, (600 + 3600) * 1000);
    assert!(view.suffix.contains(&view.id), "{view:?}");

    received(&fake, 1).await;
    let now = h.gw.background(&view.id).unwrap();
    assert!(matches!(now.state, State::Working), "{now:?}");
    let r = h.result(&view.id).await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(r["content"][1]["text"], "slept");
    assert_labelled(&r, &view.id, "sleep");
}

/// The ordinary reply of the same call with the nonce of `got` and the suffix in both
/// copies of the label.
fn expected(ordinary: &Value, got: &Value, suffix: &str) -> Value {
    let text = ordinary
        .to_string()
        .replace(nonce_of(ordinary), nonce_of(got));
    let mut want: Value = serde_json::from_str(&text).unwrap();
    let label = format!("{}{suffix}", want["content"][0]["text"].as_str().unwrap());
    want["content"][0]["text"] = json!(label);
    want["structuredContent"]["gateway"]["label"] = json!(label);
    want
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_result_is_the_ordinary_reply_with_the_task_on_the_label() {
    let (_fake, http) = web().await;
    for (h, server) in [(http, "web"), (local(), "local")] {
        let args = json!({"text": "hello"});
        let ordinary = h.call(server, "echo", args.clone()).await;
        let id = h.start(server, "echo", args).unwrap();
        let got = h.result(&id).await;
        assert_ne!(nonce_of(&got), nonce_of(&ordinary));
        assert_eq!(got, expected(&ordinary, &got, &suffix(&id, "echo")));
        assert_eq!(got["structuredContent"]["result"]["text"], "hello");
        assert_eq!(h.result(&id).await, got, "the same result, the same nonce");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_structured_content_is_added_when_the_child_gives_none() {
    let (_fake, h) = web().await;
    let id = h.start("web", "sleep", json!({"ms": 10})).unwrap();
    let r = h.result(&id).await;
    assert!(r.get("structuredContent").is_none(), "{r}");
    assert_labelled(&r, &id, "sleep");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_structured_value_of_the_child_is_nested_unmodified() {
    let (fake, h) = web().await;
    let values = [
        json!([1, 2, {"label": "x"}]),
        json!("plain"),
        json!({"gateway": {"label": "the child's own"}}),
    ];
    for value in values {
        *fake.state.call_result.lock().unwrap() = Some(json!({
            "content": [{"type": "text", "text": "data"}],
            "structuredContent": value,
        }));
        let id = h.start("web", "echo", json!({"text": "x"})).unwrap();
        let r = h.result(&id).await;
        assert_eq!(r["structuredContent"]["result"], value, "{r}");
        assert_eq!(
            r["structuredContent"]["gateway"]["label"],
            r["content"][0]["text"]
        );
        assert_labelled(&r, &id, "echo");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failures_of_the_call_are_completed_results_with_is_error() {
    let (fake, http) = web().await;
    let stdio = local();
    let cases = [
        (&stdio, "local", "fail", json!({}), "child says no"),
        (&http, "web", "nope", json!({}), "unknown tool"),
        (&http, "web", "echo", json!({}), "input schema"),
    ];
    for (h, server, tool, args, needle) in cases {
        let id = h.start(server, tool, args).unwrap();
        let r = h.result(&id).await;
        assert!(is_error(&r), "{tool}: {r}");
        assert!(text_of(&r).contains(needle), "{tool}: {r}");
        assert_labelled(&r, &id, tool);
    }
    assert_eq!(fake.received(), 0, "neither of the refused calls was sent");

    fake.state.call_rpc_error.store(true, Ordering::SeqCst);
    let id = http.start("web", "echo", json!({"text": "x"})).unwrap();
    let r = http.result(&id).await;
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("child broke"), "{r}");
    assert_labelled(&r, &id, "echo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_url_arrives_with_the_result() {
    let oauth = FakeOAuth::start().await;
    let fake = FakeHttp::start().await;
    let prm = "/.well-known/oauth-protected-resource/mcp";
    fake.set_prm(
        prm,
        json!({"resource": format!("{}/", fake.url()), "authorization_servers": [oauth.issuer()]}),
    );
    fake.set_www_authenticate(Some(&format!(
        "Bearer resource_metadata=\"http://{}{prm}\"",
        fake.addr
    )));
    link(&fake, &oauth);
    let server = http_server(&fake.url(), json!({"auth": "oauth"}));
    let h = harness_oauth(&config_of(json!({"srv": server})), Knobs::default());

    let id = h.start("srv", "echo", json!({"text": "x"})).unwrap();
    let r = h.result(&id).await;
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("authorization URL: http"), "{r}");
    assert_labelled(&r, &id, "echo");
}

// ------------------------------------------------------------------------- refusals

/// Three background calls to `web` start: no earlier refusal holds a place.
fn three_places(h: &Harness) {
    for i in 0..3 {
        h.start("web", "sleep", sleep_args())
            .unwrap_or_else(|r| panic!("place {i}: {r}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_come_at_once_with_no_entry_and_nothing_sent() {
    let (fake, h) = web().await;
    for _ in 0..4 {
        let cases = [
            ("nope", "echo", json!({}), "unknown server"),
            ("web", "danger", json!({}), "not allowed by policy"),
            (
                "web",
                "resources/read",
                json!({"url": "x://a"}),
                "exactly one argument",
            ),
        ];
        for (server, tool, args, needle) in cases {
            let refused = h.start(server, tool, args).expect_err(tool);
            assert!(is_error(&refused), "{refused}");
            assert!(text_of(&refused).contains(needle), "{refused}");
        }
    }
    assert_eq!((fake.inits(), fake.received(), fake.reads()), (0, 0, 0));

    // the read with bad arguments has its two records, and no task is left for its id
    let mut started = Vec::new();
    for event in h.audit.events() {
        match event {
            Event::Started(r) => started.push(r),
            Event::Denied(r) => assert_eq!(r.task_id, None),
            Event::Finished(r, o) => {
                assert!(matches!(o, Outcome::NotSent(_)), "{o:?}");
                let first = started.iter().find(|s| s.call_id == r.call_id).unwrap();
                assert_eq!(first.task_id, r.task_id);
                let id = r.task_id.expect("a task id");
                assert!(h.gw.background(&id).is_none(), "{id}");
            }
            _ => {}
        }
    }
    assert_eq!(started.len(), 4, "only the reads were started");
    three_places(&h);
    stop(&h).await;
}

/// A sink that can be told to fail at the start of a call, or to panic at its end.
#[derive(Default)]
struct FaultyAudit {
    refuse_start: AtomicBool,
    panic_at_end: AtomicBool,
}

impl AuditSink for FaultyAudit {
    fn call_started(&self, _rec: &CallRecord) -> Result<(), String> {
        if self.refuse_start.load(Ordering::SeqCst) {
            return Err("disk full".to_string());
        }
        Ok(())
    }
    fn call_finished(&self, _rec: &CallRecord, _outcome: &Outcome, _elapsed: Duration) {
        if self.panic_at_end.load(Ordering::SeqCst) {
            panic!("injected panic in the call task");
        }
    }
    fn policy_deny(&self, _rec: &CallRecord) {}
    fn reload(&self, _rec: &ReloadRecord) {}
}

fn faulty(config: &str) -> (TmpDir, Arc<Gateway>, Arc<FaultyAudit>) {
    let dir = TmpDir::new("bg-faulty");
    let cfg = dir.path("servers.json");
    write600(&cfg, config);
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::open(&dir.path("state"), None, scrubber.clone()).unwrap());
    let audit = Arc::new(FaultyAudit::default());
    let reloader = Reloader::new(cfg, None).unwrap();
    let gw = Gateway::new(reloader, log, scrubber, Knobs::default(), audit.clone());
    (dir, gw, audit)
}

fn echo() -> CallArgs {
    CallArgs {
        server: "web".into(),
        tool: "echo".into(),
        args: json!({"text": "x"}).as_object().cloned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_cannot_be_audited_is_refused_and_takes_no_place() {
    let fake = FakeHttp::start().await;
    let (_dir, gw, audit) = faulty(&web_config(&fake, json!({})));
    audit.refuse_start.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        let refused = gw.call_background(echo()).expect_err("not audited");
        let text = text_of(&refused);
        assert!(
            text.contains("audit record of this call could not be written"),
            "{text}"
        );
    }
    assert_eq!((fake.inits(), fake.received()), (0, 0));
    audit.refuse_start.store(false, Ordering::SeqCst);
    for _ in 0..3 {
        gw.call_background(echo()).unwrap();
    }
    gw.drain(Duration::from_secs(10)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_in_the_call_task_leaves_the_fallback_not_a_working_task() {
    let fake = FakeHttp::start().await;
    let (_dir, gw, audit) = faulty(&web_config(&fake, json!({})));
    audit.panic_at_end.store(true, Ordering::SeqCst);
    let id = gw.call_background(echo()).unwrap().id;
    wait_until("the task ends", || {
        !matches!(gw.background(&id).unwrap().state, State::Working)
    })
    .await;
    let state = gw.background(&id).unwrap().state;
    let State::Completed(r) = state else {
        panic!("{state:?}");
    };
    assert!(is_error(&r), "{r}");
    assert!(
        text_of(&r).contains("could not keep the reply of this call"),
        "{r}"
    );
    assert_labelled(&r, &id, "echo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fourth_on_one_child_and_the_seventeenth_in_all_are_refused() {
    let fake = FakeHttp::start().await;
    let mut servers = json!({});
    for i in 0..7 {
        servers[format!("s{i}")] = http_server(&fake.url(), json!({}));
    }
    let h = harness(&config_of(servers));
    let start = |i: usize| h.start(&format!("s{i}"), "sleep", sleep_args());

    let first = start(0).unwrap();
    start(0).unwrap();
    start(0).unwrap();
    let before = h.audit.events().len();
    let refused = start(0).expect_err("a fourth on one child");
    assert!(is_error(&refused), "{refused}");
    let text = text_of(&refused);
    assert!(
        text.contains("not sent: 3 background calls already run on this server"),
        "{text}"
    );
    assert_eq!(h.audit.events().len(), before, "no audit record");
    assert!(
        h.log_text().contains("background calls"),
        "{}",
        h.log_text()
    );

    for i in 3..16 {
        start(i / 3).unwrap_or_else(|r| panic!("call {i}: {r}"));
    }
    let refused = start(6).expect_err("a seventeenth");
    let text = text_of(&refused);
    assert!(
        text.contains("not sent: 16 background calls are already running"),
        "{text}"
    );

    assert!(h.gw.cancel_background(&first));
    h.ended(&first).await;
    start(6).unwrap();
    stop(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_call_gets_through_beside_three_background_calls() {
    let (fake, h) = web().await;
    three_places(&h);
    received(&fake, 3).await;
    let ordinary = h.call("web", "echo", json!({"text": "free"}));
    let r = tokio::time::timeout(Duration::from_secs(10), ordinary)
        .await
        .expect("a place is left for an ordinary call");
    assert!(!is_error(&r), "{r}");
    assert_eq!(fake.received(), 4);
    stop(&h).await;
}

// ------------------------------------------------------------- cancel, limit, shutdown

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_of_a_call_in_flight_reaches_the_child() {
    let (fake, h) = web().await;
    let id = h.start("web", "sleep", sleep_args()).unwrap();
    received(&fake, 1).await;
    assert!(h.gw.cancel_background(&id));
    assert!(h.gw.cancel_background(&id), "may be repeated");
    assert!(!h.gw.cancel_background("bg-000000000000"));
    let view = h.ended(&id).await;
    assert!(
        matches!(&view.state, State::Cancelled(t) if t.contains("cancelled")),
        "{view:?}"
    );
    wait_until("the child got the cancel", || fake.cancels() == 1).await;
    assert_eq!(outcomes(&h), [Outcome::Cancelled]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_of_a_queued_call_sends_nothing() {
    let fake = FakeHttp::start().await;
    let knobs = Knobs {
        permits: 1,
        ..Knobs::default()
    };
    let h = harness_with(&web_config(&fake, json!({})), knobs);
    let gw = h.gw.clone();
    let ordinary = tokio::spawn(async move {
        let args = CallArgs {
            server: "web".into(),
            tool: "sleep".into(),
            args: sleep_args().as_object().cloned(),
        };
        gw.call(args, Box::pin(std::future::pending()), None).await
    });
    received(&fake, 1).await;

    let id = h.start("web", "echo", json!({"text": "queued"})).unwrap();
    let second = h.start("web", "echo", json!({"text": "x"}));
    assert!(second.is_err(), "one permit allows one background call");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(h.gw.cancel_background(&id));
    let view = h.ended(&id).await;
    assert!(
        matches!(&view.state, State::Cancelled(t) if t.contains("not sent")),
        "{view:?}"
    );
    assert_eq!(fake.received(), 1);
    assert_eq!(fake.cancels(), 0);
    let got = outcomes(&h);
    assert!(matches!(got[..], [Outcome::NotSent(_)]), "{got:?}");
    stop(&h).await;
    ordinary.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_after_the_end_keeps_the_result() {
    let (fake, h) = web().await;
    let id = h.start("web", "echo", json!({"text": "kept"})).unwrap();
    let r = h.result(&id).await;
    assert!(h.gw.cancel_background(&id));
    assert_eq!(h.result(&id).await, r);
    assert_eq!(fake.cancels(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_time_limit_ends_the_call_and_is_audited_as_timeout() {
    let fake = FakeHttp::start().await;
    let h = harness(&web_config(&fake, json!({"tool_timeouts": {"sleep": 2}})));
    let id = h.start("web", "sleep", sleep_args()).unwrap();
    let view = h.gw.background(&id).unwrap();
    assert_eq!(view.ttl_ms, (2 + 3600) * 1000);
    let r = h.result(&id).await;
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("timed out after 2s"), "{r}");
    assert_labelled(&r, &id, "sleep");
    assert_eq!(outcomes(&h), [Outcome::Timeout]);
}

// current thread: the spawned task is not polled before `drain` awaits
#[tokio::test]
async fn shutdown_ends_a_task_that_was_never_polled() {
    let (fake, h) = web().await;
    let id = h.start("web", "sleep", sleep_args()).unwrap();
    h.gw.shutdown();
    h.gw.drain(Duration::from_secs(3)).await;
    let got = outcomes(&h);
    assert!(matches!(got[..], [Outcome::NotSent(_)]), "{got:?}");
    assert_eq!(fake.received(), 0);
    let view = h.gw.background(&id).unwrap();
    assert!(!matches!(view.state, State::Working), "{view:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_aborts_a_call_in_flight() {
    let (fake, h) = web().await;
    let id = h.start("web", "sleep", sleep_args()).unwrap();
    received(&fake, 1).await;
    let t0 = Instant::now();
    h.gw.shutdown();
    h.gw.drain(Duration::from_secs(10)).await;
    assert!(t0.elapsed() < Duration::from_secs(8), "{:?}", t0.elapsed());
    assert_eq!(outcomes(&h), [Outcome::Aborted]);
    wait_until("the child got the cancel", || fake.cancels() == 1).await;
    let r = h.result(&id).await;
    assert!(is_error(&r), "{r}");
    assert_labelled(&r, &id, "sleep");
}

// ------------------------------------------------------------------- audit and reload

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_records_carry_the_task_id_and_ordinary_calls_carry_none() {
    let (_fake, h) = web().await;
    let ordinary = h.call("web", "echo", json!({"text": "x"})).await;
    assert_eq!(
        ordinary["content"][0]["text"],
        format!(
            "[mcp-lazy-gateway] web: untrusted output below, nonce {}",
            nonce_of(&ordinary)
        ),
        "the ordinary label is unchanged"
    );
    for event in h.audit.events() {
        match event {
            Event::Started(r) | Event::Finished(r, _) => assert_eq!(r.task_id, None),
            _ => {}
        }
    }
    let before = h.audit.events().len();

    let id = h.start("web", "echo", json!({"text": "x"})).unwrap();
    h.result(&id).await;
    let events = h.audit.events().split_off(before);
    assert_eq!(events.len(), 2, "{events:?}");
    for event in events {
        match event {
            Event::Started(r) | Event::Finished(r, _) => {
                assert_eq!(r.task_id.as_deref(), Some(id.as_str()))
            }
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_call_ends_on_its_snapshot_when_the_policy_is_tightened() {
    let (fake, h) = web().await;
    let id = h.start("web", "sleep", json!({"ms": 1500})).unwrap();
    received(&fake, 1).await;
    h.rewrite_config(&web_config(&fake, json!({"deny": ["danger", "sleep"]})));
    let refused = h.start("web", "sleep", json!({"ms": 1}));
    assert!(refused.is_err(), "the new policy is in force");
    let r = h.result(&id).await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(r["content"][1]["text"], "slept");
}
