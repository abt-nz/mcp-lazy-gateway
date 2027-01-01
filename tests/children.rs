//! Behaviour of the gateway core against fake children (HTTP and stdio).

mod common;

use common::fake_http::{FakeHttp, Fault};
use common::*;
use mcp_lazy_gateway::audit::{Event, Outcome};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::gateway::{CallArgs, ToolsArgs};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn knobs(f: impl FnOnce(&mut Knobs)) -> Knobs {
    let mut k = Knobs::default();
    f(&mut k);
    k
}

async fn tools_of(
    h: &Harness,
    server: Option<&str>,
    names: &[&str],
    query: Option<&str>,
    refresh: bool,
) -> serde_json::Value {
    let reply =
        h.gw.tools(ToolsArgs {
            server: server.map(str::to_string),
            names: names.iter().map(|s| s.to_string()).collect(),
            query: query.map(str::to_string),
            refresh,
        })
        .await;
    assert!(!is_error(&reply), "{}", text_of(&reply));
    json_of(&reply)
}

// ----------------------------------------------------------------------------------- basics

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_and_mcp_servers_touch_no_network() {
    let fake = FakeHttp::start().await;
    let url = format!("{}?key=QUERYSECRETVALUE", fake.url());
    let h = harness(&config_of(json!({
        "web": http_server(&url, json!({"prod": true, "allow": ["echo", "ghost"]})),
        "local": stdio_server(json!({})),
    })));
    let v = json_of(&h.gw.servers().await);
    let servers = v["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2);
    for s in servers {
        assert_eq!(s["state"], "not yet connected");
    }
    let text = v.to_string();
    assert!(
        !text.contains("QUERYSECRETVALUE"),
        "URL query must never be shown"
    );
    assert!(!text.contains("/mcp"), "only the host is shown: {text}");
    let web = servers.iter().find(|s| s["name"] == "web").unwrap();
    assert_eq!(web["host"], "127.0.0.1");
    assert_eq!(web["prod"], true);
    assert_eq!(web["description"], "Example HTTP child");
    assert_eq!(
        fake.state.inits.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_list_call_label_and_audit() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"prod": true, "allow": ["echo", "sleep", "progress", "late"]}))}),
    ));

    let v = tools_of(&h, Some("web"), &[], None, false).await;
    let names: Vec<&str> = v["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["echo", "progress", "sleep"]);
    assert_eq!(v["servers"][0]["hiddenByPolicy"], 1);
    assert!(
        v["tools"][0]["servers"][0].get("tool").is_none(),
        "no schemas without names"
    );

    let r = h.call("web", "echo", json!({"text": "hi"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let label = r["content"][0]["text"].as_str().unwrap();
    assert!(
        label.starts_with("[mcp-lazy-gateway] web [PROD]: untrusted output below, nonce "),
        "{label}"
    );
    assert!(!label.contains("Example HTTP child"), "{label}");
    let nonce = r["_meta"]["mcp-lazy-gateway"]["nonce"].as_str().unwrap();
    assert_eq!(nonce.len(), 24);
    assert!(label.contains(nonce));
    assert_eq!(r["content"][1]["text"], "echo:hi");
    assert_eq!(r["structuredContent"]["result"]["text"], "hi");
    assert_eq!(r["_meta"]["mcp-lazy-gateway"]["prod"], true);

    // a second response gets a different nonce
    let r2 = h.call("web", "echo", json!({"text": "again"})).await;
    assert_ne!(
        r2["_meta"]["mcp-lazy-gateway"]["nonce"],
        r["_meta"]["mcp-lazy-gateway"]["nonce"]
    );

    let ev = h.audit.events();
    let started = ev
        .iter()
        .position(|e| matches!(e, Event::Started(_)))
        .unwrap();
    let finished = ev
        .iter()
        .position(|e| matches!(e, Event::Finished(_, Outcome::Ok { child_error: false })))
        .unwrap();
    assert!(started < finished);
    if let Event::Started(rec) = &ev[started] {
        assert_eq!(rec.arg_keys, ["text"]);
        assert!(rec.prod);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_tool_is_checked_before_any_connect() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let r = h.call("web", "danger", json!({})).await;
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(
        t.contains("not allowed by policy") && t.contains("server: web"),
        "{t}"
    );
    assert!(!t.contains("Example HTTP child"), "{t}");
    assert_eq!(
        fake.state.inits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no connect for a denied call"
    );
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| matches!(e, Event::Denied(_))));
    let r = h.call("nope", "echo", json!({})).await;
    assert!(is_error(&r) && text_of(&r).contains("unknown server"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arguments_are_validated_against_the_cached_schema() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let r = h.call("web", "echo", json!({"text": 5})).await;
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(t.contains("input schema") && t.contains("not sent"), "{t}");
    assert_eq!(fake.received(), 0);
    let r = h.call("web", "echo", json!({})).await;
    assert!(is_error(&r) && fake.received() == 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn label_says_the_arguments_were_validated() {
    // The stdio fake serves a normal schema; here we only check the label wording for the
    // valid case, the skip rules themselves are unit-tested in validate.rs.
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(!r["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("arguments"));
    assert_eq!(
        r["_meta"]["mcp-lazy-gateway"]["arguments"],
        "validated against the child's input schema"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_missing_from_cache_refreshes_once_before_unknown() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"allow": ["*"]}))}),
    ));
    tools_of(&h, Some("web"), &[], None, false).await; // fills the cache without "late"
    fake.state
        .late_tool
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let r = h.call("web", "late", json!({})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let r = h.call("web", "nope", json!({})).await;
    assert!(
        is_error(&r) && text_of(&r).contains("unknown tool"),
        "{}",
        text_of(&r)
    );
}

// ------------------------------------------------------------------------------ no replay

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sent_call_is_never_resent_under_faults() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "warm"})).await
    ));
    for fault in [Fault::Reset, Fault::Status(500)] {
        let before = fake.received();
        fake.push_fault(fault);
        let r = h.call("web", "echo", json!({"text": "x"})).await;
        assert!(is_error(&r), "{fault:?}");
        let t = text_of(&r);
        assert!(
            t.contains("outcome unknown, may have executed; do not blindly retry"),
            "{fault:?}: {t}"
        );
        assert_eq!(
            fake.received() - before,
            1,
            "{fault:?}: exactly one tools/call receipt"
        );
        // the connection is usable again afterwards
        let ok = h.call("web", "echo", json!({"text": "after"})).await;
        assert!(!is_error(&ok), "{fault:?}: {}", text_of(&ok));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_404_for_the_post_reinitializes_and_resends_once() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "warm"})).await
    ));
    let (rx0, ex0) = (fake.received(), fake.executed());
    fake.push_fault(Fault::Status(404));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    assert_eq!(
        fake.received() - rx0,
        2,
        "the 404 answered the POST, the resend is the second receipt"
    );
    assert_eq!(fake.executed() - ex0, 1, "executed exactly once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_is_wall_clock_and_says_may_still_run() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"timeout_s": 1}))}),
    ));
    let t0 = Instant::now();
    let r = h.call("web", "sleep", json!({"ms": 6000})).await;
    assert!(t0.elapsed() < Duration::from_secs(4));
    assert!(is_error(&r));
    let t = text_of(&r);
    assert!(
        t.contains("may still be running on the child; do not blindly retry"),
        "{t}"
    );
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| matches!(e, Event::Finished(_, Outcome::Timeout))));
    wait_until("cancel notification at the child", || fake.cancels() >= 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queue_wait_counts_against_timeout_and_is_not_sent() {
    let fake = FakeHttp::start().await;
    let k = knobs(|k| k.permits = 1);
    let h = harness_with(
        &config_of(
            json!({"web": http_server(&fake.url(), json!({"timeout_s": 1, "tool_timeouts": {"sleep": 20}}))}),
        ),
        k,
    );
    let gw = h.gw.clone();
    let slow = tokio::spawn(async move {
        gw.call(
            CallArgs {
                server: "web".into(),
                tool: "sleep".into(),
                args: json!({"ms": 3000}).as_object().cloned(),
            },
            Box::pin(std::future::pending()),
            None,
        )
        .await
    });
    wait_until("first call at the child", || fake.received() == 1).await;
    let t0 = Instant::now();
    let r = h.call("web", "echo", json!({"text": "queued"})).await;
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert!(is_error(&r));
    assert!(text_of(&r).contains("not sent"), "{}", text_of(&r));
    assert_eq!(fake.received(), 1, "the queued call was never sent");
    let done = slow.await.unwrap();
    assert!(!is_error(&done), "{}", text_of(&done));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_cancel_notifies_the_child_and_frees_the_slot() {
    let fake = FakeHttp::start().await;
    let k = knobs(|k| k.permits = 1);
    let h = harness_with(
        &config_of(json!({"web": http_server(&fake.url(), json!({}))})),
        k,
    );
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let gw = h.gw.clone();
    let call = tokio::spawn(async move {
        gw.call(
            CallArgs {
                server: "web".into(),
                tool: "sleep".into(),
                args: json!({"ms": 4000}).as_object().cloned(),
            },
            Box::pin(async move {
                let _ = rx.await;
            }),
            None,
        )
        .await
    });
    wait_until("call at the child", || fake.received() == 1).await;
    tx.send(()).unwrap();
    let r = call.await.unwrap();
    assert!(
        is_error(&r) && text_of(&r).contains("cancelled"),
        "{}",
        text_of(&r)
    );
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| matches!(e, Event::Finished(_, Outcome::Cancelled))));
    wait_until("notifications/cancelled at the child", || {
        fake.cancels() >= 1
    })
    .await;
    let ok = h.call("web", "echo", json!({"text": "next"})).await;
    assert!(!is_error(&ok), "permit must be released: {}", text_of(&ok));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_is_forwarded_when_a_sink_is_given() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let r =
        h.gw.call(
            CallArgs {
                server: "web".into(),
                tool: "progress".into(),
                args: None,
            },
            Box::pin(std::future::pending()),
            Some(tx),
        )
        .await;
    assert!(!is_error(&r), "{}", text_of(&r));
    // rmcp may run the notification handlers concurrently, so the order is not guaranteed
    let mut got = Vec::new();
    for _ in 0..2 {
        let m = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        got.push(m.progress);
    }
    got.sort_by(|a, b| a.partial_cmp(b).unwrap());
    assert_eq!(got, [1.0, 2.0]);
}

// ---------------------------------------------------------------------- stdio children

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_pagination_child_error_and_list_changed() {
    let h = harness(&config_of(
        json!({"local": stdio_server(json!({"env": {"FAKE_ECHO_ENV": "env-val-1"}}))}),
    ));
    let v = tools_of(&h, Some("local"), &[], None, false).await;
    assert_eq!(v["servers"][0]["toolsInServer"], 8, "three pages followed");
    assert_eq!(v["servers"][0]["hiddenByPolicy"], 1);
    assert_eq!(v["tools"].as_array().unwrap().len(), 7);

    let r = h.call("local", "fail", json!({})).await;
    assert_eq!(r["isError"], true);
    assert_eq!(r["content"][1]["text"], "child says no");
    assert!(r["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("untrusted"));
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| matches!(e, Event::Finished(_, Outcome::Ok { child_error: true }))));

    let slot = h.gw.slot_for_test("local").unwrap();
    assert!(slot.cached_tools().is_some());
    let r = h.call("local", "bump", json!({})).await;
    assert!(!is_error(&r));
    wait_until("list_changed invalidation", || {
        slot.cached_tools().is_none()
    })
    .await;
    let v = tools_of(&h, Some("local"), &[], None, false).await;
    assert_eq!(v["servers"][0]["toolsInServer"], 9);

    // stderr and child log notifications go to the profile log, never to the model
    wait_until("child stderr in the log", || {
        h.log_text().contains("fake-stderr: started")
    })
    .await;
    let log = h.log_text();
    assert!(
        log.contains("env value env-val-1"),
        "explicit env reaches the child"
    );
    assert!(log.contains("fake child log line"));
    assert!(!r.to_string().contains("fake-stderr"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn child_requests_are_answered_with_method_not_found() {
    let h = harness(&config_of(json!({"local": stdio_server(json!({}))})));
    assert!(!is_error(
        &h.call("local", "echo", json!({"text": "x"})).await
    ));
    wait_until("the child to see an answer", || {
        h.log_text().contains("fake-stderr: sampling")
    })
    .await;
    let log = h.log_text();
    assert!(log.contains("sampling answered with code"), "{log}");
    assert!(!log.contains("ANSWERED OK"), "{log}");
    // the request made while a call was in flight reaches our handler: method-not-found
    wait_until("the in-call refusal", || {
        h.log_text().contains("-32601 (id 9002)")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_death_mid_call_is_a_transport_error_and_it_reconnects() {
    let h = harness(&config_of(json!({"local": stdio_server(json!({}))})));
    let r = h.call("local", "die", json!({})).await;
    assert!(is_error(&r));
    assert!(
        text_of(&r).contains("outcome unknown, may have executed; do not blindly retry"),
        "{}",
        text_of(&r)
    );
    let mut ok = false;
    for _ in 0..30 {
        let r = h.call("local", "echo", json!({"text": "back"})).await;
        if !is_error(&r) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the child must be restarted on the next calls");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_stdio_child_is_closed_and_restarted_on_demand() {
    let k = knobs(|k| k.idle_close = Duration::ZERO);
    let h = harness_with(&config_of(json!({"local": stdio_server(json!({}))})), k);
    assert!(!is_error(
        &h.call("local", "echo", json!({"text": "a"})).await
    ));
    let slot = h.gw.slot_for_test("local").unwrap();
    assert_eq!(slot.state(), "connected");
    h.gw.idle_sweep().await;
    assert_eq!(slot.state(), "not yet connected");
    assert!(!is_error(
        &h.call("local", "echo", json!({"text": "b"})).await
    ));
    let r = h.call("local", "count", json!({})).await;
    assert!(
        text_of(&r).contains("calls:2"),
        "a fresh process counts echo and count: {}",
        text_of(&r)
    );
}

// -------------------------------------------------------- failures, breaker, isolation

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn breaker_counts_connect_failures_only_and_failures_are_isolated() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "dead": http_server("http://127.0.0.1:1/mcp", json!({})),
        "web": http_server(&fake.url(), json!({})),
    })));
    for i in 0..3 {
        let r = h.call("dead", "echo", json!({"text": "x"})).await;
        assert!(
            is_error(&r) && text_of(&r).contains("cannot connect"),
            "attempt {i}: {}",
            text_of(&r)
        );
    }
    let r = h.call("dead", "echo", json!({"text": "x"})).await;
    assert!(
        text_of(&r).contains("circuit breaker open"),
        "{}",
        text_of(&r)
    );
    assert!(h
        .gw
        .slot_for_test("dead")
        .unwrap()
        .state()
        .starts_with("error: "));

    // the other child is unaffected, and its tool-call failures never count
    for _ in 0..4 {
        fake.push_fault(Fault::Status(500));
        let r = h.call("web", "echo", json!({"text": "x"})).await;
        assert!(is_error(&r));
    }
    assert_eq!(h.gw.slot_for_test("web").unwrap().failures(), 0);
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "fine"})).await
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_reports_partial_results_and_never_bypasses_the_breaker() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "dead": http_server("http://127.0.0.1:1/mcp", json!({})),
        "web": http_server(&fake.url(), json!({})),
        "local": stdio_server(json!({})),
    })));
    let v = tools_of(&h, None, &[], Some("echo"), true).await;
    let servers = v["servers"].as_array().unwrap();
    let dead = servers.iter().find(|s| s["server"] == "dead").unwrap();
    assert!(dead["error"].as_str().unwrap().contains("cannot connect"));
    // identical tool names collapse into one row listing both servers
    let rows = v["tools"].as_array().unwrap();
    let echo: Vec<_> = rows.iter().filter(|r| r["name"] == "echo").collect();
    assert_eq!(echo.len(), 1);
    assert_eq!(echo[0]["servers"].as_array().unwrap().len(), 2);
    assert!(!v["tools"].to_string().contains("Example HTTP child"));
    let info = v["servers"].to_string();
    assert!(info.contains("Example HTTP child"), "{info}");
    assert!(info.contains("Example stdio child"), "{info}");
    // two more refreshes open the breaker; the next one reports it instead of connecting
    tools_of(&h, None, &[], None, true).await;
    tools_of(&h, None, &[], None, true).await;
    let v = tools_of(&h, None, &[], None, true).await;
    let dead = v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["server"] == "dead")
        .unwrap()
        .clone();
    assert!(
        dead["error"]
            .as_str()
            .unwrap()
            .contains("circuit breaker open"),
        "{dead}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_server_only_cached_children_are_searched() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "web": http_server(&fake.url(), json!({})),
        "local": stdio_server(json!({})),
    })));
    tools_of(&h, Some("web"), &[], None, false).await;
    let v = tools_of(&h, None, &[], Some("echo"), false).await;
    let nc = v["notChecked"].as_array().unwrap();
    assert_eq!(nc.len(), 1);
    assert_eq!(nc[0]["server"], "local");
    assert_eq!(nc[0]["status"], "not checked");
    assert_eq!(v["tools"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn names_return_schemas_only_for_listed_allowed_tools() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let v = tools_of(&h, Some("web"), &["echo", "danger", "nope"], None, false).await;
    let rows = v["tools"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["servers"][0]["tool"]["inputSchema"]["required"][0],
        "text"
    );
    assert_eq!(v["deniedByPolicy"][0], "danger");
    assert_eq!(v["unknownNames"][0], "nope");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prod_is_a_label_no_allow_warnings_and_selection_is_reported() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"prod": true, "allow": ["echo", "ghost"]}))}),
    ));
    tools_of(&h, Some("web"), &[], None, false).await;
    let v = json_of(&h.gw.servers().await);
    let s = &v["servers"][0];
    assert_eq!(s["state"], "connected");
    assert_eq!(s["instructions"], "fake http child instructions");
    assert!(s.get("warnings").is_none(), "{s}");
    assert_eq!(v["profile"], Value::Null);
    assert_eq!(v["selectedBy"], "none");
    assert_eq!(v["matchedProject"], Value::Null);
}

// ---------------------------------------------------------------------- header commands

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_401_at_connect_re_resolves_the_header_command_once() {
    let fake = FakeHttp::start().await;
    fake.set_auth(Some("Bearer tok-new-1234"));
    let dir = TmpDir::new("hc");
    let counter = dir.path("n");
    std::fs::write(&counter, "0").unwrap();
    let script = format!(
        "n=$(cat {c}); echo $((n+1)) > {c}; if [ \"$n\" = 0 ]; then echo 'Bearer tok-old-1234'; else echo 'Bearer tok-new-1234'; fi",
        c = counter.display()
    );
    let headers = json!({"Authorization": {"command": ["sh", "-c", script], "ttl_s": 3600}});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    let seen = fake.state.init_auth.lock().unwrap().clone();
    assert_eq!(seen, ["Bearer tok-old-1234", "Bearer tok-new-1234"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_header_command_shows_only_the_short_message() {
    let fake = FakeHttp::start().await;
    let headers =
        json!({"Authorization": {"command": ["sh", "-c", "echo stderr-canary-77 >&2; exit 4"]}});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    let t = text_of(&r);
    assert!(
        t.contains("header command for Authorization failed (exit 4), see mcp_log"),
        "{t}"
    );
    assert!(!t.contains("stderr-canary-77"));
    wait_until("header stderr in the log", || {
        h.log_text().contains("stderr-canary-77")
    })
    .await;
    assert_eq!(
        fake.state.inits.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_header_secrets_never_reach_gateway_text_or_the_log() {
    let fake = FakeHttp::start().await;
    fake.set_auth(Some("Bearer something-else-entirely"));
    let headers = json!({"Authorization": "Bearer canary-token-http-1"});
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({"headers": headers}))}),
    ));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r));
    // a static header gets no 401 retry: exactly one initialize
    assert_eq!(
        fake.state.inits.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let mut all = vec![text_of(&r), r.to_string()];
    all.push(h.gw.servers().await.to_string());
    all.push(h.gw.tools(ToolsArgs::default()).await.to_string());
    all.push(h.log_text());
    for t in all {
        assert!(!t.contains("canary-token-http-1"), "leaked: {t}");
    }
    assert!(h.log_text().contains("connect failed"));
}

// ---------------------------------------------------------------------------- hot reload

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_reload_policy_only_keeps_the_connection_and_url_change_makes_a_new_generation() {
    let fake = FakeHttp::start().await;
    let url = fake.url();
    let v1 = config_of(
        json!({"web": http_server(&url, json!({"allow": ["echo"], "description": "Alpha"}))}),
    );
    let h = harness(&v1);
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "1"})).await
    ));
    let inits = || fake.state.inits.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(inits(), 1);
    let gen1 = h.gw.slot_for_test("web").unwrap().generation();

    // policy + description only
    h.rewrite_config(&config_of(json!({"web": http_server(&url, json!({"allow": ["echo", "sleep"], "description": "Beta"}))})));
    let r = h.call("web", "sleep", json!({"ms": 10})).await;
    assert!(!is_error(&r), "{}", text_of(&r));
    assert!(r["content"][0]["text"].as_str().unwrap().contains("Beta"));
    assert_eq!(inits(), 1, "policy-only change keeps the connection");
    assert_eq!(h.gw.slot_for_test("web").unwrap().generation(), gen1);

    // url change: new generation, new connection
    let url2 = format!("{url}?v=2");
    h.rewrite_config(&config_of(
        json!({"web": http_server(&url2, json!({"allow": ["echo"]}))}),
    ));
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "2"})).await
    ));
    assert_eq!(inits(), 2);
    assert!(h.gw.slot_for_test("web").unwrap().generation() > gen1);
    assert!(
        h.audit
            .events()
            .iter()
            .filter(|e| matches!(e, Event::Reload(r) if r.applied))
            .count()
            >= 2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_calls_finish_when_their_server_is_removed() {
    let fake = FakeHttp::start().await;
    let url = fake.url();
    let h = harness(&config_of(json!({"web": http_server(&url, json!({}))})));
    let gw = h.gw.clone();
    let inflight = tokio::spawn(async move {
        gw.call(
            CallArgs {
                server: "web".into(),
                tool: "sleep".into(),
                args: json!({"ms": 800}).as_object().cloned(),
            },
            Box::pin(std::future::pending()),
            None,
        )
        .await
    });
    wait_until("call at the child", || fake.received() == 1).await;
    h.rewrite_config(&config_of(json!({"other": http_server(&url, json!({}))})));
    let r = h.call("web", "echo", json!({"text": "x"})).await;
    assert!(is_error(&r) && text_of(&r).contains("unknown server"));
    let done = inflight.await.unwrap();
    assert!(!is_error(&done), "{}", text_of(&done));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_reload_keeps_the_old_config_and_reports_the_error() {
    let fake = FakeHttp::start().await;
    let h = harness(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    assert!(!is_error(
        &h.call("web", "echo", json!({"text": "1"})).await
    ));
    h.rewrite_config("{ not json");
    assert!(
        !is_error(&h.call("web", "echo", json!({"text": "2"})).await),
        "old config stays in force"
    );
    let v = json_of(&h.gw.servers().await);
    assert!(v["configReloadError"]
        .as_str()
        .unwrap()
        .contains("invalid config"));
    let rejected = h
        .audit
        .events()
        .iter()
        .filter(|e| matches!(e, Event::Reload(r) if !r.applied))
        .count();
    assert_eq!(
        rejected, 1,
        "an unchanged bad file is reported once, not on every call"
    );
    h.rewrite_config(&config_of(
        json!({"web": http_server(&fake.url(), json!({}))}),
    ));
    let v = json_of(&h.gw.servers().await);
    assert!(v.get("configReloadError").is_none());
}
