//! `mcp_call` with the reserved tool name `resources/wait`: it answers at the next update of
//! a resource, says when updates may have been missed, refuses a child that cannot push
//! them, holds up no call, reload, reconnect or idle close, and never audits or logs the URI.

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::{link, FakeOAuth};
use common::wire::{meta as wire_meta, Wire};
use common::*;
use mcp_lazy_gateway::audit::{Event, Outcome};
use mcp_lazy_gateway::background::{State, FOREGROUND_SUFFIX};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::gateway::{CallArgs, ToolsArgs};
use mcp_lazy_gateway::oauth::{complete_login, OAuthEnv};
use mcp_lazy_gateway::resources;
use mcp_lazy_gateway::server::tool_list;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WAIT: &str = "resources/wait";
const URI: &str = "x://job/1";
const LONG_MS: u64 = 60_000;

const LOST: &str = "the connection was lost or replaced";
const FIRST: &str = "first wait on this connection";
const OVERFLOW: &str = "too many updates";

const NO_SUBSCRIPTIONS: &str =
    "this server does not offer resource subscriptions; use its own waiting or polling tools";
const NO_STREAM: &str = "this server has no notification stream, so updates cannot arrive; use \
                         its own waiting or polling tools";
const STREAM_DOWN: &str = "the notification stream of this server is down and other calls still \
                           use the connection; check the state instead";

// ----------------------------------------------------------------------------- the rig

/// A fake HTTP child that pushes resource updates.
async fn child() -> FakeHttp {
    let fake = FakeHttp::start().await;
    fake.state.resources.store(true, Ordering::SeqCst);
    fake.state.subscribe_cap.store(true, Ordering::SeqCst);
    fake.state.sse.store(true, Ordering::SeqCst);
    fake
}

/// A config with one HTTP server `web`: `extra` is merged over `allow: ["*"]`.
fn web_config(fake: &FakeHttp, extra: Value) -> String {
    let mut server = http_server(&fake.url(), json!({"allow": ["*"]}));
    for (k, v) in extra.as_object().unwrap() {
        server[k.as_str()] = v.clone();
    }
    config_of(json!({"web": server}))
}

/// `web` with one finished call, so that a first wait parks.
async fn warm_web(extra: Value) -> (FakeHttp, Harness) {
    let fake = child().await;
    let h = harness(&web_config(&fake, extra));
    warm(&h, "web").await;
    (fake, h)
}

/// The stdio server `local`, which pushes updates when its tool `touch` is called.
fn local_server(extra: Value) -> Value {
    let mut server = stdio_server(json!({"env": {"FAKE_SUBSCRIBE": "1"}}));
    for (k, v) in extra.as_object().unwrap() {
        server[k.as_str()] = v.clone();
    }
    server
}

fn local_config(extra: Value) -> String {
    config_of(json!({"local": local_server(extra)}))
}

async fn warm(h: &Harness, server: &str) {
    let r = h.call(server, "echo", json!({"text": "warm"})).await;
    assert!(!is_error(&r), "{r}");
}

fn wait_args(server: &str, uri: &str) -> CallArgs {
    CallArgs {
        server: server.into(),
        tool: WAIT.into(),
        args: json!({"uri": uri}).as_object().cloned(),
    }
}

/// A wait on its own task; it is cancelled when the sender fires.
struct Waiting {
    cancel: oneshot::Sender<()>,
    task: JoinHandle<Value>,
}

impl Waiting {
    fn start(h: &Harness, server: &str, uri: &str) -> Waiting {
        let (cancel, rx) = oneshot::channel::<()>();
        let gw = h.gw.clone();
        let args = wait_args(server, uri);
        let task = tokio::spawn(async move {
            let cancel = Box::pin(async move {
                if rx.await.is_err() {
                    std::future::pending::<()>().await;
                }
            });
            gw.call(args, cancel, None).await
        });
        Waiting { cancel, task }
    }

    async fn answer(self) -> Value {
        tokio::time::timeout(Duration::from_secs(15), self.task)
            .await
            .expect("the wait did not answer")
            .unwrap()
    }

    /// Give a wait time to reach its parked state, and see that it has not answered.
    async fn assert_parked(&mut self) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if self.task.is_finished() {
            let reply = (&mut self.task).await.unwrap();
            panic!("the wait answered: {reply}");
        }
    }
}

/// A wait that answers by itself.
async fn wait(h: &Harness, server: &str, uri: &str) -> Value {
    Waiting::start(h, server, uri).answer().await
}

/// A wait on `web` that is parked behind the `n`th subscribe.
async fn parked(h: &Harness, fake: &FakeHttp, uri: &str, n: usize) -> Waiting {
    let mut w = Waiting::start(h, "web", uri);
    wait_until("the subscribe", || fake.subscribes() >= n).await;
    w.assert_parked().await;
    assert_eq!(fake.subscribes(), n);
    w
}

fn stdio_subscribes(h: &Harness) -> usize {
    h.log_text().matches("resources/subscribe received").count()
}

/// A wait on `local` that is parked behind its `n`th subscribe.
async fn parked_local(h: &Harness, uri: &str, n: usize) -> Waiting {
    let mut w = Waiting::start(h, "local", uri);
    wait_until("the subscribe", || stdio_subscribes(h) >= n).await;
    w.assert_parked().await;
    w
}

/// Wait until the notification stream of `fake` is there, then push.
async fn push(fake: &FakeHttp, uri: &str, meta: Option<Value>) {
    wait_until("a notification stream", || fake.open_streams() >= 1).await;
    assert!(fake.push_update(uri, meta) >= 1);
}

fn blocks(reply: &Value) -> &[Value] {
    reply["content"].as_array().unwrap()
}

fn block(reply: &Value, i: usize) -> &str {
    reply["content"][i]["text"].as_str().unwrap()
}

fn gateway_meta(reply: &Value) -> &Value {
    &reply["_meta"]["mcp-lazy-gateway"]
}

fn update_meta() -> Value {
    json!({"example.com/state": "done", "example.com/step": 3})
}

/// The `updated` answer: label, URI line and the `_meta` of the notification.
fn assert_updated(r: &Value, server: &str, uri: &str, meta: Option<&Value>) {
    assert!(!is_error(r), "{r}");
    assert_eq!(gateway_meta(r)["wait"], "updated", "{r}");
    assert_eq!(gateway_meta(r)["server"], server);
    assert_eq!(gateway_meta(r)["untrustedBelow"], true);
    assert!(r.get("structuredContent").is_none(), "{r}");
    let nonce = gateway_meta(r)["nonce"].as_str().unwrap();
    assert_eq!(
        block(r, 0),
        format!("[mcp-lazy-gateway] {server}: untrusted output below, nonce {nonce}")
    );
    let line = format!(
        "[mcp-lazy-gateway] resource {} was updated (response nonce {nonce}); its content is \
         not included",
        json!(uri)
    );
    assert!(block(r, 1).starts_with(&line), "{r}");
    match meta {
        Some(meta) => {
            assert_eq!(
                block(r, 1),
                format!("{line}. _meta of the notification:"),
                "{r}"
            );
            assert_eq!(blocks(r).len(), 3, "{r}");
            assert_eq!(&serde_json::from_str::<Value>(block(r, 2)).unwrap(), meta);
        }
        None => {
            assert!(block(r, 1).ends_with("no _meta"), "{r}");
            assert_eq!(blocks(r).len(), 2, "{r}");
        }
    }
}

/// The "check the state" answer.
fn assert_check(r: &Value, server: &str, uri: &str, reason: &str) {
    assert!(!is_error(r), "{r}");
    assert_eq!(gateway_meta(r)["wait"], "check-state", "{r}");
    assert!(r.get("structuredContent").is_none(), "{r}");
    let text = text_of(r);
    assert!(
        text.contains(&format!(
            "[mcp-lazy-gateway] {server}: updates of resource "
        )),
        "{text}"
    );
    assert!(text.contains(uri), "{text}");
    assert!(
        text.contains(&format!(
            "may have been missed ({reason}); check its state once, then call resources/wait again"
        )),
        "{text}"
    );
}

fn assert_timeout(r: &Value, uri: &str, secs: u64) {
    assert!(!is_error(r), "{r}");
    assert_eq!(gateway_meta(r)["wait"], "timeout", "{r}");
    assert!(r.get("structuredContent").is_none(), "{r}");
    let text = text_of(r);
    assert!(text.contains("no update of resource "), "{text}");
    assert!(text.contains(uri), "{text}");
    assert!(
        text.contains(&format!(
            " within {secs}s; check its state, then wait again if needed"
        )),
        "{text}"
    );
}

/// An error of the gateway that says `needle`.
fn assert_gateway_error(r: &Value, needle: &str) {
    assert!(is_error(r), "{r}");
    assert!(text_of(r).contains(needle), "{r}");
    assert_eq!(gateway_meta(r)["errorClass"], "gateway", "{r}");
    assert!(r.get("structuredContent").is_none(), "{r}");
}

fn outcomes(h: &Harness) -> Vec<Outcome> {
    h.audit
        .events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Finished(_, o) => Some(o),
            _ => None,
        })
        .collect()
}

fn last_outcome(h: &Harness) -> Outcome {
    outcomes(h).pop().expect("a finished call")
}

const OK: Outcome = Outcome::Ok { child_error: false };

async fn stop(h: &Harness) {
    h.gw.shutdown();
    h.gw.drain(Duration::from_secs(5)).await;
}

// ------------------------------------------------------------- the request and the hint

#[test]
fn mcp_call_describes_resources_wait() {
    let tools = serde_json::to_value(tool_list().unwrap()).unwrap();
    let tools = tools.as_array().unwrap();
    assert_eq!(tools.len(), 4);
    let call = tools.iter().find(|t| t["name"] == "mcp_call").unwrap();
    let d = call["description"].as_str().unwrap();
    assert!(
        d.contains("\"resources/wait\" with the same args answers at its next update."),
        "{d}"
    );
    assert!(d.len() < 450, "constant context: {} bytes", d.len());
}

fn hint_head(server: &str) -> String {
    format!(
        "This server has resources. Read one with mcp_call(server=\"{server}\", \
         tool=\"resources/read\", args={{\"uri\": \"<URI exactly as the server gives it>\"}}). "
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hint_offers_the_wait_only_to_a_child_that_pushes_updates() {
    let can = format!(
        "{}Wait for a change with tool=\"resources/wait\" and the same args (as a background \
         call up to 2 hours); it answers at the next update, without the content.",
        hint_head("web")
    );
    let cannot = format!(
        "{}This server does not push resource updates: use its own waiting or polling tools.",
        hint_head("web")
    );
    assert_eq!(resources::hint("web", true), can);
    assert_eq!(resources::hint("web", false), cannot);

    for (subscribe, want) in [(true, &can), (false, &cannot)] {
        let fake = child().await;
        fake.state.subscribe_cap.store(subscribe, Ordering::SeqCst);
        let h = harness(&web_config(&fake, json!({})));
        warm(&h, "web").await;
        let v = json_of(&h.gw.servers().await);
        assert_eq!(v["servers"][0]["resourcesHint"], json!(want), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_arguments_and_the_policy_refuse_before_any_connect() {
    let fake = child().await;
    let h = harness(&web_config(&fake, json!({})));
    for args in [
        json!({}),
        json!({"uri": ""}),
        json!({"uri": 7}),
        json!({"uri": URI, "extra": 1}),
    ] {
        let r = h.call("web", WAIT, args.clone()).await;
        assert_gateway_error(&r, "resources/wait takes exactly one argument");
        assert!(text_of(&r).contains("not sent"), "{r}");
        assert!(matches!(last_outcome(&h), Outcome::NotSent(_)), "{args}");
    }

    // the permission is that of a read; the name of the wait alone opens nothing
    for extra in [
        json!({"allow": ["echo"]}),
        json!({"allow": ["resources/wait"]}),
        json!({"deny": ["resources/read"]}),
    ] {
        let h = harness(&web_config(&fake, extra.clone()));
        let r = h.call("web", WAIT, json!({"uri": URI})).await;
        assert_gateway_error(&r, "not allowed by policy");
        assert!(
            h.start("web", WAIT, json!({"uri": URI})).is_err(),
            "{extra}"
        );
        let events = h.audit.events();
        assert!(
            matches!(&events[0], Event::Denied(rec) if rec.tool == WAIT),
            "{extra}: {events:?}"
        );
    }
    assert_eq!((fake.inits(), fake.subscribes()), (0, 0));

    // and the read's permission is enough
    let h = harness(&web_config(&fake, json!({"allow": ["resources/read"]})));
    assert_check(&wait(&h, "web", URI).await, "web", URI, FIRST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_tool_named_resources_wait_is_shadowed() {
    let fake = child().await;
    *fake.state.tool_list.lock().unwrap() = Some(json!([{
        "name": WAIT, "description": "A child tool with the reserved name",
        "inputSchema": {"type": "object"}
    }]));
    let h = harness(&web_config(&fake, json!({})));
    let listed = h.gw.tools(ToolsArgs {
        server: Some("web".into()),
        ..Default::default()
    });
    assert!(text_of(&listed.await).contains(WAIT));
    assert_check(&wait(&h, "web", URI).await, "web", URI, FIRST);
    assert_eq!(fake.subscribes(), 1);
    assert_eq!(fake.received(), 0, "the child's tool is never called");
}

// ----------------------------------------------------------------------- the answers

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_wait_asks_for_a_check_and_the_next_one_parks_until_the_update() {
    let fake = child().await;
    let h = harness(&web_config(&fake, json!({})));
    assert_check(&wait(&h, "web", URI).await, "web", URI, FIRST);
    assert_eq!(last_outcome(&h), OK);

    let w = parked(&h, &fake, URI, 1).await;
    push(&fake, URI, Some(update_meta())).await;
    let r = w.answer().await;
    assert_updated(&r, "web", URI, Some(&update_meta()));
    assert_eq!(last_outcome(&h), OK);
    assert_eq!(fake.subscribed(), [URI], "one subscribe for both waits");
    assert_eq!((fake.inits(), fake.reads()), (1, 0));
    let events = h.audit.events();
    assert!(
        matches!(&events[0], Event::Started(rec)
            if rec.tool == WAIT && rec.arg_keys == ["uri"] && rec.task_id.is_none()),
        "{events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stdio_child_is_waited_for_too() {
    let h = harness(&local_config(json!({})));
    assert_check(&wait(&h, "local", URI).await, "local", URI, FIRST);
    let w = parked_local(&h, URI, 1).await;
    let args = json!({"uri": URI, "meta": update_meta()});
    assert!(!is_error(&h.call("local", "touch", args).await));
    assert_updated(&w.answer().await, "local", URI, Some(&update_meta()));
    assert_eq!(stdio_subscribes(&h), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remembered_update_answers_without_a_second_subscribe() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    push(&fake, URI, None).await;
    assert_updated(&w.answer().await, "web", URI, None);

    // between two waits
    push(&fake, URI, Some(update_meta())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = wait(&h, "web", URI).await;
    assert_updated(&r, "web", URI, Some(&update_meta()));
    assert_eq!(fake.subscribes(), 1);

    // for a URI nobody has asked for yet
    push(&fake, "x://job/2", Some(update_meta())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = wait(&h, "web", "x://job/2").await;
    assert_updated(&r, "web", "x://job/2", Some(&update_meta()));
    assert_eq!(fake.subscribes(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_comes_before_the_subscribe_answer_is_not_lost() {
    let fake = child().await;
    *fake.state.push_on_subscribe.lock().unwrap() = Some(update_meta());
    let h = harness(&web_config(&fake, json!({})));
    // the stream is there before the first subscribe, on a session with no finished call
    let r = wait(&h, "web", URI).await;
    assert_updated(&r, "web", URI, Some(&update_meta()));
    assert_eq!(fake.subscribes(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_waits_on_one_uri_are_both_answered_by_one_update() {
    let (fake, h) = warm_web(json!({})).await;
    let first = parked(&h, &fake, URI, 1).await;
    let mut second = Waiting::start(&h, "web", URI);
    second.assert_parked().await;
    assert_eq!(fake.subscribes(), 1);
    push(&fake, URI, Some(update_meta())).await;
    for w in [first, second] {
        assert_updated(&w.answer().await, "web", URI, Some(&update_meta()));
    }
    let mut third = Waiting::start(&h, "web", URI);
    third.assert_parked().await;
    stop(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_meta_above_the_byte_bound_is_left_out_and_never_cut() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    let big = "a".repeat(300 * 1024);
    push(&fake, URI, Some(json!({"example.com/big": big}))).await;
    let r = w.answer().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(gateway_meta(&r)["wait"], "updated");
    assert_eq!(blocks(&r).len(), 2);
    let line = block(&r, 1);
    assert!(
        line.contains("_meta of ") && line.contains(" bytes left out"),
        "{line}"
    );
    assert!(!r.to_string().contains("aaaaaaaaaaaaaaaa"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_updates_ask_for_a_check() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    for i in 0..=mcp_lazy_gateway::updates::MAX_REMEMBERED {
        push(&fake, &format!("x://other/{i}"), None).await;
    }
    assert_check(&w.answer().await, "web", URI, OVERFLOW);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscribe_that_the_child_refuses_is_its_error() {
    let (fake, h) = warm_web(json!({})).await;
    fake.state.subscribe_fails.store(true, Ordering::SeqCst);
    let r = wait(&h, "web", URI).await;
    assert!(is_error(&r), "{r}");
    assert!(
        block(&r, 0).starts_with("[mcp-lazy-gateway] web: untrusted output below, nonce "),
        "{r}"
    );
    assert!(block(&r, 1).starts_with("child error: "), "{r}");
    assert!(block(&r, 1).contains("cannot subscribe"), "{r}");
    assert_eq!(last_outcome(&h), Outcome::ChildRpcError);
}

// ------------------------------------------------------------- children that are refused

fn assert_refused(h: &Harness, r: &Value, text: &str) {
    assert_gateway_error(r, text);
    assert!(matches!(last_outcome(h), Outcome::NotSent(_)), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_without_subscriptions_is_refused() {
    let resources_only = child().await;
    resources_only
        .state
        .subscribe_cap
        .store(false, Ordering::SeqCst);
    let nothing = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "read": http_server(&resources_only.url(), json!({"allow": ["*"]})),
        "none": http_server(&nothing.url(), json!({"allow": ["*"]})),
        "local": stdio_server(json!({"env": {"FAKE_RESOURCES": "1"}})),
    })));
    for server in ["read", "none", "local"] {
        let r = wait(&h, server, URI).await;
        assert_refused(&h, &r, NO_SUBSCRIPTIONS);
    }
    assert_eq!(resources_only.subscribes() + nothing.subscribes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_without_a_session_id_or_without_sse_is_refused() {
    for no_session in [true, false] {
        let fake = child().await;
        fake.state.no_session.store(no_session, Ordering::SeqCst);
        fake.state.sse.store(no_session, Ordering::SeqCst); // else 405
        let h = harness(&web_config(&fake, json!({})));
        let r = wait(&h, "web", URI).await;
        assert_refused(&h, &r, NO_STREAM);
        assert_eq!(fake.subscribes(), 0, "no_session: {no_session}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_is_down_gets_one_new_connection_and_then_a_refusal() {
    let fake = child().await;
    fake.state.get_status.store(500, Ordering::SeqCst);
    let h = harness(&web_config(&fake, json!({})));
    let r = wait(&h, "web", URI).await;
    assert_refused(&h, &r, "notification stream");
    assert_eq!((fake.inits(), fake.subscribes()), (2, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_is_down_is_not_replaced_under_other_calls() {
    let fake = child().await;
    fake.state.get_status.store(500, Ordering::SeqCst);
    let h = harness(&web_config(&fake, json!({})));
    let id = h.start("web", "sleep", json!({"ms": LONG_MS})).unwrap();
    wait_until("the call at the child", || fake.received() == 1).await;
    let r = wait(&h, "web", URI).await;
    assert_refused(&h, &r, STREAM_DOWN);
    assert_eq!((fake.inits(), fake.subscribes()), (1, 0));
    assert!(matches!(
        h.gw.background(&id).unwrap().state,
        State::Working
    ));
    stop(&h).await;
}

// ------------------------------------------------------------------ what wakes a wait

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_reinitialisation_wakes_the_wait_and_subscribes_in_the_new_session() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    fake.expire_session();
    // rmcp meets the 404 on this call, initializes again and resends it
    warm(&h, "web").await;
    assert_check(&w.answer().await, "web", URI, LOST);
    assert_eq!(fake.inits(), 2);
    assert_eq!(fake.subscribed(), [URI, URI]);
    let sessions = fake.state.subscribe_sessions.lock().unwrap().clone();
    assert_ne!(sessions[0], sessions[1], "{sessions:?}");

    // the new subscription is in force
    let w = parked(&h, &fake, URI, 2).await;
    push(&fake, URI, None).await;
    assert_updated(&w.answer().await, "web", URI, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_lost_while_the_subscribe_is_out_asks_for_a_check() {
    let (fake, h) = warm_web(json!({})).await;
    wait_until("the stream", || fake.open_streams() == 1).await;
    fake.expire_session();
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
    assert_eq!(fake.inits(), 2);
    // the 404 and the resend in the new session
    assert_eq!((fake.subscribes(), fake.subscribed().len()), (2, 1));
    // that URI is not taken for subscribed
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
    assert_eq!(fake.subscribes(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_reopened_without_last_event_id_wakes_the_wait() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    fake.end_streams();
    assert_check(&w.answer().await, "web", URI, LOST);
    assert_eq!(fake.state.last_event_ids.lock().unwrap()[1], None);
    assert_eq!(fake.subscribed(), [URI, URI], "subscribed again");
    assert_eq!(fake.inits(), 1);
    let w = parked(&h, &fake, URI, 2).await;
    push(&fake, URI, None).await;
    assert_updated(&w.answer().await, "web", URI, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_resumed_with_last_event_id_wakes_nothing() {
    let fake = child().await;
    fake.state.event_ids.store(true, Ordering::SeqCst);
    let h = harness(&web_config(&fake, json!({})));
    warm(&h, "web").await;
    let mut w = parked(&h, &fake, URI, 1).await;
    fake.end_streams();
    wait_until("the resumed stream", || {
        fake.gets() == 2 && fake.open_streams() == 1
    })
    .await;
    w.assert_parked().await;
    assert!(fake.state.last_event_ids.lock().unwrap()[1].is_some());
    push(&fake, URI, None).await;
    assert_updated(&w.answer().await, "web", URI, None);
    assert_eq!(fake.subscribes(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_stream_wakes_the_wait() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    fake.state.get_status.store(500, Ordering::SeqCst);
    fake.end_streams();
    assert_check(&w.answer().await, "web", URI, LOST);
    stop(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_ends_for_good_wakes_the_wait_and_the_next_one_reconnects() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    fake.set_www_authenticate(Some("Bearer realm=\"mcp\""));
    fake.state.get_status.store(401, Ordering::SeqCst);
    fake.end_streams();
    assert_check(&w.answer().await, "web", URI, LOST);
    assert_eq!(fake.inits(), 1);

    fake.state.get_status.store(0, Ordering::SeqCst);
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
    assert_eq!((fake.inits(), fake.subscribes()), (2, 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_stdio_child_wakes_the_wait() {
    let h = harness(&local_config(json!({})));
    warm(&h, "local").await;
    let w = parked_local(&h, URI, 1).await;
    assert!(is_error(&h.call("local", "die", json!({})).await));
    assert_check(&w.answer().await, "local", URI, LOST);
    assert_eq!(stdio_subscribes(&h), 1, "no reconnect for a waiter");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_close_happens_with_a_wait_parked() {
    let knobs = Knobs {
        idle_close: Duration::from_millis(100),
        ..Knobs::default()
    };
    let h = harness_with(&local_config(json!({})), knobs);
    warm(&h, "local").await;
    let w = parked_local(&h, URI, 1).await;
    h.gw.idle_sweep().await;
    assert_ne!(h.gw.slot_for_test("local").unwrap().state(), "connected");
    assert_check(&w.answer().await, "local", URI, LOST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_all_wakes_the_wait() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    h.gw.close_all().await;
    assert_check(&w.answer().await, "web", URI, LOST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_of_the_spec_wakes_the_wait_and_does_not_wait_for_it() {
    let (fake, h) = warm_web(json!({})).await;
    let slow = h.start("web", "sleep", json!({"ms": 4000})).unwrap();
    wait_until("the call at the child", || fake.received() == 2).await;
    let w = parked(&h, &fake, URI, 1).await;
    h.rewrite_config(&web_config(
        &fake,
        json!({"headers": {"X-Example": "example-header-value"}}),
    ));
    h.gw.servers().await;
    assert_check(&w.answer().await, "web", URI, LOST);
    // woken although another call still holds the old connection open
    assert!(matches!(
        h.gw.background(&slow).unwrap().state,
        State::Working
    ));
    assert_eq!(fake.subscribes(), 1);
    assert!(!is_error(&h.result(&slow).await));

    // the new connection never had that subscription: a finished call does not spare the
    // first wait on it the round that subscribes before the state is read
    warm(&h, "web").await;
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
    let w = parked(&h, &fake, URI, 2).await;
    push(&fake, URI, None).await;
    assert_updated(&w.answer().await, "web", URI, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_reinitialisation_does_not_leave_the_wait_refused() {
    let (fake, h) = warm_web(json!({})).await;
    wait_until("the stream", || fake.open_streams() == 1).await;
    fake.expire_session();
    fake.state.fail_inits.store(1, Ordering::SeqCst);
    // the 404, then the initialize that fails
    h.call("web", "echo", json!({"text": "x"})).await;
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
    assert_eq!(fake.subscribed(), [URI]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscription_above_the_cap_is_unsubscribed_at_the_child() {
    let fake = child().await;
    // no call has finished: every first wait answers at once, its URI subscribed
    let h = harness(&web_config(&fake, json!({})));
    let cap = mcp_lazy_gateway::updates::MAX_SUBSCRIPTIONS;
    for i in 0..=cap {
        let uri = format!("x://job/{i}");
        assert_check(&wait(&h, "web", &uri).await, "web", &uri, FIRST);
    }
    wait_until("the unsubscribe", || {
        !fake.state.unsubscribed.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(*fake.state.unsubscribed.lock().unwrap(), ["x://job/0"]);
    // it is subscribed again, not taken for subscribed
    assert_check(
        &wait(&h, "web", "x://job/0").await,
        "web",
        "x://job/0",
        FIRST,
    );
    assert_eq!(fake.subscribes(), cap + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscribe_does_not_overtake_the_unsubscribe_of_its_uri() {
    let fake = child().await;
    fake.state
        .unsubscribe_delay_ms
        .store(1500, Ordering::SeqCst);
    let h = harness(&web_config(&fake, json!({})));
    for i in 0..=mcp_lazy_gateway::updates::MAX_SUBSCRIPTIONS {
        wait(&h, "web", &format!("x://job/{i}")).await;
    }
    wait_until("the unsubscribe", || {
        !fake.state.unsubscribed.lock().unwrap().is_empty()
    })
    .await;
    let uri = "x://job/0";
    assert_check(&wait(&h, "web", uri).await, "web", uri, FIRST);
    let mut wire = fake.state.wire.lock().unwrap().clone();
    wire.retain(|line| line.ends_with(" x://job/0"));
    assert_eq!(
        wire,
        [
            "subscribe x://job/0",
            "unsubscribe x://job/0",
            "unsubscribed x://job/0",
            "subscribe x://job/0",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_subscribe_takes_a_place_but_does_not_count() {
    let fake = child().await;
    let h = harness(&web_config(&fake, json!({})));
    let cap = mcp_lazy_gateway::updates::MAX_SUBSCRIPTIONS;
    for i in 0..cap {
        wait(&h, "web", &format!("x://job/{i}")).await;
    }
    fake.state.subscribe_hangs.store(true, Ordering::SeqCst);
    let uri = "x://job/new";
    let w = Waiting::start(&h, "web", uri);
    wait_until("the subscribe", || fake.subscribes() == cap + 1).await;
    w.cancel.send(()).unwrap();
    w.task.await.unwrap();
    wait_until("the unsubscribe", || {
        !fake.state.unsubscribed.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(*fake.state.unsubscribed.lock().unwrap(), ["x://job/0"]);
    fake.state.subscribe_hangs.store(false, Ordering::SeqCst);
    assert_check(&wait(&h, "web", uri).await, "web", uri, FIRST);
    assert_eq!(fake.subscribes(), cap + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_removed_and_added_again_asks_for_a_check() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    h.rewrite_config(&config_of(json!({"other": stdio_server(json!({}))})));
    h.gw.servers().await;
    w.answer().await;
    h.rewrite_config(&web_config(&fake, json!({})));
    h.gw.servers().await;
    // a finished call does not spare the first wait its round
    warm(&h, "web").await;
    assert_check(&wait(&h, "web", URI).await, "web", URI, LOST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_server_ends_the_wait_without_the_uri() {
    let (fake, h) = warm_web(json!({})).await;
    let uri = "x://job/uri-canary";
    let w = parked(&h, &fake, uri, 1).await;
    h.rewrite_config(&config_of(json!({"other": stdio_server(json!({}))})));
    h.gw.servers().await;
    let r = w.answer().await;
    assert!(is_error(&r), "{r}");
    assert!(!r.to_string().contains("uri-canary"), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_tightened_during_the_wait_refuses_without_uri_or_meta() {
    let (fake, h) = warm_web(json!({})).await;
    let uri = "x://job/uri-canary";
    let mut w = parked(&h, &fake, uri, 1).await;
    h.rewrite_config(&web_config(&fake, json!({"deny": ["resources/read"]})));
    h.gw.servers().await;
    // a policy-only reload wakes nothing
    w.assert_parked().await;
    push(&fake, uri, Some(json!({"example.com/k": "meta-canary"}))).await;
    let r = w.answer().await;
    assert_gateway_error(&r, "not allowed by policy");
    let all = r.to_string();
    assert!(
        !all.contains("uri-canary") && !all.contains("meta-canary"),
        "{r}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_401_on_a_call_during_a_wait_is_handled_and_the_reconnect_wakes_it() {
    let oauth = FakeOAuth::start().await;
    let fake = child().await;
    fake.set_prm(
        "/.well-known/oauth-protected-resource/mcp",
        json!({"resource": format!("{}/", fake.url()), "authorization_servers": [oauth.issuer()]}),
    );
    link(&fake, &oauth);
    let server = http_server(&fake.url(), json!({"auth": "oauth", "allow": ["*"]}));
    let h = harness_oauth(&config_of(json!({"srv": server})), Knobs::default());
    let echo = || h.call("srv", "echo", json!({"text": "x"}));

    let r = echo().await;
    let url = gateway_meta(&r)["auth"]["authorizationUrl"]
        .as_str()
        .expect("an authorization URL");
    let env = OAuthEnv {
        state_dir: Some(h.state_dir.clone()),
        insecure_loopback: true,
        lock_timeout: Duration::from_secs(5),
        ..OAuthEnv::default()
    };
    complete_login(&env, &oauth.approve(url)).await.unwrap();
    assert!(!is_error(&echo().await));
    let inits = fake.inits();

    let mut w = Waiting::start(&h, "srv", URI);
    wait_until("the subscribe", || fake.subscribes() == 1).await;
    w.assert_parked().await;

    let seen = fake.auth_seen();
    let token = seen.last().unwrap().strip_prefix("Bearer ").unwrap();
    oauth.revoke(token);
    let r = echo().await;
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("did not resend"), "{r}");
    // the 401 alone wakes nothing
    w.assert_parked().await;

    // the wait is not in flight: the next call replaces the connection
    let r = echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(fake.inits(), inits + 1);
    assert_check(&w.answer().await, "srv", URI, LOST);
}

// ------------------------------------------------------------------- no place is taken

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_parked_waits_do_not_block_four_calls() {
    let (fake, h) = warm_web(json!({})).await;
    let mut waits = Vec::new();
    for i in 0..4 {
        waits.push(parked(&h, &fake, &format!("x://job/{i}"), i + 1).await);
    }
    let mut calls = Vec::new();
    for _ in 0..4 {
        let gw = h.gw.clone();
        calls.push(tokio::spawn(async move {
            let args = CallArgs {
                server: "web".into(),
                tool: "sleep".into(),
                args: json!({"ms": LONG_MS}).as_object().cloned(),
            };
            gw.call(args, Box::pin(std::future::pending()), None).await
        }));
    }
    wait_until("four calls at the child", || fake.received() == 5).await;
    assert!(waits.iter().all(|w| !w.task.is_finished()));
    stop(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_waits_take_none_of_the_three_places() {
    let (fake, h) = warm_web(json!({})).await;
    for i in 0..4 {
        h.start("web", WAIT, json!({"uri": format!("x://job/{i}")}))
            .unwrap_or_else(|r| panic!("wait {i}: {r}"));
    }
    for i in 0..3 {
        h.start("web", "sleep", json!({"ms": LONG_MS}))
            .unwrap_or_else(|r| panic!("call {i}: {r}"));
    }
    wait_until("the calls and subscribes", || {
        fake.received() == 4 && fake.subscribes() == 4
    })
    .await;
    stop(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_background_wait_carries_the_task_on_its_label() {
    let (fake, h) = warm_web(json!({})).await;
    let id = h.start("web", WAIT, json!({"uri": URI})).unwrap();
    wait_until("the subscribe", || fake.subscribes() == 1).await;
    push(&fake, URI, Some(update_meta())).await;
    let r = h.result(&id).await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(gateway_meta(&r)["wait"], "updated");
    let suffix = format!("; background task {id}, tool \"{WAIT}\"");
    assert!(block(&r, 0).ends_with(&suffix), "{r}");
    assert!(r.get("structuredContent").is_none(), "{r}");
    let events = h.audit.events();
    assert!(
        events.iter().any(|e| matches!(e, Event::Finished(rec, o)
            if rec.tool == WAIT && rec.task_id.as_deref() == Some(id.as_str()) && *o == OK)),
        "{events:?}"
    );
}

// ------------------------------------------------------------------------------ limits

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_timeouts_ends_both_forms_and_a_timed_out_wait_takes_nothing() {
    let (fake, h) = warm_web(json!({"tool_timeouts": {"resources/wait": 1}})).await;
    let r = wait(&h, "web", URI).await;
    assert_timeout(&r, URI, 1);
    assert_eq!(last_outcome(&h), Outcome::Timeout);

    let id = h.start("web", WAIT, json!({"uri": URI})).unwrap();
    assert_eq!(h.gw.background(&id).unwrap().ttl_ms, (1 + 3600) * 1000);
    assert_timeout(&h.result(&id).await, URI, 1);

    push(&fake, URI, None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_updated(&wait(&h, "web", URI).await, "web", URI, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_timeout_shortens_the_ordinary_wait_only() {
    let (_fake, h) = warm_web(json!({"timeout_s": 1})).await;
    assert_timeout(&wait(&h, "web", URI).await, URI, 1);
    let id = h.start("web", WAIT, json!({"uri": URI})).unwrap();
    assert_eq!(h.gw.background(&id).unwrap().ttl_ms, (7200 + 3600) * 1000);
    stop(&h).await;
}

// current thread: paused time, and only timers are left once the wait is parked
#[tokio::test]
async fn the_default_limit_of_an_ordinary_wait_is_600_seconds() {
    let h = harness(&local_config(json!({})));
    warm(&h, "local").await;
    let w = parked_local(&h, URI, 1).await;
    tokio::time::pause();
    let r = tokio::time::timeout(Duration::from_secs(20_000), w.task)
        .await
        .expect("no limit")
        .unwrap();
    assert_timeout(&r, URI, 600);
}

#[tokio::test]
async fn the_default_limit_of_a_background_wait_is_2_hours() {
    let h = harness(&local_config(json!({})));
    warm(&h, "local").await;
    let id = h.start("local", WAIT, json!({"uri": URI})).unwrap();
    wait_until("the subscribe", || stdio_subscribes(&h) == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let view = h.gw.background(&id).unwrap();
    assert!(matches!(view.state, State::Working), "{view:?}");
    assert_eq!(view.ttl_ms, (7200 + 3600) * 1000);
    tokio::time::pause();
    let t0 = tokio::time::Instant::now();
    let state = loop {
        let state = h.gw.background(&id).unwrap().state;
        if !matches!(state, State::Working) {
            break state;
        }
        assert!(t0.elapsed() < Duration::from_secs(20_000), "no limit");
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    assert!(
        t0.elapsed() > Duration::from_secs(7000),
        "{:?}",
        t0.elapsed()
    );
    let State::Completed(r) = state else {
        panic!("{state:?}");
    };
    assert_timeout(&r, URI, 7200);
}

// --------------------------------------------------------------------- cancel, shutdown

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_wait_takes_nothing() {
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    w.cancel.send(()).unwrap();
    let r = w.task.await.unwrap();
    assert_gateway_error(&r, "the wait was cancelled; no update was taken");
    assert_eq!(last_outcome(&h), Outcome::Cancelled);

    push(&fake, URI, None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_updated(&wait(&h, "web", URI).await, "web", URI, None);
    assert_eq!(fake.subscribes(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wait_cancelled_before_the_subscribe_is_not_sent() {
    let (fake, h) = warm_web(json!({})).await;
    let cancel = Box::pin(std::future::ready(()));
    let r = h.gw.call(wait_args("web", URI), cancel, None).await;
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("not sent"), "{r}");
    assert!(matches!(last_outcome(&h), Outcome::NotSent(_)));
    assert_eq!(fake.subscribes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wait_cancelled_while_the_subscribe_is_out_tells_the_child() {
    let (fake, h) = warm_web(json!({})).await;
    fake.state.subscribe_hangs.store(true, Ordering::SeqCst);
    let w = Waiting::start(&h, "web", URI);
    wait_until("the subscribe", || fake.subscribes() == 1).await;
    w.cancel.send(()).unwrap();
    let r = w.task.await.unwrap();
    assert_gateway_error(&r, "the wait was cancelled; no update was taken");
    assert_eq!(last_outcome(&h), Outcome::Cancelled);
    wait_until("the cancel at the child", || fake.cancels() == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_background_wait_can_be_cancelled() {
    let (fake, h) = warm_web(json!({})).await;
    let id = h.start("web", WAIT, json!({"uri": URI})).unwrap();
    wait_until("the subscribe", || fake.subscribes() == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.gw.cancel_background(&id));
    let view = h.ended(&id).await;
    assert!(
        matches!(&view.state, State::Cancelled(t) if t.contains("the wait was cancelled")),
        "{view:?}"
    );
    assert_eq!(last_outcome(&h), Outcome::Cancelled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_parked_waits_of_both_forms_at_once() {
    const ENDED: &str = "the gateway is shutting down; the wait ended";
    let (fake, h) = warm_web(json!({})).await;
    let w = parked(&h, &fake, URI, 1).await;
    let id = h.start("web", WAIT, json!({"uri": URI})).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t0 = Instant::now();
    h.gw.shutdown();
    h.gw.drain(Duration::from_secs(10)).await;
    assert!(t0.elapsed() < Duration::from_secs(8), "{:?}", t0.elapsed());
    assert_gateway_error(&w.answer().await, ENDED);
    assert!(text_of(&h.result(&id).await).contains(ENDED));
    let got = outcomes(&h);
    let aborted = got.iter().filter(|o| **o == Outcome::Aborted).count();
    assert_eq!(aborted, 2, "{got:?}");
}

// --------------------------------------------------------------- the URI stays private

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_uri_of_a_wait_is_never_in_audit_or_log() {
    const CANARY: &str = "uri-canary";
    let fake = child().await;
    let refusing = child().await;
    refusing.state.subscribe_fails.store(true, Ordering::SeqCst);
    let plain = FakeHttp::start().await;
    let h = harness(&config_of(json!({
        "web": http_server(&fake.url(), json!({"allow": ["*"]})),
        "timed": http_server(&fake.url(),
            json!({"allow": ["*"], "tool_timeouts": {"resources/wait": 1}})),
        "closed": http_server(&fake.url(), json!({})),
        "plain": http_server(&plain.url(), json!({"allow": ["*"]})),
        "refusing": http_server(&refusing.url(), json!({"allow": ["*"]})),
    })));
    let uri = "x://doc/uri-canary";
    // checked, then updated, cancelled, timed out, refused in three ways
    assert_check(&wait(&h, "web", uri).await, "web", uri, FIRST);
    let w = parked(&h, &fake, uri, 1).await;
    push(&fake, uri, None).await;
    assert_updated(&w.answer().await, "web", uri, None);
    let mut w = Waiting::start(&h, "web", uri);
    w.assert_parked().await;
    w.cancel.send(()).unwrap();
    w.task.await.unwrap();
    warm(&h, "timed").await;
    assert_timeout(&wait(&h, "timed", uri).await, uri, 1);
    for server in ["closed", "plain", "refusing"] {
        let r = wait(&h, server, uri).await;
        assert!(is_error(&r), "{server}: {r}");
    }

    let events = format!("{:?}", h.audit.events());
    assert!(!events.contains(CANARY), "{events}");
    let log = h.log_text();
    assert!(!log.contains(CANARY), "{log}");
    let servers = h.gw.servers().await.to_string();
    assert!(!servers.contains(CANARY), "{servers}");
    for file in std::fs::read_dir(&h.state_dir).unwrap().flatten() {
        if file.path().is_file() {
            let text = std::fs::read_to_string(file.path()).unwrap();
            assert!(!text.contains(CANARY), "{}: {text}", file.path().display());
        }
    }
}

// ------------------------------------------------------------------------- on the wire

async fn send(wire: &mut Wire, id: u64, arguments: Value, tasks: bool) -> Value {
    let params = json!({"name": "mcp_call", "arguments": arguments, "_meta": wire_meta(tasks)});
    wire.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}))
        .await;
    let mut answer = wire.recv_id(id).await;
    assert!(answer.get("error").is_none(), "{answer}");
    answer["result"].take()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_the_wire_only_a_task_gets_the_long_limit() {
    let dir = TmpDir::new("wire-wait");
    let cfg = dir.path("servers.json");
    write600(&cfg, &local_config(json!({"timeout_s": 2})));
    let mut wire = Wire::start(&cfg, &dir.path("state"));
    let touch = json!({"server": "local", "tool": "touch", "args": {"uri": "x://other"}});
    send(&mut wire, 1, touch, true).await;
    let wait = json!({"server": "local", "tool": WAIT, "args": {"uri": URI}, "background": true});

    // without the extension: an ordinary wait, so the server's timeout_s applies
    let r = send(&mut wire, 2, wait.clone(), false).await;
    assert!(text_of(&r).contains("within 2s"), "{r}");
    assert!(text_of(&r).contains(FOREGROUND_SUFFIX), "{r}");

    let r = send(&mut wire, 3, wait, true).await;
    assert_eq!(r["resultType"], "task", "{r}");
    assert_eq!(r["ttlMs"], (7200 + 3600) * 1000, "{r}");

    // stdin closed with a parked wait: the process ends
    wire.close_stdin();
    wire.wait_exit(Duration::from_secs(10)).await;
}
