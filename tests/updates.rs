//! The update store of `resources/wait` on its own, without a child: remembered and awaited
//! updates, losses, the bounds, and what the reports of the HTTP wrapper do.

use mcp_lazy_gateway::child::SSE_RECONNECT_MAX_DELAY;
use mcp_lazy_gateway::resources::{policy_name, RESOURCES_WAIT, WAIT_TIMEOUT_S};
use mcp_lazy_gateway::updates::{
    Begin, Confirm, GetResult, LossReason, Meta, Seen, StreamState, Ticket, Updates, LIVENESS_TICK,
    MAX_REMEMBERED, MAX_REMEMBERED_BYTES, MAX_SUBSCRIPTIONS, STREAM_OPEN_WAIT, SUBSCRIBE_TIMEOUT,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const URI: &str = "x://job/1";
const KIB: usize = 1024;

fn meta_str(m: &Meta) -> String {
    match m {
        Meta::None => "none".into(),
        Meta::Json(v) => v.to_string(),
        Meta::TooLarge(n) => format!("too large: {n}"),
    }
}

fn reason(r: &LossReason) -> &'static str {
    match r {
        LossReason::FirstWait => "first wait",
        LossReason::ConnectionLost => "connection lost",
        LossReason::Overflow => "overflow",
    }
}

fn begin_str(b: &Begin) -> String {
    match b {
        Begin::Remembered(m) => format!("Remembered({})", meta_str(m)),
        Begin::Subscribed(_) => "Subscribed".into(),
        Begin::New(_) => "New".into(),
    }
}

fn confirm_str(c: &Confirm) -> String {
    match c {
        Confirm::Updated(m) => format!("Updated({})", meta_str(m)),
        Confirm::Check(r) => format!("Check({})", reason(r)),
        Confirm::Park => "Park".into(),
    }
}

fn seen_str(s: &Seen) -> String {
    match s {
        Seen::Updated(m) => format!("Updated({})", meta_str(m)),
        Seen::Lost(r) => format!("Lost({})", reason(r)),
    }
}

fn stream_str(s: &StreamState) -> &'static str {
    match s {
        StreamState::Pending => "Pending",
        StreamState::Open => "Open",
        StreamState::Absent => "Absent",
        StreamState::Down => "Down",
    }
}

/// `{"n": n}` as the text of the helpers above shows it.
fn n(n: u32) -> String {
    format!("Updated({})", json!({"n": n}))
}

fn meta(n: u32) -> Option<Value> {
    Some(json!({"n": n}))
}

fn new_ticket(u: &Updates, uri: &str) -> Ticket {
    match u.begin(uri) {
        Begin::New(t) => t,
        other => panic!("{uri}: expected New, got {}", begin_str(&other)),
    }
}

fn subscribed(u: &Updates, uri: &str) -> Ticket {
    match u.begin(uri) {
        Begin::Subscribed(t) => t,
        other => panic!("{uri}: expected Subscribed, got {}", begin_str(&other)),
    }
}

fn confirmed(u: &Updates, t: &Ticket) -> String {
    let (answer, unsubscribe) = u.confirm(t);
    assert_eq!(unsubscribe, None);
    confirm_str(&answer)
}

/// Subscribe `uri` on a session that answers "park".
fn park(u: &Updates, uri: &str) -> Ticket {
    let t = new_ticket(u, uri);
    assert_eq!(confirmed(u, &t), "Park");
    t
}

/// A stdio connection on which a call has finished.
fn warm() -> (Arc<Updates>, u64) {
    let u = Arc::new(Updates::new());
    let conn = u.open(true);
    u.call_finished();
    (u, conn)
}

/// An HTTP connection after its `initialize` and its first GET, a call finished.
fn warm_http() -> (Arc<Updates>, u64) {
    let u = Arc::new(Updates::new());
    let conn = u.open(false);
    u.on_initialize(conn);
    u.on_session(conn, true);
    u.on_get(conn, false, GetResult::Ok);
    u.call_finished();
    (u, conn)
}

/// The answer of a wait that does not park (paused time).
async fn seen(u: &Updates, t: &Ticket) -> String {
    let seen = tokio::time::timeout(Duration::from_secs(60), u.wait(t))
        .await
        .expect("the wait is parked");
    seen_str(&seen)
}

/// The wait parks (paused time: this returns at once).
async fn assert_parked(u: &Updates, t: &Ticket) {
    if let Ok(s) = tokio::time::timeout(Duration::from_secs(60), u.wait(t)).await {
        panic!("the wait answered {}", seen_str(&s));
    }
}

async fn state(u: &Updates) -> &'static str {
    stream_str(&u.stream(Duration::from_secs(5)).await)
}

/// A wait on its own task that is parked when this returns.
async fn spawn_parked(u: &Arc<Updates>, t: &Ticket) -> tokio::task::JoinHandle<String> {
    let (u, t) = (u.clone(), t.clone());
    let task = tokio::spawn(async move { seen_str(&u.wait(&t).await) });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!task.is_finished(), "the wait did not park");
    task
}

async fn joined(task: tokio::task::JoinHandle<String>) -> String {
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the parked wait was not woken")
        .unwrap()
}

#[test]
fn the_names_and_constants_are_those_of_the_plan() {
    assert_eq!(MAX_REMEMBERED, 256);
    assert_eq!(MAX_REMEMBERED_BYTES, 256 * 1024);
    assert_eq!(MAX_SUBSCRIPTIONS, 200);
    assert_eq!(STREAM_OPEN_WAIT, Duration::from_secs(10));
    assert_eq!(SUBSCRIBE_TIMEOUT, Duration::from_secs(30));
    assert_eq!(LIVENESS_TICK, Duration::from_secs(1));
    assert_eq!(SSE_RECONNECT_MAX_DELAY, Duration::from_secs(30));
    assert_eq!(WAIT_TIMEOUT_S, 7200);
    assert_eq!(RESOURCES_WAIT, "resources/wait");
    assert_eq!(policy_name("resources/wait"), "resources/read");
    assert_eq!(policy_name("resources/read"), "resources/read");
    assert_eq!(policy_name("echo"), "echo");
}

// ----------------------------------------------------------------- no update is lost

#[tokio::test(start_paused = true)]
async fn an_update_remembered_before_begin_is_given_once() {
    let (u, conn) = warm();
    u.update(conn, URI, meta(1));
    assert_eq!(
        begin_str(&u.begin(URI)),
        format!("Remembered({})", json!({"n": 1}))
    );
    new_ticket(&u, URI);

    u.update(conn, "x://bare", None);
    assert_eq!(begin_str(&u.begin("x://bare")), "Remembered(none)");

    // between two waits: the URI stays subscribed, the update stays until it is taken
    park(&u, "x://two");
    u.update(conn, "x://two", meta(2));
    assert_eq!(
        begin_str(&u.begin("x://two")),
        format!("Remembered({})", json!({"n": 2}))
    );
    let t = subscribed(&u, "x://two");
    assert_parked(&u, &t).await;
}

#[tokio::test(start_paused = true)]
async fn the_uri_is_compared_byte_for_byte() {
    let (u, conn) = warm();
    let t = park(&u, "x://job/A%2f");
    for other in ["x://job/a%2f", "x://job/A%2F", "x://job/A/"] {
        u.update(conn, other, meta(1));
    }
    assert_parked(&u, &t).await;
    u.update(conn, "x://job/A%2f", meta(2));
    assert_eq!(seen(&u, &t).await, n(2));
}

#[tokio::test(start_paused = true)]
async fn an_update_between_begin_and_confirm_is_seen_by_confirm() {
    // also on a session with no finished call: the update wins over "check the state"
    for finished in [true, false] {
        let u = Updates::new();
        let conn = u.open(true);
        if finished {
            u.call_finished();
        }
        let t = new_ticket(&u, URI);
        u.update(conn, URI, meta(1));
        assert_eq!(confirmed(&u, &t), n(1), "finished: {finished}");
        let t = subscribed(&u, URI);
        assert_parked(&u, &t).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_update_between_confirm_and_wait_is_seen_by_wait() {
    let (u, conn) = warm();
    let t = park(&u, URI);
    u.update(conn, URI, meta(1));
    assert_eq!(seen(&u, &t).await, n(1));
    let t = subscribed(&u, URI);
    assert_parked(&u, &t).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_racing_the_park_is_never_lost() {
    let (u, conn) = warm();
    let mut t = park(&u, URI);
    for i in 0..1000u32 {
        let (store, ticket) = (u.clone(), t.clone());
        let task = tokio::spawn(async move { seen_str(&store.wait(&ticket).await) });
        if i % 2 == 0 {
            tokio::task::yield_now().await;
        }
        u.update(conn, URI, meta(i));
        let got = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap_or_else(|_| panic!("round {i}: the update was lost"))
            .unwrap();
        assert_eq!(got, n(i), "round {i}");
        t = subscribed(&u, URI);
    }
}

#[tokio::test(start_paused = true)]
async fn two_waiters_both_answer_and_a_third_parks() {
    let (u, conn) = warm();
    let first = park(&u, URI);
    let second = subscribed(&u, URI);
    let a = spawn_parked(&u, &first).await;
    let b = spawn_parked(&u, &second).await;
    u.update(conn, URI, meta(1));
    assert_eq!(joined(a).await, n(1));
    assert_eq!(joined(b).await, n(1));
    let third = subscribed(&u, URI);
    assert_parked(&u, &third).await;
}

#[tokio::test(start_paused = true)]
async fn updates_of_one_uri_coalesce_to_the_latest() {
    let (u, conn) = warm();
    for i in 1..=3 {
        u.update(conn, "x://early", meta(i));
    }
    assert_eq!(
        begin_str(&u.begin("x://early")),
        format!("Remembered({})", json!({"n": 3}))
    );
    new_ticket(&u, "x://early");

    let t = park(&u, URI);
    u.update(conn, URI, meta(1));
    u.update(conn, URI, meta(2));
    assert_eq!(seen(&u, &t).await, n(2));

    // the bytes of a replaced entry are free again: ten times 100 KiB of one URI
    let t = park(&u, "x://big");
    u.update(conn, "x://keep", meta(7));
    for _ in 0..10 {
        u.update(conn, "x://big", Some(json!({"b": "a".repeat(100 * KIB)})));
    }
    assert!(seen(&u, &t).await.starts_with("Updated("));
    assert_eq!(
        begin_str(&u.begin("x://keep")),
        format!("Remembered({})", json!({"n": 7}))
    );
}

// ------------------------------------------------------------------------------ losses

#[tokio::test(start_paused = true)]
async fn a_loss_before_begin_drops_what_was_remembered_and_subscribed() {
    let (u, conn) = warm();
    park(&u, URI);
    u.update(conn, URI, meta(1));
    u.lost(LossReason::ConnectionLost);
    u.lost(LossReason::ConnectionLost);

    // the first wait after a loss costs one "check the state", the next one parks
    let t = new_ticket(&u, URI);
    assert_eq!(confirmed(&u, &t), "Check(connection lost)");
    let t = subscribed(&u, URI);
    assert_parked(&u, &t).await;
    // a finished call does not spare a new URI that round
    u.call_finished();
    let t = new_ticket(&u, "x://other");
    assert_eq!(confirmed(&u, &t), "Check(connection lost)");
}

#[tokio::test(start_paused = true)]
async fn a_loss_between_begin_and_confirm_leaves_the_uri_unsubscribed() {
    let (u, _) = warm();
    let t = new_ticket(&u, URI);
    u.lost(LossReason::ConnectionLost);
    assert_eq!(confirmed(&u, &t), "Check(connection lost)");
    new_ticket(&u, URI);
}

#[tokio::test(start_paused = true)]
async fn a_loss_wakes_a_wait_before_it_parks_and_after() {
    let (u, _) = warm();
    let t = park(&u, URI);
    u.lost(LossReason::Overflow);
    assert_eq!(seen(&u, &t).await, "Lost(overflow)");

    let (u, _) = warm();
    let t = park(&u, URI);
    let task = spawn_parked(&u, &t).await;
    u.lost(LossReason::ConnectionLost);
    assert_eq!(joined(task).await, "Lost(connection lost)");
}

#[tokio::test(start_paused = true)]
async fn a_new_subscription_of_another_waiter_does_not_hide_a_loss() {
    let (u, _) = warm();
    let first = park(&u, URI);
    u.lost(LossReason::ConnectionLost);
    let second = new_ticket(&u, URI);
    assert_eq!(confirmed(&u, &second), "Check(connection lost)");
    assert_eq!(seen(&u, &first).await, "Lost(connection lost)");
}

#[tokio::test(start_paused = true)]
async fn the_first_session_asks_for_a_check_until_a_call_has_finished() {
    let u = Updates::new();
    let conn = u.open(true);
    let t = new_ticket(&u, URI);
    assert_eq!(confirmed(&u, &t), "Check(first wait)");
    let t = subscribed(&u, URI);
    assert_parked(&u, &t).await;
    u.update(conn, URI, meta(1));
    assert_eq!(seen(&u, &t).await, n(1));

    let (u, _) = warm();
    let t = park(&u, URI);
    assert_parked(&u, &t).await;
    // a connect that is retried is not a loss
    u.open(true);
    assert_parked(&u, &t).await;
    park(&u, "x://other");
}

// ------------------------------------------------------------------------------ bounds

#[tokio::test(start_paused = true)]
async fn more_remembered_uris_than_the_bound_are_a_loss() {
    let (u, conn) = warm();
    let t = park(&u, URI);
    for i in 0..MAX_REMEMBERED {
        u.update(conn, &format!("x://n/{i}"), None);
    }
    // a repeated one is no new entry
    u.update(conn, "x://n/0", None);
    assert_parked(&u, &t).await;
    u.update(conn, "x://n/one-too-many", None);
    assert_eq!(seen(&u, &t).await, "Lost(overflow)");
    let t = new_ticket(&u, "x://n/1");
    assert_eq!(confirmed(&u, &t), "Check(overflow)");
    new_ticket(&u, "x://n/one-too-many");
}

#[tokio::test(start_paused = true)]
async fn more_remembered_bytes_than_the_bound_are_a_loss() {
    let (u, conn) = warm();
    let t = park(&u, URI);
    let big = || Some(json!({"b": "a".repeat(100 * KIB)}));
    u.update(conn, "x://b/1", big());
    u.update(conn, "x://b/2", big());
    assert_parked(&u, &t).await;
    u.update(conn, "x://b/3", big());
    assert_eq!(seen(&u, &t).await, "Lost(overflow)");

    // the URIs count too
    let (u, conn) = warm();
    let t = park(&u, URI);
    let long = |i: usize| format!("x://long/{i}/{}", "a".repeat(2 * KIB));
    for i in 0..100 {
        u.update(conn, &long(i), None);
    }
    assert_parked(&u, &t).await;
    for i in 100..140 {
        u.update(conn, &long(i), None);
    }
    assert_eq!(seen(&u, &t).await, "Lost(overflow)");
}

#[tokio::test(start_paused = true)]
async fn one_meta_above_the_byte_bound_is_left_out_and_is_no_loss() {
    let (u, conn) = warm();
    let t = park(&u, "x://huge");
    u.update(conn, "x://keep", meta(1));
    let size = MAX_REMEMBERED_BYTES + KIB;
    u.update(conn, "x://huge", Some(json!({"b": "a".repeat(size)})));
    match u.wait(&t).await {
        Seen::Updated(Meta::TooLarge(got)) => {
            assert!((size..size + 100).contains(&got), "{got}")
        }
        other => panic!("{}", seen_str(&other)),
    }
    assert_eq!(
        begin_str(&u.begin("x://keep")),
        format!("Remembered({})", json!({"n": 1}))
    );
}

/// `MAX_SUBSCRIPTIONS` parked subscriptions; the ticket of the first one.
fn full() -> (Arc<Updates>, Ticket) {
    let (u, _) = warm();
    let first = park(&u, "x://s/0");
    for i in 1..MAX_SUBSCRIPTIONS {
        park(&u, &format!("x://s/{i}"));
    }
    (u, first)
}

#[tokio::test(start_paused = true)]
async fn the_subscription_above_the_cap_gives_up_the_oldest() {
    let (u, first) = full();
    let task = spawn_parked(&u, &first).await;
    let t = new_ticket(&u, "x://s/new");
    let (answer, unsubscribe) = u.confirm(&t);
    assert_eq!(confirm_str(&answer), "Park");
    assert_eq!(unsubscribe.as_deref(), Some("x://s/0"));
    // its waiter cannot be told of an update any more
    assert!(joined(task).await.starts_with("Lost("));
    new_ticket(&u, "x://s/0");
    subscribed(&u, "x://s/1");
}

#[tokio::test(start_paused = true)]
async fn a_uri_that_was_waited_for_again_is_not_the_oldest() {
    let (u, _) = full();
    subscribed(&u, "x://s/0");
    let t = new_ticket(&u, "x://s/new");
    assert_eq!(u.confirm(&t).1.as_deref(), Some("x://s/1"));
}

#[tokio::test(start_paused = true)]
async fn a_loss_does_not_free_the_places_in_a_session_that_lives_on() {
    let (u, _) = full();
    u.lost(LossReason::Overflow);
    let t = new_ticket(&u, "x://s/new");
    assert_eq!(u.confirm(&t).1.as_deref(), Some("x://s/0"));

    // a new session holds nothing
    let (u, _) = full();
    u.lost(LossReason::ConnectionLost);
    u.open(true);
    let t = new_ticket(&u, "x://s/new");
    assert_eq!(u.confirm(&t).1, None);
}

#[tokio::test(start_paused = true)]
async fn a_uri_that_is_being_unsubscribed_is_not_settled() {
    let (u, _) = full();
    let t = new_ticket(&u, "x://s/new");
    assert_eq!(u.confirm(&t).1.as_deref(), Some("x://s/0"));
    u.settled("x://s/1").await;
    let limit = Duration::from_secs(60);
    assert!(tokio::time::timeout(limit, u.settled("x://s/0"))
        .await
        .is_err());
    u.unsubscribed("x://s/0");
    u.settled("x://s/0").await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_turns_out_not_to_exist_wakes_the_wait() {
    let (u, conn) = warm_http();
    let t = park(&u, URI);
    assert!(!u.reinitialised());
    u.on_get(conn, false, GetResult::NoSse);
    assert_eq!(seen(&u, &t).await, "Lost(connection lost)");
    assert_eq!(state(&u).await, "Absent");

    u.on_initialize(conn);
    assert!(u.reinitialised());
    u.open(false);
    assert!(!u.reinitialised());
}

// ------------------------------------------------------- the reports of the HTTP wrapper

#[tokio::test(start_paused = true)]
async fn the_stream_is_open_on_stdio_and_pending_on_http_until_the_get() {
    let u = Updates::new();
    u.open(true);
    assert_eq!(state(&u).await, "Open");

    let u = Arc::new(Updates::new());
    let conn = u.open(false);
    let t0 = tokio::time::Instant::now();
    assert_eq!(state(&u).await, "Pending");
    assert!(
        t0.elapsed() >= Duration::from_secs(5),
        "it waits while pending"
    );

    let waiting = {
        let u = u.clone();
        tokio::spawn(async move { stream_str(&u.stream(Duration::from_secs(60)).await) })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let t0 = tokio::time::Instant::now();
    u.on_get(conn, false, GetResult::Ok);
    assert_eq!(waiting.await.unwrap(), "Open");
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
}

#[tokio::test(start_paused = true)]
async fn only_a_second_initialize_on_a_connection_is_a_loss() {
    let u = Updates::new();
    let conn = u.open(false);
    u.call_finished();
    let t = park(&u, URI);
    u.on_initialize(conn);
    u.on_session(conn, true);
    assert_eq!(state(&u).await, "Pending");
    assert_parked(&u, &t).await;
    u.on_get(conn, false, GetResult::Ok);
    assert_eq!(state(&u).await, "Open");
    assert_parked(&u, &t).await;

    u.on_initialize(conn);
    assert_eq!(seen(&u, &t).await, "Lost(connection lost)");
    assert_eq!(state(&u).await, "Pending");

    // a new connection starts counting again
    let conn = u.open(false);
    u.call_finished();
    u.lost(LossReason::ConnectionLost);
    let t = new_ticket(&u, URI);
    u.confirm(&t);
    u.on_initialize(conn);
    assert_parked(&u, &t).await;
}

#[tokio::test(start_paused = true)]
async fn an_initialize_without_a_session_has_no_stream() {
    let u = Updates::new();
    let conn = u.open(false);
    u.on_initialize(conn);
    u.on_session(conn, false);
    assert_eq!(state(&u).await, "Absent");
}

#[tokio::test(start_paused = true)]
async fn the_on_get_table() {
    // a second stream without Last-Event-ID is a gap
    let (u, conn) = warm_http();
    let t = park(&u, URI);
    u.on_get(conn, false, GetResult::Ok);
    assert_eq!(seen(&u, &t).await, "Lost(connection lost)");
    assert_eq!(state(&u).await, "Open");

    // a resumed one is not: the server replays
    let (u, conn) = warm_http();
    let t = park(&u, URI);
    u.on_get(conn, true, GetResult::Ok);
    assert_parked(&u, &t).await;
    assert_eq!(state(&u).await, "Open");

    for resumed in [false, true] {
        let (u, conn) = warm_http();
        let t = park(&u, URI);
        u.on_get(conn, resumed, GetResult::Retry);
        assert_eq!(seen(&u, &t).await, "Lost(connection lost)", "{resumed}");
        let s = state(&u).await;
        assert!(s != "Down" && s != "Absent", "rmcp goes on retrying: {s}");

        let (u, conn) = warm_http();
        let t = park(&u, URI);
        u.on_get(conn, resumed, GetResult::Terminal);
        assert_eq!(seen(&u, &t).await, "Lost(connection lost)", "{resumed}");
        assert_eq!(state(&u).await, "Down");
    }

    let u = Updates::new();
    let conn = u.open(false);
    u.on_get(conn, false, GetResult::NoSse);
    assert_eq!(state(&u).await, "Absent");
}

#[tokio::test(start_paused = true)]
async fn reports_of_an_old_connection_are_ignored() {
    let u = Updates::new();
    let old = u.open(false);
    u.on_initialize(old);
    let conn = u.open(false);
    assert_ne!(old, conn);
    u.on_initialize(conn);
    u.on_session(conn, true);
    u.on_get(conn, false, GetResult::Ok);
    u.call_finished();
    let t = park(&u, URI);

    u.update(old, URI, meta(1));
    u.update(old, "x://other", meta(1));
    u.on_initialize(old);
    u.on_session(old, false);
    for r in [
        GetResult::Ok,
        GetResult::Retry,
        GetResult::Terminal,
        GetResult::NoSse,
    ] {
        u.on_get(old, false, r);
    }
    assert_parked(&u, &t).await;
    assert_eq!(state(&u).await, "Open");
    new_ticket(&u, "x://other");

    u.update(conn, URI, meta(2));
    assert_eq!(seen(&u, &t).await, n(2));
}
