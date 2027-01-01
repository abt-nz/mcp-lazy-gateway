//! The background task store on its own, with paused time: limits, retention, bounds and
//! the cancel signal.

use mcp_lazy_gateway::background::{
    End, Reserved, State, Store, MAX_KEPT, MAX_KEPT_BYTES, MAX_RUNNING, MAX_RUNNING_PER_SERVER,
    POLL_INTERVAL_MS,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

const MIB: usize = 1024 * 1024;
const SHORT: Duration = Duration::from_millis(100);

fn reply(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}]})
}

fn fallback() -> Value {
    json!({"content": [{"type": "text", "text": "fallback"}], "isError": true})
}

fn reserve(store: &Arc<Store>, server: &str) -> Reserved {
    store
        .reserve(server, "tool", true, 600)
        .unwrap_or_else(|e| panic!("refused: {e}"))
}

fn refusal(result: Result<Reserved, String>) -> String {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e,
    }
}

/// Reserve, start and finish; then 1 ms passes, so that no two results have the same age.
async fn finished(store: &Arc<Store>, value: Value) -> String {
    let mut r = reserve(store, "done");
    let id = r.id.clone();
    r.start(fallback());
    r.finish(End::Completed(value));
    tokio::time::advance(Duration::from_millis(1)).await;
    id
}

fn is_working(store: &Arc<Store>, id: &str) -> bool {
    matches!(store.get(id).map(|v| v.state), Some(State::Working))
}

fn completed(store: &Arc<Store>, id: &str) -> Value {
    match store.get(id).map(|v| v.state) {
        Some(State::Completed(v)) => (*v).clone(),
        other => panic!("{id} is not completed: {other:?}"),
    }
}

#[test]
fn the_constants_are_those_of_the_plan() {
    assert_eq!(MAX_RUNNING, 16);
    assert_eq!(MAX_RUNNING_PER_SERVER, 3);
    assert_eq!(MAX_KEPT, 64);
    assert_eq!(MAX_KEPT_BYTES, 32 * 1024 * 1024);
    assert_eq!(POLL_INTERVAL_MS, 1000);
}

#[tokio::test(start_paused = true)]
async fn ids_differ_and_start_with_bg() {
    let store = Store::new(4);
    let mut seen = HashSet::new();
    for _ in 0..200 {
        let r = reserve(&store, "a");
        let hex = r.id.strip_prefix("bg-").expect("bg- prefix").to_string();
        assert_eq!(hex.len(), 12, "{}", r.id);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{}", r.id);
        assert!(seen.insert(r.id.clone()), "{} twice", r.id);
    }
}

#[tokio::test(start_paused = true)]
async fn the_entry_is_there_and_working_as_soon_as_it_is_reserved() {
    let store = Store::new(4);
    let mut r = store.reserve("web", "open", true, 600).unwrap();
    let view = r.view();
    assert_eq!(view.id, r.id);
    assert_eq!((view.server.as_str(), view.tool.as_str()), ("web", "open"));
    for at in [&view.created_at, &view.updated_at] {
        assert!(at.contains('T') && at.ends_with('Z'), "RFC 3339: {at}");
    }
    assert!(matches!(view.state, State::Working));
    assert!(is_working(&store, &r.id), "before start");
    r.start(fallback());
    assert!(is_working(&store, &r.id), "after start");
    assert!(store.get("bg-000000000000").is_none());
}

#[tokio::test(start_paused = true)]
async fn the_ttl_is_the_limit_plus_one_hour_and_does_not_overflow() {
    let store = Store::new(4);
    for (limit_s, ttl_ms) in [
        (1, 3_601_000),
        (600, 4_200_000),
        (7200, 10_800_000),
        (u64::MAX, u64::MAX),
        (u64::MAX / 1000, u64::MAX),
    ] {
        let r = store.reserve("a", "t", true, limit_s).unwrap();
        assert_eq!(r.view().ttl_ms, ttl_ms, "limit {limit_s}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_result_expires_one_hour_after_the_end_and_a_running_entry_never() {
    let store = Store::new(4);
    let mut r = reserve(&store, "a");
    let id = r.id.clone();
    r.start(fallback());
    tokio::time::advance(Duration::from_secs(36_000)).await;
    store.purge();
    assert!(is_working(&store, &id), "a running entry does not expire");

    r.finish(End::Completed(reply("late")));
    tokio::time::advance(Duration::from_secs(3599)).await;
    store.purge();
    assert_eq!(completed(&store, &id), reply("late"));
    assert_eq!(
        completed(&store, &id),
        reply("late"),
        "reading consumes nothing"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(store.get(&id).is_none());
    assert!(!store.cancel(&id), "an expired id is unknown");
}

#[tokio::test(start_paused = true)]
async fn sixty_four_results_are_kept_and_the_next_drops_the_oldest() {
    let store = Store::new(4);
    let mut running = reserve(&store, "busy");
    running.start(fallback());

    let mut ids = Vec::new();
    for i in 0..64 {
        ids.push(finished(&store, reply(&i.to_string())).await);
    }
    for id in &ids {
        assert!(store.get(id).is_some(), "64 results are kept: {id}");
    }

    let last = finished(&store, reply("65th")).await;
    assert!(store.get(&ids[0]).is_none(), "the oldest is dropped");
    for id in &ids[1..] {
        assert!(store.get(id).is_some(), "only the oldest is dropped: {id}");
    }
    assert_eq!(completed(&store, &last), reply("65th"));
    assert!(
        is_working(&store, &running.id),
        "never evicted while running"
    );
}

#[tokio::test(start_paused = true)]
async fn the_byte_bound_drops_the_result_that_ended_first() {
    let store = Store::new(4);
    let mut running = reserve(&store, "busy");
    running.start(fallback());
    // reserved first, ended second: the age of a result counts from its end
    let mut first = reserve(&store, "a");
    let mut second = reserve(&store, "b");
    first.start(fallback());
    second.start(fallback());
    let (first_id, second_id) = (first.id.clone(), second.id.clone());
    let big = reply(&"x".repeat(12 * MIB));
    second.finish(End::Completed(big.clone()));
    tokio::time::advance(Duration::from_millis(1)).await;
    first.finish(End::Completed(big.clone()));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(store.get(&first_id).is_some() && store.get(&second_id).is_some());

    let third = finished(&store, big.clone()).await;
    assert!(store.get(&second_id).is_none(), "36 MiB is over the bound");
    assert!(completed(&store, &first_id) == big, "kept as it was");
    assert!(completed(&store, &third) == big, "the new one is kept");
    assert!(is_working(&store, &running.id));
}

#[tokio::test(start_paused = true)]
async fn one_reply_above_the_byte_bound_becomes_the_fallback() {
    let store = Store::new(4);
    let small = finished(&store, reply("small")).await;
    let huge = finished(&store, reply(&"x".repeat(32 * MIB))).await;
    assert!(completed(&store, &huge) == fallback());
    assert_eq!(completed(&store, &small), reply("small"));
}

#[tokio::test(start_paused = true)]
async fn dropped_before_start_there_is_no_entry_and_the_place_is_free() {
    let store = Store::new(2);
    let r = reserve(&store, "a");
    let id = r.id.clone();
    refusal(store.reserve("a", "t", true, 600));
    drop(r);
    assert!(store.get(&id).is_none());
    reserve(&store, "a");
}

#[tokio::test(start_paused = true)]
async fn dropped_after_start_the_entry_completes_with_the_fallback() {
    let store = Store::new(2);
    let mut r = reserve(&store, "a");
    let id = r.id.clone();
    r.start(fallback());
    drop(r);
    assert_eq!(completed(&store, &id), fallback());
    reserve(&store, "a");
}

#[tokio::test(start_paused = true)]
async fn the_seventeenth_running_entry_is_refused() {
    let store = Store::new(4);
    let mut held = Vec::new();
    for i in 0..16 {
        held.push(reserve(&store, &format!("s{}", i / 3)));
    }
    let e = refusal(store.reserve("other", "t", true, 600));
    assert!(
        e.starts_with("not sent: 16 background calls are already running"),
        "{e}"
    );
    let mut one = held.pop().unwrap();
    one.start(fallback());
    one.finish(End::Completed(reply("done")));
    held.push(reserve(&store, "other"));
    refusal(store.reserve("more", "t", true, 600));
}

#[tokio::test(start_paused = true)]
async fn one_server_gets_one_place_less_than_its_permits_and_at_most_three() {
    for (permits, places) in [(8, 3), (4, 3), (2, 1), (1, 1)] {
        let store = Store::new(permits);
        let held: Vec<Reserved> = (0..places).map(|_| reserve(&store, "a")).collect();
        let e = refusal(store.reserve("a", "t", true, 600));
        let want = format!("not sent: {places} background calls already run on this server");
        assert!(e.starts_with(&want), "permits {permits}: {e}");
        reserve(&store, "b");
        drop(held);
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_that_takes_no_place_counts_only_for_the_total() {
    let store = Store::new(4);
    let waiting = |server: &str| store.reserve(server, "t", false, 7200);
    let mut held: Vec<Reserved> = (0..5).map(|_| waiting("a").unwrap()).collect();
    // they take none of the three places
    held.extend((0..3).map(|_| reserve(&store, "a")));
    refusal(store.reserve("a", "t", true, 600));
    // and may be added when the three places are taken
    held.extend((0..8).map(|_| waiting("a").unwrap()));
    assert_eq!(held.len(), 16);
    let e = refusal(waiting("a"));
    assert!(e.contains("16 background calls"), "{e}");
}

#[tokio::test(start_paused = true)]
async fn cancel_is_false_for_an_unknown_id_and_may_be_repeated() {
    let store = Store::new(4);
    assert!(!store.cancel("bg-000000000000"));

    let mut r = reserve(&store, "a");
    r.start(fallback());
    assert!(!r.cancel_requested());
    assert!(store.cancel(&r.id));
    assert!(store.cancel(&r.id));
    assert!(r.cancel_requested());
    assert!(is_working(&store, &r.id), "the call has not ended yet");
    let id = r.id.clone();
    r.finish(End::Cancelled("stopped".into()));
    let state = store.get(&id).unwrap().state;
    assert!(
        matches!(&state, State::Cancelled(t) if t == "stopped"),
        "{state:?}"
    );

    // no effect on a finished entry
    let done = finished(&store, reply("real")).await;
    assert!(store.cancel(&done));
    assert_eq!(completed(&store, &done), reply("real"));
}

#[tokio::test(start_paused = true)]
async fn the_cancel_future_ends_whether_it_was_taken_before_or_after_the_cancel() {
    let store = Store::new(4);
    let mut r = reserve(&store, "a");
    r.start(fallback());
    let mut before = r.cancelled();
    assert!(tokio::time::timeout(SHORT, &mut before).await.is_err());
    assert!(store.cancel(&r.id));
    assert!(tokio::time::timeout(SHORT, before).await.is_ok());
    assert!(tokio::time::timeout(SHORT, r.cancelled()).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_dropped_entry_does_not_read_as_cancelled() {
    let store = Store::new(4);
    let r = reserve(&store, "a");
    let cancelled = r.cancelled();
    drop(r);
    assert!(tokio::time::timeout(SHORT, cancelled).await.is_err());
}
