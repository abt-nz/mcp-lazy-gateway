//! Client OAuth, chunk B: the gateway uses the tokens (plan 8.5). A `Harness` gateway with
//! OAuth state in its state dir, a fake MCP server that accepts only the access tokens a
//! fake authorization server issued, and that authorization server.

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::{link, FakeOAuth};
use common::*;
use mcp_lazy_gateway::audit::{Event, Outcome, RecordingAudit};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::gateway::{LogArgs, ToolsArgs};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::oauth::store::{self, ClientRecord, PendingLogin, Tokens};
use mcp_lazy_gateway::oauth::urls::canon;
use mcp_lazy_gateway::oauth::{complete_login, OAuthEnv};
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const CLIENT_ID: &str = "fake-client-seed";
const CLIENT_SECRET: &str = "fake-secret-seed";
const PRM_PATH: &str = "/.well-known/oauth-protected-resource/mcp";

struct Rig {
    h: Harness,
    web: FakeHttp,
    fake: FakeOAuth,
    resource: String,
}

impl Rig {
    async fn new() -> Rig {
        Rig::build(json!({"auth": "oauth"}), json!({})).await
    }

    /// `srv` is the OAuth server (`srv_extra` is merged over its config); `others` are
    /// further servers by name.
    async fn build(srv_extra: Value, others: Value) -> Rig {
        Rig::build_with(srv_extra, others, Knobs::default()).await
    }

    async fn build_with(srv_extra: Value, others: Value, knobs: Knobs) -> Rig {
        let fake = FakeOAuth::start().await;
        fake.add_client(CLIENT_ID, Some(CLIENT_SECRET), "client_secret_post");
        let web = FakeHttp::start().await;
        let resource = format!("{}/", web.url());
        web.set_prm(
            PRM_PATH,
            json!({"resource": resource, "authorization_servers": [fake.issuer()]}),
        );
        link(&web, &fake);
        let mut servers = others.as_object().cloned().unwrap_or_default();
        servers.insert("srv".to_string(), http_server(&web.url(), srv_extra));
        let h = harness_oauth(&config_of(Value::Object(servers)), knobs);
        Rig {
            h,
            web,
            fake,
            resource,
        }
    }

    fn dir(&self) -> PathBuf {
        store::server_dir(&self.h.state_dir, "srv")
    }

    fn env(&self) -> OAuthEnv {
        OAuthEnv {
            state_dir: Some(self.h.state_dir.clone()),
            insecure_loopback: true,
            lock_timeout: Duration::from_secs(5),
            ..OAuthEnv::default()
        }
    }

    fn seed_client(&self) {
        let m = self.fake.metadata();
        let c = ClientRecord {
            version: store::VERSION,
            resource: self.resource.clone(),
            resource_canon: canon(&self.resource).unwrap(),
            issuer: self.fake.issuer(),
            authorization_endpoint: m["authorization_endpoint"].as_str().unwrap().to_string(),
            token_endpoint: m["token_endpoint"].as_str().unwrap().to_string(),
            registration_endpoint: m["registration_endpoint"].as_str().map(str::to_string),
            iss_supported: false,
            metadata_source: "oauth-authorization-server".to_string(),
            client_id: CLIENT_ID.to_string(),
            client_secret: Some(CLIENT_SECRET.to_string()),
            client_secret_expires_at: 0,
            token_endpoint_auth_method: "client_secret_post".to_string(),
            redirect_uri: "http://localhost:47613/callback/srv".to_string(),
            registration: "dynamic".to_string(),
            registered_at: store::now_s(),
            needs_reregistration: false,
        };
        store::ensure_dir(&self.dir()).unwrap();
        store::write_json(&self.dir().join(store::CLIENT_FILE), &c).unwrap();
    }

    fn set_client(&self, f: impl FnOnce(&mut ClientRecord)) {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        let mut c: ClientRecord = store::read_json(&self.dir().join(store::CLIENT_FILE), &log)
            .unwrap()
            .unwrap();
        f(&mut c);
        store::write_json(&self.dir().join(store::CLIENT_FILE), &c).unwrap();
    }

    fn seed_tokens(&self, access: &str, refresh: Option<&str>, expires_at: Option<i64>) {
        let t = Tokens {
            version: store::VERSION,
            access_token: access.to_string(),
            refresh_token: refresh.map(str::to_string),
            token_type: "Bearer".to_string(),
            expires_at,
            scope: Some("boards:read".to_string()),
            issuer: self.fake.issuer(),
            resource: self.resource.clone(),
            resource_canon: canon(&self.resource).unwrap(),
            client_id: CLIENT_ID.to_string(),
            obtained_at: store::now_s() - 3600,
        };
        store::ensure_dir(&self.dir()).unwrap();
        store::write_json(&self.dir().join(store::TOKENS_FILE), &t).unwrap();
    }

    /// Live tokens known to the fake, seeded as the stored login; returns (access, refresh).
    fn seed_live(&self, expires_in: i64) -> (String, String) {
        let (a, r) = self.fake.mint_pair(CLIENT_ID);
        self.seed_tokens(&a, Some(&r), Some(store::now_s() + expires_in));
        (a, r)
    }

    fn tokens(&self) -> Option<Tokens> {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        store::read_json(&self.dir().join(store::TOKENS_FILE), &log).unwrap()
    }

    fn edit_tokens(&self, f: impl FnOnce(&mut Tokens)) {
        let mut t = self.tokens().unwrap();
        f(&mut t);
        store::write_json(&self.dir().join(store::TOKENS_FILE), &t).unwrap();
    }

    fn pending_path(&self) -> PathBuf {
        self.dir().join(store::PENDING_FILE)
    }

    fn edit_pending(&self, f: impl FnOnce(&mut PendingLogin)) {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        let mut p: PendingLogin = store::read_json(&self.pending_path(), &log)
            .unwrap()
            .unwrap();
        f(&mut p);
        store::write_json(&self.pending_path(), &p).unwrap();
    }

    async fn echo(&self) -> Value {
        self.h.call("srv", "echo", json!({"text": "hi"})).await
    }

    fn inits(&self) -> usize {
        self.web.state.inits.load(Ordering::SeqCst)
    }

    fn failures(&self) -> u32 {
        self.h.gw.slot_for_test("srv").unwrap().failures()
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn now() -> i64 {
    store::now_s()
}

fn class_of(r: &Value) -> &str {
    r["_meta"]["mcp-lazy-gateway"]["errorClass"]
        .as_str()
        .unwrap_or("")
}

fn auth_meta(r: &Value) -> &Value {
    &r["_meta"]["mcp-lazy-gateway"]["auth"]
}

fn auth_events(a: &RecordingAudit, kind: &str) -> Vec<Value> {
    a.events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Auth(k, d) if k == kind => Some(d),
            _ => None,
        })
        .collect()
}

fn auth_rejected_calls(a: &RecordingAudit) -> usize {
    a.events()
        .iter()
        .filter(|e| matches!(e, Event::Finished(_, Outcome::AuthRejected(_))))
        .count()
}

#[tokio::test]
async fn t_g1_logged_in_calls_carry_the_bearer_token() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert!(text_of(&r).contains("echo:hi"), "{r}");
    let seen = rig.web.auth_seen();
    let want = format!("Bearer {a}");
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|h| *h == want), "{seen:?}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 0);
    let s = json_of(&rig.h.gw.servers().await);
    assert_eq!(s["servers"][0]["auth"]["type"], "oauth");
    assert_eq!(s["servers"][0]["auth"]["state"], "logged-in");
    assert_eq!(s["servers"][0]["auth"]["refreshToken"], true);
}

#[tokio::test]
async fn t_g2_no_tokens_start_a_login_and_send_nothing() {
    let rig = Rig::new().await;
    let r1 = rig.echo().await;
    assert!(is_error(&r1), "{r1}");
    assert_eq!(class_of(&r1), "auth");
    let meta = auth_meta(&r1);
    assert_eq!(meta["state"], "login-required");
    assert_eq!(meta["reason"], "no-tokens");
    let url = meta["authorizationUrl"]
        .as_str()
        .expect("an authorization URL")
        .to_string();
    let host = rig.fake.host_port();
    assert!(
        url.starts_with(&format!("http://{host}/authorize?")),
        "{url}"
    );
    assert_eq!(meta["authHost"].as_str(), Some(host.as_str()));
    let text = text_of(&r1);
    assert!(text.contains(&format!("auth host: {host}")), "{text}");
    assert!(text.contains("auth complete"), "{text}");
    assert!(text.contains(&url), "{text}");
    assert!(meta["completeCommand"]
        .as_str()
        .unwrap()
        .contains("auth complete"));
    assert_eq!(mode(&rig.pending_path()), 0o600);
    assert_eq!(rig.web.received(), 0, "no tools/call reached the server");
    assert_eq!(rig.web.executed(), 0);
    assert_eq!(rig.failures(), 0);
    let starts = auth_events(&rig.h.audit, "login-start");
    assert_eq!(starts.len(), 1, "{starts:?}");
    assert_eq!(starts[0]["origin"], "mcp_call");

    // Later calls show the same URL: the pending login is reused, and the breaker (3
    // failures) never opens.
    for _ in 0..4 {
        let r = rig.echo().await;
        assert!(is_error(&r), "{r}");
        assert_eq!(class_of(&r), "auth");
        assert_eq!(
            auth_meta(&r)["authorizationUrl"].as_str(),
            Some(url.as_str())
        );
    }
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 1);
    assert_eq!(rig.failures(), 0);
    assert_eq!(rig.web.received(), 0);
}

#[tokio::test]
async fn t_g3_a_completed_login_is_used_without_a_restart() {
    let rig = Rig::new().await;
    let r1 = rig.echo().await;
    let url = auth_meta(&r1)["authorizationUrl"]
        .as_str()
        .expect("an authorization URL")
        .to_string();
    let redirect = rig.fake.approve(&url);
    let rep = complete_login(&rig.env(), &redirect).await.unwrap();
    assert!(rep.has_refresh);
    let r2 = rig.echo().await;
    assert!(!is_error(&r2), "{r2}");
    assert!(text_of(&r2).contains("echo:hi"), "{r2}");
    assert_eq!(rig.failures(), 0);
    let s = json_of(&rig.h.gw.servers().await);
    assert_eq!(s["servers"][0]["auth"]["state"], "logged-in");
}

#[tokio::test]
async fn t_g4_a_token_near_expiry_is_refreshed_without_reconnecting() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let inits = rig.inits();
    rig.edit_tokens(|t| t.expires_at = Some(now() + 60));
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    let fresh = rig.tokens().unwrap().access_token;
    assert_ne!(fresh, a);
    assert_eq!(rig.inits(), inits, "the connection was kept");
    let seen = rig.web.auth_seen();
    let new_bearer = format!("Bearer {fresh}");
    let first_new = seen
        .iter()
        .position(|h| *h == new_bearer)
        .expect("the new token was sent");
    assert!(
        seen[first_new..].iter().all(|h| *h == new_bearer),
        "the old token was sent after the refresh: {seen:?}"
    );
}

/// A call on a live connection whose token the server stopped accepting: the call is
/// refused, never resent, the token is refreshed and the next call reconnects.
async fn mid_call_rejection(rig: &Rig) {
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let (recv0, exec0, inits0) = (rig.web.received(), rig.web.executed(), rig.inits());
    rig.fake.revoke(&a);
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    assert!(text_of(&r).contains("did not resend"), "{r}");
    assert_eq!(rig.web.received() - recv0, 1, "the call was sent once");
    assert_eq!(rig.web.executed(), exec0, "and not executed");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(auth_rejected_calls(&rig.h.audit), 1);
    assert_eq!(rig.failures(), 0);
    let r3 = rig.echo().await;
    assert!(!is_error(&r3), "{r3}");
    assert_eq!(rig.inits(), inits0 + 1, "the next call reconnected");
    assert_eq!(rig.web.executed(), exec0 + 1);
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn a_shutdown_does_not_wait_for_the_refresh_after_a_mid_call_401() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    rig.fake.revoke(&a);
    rig.fake.token_delay_ms.store(20_000, Ordering::SeqCst);
    let stop = async {
        wait_until("the refresh starts", || {
            rig.fake.grant_count("refresh_token") == 1
        })
        .await;
        rig.h.gw.shutdown();
    };
    let both = async { tokio::join!(rig.echo(), stop) };
    let (r, ()) = tokio::time::timeout(Duration::from_secs(10), both)
        .await
        .expect("the call waited for the refresh");
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    assert_eq!(auth_rejected_calls(&rig.h.audit), 1);
}

#[tokio::test]
async fn t_g5_a_mid_call_401_is_never_replayed() {
    let rig = Rig::new().await;
    rig.web.set_www_authenticate(Some("Bearer realm=\"mcp\""));
    mid_call_rejection(&rig).await;
}

#[tokio::test]
async fn t_g15_a_mid_call_401_without_a_challenge_is_not_replayed_either() {
    let rig = Rig::new().await;
    rig.web.set_www_authenticate(None);
    mid_call_rejection(&rig).await;
}

/// The same for a `resources/read`: sent once, never resent, and the audit detail is fixed
/// text, so it cannot quote the URI.
async fn mid_read_rejection(rig: &Rig) {
    rig.web.state.resources.store(true, Ordering::SeqCst);
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    let uri = "x://doc/uri-canary-401";
    let read = || rig.h.call("srv", "resources/read", json!({"uri": uri}));
    let r1 = read().await;
    assert!(!is_error(&r1), "{r1}");
    let (reads0, inits0) = (rig.web.reads(), rig.inits());
    rig.fake.revoke(&a);
    let r = read().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    assert!(text_of(&r).contains("did not resend"), "{r}");
    assert_eq!(rig.web.reads() - reads0, 1, "the read was sent once");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(auth_rejected_calls(&rig.h.audit), 1);
    let ev = rig.h.audit.events();
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::Finished(rec, Outcome::AuthRejected(d))
                if rec.tool == "resources/read"
                    && d == "detail withheld: it may quote the resource URI"
        )),
        "{ev:?}"
    );
    assert!(!format!("{ev:?}").contains("uri-canary"), "{ev:?}");
    assert!(!rig.h.log_text().contains("uri-canary"));
    assert_eq!(rig.failures(), 0);
    let r3 = read().await;
    assert!(!is_error(&r3), "{r3}");
    assert_eq!(rig.inits(), inits0 + 1, "the next read reconnected");
    assert_eq!(rig.web.reads() - reads0, 2);
}

#[tokio::test]
async fn a_read_answered_401_refreshes_and_is_not_resent() {
    let rig = Rig::build(json!({"auth": "oauth", "allow": ["*"]}), json!({})).await;
    rig.web.set_www_authenticate(Some("Bearer realm=\"mcp\""));
    mid_read_rejection(&rig).await;
}

#[tokio::test]
async fn a_read_answered_401_without_a_challenge_is_not_resent_either() {
    let rig = Rig::build(json!({"auth": "oauth", "allow": ["*"]}), json!({})).await;
    rig.web.set_www_authenticate(None);
    mid_read_rejection(&rig).await;
}

#[tokio::test]
async fn t_g6_a_mid_call_401_with_a_rejected_refresh_asks_for_a_login() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    rig.fake.revoke(&a);
    rig.fake.next_token_error.lock().unwrap().push_back((
        400,
        json!({"error": "invalid_grant", "error_description": "gone"}),
    ));
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    assert!(text_of(&r).contains("did not resend"), "{r}");
    let meta = auth_meta(&r);
    assert_eq!(meta["reason"], "refresh-rejected");
    assert!(meta["authorizationUrl"].is_string(), "{meta}");
    assert!(rig.tokens().is_none(), "the rejected tokens are gone");
    assert_eq!(rig.failures(), 0);
    let fails = auth_events(&rig.h.audit, "refresh-failure");
    assert_eq!(fails.len(), 1, "{fails:?}");
    assert_eq!(fails[0]["error"], "invalid_grant");
    assert_eq!(fails[0]["login_required"], true);
    assert_eq!(auth_rejected_calls(&rig.h.audit), 1);
}

#[tokio::test]
async fn t_g7_a_connect_time_401_refreshes_and_reconnects_once() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    rig.fake.revoke(&a);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(rig.failures(), 0);
    assert_ne!(rig.tokens().unwrap().access_token, a);
}

#[tokio::test]
async fn t_g7_a_token_rejected_again_after_a_refresh_is_reported_without_a_url() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    rig.fake.revoke(&a);
    rig.web.set_token_check(Some(Arc::new(|_: &str| false)));
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    let meta = auth_meta(&r);
    assert_eq!(meta["reason"], "rejected-after-refresh");
    assert!(meta["authorizationUrl"].is_null(), "{meta}");
    assert!(!rig.pending_path().exists());
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(rig.failures(), 0);
    assert_eq!(rig.web.received(), 0);
}

#[tokio::test]
async fn t_g8_insufficient_scope_at_connect_is_an_auth_error() {
    let rig = Rig::new().await;
    rig.seed_client();
    rig.seed_live(3600);
    rig.web.state.forbid_scope.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        let r = rig.echo().await;
        assert!(is_error(&r), "{r}");
        assert_eq!(class_of(&r), "auth");
        let t = text_of(&r);
        assert!(t.contains("insufficient scope"), "{t}");
        assert!(t.contains("oauth.scopes"), "{t}");
        assert!(auth_meta(&r).is_null(), "no login to start: {r}");
    }
    assert_eq!(rig.failures(), 0, "never counted by the breaker");
    assert_eq!(rig.fake.grant_count("refresh_token"), 0);
}

#[tokio::test]
async fn t_g18_insufficient_scope_mid_call_is_refused_and_not_resent() {
    let rig = Rig::new().await;
    rig.seed_client();
    rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let exec0 = rig.web.executed();
    rig.web.state.forbid_scope.store(true, Ordering::SeqCst);
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    let t = text_of(&r);
    assert!(
        t.contains("insufficient scope") && t.contains("oauth.scopes"),
        "{t}"
    );
    assert_eq!(rig.web.executed(), exec0);
    assert_eq!(auth_rejected_calls(&rig.h.audit), 1);
    assert_eq!(
        rig.fake.grant_count("refresh_token"),
        0,
        "a refresh cannot help"
    );
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn t_g9_a_changed_issuer_gets_no_url_and_no_pending_login() {
    let rig = Rig::new().await;
    rig.seed_client();
    rig.set_client(|c| c.issuer = "https://other-as.example.com/".to_string());
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    let meta = auth_meta(&r);
    assert_eq!(meta["reason"], "issuer-changed");
    assert!(meta["authorizationUrl"].is_null(), "{meta}");
    assert!(text_of(&r).contains("auth login srv"), "{r}");
    assert!(!rig.pending_path().exists());
    assert!(auth_events(&rig.h.audit, "login-start").is_empty());
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn t_g10_tokens_are_never_sent_to_another_url() {
    let rig = Rig::new().await;
    rig.seed_client();
    rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let other = FakeHttp::start().await;
    rig.h.rewrite_config(&config_of(json!({
        "srv": http_server(&other.url(), json!({"auth": "oauth"}))
    })));
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    let meta = auth_meta(&r);
    assert_eq!(meta["reason"], "url-changed");
    assert!(meta["authorizationUrl"].is_null(), "{meta}");
    let seen = other.auth_seen();
    assert!(seen.iter().all(|h| !h.starts_with("Bearer")), "{seen:?}");
    assert_eq!(other.received(), 0);
}

#[tokio::test]
async fn t_g11_no_secret_reaches_a_reply_a_log_or_an_audit_record() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    let mut seen_text = vec![text_of(&rig.echo().await)];
    rig.edit_tokens(|t| t.expires_at = Some(now() + 60));
    seen_text.push(text_of(&rig.echo().await));
    let fresh = rig.tokens().unwrap().access_token;
    rig.fake.revoke(&fresh);
    seen_text.push(text_of(&rig.echo().await)); // mid-call 401, refreshed
    rig.fake.revoke(&rig.tokens().unwrap().access_token);
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((400, json!({"error": "invalid_grant"})));
    seen_text.push(text_of(&rig.echo().await)); // mid-call 401, login required
    seen_text.push(text_of(&rig.echo().await));
    seen_text.push(rig.h.log_text());
    seen_text.push(rig.h.gw.servers().await.to_string());
    for kind in ["log", "audit"] {
        let r = rig
            .h
            .gw
            .log(LogArgs {
                kind: kind.to_string(),
                server: None,
                lines: 200,
                query: None,
                since: None,
            })
            .await;
        seen_text.push(r.to_string());
    }
    seen_text.push(format!("{:?}", rig.h.audit.events()));
    // every file of the state dir except the OAuth files themselves
    for entry in std::fs::read_dir(&rig.h.state_dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_file() {
            seen_text.push(std::fs::read_to_string(&p).unwrap_or_default());
        }
    }
    assert!(seen_text.len() > 9);
    for t in &seen_text {
        for needle in ["fake-access-", "fake-refresh-", "fake-secret-", a.as_str()] {
            assert!(!t.contains(needle), "{needle} leaked into: {t}");
        }
    }
}

#[tokio::test]
async fn t_g12_only_a_call_naming_one_server_starts_a_login() {
    let rig = Rig::new().await;
    let r = rig
        .h
        .gw
        .tools(ToolsArgs {
            refresh: true,
            ..ToolsArgs::default()
        })
        .await;
    assert!(!is_error(&r), "{r}");
    let v = json_of(&r);
    let err = v["servers"][0]["error"].as_str().unwrap_or("");
    assert!(err.contains("login required"), "{v}");
    assert!(!rig.pending_path().exists(), "no pending login was created");
    assert!(auth_events(&rig.h.audit, "login-start").is_empty());

    let r = rig
        .h
        .gw
        .tools(ToolsArgs {
            server: Some("srv".to_string()),
            ..ToolsArgs::default()
        })
        .await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth");
    assert!(auth_meta(&r)["authorizationUrl"].is_string(), "{r}");
    assert!(rig.pending_path().exists());
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn t_g13_a_scope_change_starts_a_new_generation() {
    let rig = Rig::build(
        json!({"auth": "oauth", "oauth": {"scopes": ["a"]}}),
        json!({}),
    )
    .await;
    let _ = rig.echo().await;
    let g1 = rig.h.gw.slot_for_test("srv").unwrap().generation();
    rig.h.rewrite_config(&config_of(json!({
        "srv": http_server(
            &rig.web.url(),
            json!({"auth": "oauth", "oauth": {"scopes": ["b"]}})
        )
    })));
    let _ = rig.echo().await;
    let g2 = rig.h.gw.slot_for_test("srv").unwrap().generation();
    assert!(g2 > g1, "{g1} -> {g2}");
}

#[tokio::test]
async fn t_g14_mcp_servers_shows_the_auth_state() {
    let rig = Rig::build(
        json!({"auth": "oauth"}),
        json!({"plain": http_server("http://127.0.0.1:9/mcp", json!({}))}),
    )
    .await;
    let auth_of = |v: &Value, name: &str| {
        v["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap()["auth"]
            .clone()
    };
    let v = json_of(&rig.h.gw.servers().await);
    assert!(auth_of(&v, "plain").is_null(), "{v}");
    assert_eq!(auth_of(&v, "srv")["state"], "login-required");
    assert_eq!(auth_of(&v, "srv")["reason"], "no-tokens");

    let _ = rig.echo().await;
    let v = json_of(&rig.h.gw.servers().await);
    let a = auth_of(&v, "srv");
    assert_eq!(a["state"], "login-pending", "{v}");
    assert_eq!(a["authHost"].as_str(), Some(rig.fake.host_port().as_str()));

    rig.seed_client();
    rig.seed_tokens(
        "fake-access-old",
        Some("fake-refresh-old"),
        Some(now() - 10),
    );
    let v = json_of(&rig.h.gw.servers().await);
    let a = auth_of(&v, "srv");
    assert_eq!(a["state"], "expired", "{v}");
    assert_eq!(a["refreshToken"], true);
    assert!(!v.to_string().contains("fake-access-old"));
}

#[tokio::test]
async fn t_g16_a_pending_login_with_less_than_three_minutes_left_is_replaced() {
    let rig = Rig::new().await;
    let r1 = rig.echo().await;
    let url1 = auth_meta(&r1)["authorizationUrl"]
        .as_str()
        .unwrap()
        .to_string();
    rig.edit_pending(|p| p.expires_at = now() + 300);
    let r2 = rig.echo().await;
    assert_eq!(
        auth_meta(&r2)["authorizationUrl"].as_str(),
        Some(url1.as_str())
    );
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 1);
    rig.edit_pending(|p| p.expires_at = now() + 100);
    let r3 = rig.echo().await;
    let url3 = auth_meta(&r3)["authorizationUrl"].as_str().unwrap();
    assert_ne!(url3, url1, "a new login was started");
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 2);
}

#[tokio::test]
async fn t_g17_concurrent_calls_share_one_login() {
    let rig = Rig::new().await;
    let (r1, r2, r3) = tokio::join!(rig.echo(), rig.echo(), rig.echo());
    let urls: Vec<String> = [&r1, &r2, &r3]
        .iter()
        .map(|r| {
            auth_meta(r)["authorizationUrl"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(urls[0], urls[1]);
    assert_eq!(urls[0], urls[2]);
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 1);
}

// ----- review fixes -------------------------------------------------------------------------

fn tools_of(server: &str, refresh: bool) -> ToolsArgs {
    ToolsArgs {
        server: Some(server.to_string()),
        refresh,
        ..ToolsArgs::default()
    }
}

#[tokio::test]
async fn t_r1_a_refresh_the_caller_gave_up_on_still_stores_the_rotated_token() {
    // timeout_s is 1; the token endpoint answers after 2.5 s, so the call gives up while
    // the refresh is waiting for the answer. The authorization server rotated the refresh
    // token already (strict: the old one is dead), so the answer must still be stored.
    let extra = json!({"auth": "oauth", "timeout_s": 1});
    let rig = Rig::build(extra, json!({})).await;
    rig.seed_client();
    let (a, r0) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    rig.fake.strict_rotation.store(true, Ordering::SeqCst);
    rig.edit_tokens(|t| t.expires_at = Some(now() + 60));
    rig.fake.token_delay_ms.store(2500, Ordering::SeqCst);
    let r = rig.echo().await;
    assert!(is_error(&r), "the call gave up: {r}");
    assert_eq!(rig.web.received(), 1, "and it was not sent");

    // the refresh finishes on its own task
    let mut rotated = None;
    for _ in 0..80 {
        let t = rig.tokens().unwrap();
        if t.access_token != a {
            rotated = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let t = rotated.expect("tokens.json was rotated after the caller left");
    assert_ne!(t.refresh_token.as_deref(), Some(r0.as_str()));
    assert!(rig.fake.is_live(&t.access_token));
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);

    // and the next call works with it, without another refresh
    rig.fake.token_delay_ms.store(0, Ordering::SeqCst);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn t_r2_a_401_on_tools_list_is_an_auth_error_and_the_next_call_recovers() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let inits0 = rig.inits();
    rig.fake.revoke(&a);
    // refresh=true asks the server for its tools again, with the revoked token
    let r = rig.h.gw.tools(tools_of("srv", true)).await;
    assert!(is_error(&r), "{r}");
    assert_eq!(class_of(&r), "auth", "{r}");
    assert!(text_of(&r).contains("tools/list"), "{r}");
    assert_eq!(
        rig.fake.grant_count("refresh_token"),
        1,
        "the token was refreshed"
    );
    assert_eq!(rig.failures(), 0, "no breaker failure");
    assert_ne!(rig.tokens().unwrap().access_token, a);
    let exec0 = rig.web.executed();
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.inits(), inits0 + 1, "the next call reconnected");
    assert_eq!(rig.web.executed(), exec0 + 1);
}

/// A names search with no `server`: only live connections are re-read.
fn names_search() -> ToolsArgs {
    ToolsArgs {
        names: vec!["echo".to_string()],
        ..ToolsArgs::default()
    }
}

#[tokio::test]
async fn a_names_search_with_a_rejected_token_starts_no_login() {
    let rig = Rig::new().await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    let inits0 = rig.inits();
    rig.fake.revoke(&a);
    rig.fake.next_token_error.lock().unwrap().push_back((
        400,
        json!({"error": "invalid_grant", "error_description": "gone"}),
    ));
    let r = rig.h.gw.tools(names_search()).await;
    assert!(!is_error(&r), "{r}");
    let v = json_of(&r);
    let err = v["servers"][0]["error"].as_str().unwrap_or("");
    assert!(err.contains("login required"), "{v}");
    assert!(!rig.pending_path().exists(), "no pending login was created");
    assert!(auth_events(&rig.h.audit, "login-start").is_empty());
    assert!(!r.to_string().contains("authorizationUrl"), "{r}");
    assert!(!text_of(&r).contains("/authorize"), "{r}");
    assert_eq!(rig.inits(), inits0, "no new connection");
}

#[tokio::test]
async fn a_reread_does_not_wait_past_its_timeout_for_the_token_endpoint() {
    let knobs = Knobs {
        connect_timeout: Duration::from_secs(2),
        ..Knobs::default()
    };
    let rig = Rig::build_with(json!({"auth": "oauth"}), json!({}), knobs).await;
    rig.seed_client();
    rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    // the token is due for refresh, and the token endpoint hangs
    rig.edit_tokens(|t| t.expires_at = Some(now() + 60));
    rig.fake.token_delay_ms.store(20_000, Ordering::SeqCst);
    let start = std::time::Instant::now();
    let r = rig.h.gw.tools(names_search()).await;
    assert!(start.elapsed() < Duration::from_secs(10), "{r}");
    let v = json_of(&r);
    let err = v["servers"][0]["error"].as_str().unwrap_or("");
    assert!(err.contains("timed out"), "{v}");
}

#[tokio::test]
async fn a_call_rereading_after_a_401_keeps_its_deadline() {
    let rig = Rig::build(json!({"auth": "oauth", "timeout_s": 2}), json!({})).await;
    rig.seed_client();
    let (a, _) = rig.seed_live(3600);
    assert!(!is_error(&rig.echo().await));
    // the cached schema refuses, the re-read is answered 401 and the refresh hangs
    rig.fake.revoke(&a);
    rig.fake.token_delay_ms.store(20_000, Ordering::SeqCst);
    let start = std::time::Instant::now();
    let r = rig.h.call("srv", "echo", json!({"text": 5})).await;
    assert!(start.elapsed() < Duration::from_secs(10), "{r}");
    assert!(is_error(&r), "{r}");
    assert!(text_of(&r).contains("re-reading tools/list failed"), "{r}");
    assert_eq!(rig.web.received(), 1, "the call was not sent");
}

#[tokio::test]
async fn t_r5_a_listing_without_a_server_reads_files_and_never_refreshes() {
    let rig = Rig::new().await;
    rig.seed_client();
    rig.seed_live(3600);
    // the token is expired but has a refresh token: a listing must not use the network
    rig.edit_tokens(|t| t.expires_at = Some(now() - 5));
    let r = rig.h.gw.tools(ToolsArgs::default()).await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 0);
    assert_eq!(rig.web.auth_seen().len(), 0);
    assert!(auth_events(&rig.h.audit, "refresh-failure").is_empty());
    // no tokens at all: reported from the files, no login started
    std::fs::remove_file(rig.dir().join(store::TOKENS_FILE)).unwrap();
    let r = rig.h.gw.tools(ToolsArgs::default()).await;
    assert!(text_of(&r).contains("login required"), "{r}");
    assert!(!rig.pending_path().exists());
    assert_eq!(rig.fake.registrations(), 0);
}

#[tokio::test]
async fn t_r6_a_pending_login_is_not_reused_after_the_scopes_or_client_change() {
    let rig = Rig::build(
        json!({"auth": "oauth", "oauth": {"scopes": ["a"]}}),
        json!({}),
    )
    .await;
    let r1 = rig.echo().await;
    let url_of = |r: &Value| {
        auth_meta(r)["authorizationUrl"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let url1 = url_of(&r1);
    assert!(url1.contains("scope=a"), "{url1}");
    // the same configuration: the login is handed out again
    let r = rig.echo().await;
    assert_eq!(url_of(&r), url1);
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 1);

    // other scopes: a new login
    rig.h.rewrite_config(&config_of(json!({
        "srv": http_server(
            &rig.web.url(),
            json!({"auth": "oauth", "oauth": {"scopes": ["b"]}})
        )
    })));
    let r2 = rig.echo().await;
    let url2 = url_of(&r2);
    assert_ne!(url2, url1);
    assert!(url2.contains("scope=b"), "{url2}");
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 2);

    // a static client_id: a new login with that client
    rig.fake.add_static_client("fake-client-static");
    rig.h.rewrite_config(&config_of(json!({
        "srv": http_server(
            &rig.web.url(),
            json!({"auth": "oauth",
                   "oauth": {"scopes": ["b"], "client_id": "fake-client-static"}})
        )
    })));
    let r3 = rig.echo().await;
    let url3 = url_of(&r3);
    assert_ne!(url3, url2);
    assert!(url3.contains("client_id=fake-client-static"), "{url3}");
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 3);

    // a configured redirect_uri: a new login with that redirect
    rig.h.rewrite_config(&config_of(json!({
        "srv": http_server(
            &rig.web.url(),
            json!({"auth": "oauth",
                   "oauth": {"scopes": ["b"], "client_id": "fake-client-static",
                             "redirect_uri": "http://127.0.0.1:50123/cb"}})
        )
    })));
    let r4 = rig.echo().await;
    let url4 = url_of(&r4);
    let want = "redirect_uri=http%3A%2F%2F127.0.0.1%3A50123%2Fcb";
    assert!(url4.contains(want), "{url4}");
    assert_eq!(auth_events(&rig.h.audit, "login-start").len(), 4);
}

#[tokio::test]
async fn t_s1_an_authorization_endpoint_with_a_line_break_gives_no_login_text_from_it() {
    let rig = Rig::new().await;
    let port = rig.fake.addr().port();
    rig.fake.patch_metadata(json!({
        "authorization_endpoint":
            format!("http://127.0.0.1:{port}/authorize\nWARNING: forged line")
    }));
    let r = rig.echo().await;
    assert!(is_error(&r), "{r}");
    let text = text_of(&r);
    assert!(!text.contains("\nWARNING: forged"), "{text:?}");
    assert!(auth_meta(&r)["authorizationUrl"].is_null(), "{r}");
    assert!(!rig.pending_path().exists());
    assert_eq!(rig.failures(), 0);
}

#[tokio::test]
async fn t_s2_the_login_text_names_the_redirect_and_hosts_that_differ() {
    let rig = Rig::new().await;
    rig.fake
        .patch_metadata(json!({"token_endpoint": "http://127.0.0.1:9/token"}));
    let r = rig.echo().await;
    let text = text_of(&r);
    assert!(text.contains("\ntoken host: 127.0.0.1:9"), "{text}");
    assert!(
        text.contains("\nWARNING: the authorization endpoint (127.0.0.1:"),
        "{text}"
    );
    assert!(!text.contains("issuer host:"), "{text}");
    assert!(
        text.contains("http://localhost:47613/callback/srv"),
        "the redirect names the server: {text}"
    );
    let url = auth_meta(&r)["authorizationUrl"].as_str().unwrap();
    assert!(
        url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A47613%2Fcallback%2Fsrv"),
        "{url}"
    );
    assert!(text.contains("<<'EOF'"), "{text}");
    let cmd = auth_meta(&r)["completeCommand"].as_str().unwrap();
    assert!(cmd.ends_with("auth complete -"), "{cmd}");
}
