//! Client OAuth, chunk A: token refresh, rotation and locking (plan 8.3). In process, with a
//! fake authorization server; two `OAuthServer`s over one state dir stand in for two
//! processes (two `flock`s in one process conflict).

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::FakeOAuth;
use common::*;
use mcp_lazy_gateway::audit::{Event, RecordingAudit};
use mcp_lazy_gateway::config;
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::oauth::store::{self, ClientRecord, Lock, Tokens};
use mcp_lazy_gateway::oauth::transport::BearerClient;
use mcp_lazy_gateway::oauth::urls::canon;
use mcp_lazy_gateway::oauth::{AuthFailure, LoginOrigin, LoginReason, OAuthEnv, OAuthServer};
use mcp_lazy_gateway::scrub::Scrubber;
use rmcp::model::ClientJsonRpcMessage;
use rmcp::transport::streamable_http_client::StreamableHttpClient;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CLIENT_ID: &str = "fake-client-seed";
const CLIENT_SECRET: &str = "fake-secret-seed";

struct Rig {
    _d: TmpDir,
    state: PathBuf,
    fake: FakeOAuth,
    web: FakeHttp,
    resource: String,
}

impl Rig {
    async fn new() -> Rig {
        let d = TmpDir::new("orefresh");
        let state = d.path("state");
        std::fs::create_dir_all(&state).unwrap();
        let fake = FakeOAuth::start().await;
        fake.add_client(CLIENT_ID, Some(CLIENT_SECRET), "client_secret_post");
        let web = FakeHttp::start().await;
        let resource = format!("{}/", web.url());
        web.set_prm(
            "/.well-known/oauth-protected-resource/mcp",
            json!({"resource": resource, "authorization_servers": [fake.issuer()]}),
        );
        web.set_token_check(Some(Arc::new(|_: &str| false)));
        let rig = Rig {
            _d: d,
            state,
            fake,
            web,
            resource,
        };
        rig.seed_client();
        rig
    }

    fn dir(&self) -> PathBuf {
        store::server_dir(&self.state, "srv")
    }

    fn env(&self, lock_timeout_ms: u64) -> OAuthEnv {
        OAuthEnv {
            state_dir: Some(self.state.clone()),
            insecure_loopback: true,
            lock_timeout: Duration::from_millis(lock_timeout_ms),
            ..OAuthEnv::default()
        }
    }

    fn cfg_for(&self, url: &str) -> config::ServerConfig {
        let text = json!({"servers": {"srv": {"transport": "http", "url": url, "auth": "oauth"}}})
            .to_string();
        // the fakes are plain http on loopback
        let load = config::LoadOptions {
            allow_loopback_http: true,
        };
        config::parse_config(&text, "servers.json", load)
            .unwrap()
            .servers["srv"]
            .clone()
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

    fn seed_tokens(&self, access: &str, refresh: Option<&str>, expires_at: Option<i64>) {
        self.seed_tokens_for(&self.resource.clone(), access, refresh, expires_at);
    }

    fn seed_tokens_for(
        &self,
        resource: &str,
        access: &str,
        refresh: Option<&str>,
        expires_at: Option<i64>,
    ) {
        let t = Tokens {
            version: store::VERSION,
            access_token: access.to_string(),
            refresh_token: refresh.map(str::to_string),
            token_type: "Bearer".to_string(),
            expires_at,
            scope: Some("boards:read".to_string()),
            issuer: self.fake.issuer(),
            resource: resource.to_string(),
            resource_canon: canon(resource).unwrap(),
            client_id: CLIENT_ID.to_string(),
            obtained_at: store::now_s() - 3600,
        };
        store::ensure_dir(&self.dir()).unwrap();
        store::write_json(&self.dir().join(store::TOKENS_FILE), &t).unwrap();
    }

    /// Seed live tokens known to the fake; returns (access, refresh).
    fn seed_live(&self, expires_in: i64) -> (String, String) {
        let (a, r) = self.fake.mint_pair(CLIENT_ID);
        self.seed_tokens(&a, Some(&r), Some(store::now_s() + expires_in));
        (a, r)
    }

    fn tokens(&self) -> Option<Tokens> {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        store::read_json(&self.dir().join(store::TOKENS_FILE), &log).unwrap()
    }

    /// Rewrite `obtained_at` of the stored tokens.
    fn set_obtained_at(&self, at: i64) {
        let mut t = self.tokens().unwrap();
        t.obtained_at = at;
        store::write_json(&self.dir().join(store::TOKENS_FILE), &t).unwrap();
    }

    fn set_client(&self, f: impl FnOnce(&mut ClientRecord)) {
        let mut c = self.client();
        f(&mut c);
        store::write_json(&self.dir().join(store::CLIENT_FILE), &c).unwrap();
    }

    fn tokens_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir().join(store::TOKENS_FILE)).unwrap()
    }

    fn client(&self) -> ClientRecord {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        store::read_json(&self.dir().join(store::CLIENT_FILE), &log)
            .unwrap()
            .unwrap()
    }

    fn server(&self, lock_timeout_ms: u64) -> (OAuthServer, Arc<RecordingAudit>, Arc<Scrubber>) {
        let sc = Arc::new(Scrubber::new());
        let log = Arc::new(ProfileLog::open(&self.state, None, sc.clone()).unwrap());
        let audit = Arc::new(RecordingAudit::default());
        let srv = OAuthServer::new(
            "srv",
            &self.cfg_for(&self.web.url()),
            self.env(lock_timeout_ms),
            sc.clone(),
            log,
            audit.clone(),
        );
        (srv, audit, sc)
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(self.state.join("default.log")).unwrap_or_default()
    }

    fn refresh_requests(&self) -> usize {
        self.fake.grant_count("refresh_token")
    }
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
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

fn now() -> i64 {
    store::now_s()
}

#[tokio::test]
async fn t_r1_far_from_expiry_returns_the_stored_token() {
    let rig = Rig::new().await;
    let (a, _) = rig.seed_live(3600);
    let (srv, _, _) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    assert_eq!(
        srv.current_token().as_deref(),
        Some(a.as_str()),
        "the cell holds it"
    );
    assert_eq!(rig.fake.token_forms.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn t_r1_token_without_stated_expiry_is_used_as_is() {
    let rig = Rig::new().await;
    rig.seed_tokens("fake-access-noexp", Some("fake-refresh-noexp"), None);
    let (srv, _, _) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), "fake-access-noexp");
    assert_eq!(rig.fake.token_forms.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn t_r2_below_the_margin_refreshes_and_rotates() {
    let rig = Rig::new().await;
    let (old_a, old_r) = rig.seed_live(60);
    let (srv, _, sc) = rig.server(300);
    let new_a = srv.ensure_fresh().await.unwrap();
    assert_ne!(new_a, old_a);
    assert_eq!(rig.refresh_requests(), 1);
    let form = rig.fake.token_forms.lock().unwrap()[0].clone();
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["refresh_token"], old_r);
    assert_eq!(
        form["resource"], rig.resource,
        "the resource parameter is sent"
    );
    assert!(
        !form.contains_key("scope"),
        "refresh requests send no scope"
    );
    assert_eq!(form["client_id"], CLIENT_ID, "client_secret_post");
    assert_eq!(form["client_secret"], CLIENT_SECRET);
    let t = rig.tokens().unwrap();
    assert_eq!(t.access_token, new_a);
    assert_ne!(
        t.refresh_token.as_deref(),
        Some(old_r.as_str()),
        "the refresh token rotated"
    );
    assert!(t.refresh_token.is_some());
    assert!(t.expires_at.unwrap() > now() + 3000);
    assert_eq!(mode(&rig.dir().join(store::TOKENS_FILE)), 0o600);
    assert_eq!(srv.current_token().as_deref(), Some(new_a.as_str()));
    assert!(
        !sc.scrub(&format!("x {new_a} y")).contains(&new_a),
        "new token is a scrubbed secret"
    );
    assert!(
        !rig.log_text().contains(&new_a),
        "the log never holds a token"
    );
    assert!(rig.log_text().contains("token refreshed"));
}

#[tokio::test]
async fn t_r2_force_refresh_ignores_expiry() {
    let rig = Rig::new().await;
    let (old_a, _) = rig.seed_live(3600);
    let (srv, _, _) = rig.server(300);
    let new_a = srv.force_refresh(&old_a).await.unwrap();
    assert_ne!(new_a, old_a);
    assert_eq!(rig.refresh_requests(), 1);
    assert_eq!(rig.tokens().unwrap().access_token, new_a);
}

#[tokio::test]
async fn t_r3_rotation_race_between_two_processes_refreshes_once() {
    let rig = Rig::new().await;
    rig.fake.strict_rotation.store(true, Ordering::SeqCst);
    rig.fake.token_delay_ms.store(300, Ordering::SeqCst);
    let (old_a, _) = rig.seed_live(60);
    let (a, _, _) = rig.server(5000);
    let (b, _, _) = rig.server(5000);
    let (ra, rb) = tokio::join!(a.ensure_fresh(), b.ensure_fresh());
    let (ta, tb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(ta, tb, "both get the same new token");
    assert_ne!(ta, old_a);
    assert_eq!(
        rig.refresh_requests(),
        1,
        "the second one skipped its refresh"
    );
    assert_eq!(rig.tokens().unwrap().access_token, ta);
    assert_eq!(a.current_token(), b.current_token());
}

#[tokio::test]
async fn t_r4_skips_the_refresh_when_another_process_rotated() {
    let rig = Rig::new().await;
    let (t1, _) = rig.seed_live(3600);
    let (a, _, _) = rig.server(300);
    assert_eq!(a.ensure_fresh().await.unwrap(), t1);
    // "process B" stores a fresh token
    let (b_access, b_refresh) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens(&b_access, Some(&b_refresh), Some(now() + 3600));
    // the server rejected T1
    assert_eq!(a.force_refresh(&t1).await.unwrap(), b_access);
    assert_eq!(rig.refresh_requests(), 0, "no request: B's token is used");
    assert_eq!(a.current_token().as_deref(), Some(b_access.as_str()));
}

#[tokio::test]
async fn t_r4_does_not_skip_when_the_stored_token_is_the_rejected_one() {
    let rig = Rig::new().await;
    let (t1, _) = rig.seed_live(3600);
    let (a, _, _) = rig.server(300);
    let t = a.force_refresh(&t1).await.unwrap();
    assert_ne!(t, t1);
    assert_eq!(rig.refresh_requests(), 1);
}

/// One request through the transport's HTTP client; true when the server accepted it.
async fn post_list(bearer: &BearerClient, url: &str) -> bool {
    let v = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let msg: ClientJsonRpcMessage = serde_json::from_value(v).unwrap();
    bearer
        .post_message(Arc::from(url), msg, None, None, HashMap::new())
        .await
        .is_ok()
}

/// Calls A and B send T1 and are both answered 401; A's refresh replaces T1; call C then
/// sends the new token. B's 401 was still for T1: it must not refresh again. T2 comes from
/// A's refresh, or, without a refresh token, from another process.
async fn rejected_token_is_per_request(rig: &Rig, with_refresh_token: bool) {
    let (t1, _) = rig.fake.mint_pair(CLIENT_ID);
    let refresh = rig.fake.mint_pair(CLIENT_ID).1;
    let rt = with_refresh_token.then_some(refresh.as_str());
    rig.seed_tokens(&t1, rt, Some(now() + 3600));
    let (srv, _, _) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), t1);
    let good = Arc::new(Mutex::new(String::new()));
    let g = good.clone();
    rig.web
        .set_token_check(Some(Arc::new(move |t: &str| *g.lock().unwrap() == t)));
    let bearer = BearerClient::new(
        reqwest::Client::new(),
        srv.token_cell(),
        srv.rejected_cell(),
    );
    rig.web.set_www_authenticate(Some("Bearer realm=\"fake\""));
    let url = rig.web.url();
    // A and B, both with T1
    assert!(!post_list(&bearer, &url).await, "A is rejected");
    assert!(!post_list(&bearer, &url).await, "B is rejected");
    assert_eq!(srv.last_rejected_token().as_deref(), Some(t1.as_str()));
    // A's 401 is answered: T2 is stored (by A's refresh, or by another process)
    let t2 = if with_refresh_token {
        srv.force_refresh(&srv.last_rejected_token().unwrap())
            .await
            .unwrap()
    } else {
        let (t2, _) = rig.fake.mint_pair(CLIENT_ID);
        rig.seed_tokens(&t2, None, Some(now() + 3600));
        srv.force_refresh(&t1).await.unwrap()
    };
    assert_ne!(t2, t1);
    *good.lock().unwrap() = t2.clone();
    // C goes out with T2 and is accepted
    assert!(post_list(&bearer, &url).await, "C is accepted");
    assert_eq!(
        srv.last_rejected_token().as_deref(),
        Some(t1.as_str()),
        "C's token is not a rejected one"
    );
    // B's 401 is answered: it was for T1, which is not what is stored
    let rejected = srv.last_rejected_token().unwrap();
    assert_eq!(srv.force_refresh(&rejected).await.unwrap(), t2);
    let want = usize::from(with_refresh_token);
    assert_eq!(rig.refresh_requests(), want, "no refresh for B's 401");
    assert_eq!(
        rig.tokens().unwrap().access_token,
        t2,
        "the valid token stays"
    );
    assert_eq!(srv.current_token().as_deref(), Some(t2.as_str()));
}

#[tokio::test]
async fn t_r15_a_late_401_for_the_old_token_does_not_refresh_again() {
    let rig = Rig::new().await;
    rejected_token_is_per_request(&rig, true).await;
}

#[tokio::test]
async fn t_r15_a_late_401_for_the_old_token_keeps_a_token_without_refresh_token() {
    let rig = Rig::new().await;
    rejected_token_is_per_request(&rig, false).await;
}

#[tokio::test]
async fn t_r5_invalid_grant_needs_a_login_and_drops_the_tokens() {
    let rig = Rig::new().await;
    let (old_a, old_r) = rig.seed_live(60);
    rig.fake.next_token_error.lock().unwrap().push_back((
        400,
        json!({"error": "invalid_grant", "error_description": "refresh token revoked"}),
    ));
    let (srv, audit, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::RefreshRejected,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        !rig.dir().join(store::TOKENS_FILE).exists(),
        "tokens.json is deleted"
    );
    assert!(
        rig.dir().join(store::CLIENT_FILE).exists(),
        "client.json is kept"
    );
    let ev = auth_events(&audit, "refresh-failure");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["error"], "invalid_grant");
    assert_eq!(ev[0]["login_required"], true);
    assert_eq!(ev[0]["server"], "srv");
    let all = format!("{:?}", audit.events());
    assert!(
        !all.contains(&old_a) && !all.contains(&old_r),
        "no token in the audit events"
    );
    assert_eq!(srv.current_token(), None, "the cell is cleared");
    // and the next attempt says there are no tokens
    let again = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            again,
            AuthFailure::LoginRequired {
                reason: LoginReason::NoTokens,
                ..
            }
        ),
        "{again:?}"
    );
}

#[tokio::test]
async fn t_r6_invalid_client_marks_the_registration_for_renewal() {
    let rig = Rig::new().await;
    rig.seed_live(60);
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((401, json!({"error": "invalid_client"})));
    let (srv, audit, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::ClientRejected,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(rig.client().needs_reregistration);
    assert!(!rig.dir().join(store::TOKENS_FILE).exists());
    assert_eq!(
        auth_events(&audit, "refresh-failure")[0]["error"],
        "invalid_client"
    );
    // the next CLI login registers again
    assert_eq!(rig.fake.registrations(), 0);
    let info = srv.start_login(LoginOrigin::Cli).await.unwrap();
    assert_eq!(rig.fake.registrations(), 1, "a new DCR");
    assert!(
        info.auth_url.contains("client_id=fake-client-"),
        "{}",
        info.auth_url
    );
    assert!(!info.auth_url.contains(CLIENT_ID));
}

#[tokio::test]
async fn t_r7_a_503_with_a_valid_token_keeps_using_it() {
    let rig = Rig::new().await;
    let (old_a, _) = rig.seed_live(60);
    let before = rig.tokens_bytes();
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((503, json!({"error": "temporarily_unavailable"})));
    let (srv, audit, _) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), old_a);
    assert_eq!(rig.tokens_bytes(), before, "tokens.json unchanged");
    assert!(
        rig.log_text().contains("warn"),
        "a warning is logged: {}",
        rig.log_text()
    );
    let ev = auth_events(&audit, "refresh-failure");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["login_required"], false);
    assert_eq!(ev[0]["error"], "http-503");
}

#[tokio::test]
async fn t_r7_a_503_with_an_expired_token_is_transient() {
    let rig = Rig::new().await;
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens(&a, Some(&r), Some(now() - 10));
    let before = rig.tokens_bytes();
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((503, json!({"error": "temporarily_unavailable"})));
    let (srv, _, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(matches!(err, AuthFailure::Transient(_)), "{err:?}");
    assert_eq!(rig.tokens_bytes(), before, "tokens.json unchanged");
    assert!(rig.dir().join(store::CLIENT_FILE).exists());
}

#[tokio::test]
async fn t_r8_a_response_without_refresh_token_keeps_the_old_one() {
    let rig = Rig::new().await;
    rig.fake.issue_refresh.store(false, Ordering::SeqCst);
    let (_, old_r) = rig.seed_live(60);
    let (srv, _, _) = rig.server(300);
    let new_a = srv.ensure_fresh().await.unwrap();
    let t = rig.tokens().unwrap();
    assert_eq!(t.access_token, new_a);
    assert_eq!(t.refresh_token.as_deref(), Some(old_r.as_str()));
}

#[tokio::test]
async fn t_r8_a_non_bearer_token_type_is_refused_and_the_file_is_unchanged() {
    let rig = Rig::new().await;
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens(&a, Some(&r), Some(now() - 10)); // expired: no fallback to the old token
    let before = rig.tokens_bytes();
    rig.fake.next_token_error.lock().unwrap().push_back((
        200,
        json!({"access_token": "fake-access-mac-1", "token_type": "mac", "expires_in": 3600}),
    ));
    let (srv, _, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(!matches!(err, AuthFailure::LoginRequired { .. }), "{err:?}");
    assert_eq!(rig.tokens_bytes(), before);
    assert!(
        !err.message().contains("fake-access-mac-1"),
        "{}",
        err.message()
    );
}

#[tokio::test]
async fn t_r9_a_held_lock_gives_a_transient_error_after_the_timeout() {
    let rig = Rig::new().await;
    rig.seed_live(60);
    let before = rig.tokens_bytes();
    let held = Lock::acquire(&rig.dir(), Duration::from_millis(300), "srv")
        .await
        .unwrap();
    let (srv, _, _) = rig.server(300);
    let started = std::time::Instant::now();
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    match err {
        AuthFailure::Transient(m) => assert!(m.contains("lock"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(rig.refresh_requests(), 0);
    assert_eq!(rig.tokens_bytes(), before);
    drop(held);
    // with the lock free the same call works
    assert!(srv.ensure_fresh().await.is_ok());
}

#[tokio::test]
async fn t_r10_tokens_for_another_url_are_never_used() {
    let rig = Rig::new().await;
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens_for(
        "https://a.example.com/mcp",
        &a,
        Some(&r),
        Some(now() + 3600),
    );
    let sc = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::discard(sc.clone()));
    let srv = OAuthServer::new(
        "srv",
        &rig.cfg_for("https://b.example.com/mcp"),
        rig.env(300),
        sc,
        log,
        Arc::new(RecordingAudit::default()),
    );
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::UrlChanged,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(rig.refresh_requests(), 0);
    assert_eq!(rig.fake.token_forms.lock().unwrap().len(), 0);
    assert_eq!(
        srv.current_token(),
        None,
        "the token is never put where it could be sent"
    );
    // the same must hold when the token would need a refresh
    rig.seed_tokens_for("https://a.example.com/mcp", &a, Some(&r), Some(now() + 60));
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::UrlChanged,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(rig.refresh_requests(), 0);
}

#[tokio::test]
async fn t_r_no_tokens_and_expired_without_refresh_need_a_login() {
    let rig = Rig::new().await;
    let (srv, _, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::NoTokens,
                ..
            }
        ),
        "{err:?}"
    );
    rig.seed_tokens("fake-access-old-1", None, Some(now() - 5));
    let err = srv.ensure_fresh().await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::ExpiredNoRefresh,
                ..
            }
        ),
        "{err:?}"
    );
    // a token below the margin but still valid, with no refresh token, is used
    rig.seed_tokens("fake-access-old-2", None, Some(now() + 30));
    assert_eq!(srv.ensure_fresh().await.unwrap(), "fake-access-old-2");
    assert_eq!(rig.fake.token_forms.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn t_r_refresh_error_text_has_no_secret_and_is_capped() {
    let rig = Rig::new().await;
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens(&a, Some(&r), Some(now() - 10));
    rig.fake.next_token_error.lock().unwrap().push_back((
        500,
        json!({"error": "server_error",
               "error_description": format!("leak {r} {a} {CLIENT_SECRET} {}", "q".repeat(1000))}),
    ));
    let (srv, audit, _) = rig.server(300);
    let err = srv.ensure_fresh().await.unwrap_err();
    let m = err.message();
    let secrets = [a.clone(), r.clone(), CLIENT_SECRET.to_string()];
    for s in &secrets {
        assert!(!m.contains(s.as_str()), "{m}");
    }
    assert!(m.chars().count() < 400, "{}", m.chars().count());
    let all = format!("{:?}{}", audit.events(), rig.log_text());
    for s in &secrets {
        assert!(!all.contains(s.as_str()), "secret in audit or log");
    }
}

#[tokio::test]
async fn t_r11_a_short_lived_token_is_not_refreshed_on_every_call() {
    let rig = Rig::new().await;
    // a 60 s token obtained just now: the margin is half of its life (30 s), not 120 s
    let (a, _) = rig.seed_live(60);
    rig.set_obtained_at(now());
    let (srv, _, _) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    assert_eq!(rig.refresh_requests(), 0);
    // in the last half of its life (80 s margin of a 160 s token) it is refreshed
    rig.seed_live(60);
    rig.set_obtained_at(now() - 100);
    let t = rig.tokens().unwrap();
    let new_a = srv.ensure_fresh().await.unwrap();
    assert_ne!(new_a, t.access_token);
    assert_eq!(rig.refresh_requests(), 1);
}

#[tokio::test]
async fn t_r12_tokens_that_do_not_match_the_client_registration_are_not_refreshed() {
    for case in ["client_id", "issuer"] {
        let rig = Rig::new().await;
        rig.seed_live(60);
        rig.set_client(|c| match case {
            "client_id" => c.client_id = "fake-client-other".to_string(),
            _ => c.issuer = "https://other-as.example.com".to_string(),
        });
        let (srv, _, _) = rig.server(300);
        let err = srv.ensure_fresh().await.unwrap_err();
        match &err {
            AuthFailure::LoginRequired {
                reason: LoginReason::ClientRejected,
                detail,
                ..
            } => assert!(
                detail.contains("do not match the client registration"),
                "{detail}"
            ),
            _ => panic!("{case}: {err:?}"),
        }
        assert_eq!(rig.refresh_requests(), 0, "{case}: no request was sent");
        assert_eq!(rig.fake.token_forms.lock().unwrap().len(), 0, "{case}");
    }
}

#[tokio::test]
async fn t_r13_a_rejected_token_without_a_refresh_token_is_a_rejection() {
    let rig = Rig::new().await;
    rig.seed_tokens("fake-access-old-3", None, Some(now() + 3600));
    let (srv, _, _) = rig.server(300);
    let err = srv.force_refresh("fake-access-old-3").await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthFailure::LoginRequired {
                reason: LoginReason::Rejected,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(rig.refresh_requests(), 0);
}

async fn assert_start_login_refused(rig: &Rig, want: LoginReason) {
    let (srv, audit, _) = rig.server(300);
    let err = srv.start_login(LoginOrigin::McpCall).await.unwrap_err();
    match err {
        AuthFailure::LoginRequired { reason, info, .. } => {
            assert_eq!(reason, want);
            assert!(info.is_none(), "no login URL is offered");
        }
        other => panic!("{other:?}"),
    }
    assert!(!rig.dir().join(store::PENDING_FILE).exists());
    assert_eq!(rig.fake.registrations(), 0);
    assert!(auth_events(&audit, "login-start").is_empty());
}

#[tokio::test]
async fn t_r14_a_tool_call_login_never_moves_the_issuer_pin() {
    let rig = Rig::new().await;
    rig.set_client(|c| c.issuer = "https://old-as.example.com".to_string());
    assert_start_login_refused(&rig, LoginReason::IssuerChanged).await;
    assert_eq!(rig.client().issuer, "https://old-as.example.com");
}

#[tokio::test]
async fn t_r14_a_tool_call_login_after_a_url_change_is_refused() {
    let rig = Rig::new().await;
    rig.set_client(|c| c.resource_canon = canon("https://old.example.com/mcp").unwrap());
    assert_start_login_refused(&rig, LoginReason::UrlChanged).await;
}

// ----- review fixes -------------------------------------------------------------------------

#[tokio::test]
async fn t_r1_a_detached_refresh_runs_to_the_end_when_its_caller_is_dropped() {
    let rig = Rig::new().await;
    let (a, r0) = rig.seed_live(60);
    rig.fake.strict_rotation.store(true, Ordering::SeqCst);
    rig.fake.token_delay_ms.store(600, Ordering::SeqCst);
    let (srv, _, _) = rig.server(300);
    let srv = Arc::new(srv);
    let attempt = srv.ensure_fresh_detached();
    let early = tokio::time::timeout(Duration::from_millis(100), attempt).await;
    assert!(early.is_err(), "the caller gave up");

    let mut stored = None;
    for _ in 0..50 {
        let t = rig.tokens().unwrap();
        if t.access_token != a {
            stored = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let t = stored.expect("the rotated tokens were written after the caller left");
    assert_ne!(t.refresh_token.as_deref(), Some(r0.as_str()));
    assert_eq!(rig.refresh_requests(), 1);
    // a later call uses them, with no second refresh
    rig.fake.token_delay_ms.store(0, Ordering::SeqCst);
    assert_eq!(srv.ensure_fresh_detached().await.unwrap(), t.access_token);
    assert_eq!(
        srv.current_token().as_deref(),
        Some(t.access_token.as_str())
    );
    assert_eq!(rig.refresh_requests(), 1);
}

#[tokio::test]
async fn t_s5_short_tokens_are_refused_and_the_stored_ones_stay() {
    let rig = Rig::new().await;
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens(&a, Some(&r), Some(now() - 10));
    let before = rig.tokens_bytes();
    let (srv, _, _) = rig.server(300);
    for body in [
        json!({"access_token": "short-token-15c", "token_type": "Bearer", "expires_in": 3600}),
        json!({"access_token": "fake-access-token-9", "token_type": "Bearer",
               "refresh_token": "short-refresh-1"}),
    ] {
        rig.fake
            .next_token_error
            .lock()
            .unwrap()
            .push_back((200, body));
        let err = srv.ensure_fresh().await.unwrap_err();
        assert!(!matches!(err, AuthFailure::LoginRequired { .. }), "{err:?}");
        assert_eq!(rig.tokens_bytes(), before);
    }
}

#[tokio::test]
async fn t_s5_a_token_in_use_survives_a_flood_of_other_secrets() {
    let rig = Rig::new().await;
    let (a, _) = rig.seed_live(3600);
    let (srv, _, sc) = rig.server(300);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    for i in 0..3000 {
        sc.add_secret(&format!("flood-secret-{i:06}"));
    }
    assert!(
        sc.scrub(&format!("x {a} y")).contains(&a),
        "evicted by the flood"
    );
    // the next ensure_fresh registers the live token again
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    assert!(!sc.scrub(&format!("x {a} y")).contains(&a));
}

#[tokio::test]
async fn t_s7_every_login_required_outcome_empties_the_token_cell() {
    let rig = Rig::new().await;
    let (srv, _, _) = rig.server(300);
    let login_required = |e: &AuthFailure| matches!(e, AuthFailure::LoginRequired { .. });

    // logged out under a running gateway
    let (a, _) = rig.seed_live(3600);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    std::fs::remove_file(rig.dir().join(store::TOKENS_FILE)).unwrap();
    assert!(login_required(&srv.ensure_fresh().await.unwrap_err()));
    assert!(srv.current_token().is_none(), "no tokens");

    // expired without a refresh token
    let (a, _) = rig.seed_live(3600);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    rig.seed_tokens(&a, None, Some(now() - 5));
    assert!(login_required(&srv.ensure_fresh().await.unwrap_err()));
    assert!(srv.current_token().is_none(), "expired, no refresh token");

    // the tokens belong to another url
    let (a, _) = rig.seed_live(3600);
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    rig.seed_tokens_for("http://127.0.0.1:1/other/", &a, None, Some(now() + 3600));
    assert!(login_required(&srv.ensure_fresh().await.unwrap_err()));
    assert!(srv.current_token().is_none(), "url changed");

    // rejected, and no refresh token to replace it
    rig.seed_tokens(&a, None, Some(now() + 3600));
    assert_eq!(srv.ensure_fresh().await.unwrap(), a);
    assert!(login_required(&srv.force_refresh(&a).await.unwrap_err()));
    assert!(srv.current_token().is_none(), "rejected, no refresh token");
}
