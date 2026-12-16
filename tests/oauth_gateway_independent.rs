//! Client OAuth, chunk B: gateway integration tests written from the design (plan sections
//! 5, 6.3 and 8.5), not from the implementation. A whole `Gateway` runs against a fake MCP
//! server (`FakeHttp`) and a fake authorization server (`FakeOAuth`), with a real audit file.

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::{link, FakeOAuth};
use common::*;
use mcp_lazy_gateway::audit::FileAudit;
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config::{LoadOptions, Reloader};
use mcp_lazy_gateway::gateway::{CallArgs, Gateway, LogArgs, ToolsArgs};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::oauth::store::{self, ClientRecord, Tokens};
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
const META: &str = "mcp-lazy-gateway";

struct Rig {
    _d: TmpDir,
    gw: Arc<Gateway>,
    cfg: PathBuf,
    state: PathBuf,
    fake: FakeOAuth,
    web: FakeHttp,
    resource: String,
}

fn dead_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    format!("http://127.0.0.1:{port}/mcp")
}

fn oauth_server(url: &str) -> Value {
    http_server(url, json!({"auth": "oauth"}))
}

impl Rig {
    /// One oauth server `srv` (the fake MCP server) plus the servers of `extra`. The
    /// breaker opens after 2 failures. Nobody is logged in; the fake MCP server accepts the
    /// tokens of the fake AS only and answers 401 with a challenge to anything else.
    async fn build(extra: Value) -> Rig {
        let d = TmpDir::new("ogwi");
        let cfg = d.path("servers.json");
        let state = d.path("state");
        let fake = FakeOAuth::start().await;
        fake.add_client(CLIENT_ID, Some(CLIENT_SECRET), "client_secret_post");
        let web = FakeHttp::start().await;
        let resource = format!("{}/", web.url());
        web.set_prm(
            PRM_PATH,
            json!({"resource": resource, "authorization_servers": [fake.issuer()]}),
        );
        web.set_www_authenticate(Some(&format!(
            "Bearer resource_metadata=\"http://{}{PRM_PATH}\"",
            web.addr
        )));
        link(&web, &fake);
        let mut servers = json!({"srv": oauth_server(&web.url())});
        if let Some(m) = extra.as_object() {
            for (k, v) in m {
                servers[k] = v.clone();
            }
        }
        write600(&cfg, &config_of(servers));
        let knobs = Knobs {
            breaker_threshold: 2,
            oauth: OAuthEnv {
                state_dir: Some(state.clone()),
                insecure_loopback: true,
                lock_timeout: Duration::from_secs(5),
                ..OAuthEnv::default()
            },
            ..Knobs::default()
        };
        let scrubber = Arc::new(Scrubber::new());
        let log = Arc::new(ProfileLog::open(&state, None, scrubber.clone()).unwrap());
        // The fakes are plain http on loopback: the config loader gets the test option.
        let load = LoadOptions {
            allow_loopback_http: true,
        };
        let reloader = Reloader::new_with(cfg.clone(), None, load).unwrap();
        let hash = reloader.snapshot().hash.clone();
        let audit = FileAudit::create(&state, None, &hash, scrubber.clone(), log.clone());
        let audit = Arc::new(audit.unwrap());
        let gw = Gateway::new(reloader, log, scrubber, knobs, audit);
        Rig {
            _d: d,
            gw,
            cfg,
            state,
            fake,
            web,
            resource,
        }
    }

    async fn new() -> Rig {
        Rig::build(json!({})).await
    }

    fn env(&self) -> OAuthEnv {
        OAuthEnv {
            state_dir: Some(self.state.clone()),
            insecure_loopback: true,
            lock_timeout: Duration::from_secs(5),
            ..OAuthEnv::default()
        }
    }

    fn dir(&self, server: &str) -> PathBuf {
        store::server_dir(&self.state, server)
    }

    fn pending_path(&self, server: &str) -> PathBuf {
        self.dir(server).join(store::PENDING_FILE)
    }

    fn rewrite(&self, servers: Value) {
        std::thread::sleep(Duration::from_millis(20));
        write600(&self.cfg, &config_of(servers));
    }

    async fn call(&self, server: &str, args: Value) -> Value {
        self.call_tool(server, "echo", args).await
    }

    async fn call_tool(&self, server: &str, tool: &str, args: Value) -> Value {
        self.gw
            .call(
                CallArgs {
                    server: server.into(),
                    tool: tool.into(),
                    args: args.as_object().cloned(),
                },
                Box::pin(std::future::pending()),
                None,
            )
            .await
    }

    async fn echo(&self) -> Value {
        self.call("srv", json!({"text": "hi"})).await
    }

    fn failures(&self, server: &str) -> u32 {
        let slot = self.gw.slot_for_test(server).expect("slot exists");
        slot.failures()
    }

    // ----- seeding the stores ------------------------------------------------------------

    fn seed_client(&self, server: &str, resource: &str, issuer: &str) {
        let m = self.fake.metadata();
        let c = ClientRecord {
            version: store::VERSION,
            resource: resource.to_string(),
            resource_canon: canon(resource).unwrap(),
            issuer: issuer.to_string(),
            authorization_endpoint: m["authorization_endpoint"].as_str().unwrap().to_string(),
            token_endpoint: m["token_endpoint"].as_str().unwrap().to_string(),
            registration_endpoint: m["registration_endpoint"].as_str().map(str::to_string),
            iss_supported: false,
            metadata_source: "oauth-authorization-server".to_string(),
            client_id: CLIENT_ID.to_string(),
            client_secret: Some(CLIENT_SECRET.to_string()),
            client_secret_expires_at: 0,
            token_endpoint_auth_method: "client_secret_post".to_string(),
            redirect_uri: format!("http://localhost:47613/callback/{server}"),
            registration: "dynamic".to_string(),
            registered_at: store::now_s(),
            needs_reregistration: false,
        };
        store::ensure_dir(&self.dir(server)).unwrap();
        store::write_json(&self.dir(server).join(store::CLIENT_FILE), &c).unwrap();
    }

    fn seed_tokens(&self, server: &str, resource: &str, access: &str, refresh: &str, exp: i64) {
        let t = Tokens {
            version: store::VERSION,
            access_token: access.to_string(),
            refresh_token: Some(refresh.to_string()),
            token_type: "Bearer".to_string(),
            expires_at: Some(exp),
            scope: None,
            issuer: self.fake.issuer(),
            resource: resource.to_string(),
            resource_canon: canon(resource).unwrap(),
            client_id: CLIENT_ID.to_string(),
            obtained_at: store::now_s() - 60,
        };
        store::ensure_dir(&self.dir(server)).unwrap();
        store::write_json(&self.dir(server).join(store::TOKENS_FILE), &t).unwrap();
    }

    /// A pinned client registration and tokens the fake AS knows, for `srv`.
    /// Returns (access, refresh).
    fn login_srv(&self, expires_in: i64) -> (String, String) {
        self.seed_client("srv", &self.resource, &self.fake.issuer());
        let (a, r) = self.fake.mint_pair(CLIENT_ID);
        self.seed_tokens("srv", &self.resource, &a, &r, store::now_s() + expires_in);
        (a, r)
    }

    fn tokens(&self, server: &str) -> Option<Tokens> {
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        store::read_json(&self.dir(server).join(store::TOKENS_FILE), &log).unwrap()
    }

    fn set_expiry(&self, server: &str, at: i64) {
        let mut t = self.tokens(server).unwrap();
        t.expires_at = Some(at);
        store::write_json(&self.dir(server).join(store::TOKENS_FILE), &t).unwrap();
    }

    fn access(&self, server: &str) -> String {
        self.tokens(server).unwrap().access_token
    }

    // ----- the audit file ----------------------------------------------------------------

    fn audit_records(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.state).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("audit-") && name.ends_with(".jsonl") {
                let text = std::fs::read_to_string(e.path()).unwrap();
                for l in text.lines().filter(|l| !l.trim().is_empty()) {
                    out.push(serde_json::from_str(l).unwrap());
                }
            }
        }
        out
    }

    fn audit_of(&self, kind: &str) -> Vec<Value> {
        self.audit_records()
            .into_iter()
            .filter(|r| r["kind"] == kind)
            .collect()
    }

    fn outcomes(&self) -> Vec<String> {
        self.audit_of("call-finished")
            .iter()
            .map(|r| r["data"]["outcome"].as_str().unwrap_or("").to_string())
            .collect()
    }

    async fn mcp_log(&self, kind: &str) -> String {
        let args = LogArgs {
            kind: kind.into(),
            server: None,
            lines: 1000,
            query: None,
            since: None,
        };
        text_of(&self.gw.log(args).await)
    }

    async fn server_entry(&self, name: &str) -> Value {
        let v = json_of(&self.gw.servers().await);
        let list = v["servers"].as_array().unwrap();
        let found = list.iter().find(|s| s["name"] == name);
        found
            .unwrap_or_else(|| panic!("no server {name} in {v}"))
            .clone()
    }

    fn init_count(&self) -> usize {
        self.web.state.inits.load(Ordering::SeqCst)
    }
}

fn st(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn tools_args(server: Option<&str>) -> ToolsArgs {
    ToolsArgs {
        server: server.map(str::to_string),
        names: vec![],
        query: None,
        refresh: false,
    }
}

fn auth_meta(reply: &Value) -> &Value {
    &reply["_meta"][META]["auth"]
}

fn error_class(reply: &Value) -> &str {
    reply["_meta"][META]["errorClass"].as_str().unwrap_or("")
}

fn auth_url(reply: &Value) -> Option<String> {
    let u = &auth_meta(reply)["authorizationUrl"];
    u.as_str().map(str::to_string)
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn secret_in(s: &str) -> bool {
    ["fake-access-", "fake-refresh-", "fake-secret-"]
        .iter()
        .any(|p| s.contains(p))
}

fn assert_auth_error(reply: &Value) {
    assert!(is_error(reply), "{reply}");
    assert_eq!(error_class(reply), "auth", "{reply}");
}

fn assert_no_breaker(reply: &Value) {
    assert!(
        !text_of(reply).contains("circuit breaker"),
        "an auth failure must not open the breaker: {}",
        text_of(reply)
    );
}

// ----- T-G1 valid token -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g1_logged_in_call_succeeds_and_sends_the_bearer_token() {
    let rig = Rig::new().await;
    let (access, _) = rig.login_srv(3600);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert!(text_of(&r).contains("echo:hi"), "{}", text_of(&r));
    assert_eq!(rig.web.executed(), 1);
    let seen = rig.web.auth_seen();
    assert!(!seen.is_empty());
    let want = format!("Bearer {access}");
    let all_ok = seen.iter().all(|a| *a == want);
    assert!(all_ok, "every request carries the token: {seen:?}");
    assert!(
        !rig.pending_path("srv").exists(),
        "a logged-in server starts no login"
    );
    let e = rig.server_entry("srv").await;
    assert_eq!(e["auth"]["type"], "oauth");
    assert_eq!(e["auth"]["state"], "logged-in");
    assert_eq!(rig.failures("srv"), 0);
    assert_eq!(rig.outcomes(), vec!["ok"]);
}

// ----- T-G2 never logged in ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g2_never_logged_in_returns_login_required_with_url_and_reuses_the_login() {
    let rig = Rig::new().await;
    let r = rig.echo().await;
    assert_auth_error(&r);
    let url = auth_url(&r).unwrap_or_else(|| panic!("no authorization URL: {r}"));
    assert!(url.starts_with(&rig.fake.issuer()), "{url}");
    assert!(url.contains("code_challenge="), "{url}");
    let text = text_of(&r);
    let host_line = text
        .lines()
        .find(|l| l.starts_with("auth host:"))
        .unwrap_or_else(|| panic!("no auth host line:\n{text}"));
    assert!(host_line.contains(&rig.fake.host_port()), "{host_line}");
    assert!(text.contains(&url), "the URL is in the text body");
    assert!(text.contains("auth complete"), "{text}");
    let a = auth_meta(&r);
    assert_eq!(a["state"], "login-required");
    assert_eq!(a["reason"], "no-tokens");
    assert_eq!(a["authHost"], rig.fake.host_port());
    assert!(st(&a["completeCommand"]).contains("auth complete"));
    assert!(st(&a["loginCommand"]).contains("auth login srv"));
    assert!(a["expiresInS"].as_u64().unwrap() > 0);

    // a pending login exists, 0600; nothing reached the MCP server as a call
    assert_eq!(mode(&rig.pending_path("srv")), 0o600);
    assert_eq!(rig.web.received(), 0);
    assert_eq!(rig.web.executed(), 0);
    assert_eq!(rig.failures("srv"), 0);
    let starts = rig.audit_of("login-start");
    assert_eq!(starts.len(), 1, "{starts:?}");
    assert_eq!(starts[0]["data"]["origin"], "mcp_call");
    assert_eq!(starts[0]["data"]["server"], "srv");
    assert_eq!(rig.fake.registrations(), 1);
    assert_eq!(rig.outcomes(), vec!["not-sent"]);

    // reused within the TTL: the same URL, no new audit event, no new registration. A
    // refused login must never open the breaker, however often it repeats (threshold is 2).
    for _ in 0..4 {
        let again = rig.echo().await;
        assert_auth_error(&again);
        assert_eq!(auth_url(&again).as_deref(), Some(url.as_str()));
        assert_no_breaker(&again);
    }
    assert_eq!(rig.audit_of("login-start").len(), 1);
    assert_eq!(rig.fake.registrations(), 1);
    assert_eq!(rig.failures("srv"), 0);
    assert_eq!(rig.web.received(), 0);
}

// ----- T-G3 completing the login ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g3_after_complete_login_the_next_call_works_without_restart() {
    let rig = Rig::new().await;
    let r = rig.echo().await;
    let url = auth_url(&r).expect("URL");
    let pasted = rig.fake.approve(&url);
    let rep = complete_login(&rig.env(), &pasted)
        .await
        .unwrap_or_else(|e| panic!("complete failed: {e}"));
    assert_eq!(rep.server, "srv");
    assert!(!rig.pending_path("srv").exists(), "the login is single use");
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert!(text_of(&r).contains("echo:hi"));
    let access = rig.access("srv");
    let seen = rig.web.auth_seen();
    assert!(
        seen.iter().any(|a| *a == format!("Bearer {access}")),
        "{seen:?}"
    );
    assert_eq!(rig.failures("srv"), 0);
    assert_eq!(rig.server_entry("srv").await["auth"]["state"], "logged-in");
}

// ----- T-G4 proactive refresh -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g4_a_token_close_to_expiry_is_refreshed_before_the_call_without_reconnect() {
    let rig = Rig::new().await;
    let (old, _) = rig.login_srv(3600);
    assert!(!is_error(&rig.echo().await));
    assert_eq!(rig.fake.grant_count("refresh_token"), 0);
    let inits = rig.init_count();
    let seen_before = rig.web.auth_seen().len();

    rig.set_expiry("srv", store::now_s() + 60);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    let new = rig.access("srv");
    assert_ne!(new, old);
    assert_eq!(rig.init_count(), inits, "the same connection, a new token");
    let seen = rig.web.auth_seen();
    let after = &seen[seen_before..];
    assert!(!after.is_empty());
    assert!(
        after.iter().all(|a| *a == format!("Bearer {new}")),
        "the old token is never sent after the refresh: {after:?}"
    );
    assert_eq!(rig.failures("srv"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g4b_an_expired_token_is_refreshed_before_the_first_connect() {
    let rig = Rig::new().await;
    let (old, _) = rig.login_srv(3600);
    rig.set_expiry("srv", store::now_s() - 30);
    let e = rig.server_entry("srv").await;
    assert_eq!(e["auth"]["state"], "expired");
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    let new = rig.access("srv");
    assert_ne!(new, old);
    let seen = rig.web.auth_seen();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|a| *a == format!("Bearer {new}")),
        "the expired token never reaches the server: {seen:?}"
    );
    assert_eq!(rig.init_count(), 1);
}

// ----- T-G5 mid-call 401 ------------------------------------------------------------------

async fn mid_call_401(with_challenge: bool) {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    assert!(!is_error(&rig.echo().await));
    if !with_challenge {
        rig.web.set_www_authenticate(None);
    }
    let inits = rig.init_count();
    let received = rig.web.received();
    let executed = rig.web.executed();
    let old = rig.access("srv");
    rig.fake.revoke(&old);

    let r = rig.echo().await;
    assert_auth_error(&r);
    assert!(text_of(&r).contains("did not resend"), "{}", text_of(&r));
    assert_eq!(
        rig.web.received(),
        received + 1,
        "one tools/call, no replay"
    );
    assert_eq!(rig.web.executed(), executed, "the server did not run it");
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_ne!(rig.access("srv"), old, "the token was refreshed");
    assert_eq!(rig.failures("srv"), 0);
    assert_no_breaker(&r);
    assert_eq!(
        rig.outcomes().last().map(String::as_str),
        Some("auth-rejected")
    );

    // the next call reconnects with the new token and succeeds
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert_eq!(rig.init_count(), inits + 1, "a new connection");
    assert_eq!(rig.web.executed(), executed + 1);
    let want = format!("Bearer {}", rig.access("srv"));
    assert_eq!(rig.web.auth_seen().last().unwrap(), &want);
    assert_eq!(rig.failures("srv"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g5_mid_call_401_is_not_replayed_and_is_audited_as_auth_rejected() {
    mid_call_401(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g15_mid_call_401_without_a_challenge_is_still_an_auth_rejection() {
    mid_call_401(false).await;
}

// ----- T-G6 invalid_grant -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6_mid_call_401_with_invalid_grant_gives_login_required_with_url() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    assert!(!is_error(&rig.echo().await));
    let received = rig.web.received();
    let old = rig.access("srv");
    rig.fake.revoke(&old);
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((400, json!({"error": "invalid_grant"})));

    let r = rig.echo().await;
    assert_auth_error(&r);
    let url = auth_url(&r).unwrap_or_else(|| panic!("a URL is expected: {r}"));
    assert!(url.contains("code_challenge="), "{url}");
    assert_eq!(auth_meta(&r)["state"], "login-required");
    assert_eq!(
        rig.web.received(),
        received + 1,
        "one tools/call, no replay"
    );
    assert_eq!(rig.failures("srv"), 0);
    assert!(rig.tokens("srv").is_none(), "the dead tokens are gone");
    assert_eq!(
        rig.outcomes().last().map(String::as_str),
        Some("auth-rejected")
    );
    let fails = rig.audit_of("refresh-failure");
    assert_eq!(fails.len(), 1, "{fails:?}");
    assert_eq!(fails[0]["data"]["server"], "srv");
    assert_eq!(fails[0]["data"]["error"], "invalid_grant");
    assert_eq!(fails[0]["data"]["login_required"], true);
    assert_eq!(rig.audit_of("login-start").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g6b_invalid_grant_at_connect_is_login_required_and_never_trips_the_breaker() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    rig.set_expiry("srv", store::now_s() - 30);
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((400, json!({"error": "invalid_grant"})));
    let r = rig.echo().await;
    assert_auth_error(&r);
    assert!(auth_url(&r).is_some(), "{r}");
    assert_eq!(rig.web.received(), 0, "nothing reached the MCP server");
    assert_eq!(rig.web.executed(), 0);
    assert!(
        rig.web.auth_seen().iter().all(|a| !a.starts_with("Bearer")),
        "the expired token is never sent"
    );
    assert!(rig.tokens("srv").is_none());
    assert_eq!(rig.failures("srv"), 0);
    let fails = rig.audit_of("refresh-failure");
    assert_eq!(fails.len(), 1, "{fails:?}");
    assert_eq!(fails[0]["data"]["login_required"], true);
    for _ in 0..3 {
        let again = rig.echo().await;
        assert_auth_error(&again);
        assert_no_breaker(&again);
    }
    assert_eq!(rig.failures("srv"), 0);
}

// ----- T-G7 connect-time 401 --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7_connect_time_401_is_one_refresh_and_one_reconnect() {
    let rig = Rig::new().await;
    let (old, _) = rig.login_srv(3600);
    rig.fake.revoke(&old);
    let r = rig.echo().await;
    assert!(!is_error(&r), "{r}");
    assert!(text_of(&r).contains("echo:hi"));
    assert_eq!(rig.fake.grant_count("refresh_token"), 1);
    assert_eq!(rig.web.executed(), 1);
    let new = rig.access("srv");
    assert_ne!(new, old);
    let seen = rig.web.auth_seen();
    assert_eq!(
        seen.first().unwrap(),
        &format!("Bearer {old}"),
        "the first try"
    );
    assert_eq!(seen.last().unwrap(), &format!("Bearer {new}"));
    assert_eq!(rig.failures("srv"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g7b_a_server_that_rejects_the_refreshed_token_is_an_auth_error_without_url() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    rig.web.set_token_check(Some(Arc::new(|_: &str| false)));
    for i in 0..4 {
        let r = rig.echo().await;
        assert_auth_error(&r);
        assert!(auth_url(&r).is_none(), "call {i}: {r}");
        assert_no_breaker(&r);
        assert_eq!(rig.failures("srv"), 0, "call {i}");
    }
    assert_eq!(
        rig.fake.grant_count("refresh_token"),
        4,
        "one refresh per attempt"
    );
    assert_eq!(rig.web.executed(), 0);
    assert_eq!(rig.web.received(), 0, "no tools/call was ever sent");
    assert!(!rig.pending_path("srv").exists());
}

// ----- T-G8 insufficient scope ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g8_insufficient_scope_at_connect_is_an_auth_error_naming_the_scopes_setting() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    rig.web.state.forbid_scope.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        let r = rig.echo().await;
        assert_auth_error(&r);
        let t = text_of(&r).to_lowercase();
        assert!(t.contains("insufficient scope"), "{t}");
        assert!(t.contains("oauth.scopes"), "{t}");
        assert_no_breaker(&r);
    }
    assert_eq!(rig.failures("srv"), 0);
    assert_eq!(rig.web.executed(), 0);
}

// ----- T-G9 issuer changed ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_a_changed_issuer_gets_no_url_and_points_to_the_cli() {
    let rig = Rig::new().await;
    rig.seed_client("srv", &rig.resource, "http://127.0.0.1:9/old-issuer/");
    let r = rig.echo().await;
    assert_auth_error(&r);
    assert!(auth_url(&r).is_none(), "{r}");
    let t = text_of(&r);
    assert!(t.contains("auth login srv"), "{t}");
    assert!(!t.contains("authorization URL"), "{t}");
    assert!(
        !rig.pending_path("srv").exists(),
        "no pending login is written"
    );
    assert!(rig.audit_of("login-start").is_empty());
    assert_eq!(rig.web.received(), 0);
    assert_eq!(rig.failures("srv"), 0);
    // repeated: still no URL, still no breaker
    for _ in 0..3 {
        let again = rig.echo().await;
        assert_auth_error(&again);
        assert!(auth_url(&again).is_none());
        assert_no_breaker(&again);
    }
    assert!(!rig.pending_path("srv").exists());
}

// ----- T-G10 url changed ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g10_tokens_are_never_sent_to_a_different_url() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    assert!(!is_error(&rig.echo().await));
    let web2 = FakeHttp::start().await;
    link(&web2, &rig.fake);
    let entry = oauth_server(&web2.url());
    rig.rewrite(json!({"srv": entry}));

    let r = rig.echo().await;
    assert_auth_error(&r);
    assert!(auth_url(&r).is_none(), "{r}");
    assert!(text_of(&r).contains("auth login srv"), "{}", text_of(&r));
    assert!(
        web2.auth_seen().iter().all(|a| !a.starts_with("Bearer")),
        "the token reached another url: {:?}",
        web2.auth_seen()
    );
    assert_eq!(web2.received(), 0);
    assert_eq!(web2.executed(), 0);
    assert!(!rig.pending_path("srv").exists());
    assert_no_breaker(&r);
}

// ----- T-G11 no secret in any output ------------------------------------------------------

fn scan_dir(dir: &Path, hits: &mut Vec<String>, files: &mut usize) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "oauth") {
                continue;
            }
            scan_dir(&p, hits, files);
        } else {
            *files += 1;
            let text = String::from_utf8_lossy(&std::fs::read(&p).unwrap()).to_string();
            if secret_in(&text) {
                hits.push(p.display().to_string());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g11_no_token_or_secret_appears_in_any_reply_log_or_audit_file() {
    let rig = Rig::new().await;
    let mut replies: Vec<Value> = Vec::new();

    // 1. never logged in: dynamic registration (the AS issues a client secret)
    let r = rig.echo().await;
    let url = auth_url(&r).expect("URL");
    replies.push(r);
    let pasted = rig.fake.approve(&url);
    complete_login(&rig.env(), &pasted).await.unwrap();
    // 2. a call with the new token
    replies.push(rig.echo().await);
    // 3. a proactive refresh
    rig.set_expiry("srv", store::now_s() + 60);
    replies.push(rig.echo().await);
    // 4. a mid-call 401, then a reconnect
    rig.fake.revoke(&rig.access("srv"));
    replies.push(rig.echo().await);
    replies.push(rig.echo().await);
    // sanity: the secrets exist where they belong, so that the scan below means something
    let tokens_file = std::fs::read_to_string(rig.dir("srv").join(store::TOKENS_FILE)).unwrap();
    assert!(tokens_file.contains("fake-access-"), "{tokens_file}");
    let client_file = std::fs::read_to_string(rig.dir("srv").join(store::CLIENT_FILE)).unwrap();
    assert!(client_file.contains("fake-secret-"), "{client_file}");
    // 5. a mid-call 401 whose refresh gets invalid_grant
    rig.fake.revoke(&rig.access("srv"));
    rig.fake
        .next_token_error
        .lock()
        .unwrap()
        .push_back((400, json!({"error": "invalid_grant"})));
    let r = rig.echo().await;
    assert!(auth_url(&r).is_some(), "{r}");
    replies.push(r);
    // 6. the other tools
    replies.push(rig.gw.servers().await);
    replies.push(rig.gw.tools(tools_args(Some("srv"))).await);
    assert!(
        rig.audit_of("refresh-failure").len() == 1 && rig.audit_of("login-start").len() == 2,
        "{:?}",
        rig.audit_records()
    );

    for (i, r) in replies.iter().enumerate() {
        assert!(!secret_in(&r.to_string()), "reply {i} leaks a secret: {r}");
    }
    let log_out = rig.mcp_log("log").await;
    let audit_out = rig.mcp_log("audit").await;
    assert!(
        audit_out.contains("login-start"),
        "the audit view is not empty"
    );
    assert!(!secret_in(&log_out), "mcp_log kind=log leaks a secret");
    assert!(!secret_in(&audit_out), "mcp_log kind=audit leaks a secret");
    let mut hits = Vec::new();
    let mut files = 0;
    scan_dir(&rig.state, &mut hits, &mut files);
    assert!(
        files >= 2,
        "the scan saw the profile log and the audit file"
    );
    assert!(hits.is_empty(), "secrets in {hits:?}");
}

// ----- T-G12 mcp_tools --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g12_listing_all_servers_starts_no_login_but_naming_one_does() {
    let rig = Rig::new().await;
    let all = rig.gw.tools(tools_args(None)).await;
    let t = text_of(&all);
    assert!(t.contains("login required"), "{t}");
    assert!(
        !t.contains("authorization URL"),
        "no URL without a named server: {t}"
    );
    assert!(
        !rig.pending_path("srv").exists(),
        "no pending login was created"
    );
    assert!(rig.audit_of("login-start").is_empty());
    assert_eq!(rig.fake.registrations(), 0);
    assert_eq!(rig.failures("srv"), 0);

    let one = rig.gw.tools(tools_args(Some("srv"))).await;
    let t = text_of(&one);
    assert!(t.contains("login required"), "{t}");
    assert!(t.contains("authorization URL: http"), "{t}");
    assert!(rig.pending_path("srv").exists());
    assert_eq!(rig.audit_of("login-start").len(), 1);
}

// ----- T-G13 config change ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g13_changing_oauth_scopes_makes_a_new_slot_generation() {
    let rig = Rig::new().await;
    rig.login_srv(3600);
    assert!(!is_error(&rig.echo().await));
    let g1 = rig.gw.slot_for_test("srv").unwrap().generation();
    let extra = json!({"auth": "oauth", "oauth": {"scopes": ["boards:read"]}});
    let entry = http_server(&rig.web.url(), extra);
    rig.rewrite(json!({"srv": entry}));
    let _ = rig.echo().await;
    let g2 = rig.gw.slot_for_test("srv").unwrap().generation();
    assert!(g2 > g1, "generation {g1} -> {g2}");
}

// ----- T-G14 mcp_servers ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g14_mcp_servers_shows_the_auth_state_and_null_for_other_servers() {
    let plain = http_server("https://example.com/mcp", json!({}));
    let rig = Rig::build(json!({"plain": plain})).await;
    assert!(rig.server_entry("plain").await["auth"].is_null());

    let e = rig.server_entry("srv").await;
    assert_eq!(e["auth"]["type"], "oauth");
    assert_eq!(e["auth"]["state"], "login-required");
    assert_eq!(
        e["state"], "not yet connected",
        "mcp_servers never connects"
    );
    assert_eq!(rig.web.auth_seen().len(), 0);

    let r = rig.echo().await;
    let url = auth_url(&r).expect("URL");
    assert_eq!(
        rig.server_entry("srv").await["auth"]["state"],
        "login-pending"
    );

    let pasted = rig.fake.approve(&url);
    complete_login(&rig.env(), &pasted).await.unwrap();
    let e = rig.server_entry("srv").await;
    assert_eq!(e["auth"]["state"], "logged-in");
    assert_eq!(e["auth"]["refreshToken"], true);
    assert!(e["auth"]["expiresInS"].as_i64().unwrap() > 0);
    assert!(e["auth"]["authHost"].is_string());

    rig.set_expiry("srv", store::now_s() - 5);
    let e = rig.server_entry("srv").await;
    assert_eq!(e["auth"]["state"], "expired");
    assert_eq!(e["auth"]["refreshToken"], true);
    assert!(!secret_in(&e.to_string()));
    assert!(rig.server_entry("plain").await["auth"].is_null());
}

// ----- the breaker still counts transport failures ----------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g16_transport_failures_open_the_breaker_but_auth_failures_do_not() {
    let dead = dead_url();
    let entry = oauth_server(&dead);
    let rig = Rig::build(json!({"dead": entry})).await;
    // auth failures on srv (every token is rejected): never counted
    rig.login_srv(3600);
    rig.web.set_token_check(Some(Arc::new(|_: &str| false)));
    for _ in 0..4 {
        assert_no_breaker(&rig.echo().await);
    }
    assert_eq!(rig.failures("srv"), 0);

    // a valid login for a server nobody listens on: transport failures count
    rig.seed_client("dead", &dead, &rig.fake.issuer());
    let (a, r) = rig.fake.mint_pair(CLIENT_ID);
    rig.seed_tokens("dead", &dead, &a, &r, store::now_s() + 3600);
    for _ in 0..2 {
        let r = rig.call("dead", json!({"text": "hi"})).await;
        assert!(is_error(&r), "{r}");
        assert_ne!(
            error_class(&r),
            "auth",
            "a refused connection is no auth error: {r}"
        );
    }
    assert!(rig.failures("dead") >= 2);
    let r = rig.call("dead", json!({"text": "hi"})).await;
    assert!(
        text_of(&r).contains("circuit breaker open"),
        "{}",
        text_of(&r)
    );
    // the server with auth problems is unaffected
    assert_eq!(rig.failures("srv"), 0);
}
