//! Client OAuth, chunk A: the `auth` and `server add` commands against a fake MCP server and
//! a fake authorization server (plan 8.4). Real binary; temp config and state dirs only.
//!
//! The fixture tokens look like `fake-access-N`, `fake-refresh-N`, `fake-secret-N` and
//! `fake-code-N`; no command output and no audit record may contain any of them.

mod common;

use common::fake_http::FakeHttp;
use common::fake_oauth::{basic_header, pct, FakeOAuth, IssMode};
use common::*;
use mcp_lazy_gateway::oauth::store::{self, ClientRecord};
use mcp_lazy_gateway::oauth::urls::canon;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");
const SWITCH: &str = "MCP_LAZY_GATEWAY_TEST_OAUTH_HTTP_LOOPBACK";
const USERINFO_CANARY: &str = "canary-userinfo-1"; // gitleaks:allow
const QUERY_CANARY: &str = "canary-query-2"; // gitleaks:allow
const PRM_PATH: &str = "/.well-known/oauth-protected-resource/mcp";
const PRM_ROOT: &str = "/.well-known/oauth-protected-resource";

struct Out {
    code: i32,
    out: String,
    err: String,
}

impl Out {
    fn ok(&self) -> &Out {
        assert_eq!(self.code, 0, "stderr: {}", self.err);
        self
    }
    fn fails(&self) -> &Out {
        assert_eq!(self.code, 1, "stdout: {} stderr: {}", self.out, self.err);
        self
    }
}

async fn raw(
    args: Vec<String>,
    stdin: Option<String>,
    switch: bool,
    envs: Vec<(String, String)>,
) -> Out {
    tokio::task::spawn_blocking(move || {
        let mut c = Command::new(BIN);
        c.args(&args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if switch {
            c.env(SWITCH, "1");
        } else {
            c.env_remove(SWITCH);
        }
        for (k, v) in envs {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        if let Some(s) = stdin {
            let mut si = child.stdin.take().unwrap();
            si.write_all(s.as_bytes()).unwrap();
        }
        let o = child.wait_with_output().unwrap();
        Out {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&o.stdout).to_string(),
            err: String::from_utf8_lossy(&o.stderr).to_string(),
        }
    })
    .await
    .unwrap()
}

fn query(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// `redirect` with the parameter `key` replaced (or removed when `val` is `None`).
fn with_param(redirect: &str, key: &str, val: Option<&str>) -> String {
    let u = reqwest::Url::parse(redirect).unwrap();
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut u2 = u.clone();
    {
        let mut q = u2.query_pairs_mut();
        q.clear();
        for (k, v) in &pairs {
            if k == key {
                if let Some(n) = val {
                    q.append_pair(k, n);
                }
            } else {
                q.append_pair(k, v);
            }
        }
    }
    u2.to_string()
}

fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

const BANNED: [&str; 4] = [
    "fake-access-",
    "fake-refresh-",
    "fake-secret-",
    "fake-code-",
];

struct Fx {
    d: TmpDir,
    cfg: PathBuf,
    state: PathBuf,
    web: FakeHttp,
    fake: FakeOAuth,
    /// stdout and stderr of every command run through `cli`.
    transcript: Mutex<String>,
}

impl Fx {
    /// Fakes up, servers.json with one oauth server `srv` whose url is the fake MCP server.
    async fn new() -> Fx {
        let fx = Fx::bare().await;
        fx.write_config(json!({"servers": {"srv": fx.srv_entry(json!({}))}}));
        fx
    }

    /// Fakes up, no servers.json.
    async fn bare() -> Fx {
        let d = TmpDir::new("ocli");
        let cfg = d.path("servers.json");
        let state = d.path("state");
        let web = FakeHttp::start().await;
        let fake = FakeOAuth::start().await;
        let fx = Fx {
            d,
            cfg,
            state,
            web,
            fake,
            transcript: Mutex::new(String::new()),
        };
        fx.set_prm_for_mcp_path();
        // unauthenticated (and any) requests get 401 with the challenge
        fx.web
            .set_token_check(Some(std::sync::Arc::new(|_: &str| false)));
        fx
    }

    fn resource(&self) -> String {
        format!("{}/", self.web.url())
    }

    fn set_prm_for_mcp_path(&self) {
        self.web.set_prm(
            PRM_PATH,
            json!({"resource": self.resource(), "authorization_servers": [self.fake.issuer()]}),
        );
        self.web.set_www_authenticate(Some(&format!(
            "Bearer resource_metadata=\"http://{}{PRM_PATH}\"",
            self.web.addr
        )));
    }

    fn srv_entry(&self, oauth: Value) -> Value {
        let mut e = json!({"transport": "http", "url": self.web.url(), "auth": "oauth"});
        if oauth.as_object().is_some_and(|o| !o.is_empty()) {
            e["oauth"] = oauth;
        }
        e
    }

    fn write_config(&self, v: Value) {
        write600(&self.cfg, &serde_json::to_string_pretty(&v).unwrap());
    }

    async fn run(&self, args: &[&str], stdin: Option<&str>, switch: bool) -> Out {
        let mut all = vec![
            "--config".to_string(),
            self.cfg.display().to_string(),
            "--state-dir".to_string(),
            self.state.display().to_string(),
        ];
        all.extend(args.iter().map(|a| a.to_string()));
        let o = raw(all, stdin.map(str::to_string), switch, vec![]).await;
        let mut t = self.transcript.lock().unwrap();
        t.push_str(&o.out);
        t.push('\n');
        t.push_str(&o.err);
        t.push('\n');
        o
    }

    async fn cli(&self, args: &[&str]) -> Out {
        self.run(args, None, true).await
    }

    async fn login_out(&self) -> Out {
        self.cli(&["auth", "login", "srv"]).await
    }

    /// `auth login srv`, expecting success; returns the authorization URL.
    async fn login(&self) -> String {
        let o = self.login_out().await;
        o.ok();
        auth_url_of(&o.out)
    }

    async fn complete(&self, redirect: &str) -> Out {
        self.cli(&["auth", "complete", redirect]).await
    }

    /// login, approve, complete; returns (authorization URL, redirect).
    async fn full_login(&self) -> (String, String) {
        let url = self.login().await;
        let redirect = self.fake.approve(&url);
        self.complete(&redirect).await.ok();
        (url, redirect)
    }

    fn dir(&self) -> PathBuf {
        store::server_dir(&self.state, "srv")
    }

    fn file(&self, name: &str) -> Option<Value> {
        let p = self.dir().join(name);
        std::fs::read_to_string(p)
            .ok()
            .map(|t| serde_json::from_str(&t).unwrap())
    }

    fn put(&self, name: &str, v: &Value) {
        store::ensure_dir(&self.dir()).unwrap();
        write600(&self.dir().join(name), &serde_json::to_string(v).unwrap());
    }

    fn pending(&self) -> Value {
        self.file("pending.json").expect("pending.json exists")
    }

    fn has(&self, name: &str) -> bool {
        self.dir().join(name).exists()
    }

    fn audit_files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.state)
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        v.retain(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.starts_with("audit-") && n.ends_with(".jsonl")
        });
        v.sort();
        v
    }

    fn audit_text(&self) -> String {
        self.audit_files()
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect::<Vec<_>>()
            .join("")
    }

    /// No token, secret or code (and none of `extra`) in any command output.
    fn assert_outputs_clean(&self, extra: &[&str]) {
        let t = self.transcript.lock().unwrap().clone();
        for b in BANNED.iter().chain(extra.iter()) {
            assert!(!t.contains(b), "{b:?} appears in command output:\n{t}");
        }
    }

    /// No token, secret, code, verifier or state (and none of `extra`) in any audit record,
    /// and every audit file verifies.
    async fn assert_audits_clean(&self, extra: &[&str]) {
        let a = self.audit_text();
        for b in BANNED.iter().chain(extra.iter()) {
            assert!(!a.contains(b), "{b:?} appears in an audit record:\n{a}");
        }
        for f in self.audit_files() {
            assert_eq!(mode(&f), 0o600, "{f:?}");
            let o = raw(
                vec!["audit-verify".into(), f.display().to_string()],
                None,
                true,
                vec![],
            )
            .await;
            o.ok();
        }
    }

    fn token_requests(&self) -> usize {
        self.fake.token_forms.lock().unwrap().len()
    }
}

fn auth_url_of(stdout: &str) -> String {
    stdout
        .lines()
        .find(|l| l.starts_with("http") && l.contains("response_type=code"))
        .unwrap_or_else(|| panic!("no authorization URL in:\n{stdout}"))
        .trim()
        .to_string()
}

// ----- T-C1 happy path (miro-like) -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c1_happy_path_with_server_add() {
    let fx = Fx::bare().await;
    // server add writes servers.json (0600) and prints no secrets
    let web_url = fx.web.url();
    let o = fx
        .cli(&[
            "server",
            "add",
            "srv",
            "--url",
            web_url.as_str(),
            "--auth",
            "oauth",
        ])
        .await;
    o.ok();
    assert!(o.out.contains("added server srv"), "{}", o.out);
    assert_eq!(mode(&fx.cfg), 0o600);
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(&fx.cfg).unwrap()).unwrap();
    assert_eq!(cfg["servers"]["srv"]["auth"], "oauth");
    assert_eq!(cfg["servers"]["srv"]["transport"], "http");
    assert!(
        cfg["servers"]["srv"].get("allow").is_none(),
        "no allow key: every tool is allowed"
    );

    // login
    let o = fx.login_out().await;
    o.ok();
    let url = auth_url_of(&o.out);
    let auth_host_line = o
        .out
        .lines()
        .find(|l| l.starts_with("auth host:"))
        .unwrap_or_else(|| panic!("no auth host line:\n{}", o.out));
    assert!(
        auth_host_line.starts_with(&format!("auth host: {}", fx.fake.host_port())),
        "{auth_host_line}"
    );
    let q = query(&url);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(!q["code_challenge"].is_empty());
    assert!(!q["state"].is_empty());
    assert_eq!(q["resource"], fx.resource(), "the PRM resource, verbatim");
    assert!(
        url.contains(&format!("resource={}", pct(&fx.resource()))),
        "{url}"
    );
    assert_eq!(q["redirect_uri"], "http://localhost:47613/callback/srv");
    assert!(!q.contains_key("scope"), "no scope is known: none is sent");
    assert!(o.out.contains("auth complete"), "{}", o.out);
    assert!(o.out.contains("single use"), "{}", o.out);

    // the pending login and the directories
    let p = fx.pending();
    assert_eq!(mode(&fx.dir().join("pending.json")), 0o600);
    assert_eq!(mode(&fx.dir()), 0o700);
    assert_eq!(mode(&store::root_dir(&fx.state)), 0o700);
    assert_eq!(p["origin"], "cli");
    assert_eq!(
        p["expires_at"].as_i64().unwrap() - p["created_at"].as_i64().unwrap(),
        600
    );
    let verifier = p["verifier"].as_str().unwrap().to_string();
    let state = p["state"].as_str().unwrap().to_string();
    assert_eq!(verifier.len(), 43);
    assert_eq!(state, q["state"]);
    assert_ne!(verifier, state);
    assert!(
        !fx.has("client.json"),
        "a registration is pinned only by a completed login"
    );
    assert!(!fx.has("tokens.json"));

    // DCR body
    let reg = fx.fake.register_bodies.lock().unwrap()[0].clone();
    assert_eq!(
        reg["redirect_uris"],
        json!(["http://localhost:47613/callback/srv"])
    );
    assert_eq!(reg["client_name"], "mcp-lazy-gateway");
    assert_eq!(reg["token_endpoint_auth_method"], "client_secret_post");
    assert!(reg["grant_types"]
        .as_array()
        .unwrap()
        .contains(&json!("refresh_token")));
    assert_eq!(reg["response_types"], json!(["code"]));

    // approve and complete
    let redirect = fx.fake.approve(&url);
    let code = query(&redirect)["code"].clone();
    let o = fx.complete(&redirect).await;
    o.ok();
    assert!(o.out.contains("logged in to srv"), "{}", o.out);
    assert!(o.out.contains("refresh token: yes"), "{}", o.out);
    assert_eq!(mode(&fx.dir().join("tokens.json")), 0o600);
    assert_eq!(mode(&fx.dir().join("client.json")), 0o600);
    assert!(!fx.has("pending.json"), "the pending login is used up");
    let t = fx.file("tokens.json").unwrap();
    assert!(t["access_token"]
        .as_str()
        .unwrap()
        .starts_with("fake-access-"));
    assert!(t["refresh_token"]
        .as_str()
        .unwrap()
        .starts_with("fake-refresh-"));
    assert_eq!(fx.fake.grant_count("authorization_code"), 1);
    let form = fx.fake.token_forms.lock().unwrap()[0].clone();
    assert_eq!(form["code_verifier"], verifier);
    assert_eq!(form["resource"], fx.resource());
    assert_eq!(form["redirect_uri"], "http://localhost:47613/callback/srv");
    let c = fx.file("client.json").unwrap();
    assert_eq!(c["resource"], fx.resource());
    assert_eq!(c["issuer"], fx.fake.issuer());
    assert_eq!(c["registration"], "dynamic");

    // status shows the state, without tokens
    let o = fx.cli(&["auth", "status"]).await;
    o.ok();
    assert!(
        o.out.contains("srv") && o.out.contains("logged in"),
        "{}",
        o.out
    );

    // nothing sensitive anywhere
    fx.assert_outputs_clean(&[code.as_str(), verifier.as_str()]);
    let a = fx.audit_text();
    assert!(
        a.contains("\"kind\":\"login-start\"") && a.contains("\"kind\":\"login-complete\""),
        "{a}"
    );
    assert!(a.contains("\"kind\":\"server-add\""), "{a}");
    assert!(!a.contains(&state), "the state is not audited");
    fx.assert_audits_clean(&[code.as_str(), verifier.as_str()])
        .await;
}

// ----- T-C2 discovery without a challenge header ------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c2_prm_from_the_path_inserted_well_known() {
    let fx = Fx::new().await;
    fx.web.set_www_authenticate(None);
    let url = fx.login().await;
    assert!(url.contains("code_challenge_method=S256"));
    assert!(fx.has("pending.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c2_prm_from_the_root_well_known_when_the_url_has_no_path() {
    let fx = Fx::new().await;
    let root = format!("http://{}", fx.web.addr);
    fx.write_config(
        json!({"servers": {"srv": {"transport": "http", "url": root, "auth": "oauth"}}}),
    );
    fx.web.clear_prm();
    fx.web.set_prm(
        PRM_ROOT,
        json!({"resource": format!("{root}/"), "authorization_servers": [fx.fake.issuer()]}),
    );
    fx.web.set_www_authenticate(None);
    let url = fx.login().await;
    assert_eq!(query(&url)["resource"], format!("{root}/"));
    let redirect = fx.fake.approve(&url);
    fx.complete(&redirect).await.ok();
    assert!(fx.has("tokens.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c2_prm_resource_with_or_without_a_trailing_slash_is_the_same_resource() {
    for slash in [true, false] {
        let fx = Fx::new().await;
        let resource = if slash {
            format!("{}/", fx.web.url())
        } else {
            fx.web.url()
        };
        fx.web.set_prm(
            PRM_PATH,
            json!({"resource": resource, "authorization_servers": [fx.fake.issuer()]}),
        );
        let url = fx.login().await;
        assert_eq!(
            query(&url)["resource"],
            resource,
            "the string is sent verbatim"
        );
    }
}

// ----- T-C3 / T-C4 no discovery, no 401 ----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c3_no_oauth_discovery_is_an_error_and_leaves_no_files() {
    let fx = Fx::new().await;
    fx.web.set_www_authenticate(None);
    fx.web.clear_prm();
    let o = fx.login_out().await;
    o.fails();
    assert!(o.err.contains("no OAuth discovery"), "{}", o.err);
    assert!(
        o.err.contains(PRM_PATH) && o.err.contains(PRM_ROOT),
        "tried URLs are named: {}",
        o.err
    );
    assert!(o.err.contains("direct connection"), "{}", o.err);
    for f in ["client.json", "pending.json", "tokens.json"] {
        assert!(!fx.has(f), "{f}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c4_a_server_that_does_not_ask_for_authorization_is_an_error() {
    let fx = Fx::new().await;
    fx.web.set_token_check(None);
    let o = fx.login_out().await;
    o.fails();
    assert!(
        o.err.contains("without asking for authorization"),
        "{}",
        o.err
    );
    assert!(!fx.has("pending.json"));
}

// ----- T-C5 OpenID metadata only -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c5_openid_configuration_is_used_when_rfc8414_is_absent() {
    let fx = Fx::new().await;
    fx.fake.serve_8414.store(false, Ordering::SeqCst);
    fx.full_login().await;
    assert_eq!(
        fx.file("client.json").unwrap()["metadata_source"],
        "openid-configuration"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c5_rfc8414_is_the_source_when_both_exist() {
    let fx = Fx::new().await;
    fx.full_login().await;
    assert_eq!(
        fx.file("client.json").unwrap()["metadata_source"],
        "oauth-authorization-server"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c5_no_metadata_at_all_is_an_error() {
    let fx = Fx::new().await;
    fx.fake.serve_8414.store(false, Ordering::SeqCst);
    fx.fake.serve_oidc.store(false, Ordering::SeqCst);
    let o = fx.login_out().await;
    o.fails();
    assert!(
        o.err.contains("no authorization server metadata"),
        "{}",
        o.err
    );
    assert!(!fx.has("pending.json"));
}

// ----- T-C6 resource mismatch --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c6_a_different_resource_is_refused_naming_both() {
    let fx = Fx::new().await;
    let other = "http://127.0.0.1:1/other";
    fx.web.set_prm(
        PRM_PATH,
        json!({"resource": other, "authorization_servers": [fx.fake.issuer()]}),
    );
    let o = fx.login_out().await;
    o.fails();
    assert!(o.err.contains(other), "{}", o.err);
    assert!(o.err.contains(&fx.web.url()), "{}", o.err);
    assert!(!fx.has("pending.json"));
    assert_eq!(fx.fake.registrations(), 0, "nothing was registered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c6_a_prefix_or_a_sibling_path_is_not_the_same_resource() {
    let fx = Fx::new().await;
    let addr = fx.web.addr;
    for bad in [
        format!("http://{addr}/"),
        format!("http://{addr}"),
        format!("http://{addr}/mcp2"),
        format!("http://{addr}/mcp/x"),
    ] {
        fx.web.set_prm(
            PRM_PATH,
            json!({"resource": bad, "authorization_servers": [fx.fake.issuer()]}),
        );
        fx.login_out().await.fails();
        assert!(!fx.has("pending.json"), "resource {bad}");
    }
    assert_eq!(fx.fake.registrations(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c6_a_missing_resource_or_authorization_servers_is_refused() {
    let fx = Fx::new().await;
    fx.web.set_prm(
        PRM_PATH,
        json!({"authorization_servers": [fx.fake.issuer()]}),
    );
    fx.login_out().await.fails();
    fx.web.set_prm(PRM_PATH, json!({"resource": fx.resource()}));
    fx.login_out().await.fails();
    fx.web.set_prm(
        PRM_PATH,
        json!({"resource": fx.resource(), "authorization_servers": []}),
    );
    fx.login_out().await.fails();
    assert!(!fx.has("pending.json"));
}

// ----- T-C7 issuer mismatch in AS metadata -------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c7_as_metadata_issuer_must_match_the_prm_entry() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"issuer": "http://127.0.0.1:1/"}));
    let o = fx.login_out().await;
    o.fails();
    assert!(o.err.contains("issuer mismatch"), "{}", o.err);
    assert!(!fx.has("pending.json"));
    assert_eq!(fx.fake.registrations(), 0);
}

// ----- T-C8 PKCE S256 ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c8_missing_or_plain_only_pkce_is_refused() {
    for patch in [
        json!({"code_challenge_methods_supported": null}),
        json!({"code_challenge_methods_supported": ["plain"]}),
        json!({"code_challenge_methods_supported": []}),
    ] {
        let fx = Fx::new().await;
        fx.fake.patch_metadata(patch.clone());
        let o = fx.login_out().await;
        o.fails();
        assert!(o.err.contains("S256"), "{patch}: {}", o.err);
        assert!(!fx.has("pending.json"));
        assert_eq!(fx.fake.registrations(), 0, "{patch}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c8_s256_among_other_methods_is_fine() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"code_challenge_methods_supported": ["plain", "S256"]}));
    let url = fx.login().await;
    assert_eq!(query(&url)["code_challenge_method"], "S256");
}

// ----- T-C9 https only ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c9_an_http_endpoint_to_a_dns_name_is_refused_even_with_the_test_switch() {
    for key in [
        "token_endpoint",
        "authorization_endpoint",
        "registration_endpoint",
    ] {
        let fx = Fx::new().await;
        fx.fake
            .patch_metadata(json!({ key: "http://example.com/x" }));
        let o = fx.login_out().await;
        o.fails();
        assert!(o.err.contains("https"), "{key}: {}", o.err);
        assert!(!fx.has("pending.json"), "{key}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c9_a_localhost_dns_name_is_refused_even_with_the_test_switch() {
    let fx = Fx::new().await;
    let port = fx.fake.addr().port();
    fx.fake
        .patch_metadata(json!({"token_endpoint": format!("http://localhost:{port}/token")}));
    fx.login_out().await.fails();
    assert!(!fx.has("pending.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_s1_an_endpoint_with_a_line_break_or_other_hidden_bytes_is_refused() {
    let port = Fx::new().await.fake.addr().port();
    for bad in [
        format!("http://127.0.0.1:{port}/authorize\nWARNING: forged line"),
        format!("http://127.0.0.1:{port}/authori\tze"),
        format!("http://127.0.0.1:{port}/authorize x"),
        format!("http://127.0.0.1:{port}/authorize\\y"),
        format!("http://127.0.0.1:{port}/authorize\u{202e}"),
    ] {
        let fx = Fx::new().await;
        fx.fake
            .patch_metadata(json!({ "authorization_endpoint": bad }));
        let o = fx.login_out().await;
        o.fails();
        assert!(!o.err.contains("\nWARNING: forged"), "{:?}", o.err);
        assert!(!o.out.contains("forged"), "{:?}", o.out);
        assert!(!fx.has("pending.json"), "{bad:?}");
        assert_eq!(fx.fake.registrations(), 0, "{bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_s2_hosts_other_than_the_auth_host_are_named_with_a_warning() {
    let fx = Fx::new().await;
    // the token endpoint is on another host (here: another port)
    fx.fake
        .patch_metadata(json!({"token_endpoint": "http://127.0.0.1:9/token"}));
    let o = fx.login_out().await;
    o.ok();
    let url = auth_url_of(&o.out);
    assert!(o.out.contains("\ntoken host: 127.0.0.1:9\n"), "{}", o.out);
    assert!(
        o.out
            .contains("\nWARNING: the authorization endpoint (127.0.0.1:"),
        "{}",
        o.out
    );
    assert!(
        !o.out.contains("issuer host:"),
        "the issuer is on the auth host: {}",
        o.out
    );
    let at = |needle: &str| o.out.find(needle).unwrap();
    assert!(at("token host:") < at(&url), "gateway lines come first");

    // all on one host: no extra lines
    let fx = Fx::new().await;
    let o = fx.login_out().await;
    o.ok();
    assert!(
        !o.out.contains("token host:") && !o.out.contains("issuer host:"),
        "{}",
        o.out
    );
    assert!(!o.out.contains("WARNING"), "{}", o.out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_s3_the_hint_gives_the_address_through_a_quoted_heredoc() {
    let fx = Fx::new().await;
    let o = fx.login_out().await;
    o.ok();
    assert!(
        o.out
            .contains(" auth complete - <<'EOF'\n<that address>\nEOF\n"),
        "{}",
        o.out
    );
    assert!(o.out.contains("untrusted"), "{}", o.out);
    assert!(!o.out.contains("auth complete '"), "{}", o.out);
}

// ----- T-C10 client authentication methods -------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c10a_none_is_requested_when_the_server_lists_it() {
    let fx = Fx::new().await;
    fx.fake.patch_metadata(
        json!({"token_endpoint_auth_methods_supported": ["none", "client_secret_post"]}),
    );
    fx.full_login().await;
    let reg = fx.fake.register_bodies.lock().unwrap()[0].clone();
    assert_eq!(reg["token_endpoint_auth_method"], "none");
    let form = fx.fake.token_forms.lock().unwrap()[0].clone();
    assert!(form.contains_key("client_id"));
    assert!(!form.contains_key("client_secret"));
    assert_eq!(fx.fake.token_auth_headers.lock().unwrap()[0], "");
    assert_eq!(
        fx.file("client.json").unwrap()["token_endpoint_auth_method"],
        "none"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c10a_none_is_requested_when_the_server_lists_no_methods() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"token_endpoint_auth_methods_supported": null}));
    fx.full_login().await;
    let reg = fx.fake.register_bodies.lock().unwrap()[0].clone();
    assert_eq!(reg["token_endpoint_auth_method"], "none");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c10b_client_secret_post_is_used_and_the_secret_stays_out_of_the_output() {
    let fx = Fx::new().await;
    fx.full_login().await;
    let reg = fx.fake.register_bodies.lock().unwrap()[0].clone();
    assert_eq!(reg["token_endpoint_auth_method"], "client_secret_post");
    let c = fx.file("client.json").unwrap();
    let secret = c["client_secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("fake-secret-"));
    assert_eq!(c["token_endpoint_auth_method"], "client_secret_post");
    let form = fx.fake.token_forms.lock().unwrap()[0].clone();
    assert_eq!(form["client_secret"], secret);
    assert_eq!(form["client_id"], c["client_id"].as_str().unwrap());
    assert_eq!(fx.fake.token_auth_headers.lock().unwrap()[0], "");
    for args in [&["auth", "status"][..], &["auth", "status", "srv"][..]] {
        fx.cli(args).await.ok();
    }
    fx.assert_outputs_clean(&[secret.as_str()]);
    fx.assert_audits_clean(&[secret.as_str()]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c10c_client_secret_basic_sends_a_correct_authorization_header() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"token_endpoint_auth_methods_supported": ["client_secret_basic"]}));
    fx.full_login().await;
    let reg = fx.fake.register_bodies.lock().unwrap()[0].clone();
    assert_eq!(reg["token_endpoint_auth_method"], "client_secret_basic");
    let c = fx.file("client.json").unwrap();
    let want = basic_header(
        c["client_id"].as_str().unwrap(),
        c["client_secret"].as_str().unwrap(),
    );
    assert_eq!(fx.fake.token_auth_headers.lock().unwrap()[0], want);
    let form = fx.fake.token_forms.lock().unwrap()[0].clone();
    assert!(
        !form.contains_key("client_secret"),
        "the secret is not in the body"
    );
}

// ----- T-C11 DCR and localhost -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c11_dcr_rejecting_localhost_is_retried_with_127_0_0_1() {
    let fx = Fx::new().await;
    fx.fake
        .dcr_reject_hosts
        .lock()
        .unwrap()
        .push("localhost".to_string());
    let url = fx.login().await;
    assert_eq!(fx.fake.registrations(), 2);
    let bodies = fx.fake.register_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies[0]["redirect_uris"],
        json!(["http://localhost:47613/callback/srv"])
    );
    assert_eq!(
        bodies[1]["redirect_uris"],
        json!(["http://127.0.0.1:47613/callback/srv"])
    );
    assert_eq!(
        query(&url)["redirect_uri"],
        "http://127.0.0.1:47613/callback/srv"
    );
    assert_eq!(
        fx.pending()["redirect_uri"],
        "http://127.0.0.1:47613/callback/srv"
    );
    let redirect = fx.fake.approve(&url);
    assert!(
        redirect.starts_with("http://127.0.0.1:47613/callback/srv?"),
        "{redirect}"
    );
    fx.complete(&redirect).await.ok();
    assert!(fx.has("tokens.json"));
    assert_eq!(
        fx.file("client.json").unwrap()["redirect_uri"],
        "http://127.0.0.1:47613/callback/srv"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c11_a_configured_redirect_uri_is_never_replaced() {
    let fx = Fx::new().await;
    fx.write_config(json!({"servers": {"srv": fx.srv_entry(json!({"redirect_uri": "http://localhost:47613/callback"}))}}));
    fx.fake
        .dcr_reject_hosts
        .lock()
        .unwrap()
        .push("localhost".to_string());
    let o = fx.login_out().await;
    o.fails();
    assert_eq!(
        fx.fake.registrations(),
        1,
        "no fallback when redirect_uri is configured"
    );
    assert!(!fx.has("pending.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c11_a_configured_redirect_uri_is_used() {
    let fx = Fx::new().await;
    fx.write_config(json!({"servers": {"srv": fx.srv_entry(json!({"redirect_uri": "http://127.0.0.1:50123/cb"}))}}));
    let url = fx.login().await;
    assert_eq!(query(&url)["redirect_uri"], "http://127.0.0.1:50123/cb");
    assert_eq!(
        fx.fake.register_bodies.lock().unwrap()[0]["redirect_uris"],
        json!(["http://127.0.0.1:50123/cb"])
    );
    let redirect = fx.fake.approve(&url);
    fx.complete(&redirect).await.ok();
}

// ----- T-C12 static client -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c12_no_registration_endpoint_and_no_client_id_names_the_option() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"registration_endpoint": null}));
    let o = fx.login_out().await;
    o.fails();
    assert!(o.err.contains("oauth.client_id"), "{}", o.err);
    assert!(!fx.has("pending.json"));
    assert_eq!(fx.fake.registrations(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c12_a_static_client_id_needs_no_registration() {
    let fx = Fx::new().await;
    fx.fake.add_static_client("static-client");
    fx.write_config(
        json!({"servers": {"srv": fx.srv_entry(json!({"client_id": "static-client"}))}}),
    );
    let url = fx.login().await;
    assert_eq!(
        fx.fake.registrations(),
        0,
        "no DCR for a static client, even with an endpoint"
    );
    assert_eq!(query(&url)["client_id"], "static-client");
    let redirect = fx.fake.approve(&url);
    fx.complete(&redirect).await.ok();
    assert_eq!(fx.fake.registrations(), 0);
    let c = fx.file("client.json").unwrap();
    assert_eq!(c["registration"], "static");
    assert_eq!(c["token_endpoint_auth_method"], "none");
    let form = fx.fake.token_forms.lock().unwrap()[0].clone();
    assert_eq!(form["client_id"], "static-client");
    assert!(!form.contains_key("client_secret"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c12_a_static_client_works_without_a_registration_endpoint() {
    let fx = Fx::new().await;
    fx.fake.add_static_client("static-client");
    fx.fake
        .patch_metadata(json!({"registration_endpoint": null}));
    fx.write_config(
        json!({"servers": {"srv": fx.srv_entry(json!({"client_id": "static-client"}))}}),
    );
    fx.full_login().await;
    assert!(fx.has("tokens.json"));
}

// ----- scopes ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c_scopes_come_from_config_then_challenge_then_prm() {
    let fx = Fx::new().await;
    let prm = json!({"resource": fx.resource(), "authorization_servers": [fx.fake.issuer()],
                     "scopes_supported": ["p1", "p2"]});
    // 1. the PRM's scopes_supported
    fx.web.set_prm(PRM_PATH, prm.clone());
    assert_eq!(query(&fx.login().await)["scope"], "p1 p2");
    // 2. the challenge's scope wins over the PRM
    fx.web.set_www_authenticate(Some(&format!(
        "Bearer resource_metadata=\"http://{}{PRM_PATH}\", scope=\"c1\"",
        fx.web.addr
    )));
    assert_eq!(query(&fx.login().await)["scope"], "c1");
    // 3. the config wins over both
    fx.write_config(
        json!({"servers": {"srv": fx.srv_entry(json!({"scopes": ["x:read", "x:write"]}))}}),
    );
    assert_eq!(query(&fx.login().await)["scope"], "x:read x:write");
}

// ----- T-C13 state mismatch ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c13_a_state_mismatch_consumes_nothing() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let bad = with_param(&redirect, "state", Some("not-the-state"));
    let o = fx.complete(&bad).await;
    o.fails();
    assert!(o.err.contains("no pending login matches"), "{}", o.err);
    assert_eq!(fx.token_requests(), 0);
    assert!(fx.has("pending.json"), "nothing was consumed");
    // a missing state is refused too
    let o = fx.complete(&with_param(&redirect, "state", None)).await;
    o.fails();
    assert!(fx.has("pending.json"));
    // the real redirect still completes
    fx.complete(&redirect).await.ok();
    assert!(fx.has("tokens.json"));
    assert_eq!(fx.fake.grant_count("authorization_code"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c13_the_client_record_is_written_before_the_tokens() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    assert!(!fx.has("client.json"), "a dynamic registration is pending");
    // tokens.json cannot be written: a directory sits where the file goes
    std::fs::create_dir(fx.dir().join("tokens.json")).unwrap();
    fx.complete(&redirect).await.fails();
    assert!(
        fx.file("client.json").is_some(),
        "the registration is stored even when the tokens cannot be"
    );
    assert!(fx.dir().join("tokens.json").is_dir());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c13_repeated_parameters_are_refused() {
    let fx = Fx::new().await;
    *fx.fake.iss_mode.lock().unwrap() = IssMode::Correct;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    for extra in [
        "code=fake-code-evil",
        "state=other",
        "iss=http://evil.example.com/",
    ] {
        let o = fx.complete(&format!("{redirect}&{extra}")).await;
        o.fails();
        assert_eq!(fx.token_requests(), 0, "{extra}");
    }
    fx.complete(&redirect).await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c13_junk_is_refused_without_being_echoed() {
    let fx = Fx::new().await;
    fx.login().await;
    let junk = "this-is-not-a-url canary-junk-3"; // gitleaks:allow
    let o = fx.complete(junk).await;
    o.fails();
    assert!(
        !o.err.contains("canary-junk-3") && !o.out.contains("canary-junk-3"),
        "{}",
        o.err
    );
    assert!(fx.has("pending.json"));
}

// ----- T-C14 expired -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c14_an_expired_pending_login_is_refused_and_removed() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let mut p = fx.pending();
    p["expires_at"] = json!(now_s() - 1);
    fx.put("pending.json", &p);
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("expired"), "{}", o.err);
    assert!(!fx.has("pending.json"), "the pending login is gone");
    assert_eq!(fx.token_requests(), 0);
    assert!(
        fx.audit_text().contains("\"reason\":\"expired\""),
        "{}",
        fx.audit_text()
    );
    // and the same redirect cannot be used again
    fx.complete(&redirect).await.fails();
    assert_eq!(fx.token_requests(), 0);
}

// ----- T-C15 reuse -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c15_a_pending_login_works_once() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    fx.complete(&redirect).await.ok();
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("no pending login"), "{}", o.err);
    assert_eq!(fx.fake.grant_count("authorization_code"), 1);
}

// ----- T-C16 / T-C17 / T-C18 iss -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c16_a_wrong_iss_is_refused_before_any_token_request() {
    let fx = Fx::new().await;
    *fx.fake.iss_mode.lock().unwrap() = IssMode::Wrong;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("issuer mismatch"), "{}", o.err);
    assert_eq!(fx.token_requests(), 0);
    assert!(!fx.has("pending.json"), "the pending login is consumed");
    assert!(!fx.has("tokens.json"));
    assert!(
        fx.audit_text().contains("\"reason\":\"iss-mismatch\""),
        "{}",
        fx.audit_text()
    );
    fx.complete(&redirect).await.fails();
    assert_eq!(fx.token_requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c17_iss_is_required_when_the_server_advertises_it() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"authorization_response_iss_parameter_supported": true}));
    *fx.fake.iss_mode.lock().unwrap() = IssMode::Omit;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("iss"), "{}", o.err);
    assert_eq!(fx.token_requests(), 0);
    assert!(!fx.has("pending.json"));
    assert!(
        fx.audit_text().contains("\"reason\":\"iss-missing\""),
        "{}",
        fx.audit_text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c17_a_correct_iss_is_accepted_when_advertised() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"authorization_response_iss_parameter_supported": true}));
    *fx.fake.iss_mode.lock().unwrap() = IssMode::Correct;
    fx.full_login().await;
    assert!(fx.has("tokens.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c17_a_wrong_iss_is_refused_when_advertised_too() {
    let fx = Fx::new().await;
    fx.fake
        .patch_metadata(json!({"authorization_response_iss_parameter_supported": true}));
    *fx.fake.iss_mode.lock().unwrap() = IssMode::Wrong;
    let url = fx.login().await;
    fx.complete(&fx.fake.approve(&url)).await.fails();
    assert_eq!(fx.token_requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c18_no_iss_is_fine_when_not_advertised_and_a_correct_one_too() {
    for mode in [IssMode::Omit, IssMode::Correct] {
        let fx = Fx::new().await;
        *fx.fake.iss_mode.lock().unwrap() = mode;
        fx.full_login().await;
        assert!(fx.has("tokens.json"), "{mode:?}");
    }
}

// ----- T-C19 / T-C20 error responses -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c19_a_denied_login_reports_the_error_with_a_capped_description() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.deny(&url);
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("access_denied"), "{}", o.err);
    assert!(
        o.err.contains(&"d".repeat(100)),
        "the description is shown: {}",
        o.err
    );
    assert!(
        !o.err.contains(&"d".repeat(250)),
        "the description is capped at 200: {}",
        o.err
    );
    assert_eq!(fx.token_requests(), 0);
    assert!(
        fx.audit_text().contains("\"reason\":\"as-error\""),
        "{}",
        fx.audit_text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c20_a_token_error_is_truncated_and_never_echoes_the_code() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let code = query(&redirect)["code"].clone();
    fx.fake.next_token_error.lock().unwrap().push_back((
        400,
        json!({"error": "invalid_grant",
               "error_description": format!("the code {code} is bad {}", "e".repeat(1000))}),
    ));
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(o.err.contains("invalid_grant"), "{}", o.err);
    assert!(!o.err.contains(&code), "{}", o.err);
    assert!(!o.err.contains(&"e".repeat(250)), "{}", o.err);
    assert!(o.err.chars().count() < 600, "{}", o.err.chars().count());
    fx.assert_outputs_clean(&[code.as_str()]);
    fx.assert_audits_clean(&[code.as_str()]).await;
    assert!(
        fx.audit_text().contains("\"reason\":\"token-error\""),
        "{}",
        fx.audit_text()
    );
    assert!(!fx.has("tokens.json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c20_a_bad_token_response_is_refused_without_leaking_it() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    fx.fake.next_token_error.lock().unwrap().push_back((
        200,
        json!({"access_token": "fake-access-mac-9", "token_type": "mac", "expires_in": 60}),
    ));
    let o = fx.complete(&redirect).await;
    o.fails();
    assert!(!fx.has("tokens.json"));
    fx.assert_outputs_clean(&[]);
    assert!(
        fx.audit_text()
            .contains("\"reason\":\"bad-token-response\""),
        "{}",
        fx.audit_text()
    );
}

// ----- T-C21 redirect address --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c21_a_pasted_url_must_be_the_redirect_address() {
    for what in ["port", "path", "other-server", "host"] {
        let fx = Fx::new().await;
        let url = fx.login().await;
        let redirect = fx.fake.approve(&url);
        let bad = match what {
            "port" => redirect.replacen("localhost:47613", "localhost:47614", 1),
            "path" => redirect.replacen("/callback/srv?", "/other?", 1),
            // the mix-up: the address of a login of another server
            "other-server" => redirect.replacen("/callback/srv?", "/callback/other?", 1),
            _ => redirect.replacen("localhost", "evil.example.com", 1),
        };
        assert_ne!(bad, redirect, "{what}");
        let o = fx.complete(&bad).await;
        o.fails();
        assert!(o.err.contains("redirect address"), "{what}: {}", o.err);
        assert_eq!(fx.token_requests(), 0, "{what}");
        assert!(
            fx.audit_text().contains("\"reason\":\"redirect-mismatch\""),
            "{what}"
        );
        // the login request was matched by its state, so it is used up
        assert!(!fx.has("pending.json"), "{what}");
    }
}

// ----- T-C22 stdin -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c22_complete_reads_the_address_from_stdin() {
    let fx = Fx::new().await;
    let url = fx.login().await;
    let redirect = fx.fake.approve(&url);
    let o = fx
        .run(
            &["auth", "complete", "-"],
            Some(&format!("{redirect}\n")),
            true,
        )
        .await;
    o.ok();
    assert!(o.out.contains("logged in to srv"), "{}", o.out);
    assert!(fx.has("tokens.json"));
    fx.assert_outputs_clean(&[]);
}

// ----- T-C23 a second login ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c23_a_second_login_replaces_the_first() {
    let fx = Fx::new().await;
    let o1 = fx.login_out().await;
    o1.ok();
    assert!(
        !o1.out.contains("replaces an earlier pending login"),
        "{}",
        o1.out
    );
    let url1 = auth_url_of(&o1.out);
    let o2 = fx.login_out().await;
    o2.ok();
    assert!(
        o2.out.contains("replaces an earlier pending login"),
        "{}",
        o2.out
    );
    let url2 = auth_url_of(&o2.out);
    assert_ne!(query(&url1)["state"], query(&url2)["state"]);
    assert_eq!(
        fx.fake.registrations(),
        1,
        "repeated logins do not register again"
    );
    // the first URL's state no longer works
    let r1 = fx.fake.approve(&url1);
    let o = fx.complete(&r1).await;
    o.fails();
    assert!(o.err.contains("no pending login"), "{}", o.err);
    assert!(fx.has("pending.json"));
    // the second does
    fx.complete(&fx.fake.approve(&url2)).await.ok();
    assert!(fx.has("tokens.json"));
}

// ----- T-C24 logout ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c24_logout_deletes_tokens_and_pending_and_keeps_the_client() {
    let fx = Fx::new().await;
    fx.full_login().await;
    fx.login().await; // a pending login next to the tokens
    assert!(fx.has("tokens.json") && fx.has("pending.json") && fx.has("client.json"));
    let o = fx.cli(&["auth", "logout", "srv"]).await;
    o.ok();
    assert!(o.out.contains("logged out of srv locally"), "{}", o.out);
    assert!(o.out.contains("not contacted"), "{}", o.out);
    assert!(!fx.has("tokens.json") && !fx.has("pending.json"));
    assert!(fx.has("client.json"));
    // forget the client too
    fx.full_login().await;
    let o = fx.cli(&["auth", "logout", "srv", "--forget-client"]).await;
    o.ok();
    assert!(
        o.out.contains("client registration and issuer pin deleted"),
        "{}",
        o.out
    );
    assert!(!fx.has("tokens.json") && !fx.has("pending.json") && !fx.has("client.json"));
    let a = fx.audit_text();
    assert_eq!(a.matches("\"kind\":\"logout\"").count(), 2, "{a}");
    assert!(
        a.contains("\"forget_client\":true") && a.contains("\"forget_client\":false"),
        "{a}"
    );
    fx.assert_outputs_clean(&[]);
    fx.assert_audits_clean(&[]).await;
}

// ----- T-C25 status ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c25_status_lines_for_every_state() {
    let fx = Fx::new().await;
    fx.write_config(json!({"servers": {
        "srv": fx.srv_entry(json!({})),
        "plain": {"transport": "http", "url": "https://mcp.example.com/mcp"}
    }}));
    // login required
    let o = fx.cli(&["auth", "status"]).await;
    o.ok();
    assert!(
        o.out.contains("state dir:") && o.out.contains(&fx.state.display().to_string()),
        "{}",
        o.out
    );
    assert!(
        o.out.contains("srv") && o.out.contains("login required"),
        "{}",
        o.out
    );
    assert!(
        !o.out.contains("plain"),
        "only oauth servers are listed: {}",
        o.out
    );
    // pending
    fx.login().await;
    let o = fx.cli(&["auth", "status", "srv"]).await;
    o.ok();
    assert!(o.out.contains("login pending"), "{}", o.out);
    assert!(
        o.out.contains(&fx.fake.host_port()),
        "the auth host is shown: {}",
        o.out
    );
    // logged in
    fx.full_login().await;
    let o = fx.cli(&["auth", "status", "srv"]).await;
    o.ok();
    assert!(
        o.out.contains("logged in") && o.out.contains("refresh token: yes"),
        "{}",
        o.out
    );
    assert!(o.out.contains("expires in"), "{}", o.out);
    // expired, with a refresh token
    let mut t = fx.file("tokens.json").unwrap();
    t["expires_at"] = json!(now_s() - 100);
    fx.put("tokens.json", &t);
    let o = fx.cli(&["auth", "status", "srv"]).await;
    o.ok();
    assert!(o.out.contains("expired"), "{}", o.out);
    // expired, no refresh token
    t["refresh_token"] = Value::Null;
    fx.put("tokens.json", &t);
    let o = fx.cli(&["auth", "status", "srv"]).await;
    o.ok();
    assert!(o.out.contains("login required"), "{}", o.out);
    fx.assert_outputs_clean(&[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c25_status_writes_no_audit_and_needs_no_network() {
    let fx = Fx::new().await;
    fx.full_login().await;
    let before = fx.audit_files().len();
    let reqs = (
        fx.fake.registrations(),
        fx.token_requests(),
        fx.web.auth_seen().len(),
    );
    fx.cli(&["auth", "status"]).await.ok();
    assert_eq!(
        fx.audit_files().len(),
        before,
        "status writes no audit file"
    );
    assert_eq!(
        (
            fx.fake.registrations(),
            fx.token_requests(),
            fx.web.auth_seen().len()
        ),
        reqs
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c25_non_oauth_and_unknown_servers_are_errors() {
    let fx = Fx::new().await;
    fx.write_config(json!({"servers": {
        "srv": fx.srv_entry(json!({})),
        "plain": {"transport": "http", "url": "https://mcp.example.com/mcp"}
    }}));
    for args in [
        vec!["auth", "status", "plain"],
        vec!["auth", "status", "nope"],
        vec!["auth", "login", "plain"],
        vec!["auth", "login", "nope"],
        vec!["auth", "logout", "plain"],
        vec!["auth", "logout", "nope"],
    ] {
        let o = fx.cli(&args).await;
        assert_eq!(o.code, 1, "{args:?}: {}{}", o.out, o.err);
    }
    assert!(!fx.state.join("oauth").join("plain").exists());
}

// ----- T-C26 server add --------------------------------------------------------------------

struct Sx {
    d: TmpDir,
    cfg: PathBuf,
    state: PathBuf,
}

impl Sx {
    fn new() -> Sx {
        let d = TmpDir::new("osadd");
        let cfg = d.path("servers.json");
        let state = d.path("state");
        Sx { d, cfg, state }
    }
    fn args(&self, rest: &[&str]) -> Vec<String> {
        let mut v = vec![
            "--config".to_string(),
            self.cfg.display().to_string(),
            "--state-dir".to_string(),
            self.state.display().to_string(),
        ];
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    }
    fn run(&self, rest: &[&str]) -> Out {
        let o = Command::new(BIN).args(self.args(rest)).output().unwrap();
        Out {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&o.stdout).to_string(),
            err: String::from_utf8_lossy(&o.stderr).to_string(),
        }
    }
    fn json(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(&self.cfg).unwrap()).unwrap()
    }
    fn audit_text(&self) -> String {
        let mut s = String::new();
        if let Ok(rd) = std::fs::read_dir(&self.state) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("audit-") && n.ends_with(".jsonl") {
                    s.push_str(&std::fs::read_to_string(e.path()).unwrap());
                }
            }
        }
        s
    }
}

#[test]
fn t_c26_server_add_writes_every_option_and_audits() {
    let sx = Sx::new();
    let o = sx.run(&[
        "server",
        "add",
        "miro",
        "--url",
        "https://mcp.miro.com",
        "--auth",
        "oauth",
        "--scope",
        "boards:read",
        "--scope",
        "boards:write",
        "--client-id",
        "static-1",
        "--description",
        "Miro boards",
        "--prod",
    ]);
    o.ok();
    assert!(o.out.contains("added server miro"), "{}", o.out);
    assert!(o.out.contains("mcp.miro.com"), "{}", o.out);
    assert!(
        o.out.contains("auth login miro"),
        "next step is named: {}",
        o.out
    );
    assert_eq!(
        mode(&sx.cfg),
        0o600,
        "a missing servers.json is created 0600"
    );
    let e = sx.json()["servers"]["miro"].clone();
    assert_eq!(e["transport"], "http");
    assert_eq!(e["url"], "https://mcp.miro.com");
    assert_eq!(e["auth"], "oauth");
    assert_eq!(e["oauth"]["scopes"], json!(["boards:read", "boards:write"]));
    assert_eq!(e["oauth"]["client_id"], "static-1");
    assert_eq!(e["description"], "Miro boards");
    assert_eq!(e["prod"], true);
    for k in ["allow", "deny", "headers"] {
        assert!(e.get(k).is_none(), "no {k} key");
    }
    let a = sx.audit_text();
    assert!(a.contains("\"kind\":\"server-add\""), "{a}");
    assert!(
        a.contains("\"server\":\"miro\"") && a.contains("mcp.miro.com"),
        "{a}"
    );
    let f = std::fs::read_dir(&sx.state)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("audit-"))
        .unwrap()
        .path();
    let v = Command::new(BIN)
        .args(["audit-verify", &f.display().to_string()])
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    let _ = &sx.d;
}

#[test]
fn t_c26_server_add_keeps_the_rest_of_the_file() {
    let sx = Sx::new();
    write600(
        &sx.cfg,
        &serde_json::to_string_pretty(&json!({
            "servers": {"a": {"transport": "stdio", "command": "example-cmd"}},
            "common": ["a"],
            "profiles": {"p": {"projects": [], "servers": ["a"]}}
        }))
        .unwrap(),
    );
    let before = sx.json();
    sx.run(&["server", "add", "b", "--url", "https://mcp.example.com/mcp"])
        .ok();
    let after = sx.json();
    assert_eq!(after["servers"]["a"], before["servers"]["a"]);
    assert_eq!(after["common"], before["common"]);
    assert_eq!(after["profiles"], before["profiles"]);
    assert_eq!(after["servers"]["b"]["transport"], "http");
    assert!(
        after["servers"]["b"].get("auth").is_none(),
        "no --auth, no auth key"
    );
    assert_eq!(mode(&sx.cfg), 0o600);
}

#[test]
fn t_c26_refusals_leave_the_file_unchanged_and_echo_no_secret() {
    let sx = Sx::new();
    sx.run(&[
        "server",
        "add",
        "one",
        "--url",
        "https://mcp.example.com/mcp",
        "--auth",
        "oauth",
    ])
    .ok();
    let before = std::fs::read(&sx.cfg).unwrap();
    let userinfo = format!("https://bob:{USERINFO_CANARY}@mcp.example.com/mcp");
    let query = format!("https://mcp.example.com/mcp?key={QUERY_CANARY}");
    let (userinfo, query) = (userinfo.as_str(), query.as_str());
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec![
                "server",
                "add",
                "one",
                "--url",
                "https://other.example.com/mcp",
            ],
            "exists",
        ),
        (vec!["server", "add", "two", "--url", userinfo], "userinfo"),
        (vec!["server", "add", "two", "--url", query], "query"),
        (
            vec![
                "server",
                "add",
                "Bad_Name",
                "--url",
                "https://mcp.example.com/mcp",
            ],
            "name",
        ),
        (
            vec![
                "server",
                "add",
                "two",
                "--url",
                "http://mcp.example.com/mcp",
                "--auth",
                "oauth",
            ],
            "https",
        ),
        (
            vec![
                "server",
                "add",
                "two",
                "--url",
                "https://mcp.example.com/mcp",
                "--auth",
                "oauth",
                "--scope",
                "bad scope",
            ],
            "scope",
        ),
    ];
    for (args, word) in cases {
        let o = sx.run(&args);
        assert_eq!(o.code, 1, "{args:?}: {}{}", o.out, o.err);
        assert!(o.err.contains(word), "{args:?}: {}", o.err);
        for c in [USERINFO_CANARY, QUERY_CANARY] {
            assert!(
                !o.out.contains(c) && !o.err.contains(c),
                "{args:?}: canary echoed"
            );
        }
        assert_eq!(std::fs::read(&sx.cfg).unwrap(), before, "{args:?}");
    }
    assert_eq!(
        sx.audit_text().matches("\"kind\":\"server-add\"").count(),
        1,
        "only the first add is audited"
    );
}

#[test]
fn t_c26_an_unknown_auth_kind_is_a_usage_error() {
    let sx = Sx::new();
    let o = sx.run(&[
        "server",
        "add",
        "x",
        "--url",
        "https://mcp.example.com/mcp",
        "--auth",
        "basic",
    ]);
    assert_ne!(o.code, 0);
    assert!(!sx.cfg.exists());
}

#[test]
fn t_c26_server_add_waits_for_the_config_lock() {
    use std::os::fd::AsRawFd;
    let sx = Sx::new();
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(mcp_lazy_gateway::policycli::lock_path(&sx.cfg))
        .unwrap();
    // SAFETY: the descriptor is valid for the life of `lock_file`.
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) },
        0
    );
    let mut child = Command::new(BIN)
        .args(sx.args(&["server", "add", "w", "--url", "https://mcp.example.com/mcp"]))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    assert!(
        child.try_wait().unwrap().is_none(),
        "server add must wait for the lock"
    );
    assert!(
        !sx.cfg.exists(),
        "nothing is written while the lock is held"
    );
    drop(lock_file);
    let mut done = None;
    for _ in 0..40 {
        if let Some(s) = child.try_wait().unwrap() {
            done = Some(s);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let status = done.expect("server add finishes within 2 s of the lock being released");
    assert!(status.success());
    assert_eq!(sx.json()["servers"]["w"]["transport"], "http");
    let _ = &sx.d;
}

// ----- T-C27 issuer change via the CLI -----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c27_an_issuer_change_warns_and_completing_moves_the_pin() {
    let fx = Fx::new().await;
    let old_issuer = "http://127.0.0.1:1/";
    let c = ClientRecord {
        version: store::VERSION,
        resource: fx.resource(),
        resource_canon: canon(&fx.resource()).unwrap(),
        issuer: old_issuer.to_string(),
        authorization_endpoint: "http://127.0.0.1:1/authorize".to_string(),
        token_endpoint: "http://127.0.0.1:1/token".to_string(),
        registration_endpoint: None,
        iss_supported: false,
        metadata_source: "oauth-authorization-server".to_string(),
        client_id: "fake-client-old".to_string(),
        client_secret: None,
        client_secret_expires_at: 0,
        token_endpoint_auth_method: "none".to_string(),
        redirect_uri: "http://localhost:47613/callback/srv".to_string(),
        registration: "dynamic".to_string(),
        registered_at: now_s(),
        needs_reregistration: false,
    };
    store::ensure_dir(&fx.dir()).unwrap();
    store::write_json(&fx.dir().join("client.json"), &c).unwrap();
    let o = fx.login_out().await;
    o.ok();
    assert!(o.out.contains("WARNING: issuer changed from"), "{}", o.out);
    assert!(
        o.out.contains("127.0.0.1:1"),
        "the old host is named: {}",
        o.out
    );
    assert!(
        o.out.contains(&fx.fake.host_port()),
        "the new host is named: {}",
        o.out
    );
    assert!(o.out.contains("moves the pin"), "{}", o.out);
    assert_eq!(
        fx.file("client.json").unwrap()["issuer"],
        old_issuer,
        "login alone does not move the pin"
    );
    assert_eq!(fx.pending()["issuer_changed"], true);
    let url = auth_url_of(&o.out);
    fx.complete(&fx.fake.approve(&url)).await.ok();
    assert_eq!(
        fx.file("client.json").unwrap()["issuer"],
        fx.fake.issuer(),
        "the pin moved"
    );
    // the next login is quiet
    let o = fx.login_out().await;
    o.ok();
    assert!(!o.out.contains("WARNING"), "{}", o.out);
}

// ----- T-C28 hints -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c28_the_complete_hint_carries_config_and_state_dir() {
    let fx = Fx::new().await;
    let o = fx.login_out().await;
    o.ok();
    let want = format!(
        "mcp-lazy-gateway --config {} --state-dir {} auth complete",
        fx.cfg.display(),
        fx.state.display()
    );
    assert!(o.out.contains(&want), "want {want:?} in:\n{}", o.out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c28_only_the_flags_that_were_given_are_in_the_hint() {
    let fx = Fx::new().await;
    let xdg = fx.d.path("xdg");
    let o = raw(
        vec![
            "--config".into(),
            fx.cfg.display().to_string(),
            "auth".into(),
            "login".into(),
            "srv".into(),
        ],
        None,
        true,
        vec![("XDG_STATE_HOME".into(), xdg.display().to_string())],
    )
    .await;
    o.ok();
    assert!(
        o.out.contains(&format!(
            "mcp-lazy-gateway --config {} auth complete",
            fx.cfg.display()
        )),
        "{}",
        o.out
    );
    assert!(!o.out.contains("--state-dir"), "{}", o.out);
    assert!(xdg.join("mcp-lazy-gateway/oauth/srv/pending.json").exists());
}

// ----- T-C29 no test switch ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c29_without_the_test_switch_plain_http_is_refused() {
    let fx = Fx::new().await;
    let o = fx.run(&["auth", "login", "srv"], None, false).await;
    o.fails();
    assert!(o.err.contains("https"), "{}", o.err);
    assert!(!fx.has("pending.json"));
    assert_eq!(fx.fake.registrations(), 0);
    assert_eq!(fx.token_requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t_c29_the_test_switch_is_announced_on_stderr() {
    let fx = Fx::new().await;
    let o = fx.login_out().await;
    o.ok();
    assert!(
        !o.err.trim().is_empty(),
        "one line on stderr says the loopback switch is on"
    );
    assert_eq!(o.err.trim().lines().count(), 1, "{}", o.err);
}
