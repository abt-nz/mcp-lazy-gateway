//! Client OAuth, chunk A: URL rules, PKCE, error text, the file store, config validation and
//! the audit kinds. Written from the plan (section 8.2), against the public API only.

mod common;

use common::*;
use mcp_lazy_gateway::audit::{self, AuditSink, Event, FileAudit, RecordingAudit};
use mcp_lazy_gateway::child::ConnSpec;
use mcp_lazy_gateway::config::{self, AuthKind, LoadOptions};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::oauth::store::{self, Lock, Tokens};
use mcp_lazy_gateway::oauth::urls::{
    as_metadata_urls, canon, check_endpoint, parse_www_authenticate, prm_urls, same_resource,
};
use mcp_lazy_gateway::oauth::{http, pkce, OAuthEnv};
use mcp_lazy_gateway::scrub::Scrubber;
use reqwest::Url;
use serde_json::{json, Map, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn env(insecure: bool) -> OAuthEnv {
    OAuthEnv {
        insecure_loopback: insecure,
        ..OAuthEnv::default()
    }
}

// ----- T-U1 same_resource ----------------------------------------------------------------

#[test]
fn t_u1_same_resource_true_cases() {
    assert!(same_resource("https://mcp.miro.com", "https://mcp.miro.com/").unwrap());
    assert!(same_resource(
        "https://H.example.com:443/mcp/",
        "https://h.example.com/mcp"
    )
    .unwrap());
    assert!(same_resource("https://h/mcp", "https://h/mcp/").unwrap());
    assert!(same_resource("https://h/mcp?a=1", "https://h/mcp?a=1").unwrap());
    assert_eq!(
        canon("https://mcp.miro.com").unwrap(),
        canon("https://mcp.miro.com/").unwrap()
    );
}

#[test]
fn t_u1_same_resource_false_cases() {
    assert!(!same_resource("https://h/mcp", "https://h/mcp2").unwrap());
    assert!(
        !same_resource("https://h/", "https://h/mcp").unwrap(),
        "a prefix is refused"
    );
    assert!(!same_resource("https://h/mcp", "https://h/").unwrap());
    assert!(!same_resource("http://h/mcp", "https://h/mcp").unwrap());
    assert!(!same_resource("https://h:8443/mcp", "https://h/mcp").unwrap());
    assert!(!same_resource("https://h/mcp?a=1", "https://h/mcp").unwrap());
    assert!(!same_resource("https://h/mcp", "https://other/mcp").unwrap());
}

#[test]
fn t_u1_fragment_and_userinfo_are_errors() {
    assert!(same_resource("https://h/mcp#frag", "https://h/mcp").is_err());
    assert!(same_resource("https://h/mcp", "https://h/mcp#frag").is_err());
    assert!(same_resource("https://user:pw@h/mcp", "https://h/mcp").is_err());
    assert!(canon("https://user@h/mcp").is_err());
}

// ----- T-U2 well-known builders ----------------------------------------------------------

#[test]
fn t_u2_prm_urls_with_and_without_path() {
    let with = prm_urls(&Url::parse("https://h.example.com/mcp").unwrap());
    assert_eq!(
        with,
        vec![
            "https://h.example.com/.well-known/oauth-protected-resource/mcp".to_string(),
            "https://h.example.com/.well-known/oauth-protected-resource".to_string(),
        ]
    );
    let none = prm_urls(&Url::parse("https://h.example.com").unwrap());
    assert_eq!(
        none,
        vec!["https://h.example.com/.well-known/oauth-protected-resource".to_string()]
    );
    let slash = prm_urls(&Url::parse("https://h.example.com/").unwrap());
    assert_eq!(slash, none, "a path of / is no path");
}

#[test]
fn t_u2_as_metadata_urls_for_root_and_path_issuers() {
    let urls = |s: &str| -> Vec<String> {
        as_metadata_urls(&Url::parse(s).unwrap())
            .into_iter()
            .map(|(u, _)| u)
            .collect()
    };
    assert_eq!(
        urls("https://as.example.com/"),
        vec![
            "https://as.example.com/.well-known/oauth-authorization-server".to_string(),
            "https://as.example.com/.well-known/openid-configuration".to_string(),
        ]
    );
    assert_eq!(
        urls("https://as.example.com/t/"),
        vec![
            "https://as.example.com/.well-known/oauth-authorization-server/t".to_string(),
            "https://as.example.com/.well-known/openid-configuration/t".to_string(),
            "https://as.example.com/t/.well-known/openid-configuration".to_string(),
        ]
    );
}

// ----- T-U3 check_endpoint ---------------------------------------------------------------

#[test]
fn t_u3_check_endpoint_rules() {
    for insecure in [false, true] {
        let e = env(insecure);
        assert!(check_endpoint("https://as.example.com/token", &e).is_ok());
        assert!(
            check_endpoint("http://example.com/token", &e).is_err(),
            "plain http to a DNS name is refused (insecure={insecure})"
        );
        assert!(
            check_endpoint("http://localhost/token", &e).is_err(),
            "localhost is a DNS name: refused even with the switch (insecure={insecure})"
        );
        assert!(check_endpoint("http://localhost:1234/token", &e).is_err());
        assert!(check_endpoint("ftp://as.example.com/token", &e).is_err());
        assert!(check_endpoint("https://user:pw@as.example.com/token", &e).is_err());
    }
    // loopback http: only with the switch
    assert!(check_endpoint("http://127.0.0.1:1/token", &env(false)).is_err());
    assert!(check_endpoint("http://127.0.0.1:1/token", &env(true)).is_ok());
    assert!(check_endpoint("http://[::1]:1/token", &env(false)).is_err());
    assert!(check_endpoint("http://[::1]:1/token", &env(true)).is_ok());
    // internal IP literals even over https, without the switch
    assert!(check_endpoint("https://10.0.0.1/token", &env(false)).is_err());
    assert!(check_endpoint("https://169.254.1.1/token", &env(false)).is_err());
    assert!(check_endpoint("https://[::1]/token", &env(false)).is_err());
    assert!(check_endpoint("https://192.168.1.1/token", &env(false)).is_err());
    // http to a non-loopback IP literal stays refused with the switch
    assert!(check_endpoint("http://10.0.0.1/token", &env(true)).is_err());
}

// ----- T-U4 parse_www_authenticate -------------------------------------------------------

#[test]
fn t_u4_quoted_and_unquoted_values() {
    let c = parse_www_authenticate(&[
        r#"Bearer resource_metadata="https://a.example.com/b", scope="r w""#,
    ])
    .unwrap();
    assert_eq!(
        c.resource_metadata.as_deref(),
        Some("https://a.example.com/b")
    );
    assert_eq!(c.scope.as_deref(), Some("r w"));
    let c = parse_www_authenticate(&["Bearer scope=read, error=invalid_token"]).unwrap();
    assert_eq!(c.scope.as_deref(), Some("read"));
    assert_eq!(c.error.as_deref(), Some("invalid_token"));
}

#[test]
fn t_u4_escaped_quote() {
    let c = parse_www_authenticate(&[r#"Bearer scope="a \"b\" c""#]).unwrap();
    assert_eq!(c.scope.as_deref(), Some(r#"a "b" c"#));
}

#[test]
fn t_u4_other_schemes_are_skipped() {
    let c = parse_www_authenticate(&[
        r#"Basic realm="x", Bearer resource_metadata="https://a.example.com/b", scope="r w""#,
    ])
    .unwrap();
    assert_eq!(
        c.resource_metadata.as_deref(),
        Some("https://a.example.com/b")
    );
    assert_eq!(c.scope.as_deref(), Some("r w"));
    let c = parse_www_authenticate(&[
        r#"Basic realm="x""#,
        r#"Bearer resource_metadata="https://a.example.com/c""#,
    ])
    .unwrap();
    assert_eq!(
        c.resource_metadata.as_deref(),
        Some("https://a.example.com/c")
    );
}

#[test]
fn t_u4_no_bearer_is_none() {
    assert!(parse_www_authenticate(&[r#"Basic realm="x""#]).is_none());
    assert!(parse_www_authenticate(&[]).is_none());
}

#[test]
fn t_u4_miro_like_header() {
    let c = parse_www_authenticate(&[
        r#"Bearer error="invalid_token", error_description="Missing or invalid access token", resource_metadata="https://mcp.miro.com/.well-known/oauth-protected-resource""#,
    ])
    .unwrap();
    assert_eq!(
        c.resource_metadata.as_deref(),
        Some("https://mcp.miro.com/.well-known/oauth-protected-resource")
    );
    assert_eq!(c.error.as_deref(), Some("invalid_token"));
}

// ----- T-U5 pkce -------------------------------------------------------------------------

#[test]
fn t_u5_rfc7636_appendix_b_vector() {
    assert_eq!(
        pkce::challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn t_u5_verifier_and_state_shape() {
    let v = pkce::verifier().unwrap();
    assert_eq!(v.len(), 43);
    assert!(v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let (a, b) = (pkce::state().unwrap(), pkce::state().unwrap());
    assert_ne!(a, b);
    assert_ne!(pkce::verifier().unwrap(), v);
    assert!(pkce::jitter_s() <= 60);
}

// ----- T-U6 http::oauth_error and the body cap -------------------------------------------

/// What an authorization server says is always wrapped: `the authorization server said: "..."`.
const SAID: &str = "the authorization server said: \"";

#[test]
fn t_u6_server_text_is_printable_ascii_and_cannot_close_its_quotes() {
    let sc = Scrubber::new();
    let body = json!({
        "error": "bad\"code",
        "error_description": "x\"\nforged line\u{202e}\u{e9}\" and more",
    });
    let out = http::oauth_error(400, &body, &sc);
    assert!(out.starts_with(SAID) && out.ends_with('"'), "{out}");
    assert!(out.chars().all(|c| (' '..='~').contains(&c)), "{out:?}");
    // only the wrapper's own two quotes are left
    assert_eq!(out.matches('"').count(), 2, "{out}");
}

#[test]
fn t_u6_description_is_scrubbed_then_capped() {
    let sc = Scrubber::new();
    sc.add_secret("fake-secret-1");
    let body = json!({
        "error": "invalid_grant",
        "error_description": format!("bad fake-secret-1 here {}", "z".repeat(1000)),
    });
    let out = http::oauth_error(400, &body, &sc);
    assert!(out.contains("invalid_grant"), "{out}");
    assert!(!out.contains("fake-secret-1"), "{out}");
    // the wrapper + "invalid_grant: " + at most 200 characters + an ellipsis + the quote
    assert!(out.starts_with(SAID), "{out}");
    assert!(
        out.chars().count() <= SAID.len() + "invalid_grant: ".len() + 201 + 1,
        "{}",
        out.chars().count()
    );
    assert!(
        out.chars().count() > 100,
        "the description is kept up to the cap"
    );
}

#[test]
fn t_u6_secret_cut_by_the_cap_does_not_survive() {
    // the secret straddles the 200 character cap: scrub first, then cap
    let sc = Scrubber::new();
    sc.add_secret("fake-secret-1");
    let body = json!({
        "error": "invalid_grant",
        "error_description": format!("{}fake-secret-1{}", "a".repeat(195), "b".repeat(300)),
    });
    let out = http::oauth_error(400, &body, &sc);
    assert!(
        !out.contains("fake-secret-1") && !out.contains("fake-s"),
        "{out}"
    );
}

#[test]
fn t_u6_control_characters_are_stripped() {
    let sc = Scrubber::new();
    let body = json!({
        "error": "invalid_request",
        "error_description": "line1\u{7}\nline2\r\u{1b}[31mred",
    });
    let out = http::oauth_error(400, &body, &sc);
    assert!(!out.chars().any(char::is_control), "{out:?}");
    assert!(out.contains("invalid_request"));
}

#[test]
fn t_u6_error_code_is_printable_and_capped() {
    let sc = Scrubber::new();
    let body = json!({"error": format!("bad\nerr\u{7}{}", "x".repeat(200))});
    let out = http::oauth_error(400, &body, &sc);
    assert!(!out.chars().any(char::is_control), "{out:?}");
    assert!(out.starts_with(SAID), "{out}");
    assert!(
        out.chars().count() <= SAID.len() + 64 + 1,
        "{}",
        out.chars().count()
    );
}

#[test]
fn t_u6_non_json_body_is_the_status_only() {
    let sc = Scrubber::new();
    for body in [
        json!("<html>secret page</html>"),
        json!({"message": "no error member"}),
        json!({"error": 7}),
        Value::Null,
    ] {
        let out = http::oauth_error(400, &body, &sc);
        assert_eq!(out, "HTTP 400", "{body}");
    }
}

async fn serve_once(head_and_body: Vec<u8>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf).await;
        let _ = s.write_all(&head_and_body).await;
        let _ = s.shutdown().await;
    });
    port
}

fn response(body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}

#[tokio::test]
async fn t_u6_body_over_64_kib_is_too_large() {
    let mut body = br#"{"pad":""#.to_vec();
    body.extend(vec![b'x'; 70 * 1024]);
    body.extend_from_slice(br#""}"#);
    let port = serve_once(response(&body)).await;
    let client = http::build_client(&env(true)).unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap();
    let err = http::get_json(&client, &url).await.unwrap_err();
    assert!(err.contains("too large"), "{err}");
}

#[tokio::test]
async fn t_u6_small_json_body_is_read() {
    let port = serve_once(response(br#"{"a":1}"#)).await;
    let client = http::build_client(&env(true)).unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap();
    let (status, v) = http::get_json(&client, &url).await.unwrap();
    assert_eq!((status, v["a"].as_i64()), (200, Some(1)));
}

#[tokio::test]
async fn t_u6_non_json_success_body_is_an_error() {
    let port = serve_once(response(b"<html>not json</html>")).await;
    let client = http::build_client(&env(true)).unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap();
    let err = http::get_json(&client, &url).await.unwrap_err();
    assert!(err.contains("invalid JSON"), "{err}");
    assert!(!err.contains("not json"), "the body is not echoed: {err}");
}

#[tokio::test]
async fn t_u6_client_does_not_follow_redirects_or_plain_http_without_switch() {
    // https-only client: a plain http URL is refused before any connection
    let client = http::build_client(&env(false)).unwrap();
    let url = Url::parse("http://127.0.0.1:1/m").unwrap();
    assert!(http::get_json(&client, &url).await.is_err());
    // a redirect is an answer, not a hop
    let head = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let port = serve_once(head).await;
    let client = http::build_client(&env(true)).unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap();
    if let Ok((status, _)) = http::get_json(&client, &url).await {
        assert_eq!(status, 302);
    }
}

// ----- T-U7 store ------------------------------------------------------------------------

fn tokens(access: &str) -> Tokens {
    Tokens {
        version: store::VERSION,
        access_token: access.to_string(),
        refresh_token: Some("fake-refresh-1".to_string()),
        token_type: "Bearer".to_string(),
        expires_at: Some(store::now_s() + 3600),
        scope: None,
        issuer: "https://as.example.com/".to_string(),
        resource: "https://h.example.com/mcp".to_string(),
        resource_canon: canon("https://h.example.com/mcp").unwrap(),
        client_id: "c1".to_string(),
        obtained_at: store::now_s(),
    }
}

fn discard_log() -> ProfileLog {
    ProfileLog::discard(Arc::new(Scrubber::new()))
}

#[test]
fn t_u7_dirs_are_0700_and_files_0600() {
    let d = TmpDir::new("ou-store");
    let dir = store::server_dir(&d.0, "srv");
    store::ensure_dir(&dir).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&store::root_dir(&d.0)), 0o700);
    let f = dir.join(store::TOKENS_FILE);
    store::write_json(&f, &tokens("fake-access-1")).unwrap();
    assert_eq!(mode(&f), 0o600);
    let back: Tokens = store::read_json(&f, &discard_log()).unwrap().unwrap();
    assert_eq!(back.access_token, "fake-access-1");
    // rewriting keeps the mode
    store::write_json(&f, &tokens("fake-access-2")).unwrap();
    assert_eq!(mode(&f), 0o600);
}

#[test]
fn t_u7_loose_file_is_fixed_to_0600_on_read() {
    let d = TmpDir::new("ou-store-fix");
    let dir = store::server_dir(&d.0, "srv");
    store::ensure_dir(&dir).unwrap();
    let f = dir.join(store::TOKENS_FILE);
    write_mode(
        &f,
        &serde_json::to_string(&json!({
            "version": 1, "access_token": "fake-access-1", "refresh_token": null,
            "token_type": "Bearer", "expires_at": null, "scope": null,
            "issuer": "https://as.example.com/", "resource": "https://h.example.com/mcp",
            "resource_canon": "https://h.example.com:443/mcp", "client_id": "c1", "obtained_at": 1
        }))
        .unwrap(),
        0o644,
    );
    let t: Option<Tokens> = store::read_json(&f, &discard_log()).unwrap();
    assert!(t.is_some());
    assert_eq!(mode(&f), 0o600, "permissions are fixed on read");
}

#[test]
fn t_u7_missing_file_is_none_and_unknown_version_is_an_error() {
    let d = TmpDir::new("ou-store-ver");
    let dir = store::server_dir(&d.0, "srv");
    store::ensure_dir(&dir).unwrap();
    let f = dir.join(store::TOKENS_FILE);
    assert!(store::read_json::<Tokens>(&f, &discard_log())
        .unwrap()
        .is_none());
    let mut t = tokens("fake-access-1");
    t.version = 99;
    write600(&f, &serde_json::to_string(&t).unwrap());
    assert!(store::read_json::<Tokens>(&f, &discard_log()).is_err());
    // removing a missing file is fine
    store::remove(&f).unwrap();
    store::remove(&f).unwrap();
}

#[tokio::test]
async fn t_u7_second_lock_times_out_until_the_first_is_dropped() {
    let d = TmpDir::new("ou-lock");
    let dir = store::server_dir(&d.0, "srv");
    let first = Lock::acquire(&dir, Duration::from_millis(300), "srv")
        .await
        .unwrap();
    assert_eq!(mode(&dir.join("lock")), 0o600);
    let started = std::time::Instant::now();
    let err = Lock::acquire(&dir, Duration::from_millis(300), "srv")
        .await
        .unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(err.contains("lock"), "{err}");
    drop(first);
    let again = Lock::acquire(&dir, Duration::from_millis(300), "srv").await;
    assert!(again.is_ok());
}

// ----- T-U8 config -----------------------------------------------------------------------

fn parse_with(server: Value, opts: LoadOptions) -> Result<config::Config, String> {
    let text = json!({"servers": {"s": server}}).to_string();
    config::parse_config(&text, "servers.json", opts).map_err(|e| e.to_string())
}

/// The strict default: http is refused for oauth, even for a loopback IP literal.
fn parse(server: Value) -> Result<config::Config, String> {
    parse_with(server, LoadOptions::default())
}

/// The loader with the explicit test option: http to a loopback IP literal is accepted.
fn parse_loopback(server: Value) -> Result<config::Config, String> {
    let opts = LoadOptions {
        allow_loopback_http: true,
    };
    parse_with(server, opts)
}

fn oauth_server(extra: Value) -> Value {
    let mut v = json!({"transport": "http", "url": "https://mcp.example.com", "auth": "oauth"});
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

#[test]
fn t_u8_a_valid_entry_parses() {
    let cfg = parse(oauth_server(json!({
        "oauth": {"scopes": ["boards:read", "boards:write"], "client_id": "static-1",
                  "redirect_uri": "http://localhost:47613/callback"}
    })))
    .unwrap();
    let s = &cfg.servers["s"];
    assert_eq!(s.auth, Some(AuthKind::Oauth));
    let o = s.oauth.as_ref().unwrap();
    assert_eq!(
        o.scopes.as_deref(),
        Some(&["boards:read".to_string(), "boards:write".to_string()][..])
    );
    assert_eq!(o.client_id.as_deref(), Some("static-1"));
    assert!(parse(oauth_server(json!({}))).is_ok());
    // http to a loopback IP literal needs the explicit loader option
    assert!(parse(oauth_server(json!({"url": "http://127.0.0.1:8080/mcp"}))).is_err());
    assert!(parse_loopback(oauth_server(json!({"url": "http://127.0.0.1:8080/mcp"}))).is_ok());
}

#[test]
fn t_u8_auth_on_stdio_is_an_error() {
    let e = parse(json!({"transport": "stdio", "command": "example-cmd", "auth": "oauth"}))
        .unwrap_err();
    assert!(
        e.contains("auth and oauth are only valid for transport http"),
        "{e}"
    );
    let e =
        parse(json!({"transport": "stdio", "command": "example-cmd", "oauth": {}})).unwrap_err();
    assert!(e.contains("only valid for transport http"), "{e}");
}

#[test]
fn t_u8_oauth_options_need_auth() {
    let e = parse(
        json!({"transport": "http", "url": "https://mcp.example.com",
                         "oauth": {"scopes": ["a"]}}),
    )
    .unwrap_err();
    assert!(e.contains("need \"auth\": \"oauth\""), "{e}");
}

#[test]
fn t_u8_authorization_header_conflicts() {
    for name in ["Authorization", "authorization", "AUTHORIZATION"] {
        let e = parse(oauth_server(
            json!({"headers": {name: "Bearer fake-header-1"}}),
        ))
        .unwrap_err();
        assert!(e.contains("conflicts with"), "{name}: {e}");
        assert!(!e.contains("fake-header-1"), "{e}");
    }
    assert!(parse(oauth_server(json!({"headers": {"X-Other": "v"}}))).is_ok());
}

#[test]
fn t_u8_url_must_be_https_or_loopback_ip_http_with_the_loader_option() {
    for url in [
        "http://example.com/mcp",
        "http://localhost:8080/mcp",
        "http://10.0.0.1/mcp",
        "http://[::1]:8080/mcp",
    ] {
        assert!(parse(oauth_server(json!({"url": url}))).is_err(), "{url}");
    }
    assert!(parse_loopback(oauth_server(json!({"url": "http://example.com/mcp"}))).is_err());
    assert!(parse_loopback(oauth_server(json!({"url": "http://localhost:8080/mcp"}))).is_err());
    assert!(parse_loopback(oauth_server(json!({"url": "http://10.0.0.1/mcp"}))).is_err());
    assert!(parse_loopback(oauth_server(json!({"url": "http://[::1]:8080/mcp"}))).is_ok());
}

#[test]
fn t_u8_url_with_query_or_fragment_is_refused() {
    for url in [
        "https://mcp.example.com/mcp?key=fake-1",
        "https://mcp.example.com/mcp?",
        "https://mcp.example.com/mcp#frag",
        "http://127.0.0.1:8080/mcp?x=1",
    ] {
        let e = parse_loopback(oauth_server(json!({"url": url}))).unwrap_err();
        assert!(
            e.contains("must not have a query or fragment"),
            "{url}: {e}"
        );
        assert!(!e.contains("fake-1"), "{e}");
    }
    // without "auth": "oauth" a query stays allowed
    assert!(parse(json!({"transport": "http", "url": "https://mcp.example.com/mcp?k=v"})).is_ok());
}

#[test]
fn t_u8_scopes_rules() {
    let e = parse(oauth_server(json!({"oauth": {"scopes": []}}))).unwrap_err();
    assert!(e.contains("must not be empty"), "{e}");
    for bad in ["a b", "a\"b", "a\\b", "", "tab\t"] {
        assert!(
            parse(oauth_server(json!({"oauth": {"scopes": [bad]}}))).is_err(),
            "scope {bad:?}"
        );
    }
    let long = "s".repeat(129);
    assert!(parse(oauth_server(json!({"oauth": {"scopes": [long]}}))).is_err());
    let ok = "s".repeat(128);
    assert!(parse(oauth_server(json!({"oauth": {"scopes": [ok]}}))).is_ok());
}

#[test]
fn t_u8_client_id_rules() {
    for bad in ["", "has space"] {
        assert!(
            parse(oauth_server(json!({"oauth": {"client_id": bad}}))).is_err(),
            "client_id {bad:?}"
        );
    }
    assert!(parse(oauth_server(
        json!({"oauth": {"client_id": "c".repeat(257)}})
    ))
    .is_err());
    assert!(parse(oauth_server(
        json!({"oauth": {"client_id": "c".repeat(256)}})
    ))
    .is_ok());
}

#[test]
fn t_u8_redirect_uri_rules() {
    for bad in [
        "https://localhost:47613/callback",
        "http://localhost/callback",
        "http://localhost:47613/callback?x=1",
        "http://localhost:47613/callback#f",
        "http://example.com:47613/callback",
        "http://192.168.1.1:47613/callback",
    ] {
        assert!(
            parse(oauth_server(json!({"oauth": {"redirect_uri": bad}}))).is_err(),
            "redirect_uri {bad}"
        );
    }
    for good in [
        "http://localhost:47613/callback",
        "http://127.0.0.1:47613/callback",
        "http://[::1]:47613/callback",
    ] {
        assert!(
            parse(oauth_server(json!({"oauth": {"redirect_uri": good}}))).is_ok(),
            "redirect_uri {good}"
        );
    }
}

#[test]
fn t_u8_unknown_oauth_member_is_an_error() {
    assert!(parse(oauth_server(json!({"oauth": {"client_secret": "x"}}))).is_err());
}

#[test]
fn t_u8_conn_spec_changes_with_the_oauth_options() {
    let spec = |v: Value| ConnSpec::from_config(&parse(v).unwrap().servers["s"]);
    let a = spec(oauth_server(json!({"oauth": {"scopes": ["a"]}})));
    let same = spec(oauth_server(json!({"oauth": {"scopes": ["a"]}})));
    let other_scopes = spec(oauth_server(json!({"oauth": {"scopes": ["a", "b"]}})));
    let other_client = spec(oauth_server(
        json!({"oauth": {"scopes": ["a"], "client_id": "c"}}),
    ));
    let plain = spec(json!({"transport": "http", "url": "https://mcp.example.com"}));
    assert_eq!(a, same);
    assert_ne!(a, other_scopes, "a scope edit opens a new generation");
    assert_ne!(a, other_client);
    assert_ne!(a, plain);
}

// ----- T-U9 audit ------------------------------------------------------------------------

fn file_audit(d: &TmpDir, sc: Arc<Scrubber>) -> FileAudit {
    let log = Arc::new(ProfileLog::discard(sc.clone()));
    FileAudit::create_with(
        &d.0,
        "audit-test.jsonl",
        None,
        &"0".repeat(64),
        Map::new(),
        sc,
        log,
    )
    .unwrap()
}

#[test]
fn t_u9_verify_text_accepts_all_five_new_kinds() {
    let d = TmpDir::new("ou-audit");
    let a = file_audit(&d, Arc::new(Scrubber::new()));
    a.auth_record(
        "login-start",
        json!({"server": "s", "origin": "cli", "issuer": "https://as.example.com/",
        "auth_host": "as.example.com", "redirect_uri": "http://localhost:47613/callback",
        "registration": "dynamic", "issuer_changed": false, "expires_in_s": 600}),
    )
    .unwrap();
    a.auth_record(
        "login-complete",
        json!({"server": "s", "ok": true, "refresh_token": true}),
    )
    .unwrap();
    a.auth_record(
        "refresh-failure",
        json!({"server": "s", "error": "invalid_grant", "login_required": true}),
    )
    .unwrap();
    a.auth_record("logout", json!({"server": "s", "forget_client": false}))
        .unwrap();
    a.auth_record(
        "server-add",
        json!({"server": "s", "host": "mcp.example.com", "auth": "oauth"}),
    )
    .unwrap();
    let text = std::fs::read_to_string(a.path()).unwrap();
    let n = audit::verify_text(&text).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(n >= 5, "{n}");
    for k in [
        "login-start",
        "login-complete",
        "refresh-failure",
        "logout",
        "server-add",
    ] {
        assert!(text.contains(&format!("\"kind\":\"{k}\"")), "{k}");
    }
    assert!(text.contains("\"pid\""), "records carry the pid");
    assert_eq!(mode(a.path()), 0o600);
}

#[test]
fn t_u9_a_tampered_auth_record_fails_verification() {
    let d = TmpDir::new("ou-audit-bad");
    let a = file_audit(&d, Arc::new(Scrubber::new()));
    a.auth_record("logout", json!({"server": "s", "forget_client": false}))
        .unwrap();
    a.auth_record("logout", json!({"server": "t", "forget_client": false}))
        .unwrap();
    let text = std::fs::read_to_string(a.path())
        .unwrap()
        .replace("\"server\":\"s\"", "\"server\":\"x\"");
    assert!(audit::verify_text(&text).is_err());
}

#[test]
fn t_u9_auth_record_scrubs_strings() {
    let d = TmpDir::new("ou-audit-sc");
    let sc = Arc::new(Scrubber::new());
    sc.add_secret("fake-secret-1");
    sc.add_secret("fake-access-1");
    let a = file_audit(&d, sc);
    a.auth_record(
        "login-complete",
        json!({"server": "s", "ok": false, "reason": "token fake-access-1 and fake-secret-1 leaked",
               "nested": {"x": ["fake-secret-1"]}}),
    )
    .unwrap();
    AuditSink::auth_event(
        &a,
        "logout",
        json!({"server": "fake-secret-1", "forget_client": true}),
    );
    let text = std::fs::read_to_string(a.path()).unwrap();
    assert!(
        !text.contains("fake-secret-1") && !text.contains("fake-access-1"),
        "{text}"
    );
    assert!(audit::verify_text(&text).is_ok());
}

#[test]
fn t_u9_recording_audit_keeps_auth_events() {
    let r = RecordingAudit::default();
    r.auth_event("login-start", json!({"server": "s"}));
    let ev = r.events();
    assert_eq!(ev.len(), 1);
    match &ev[0] {
        Event::Auth(kind, data) => {
            assert_eq!(kind, "login-start");
            assert_eq!(data["server"], "s");
        }
        other => panic!("{other:?}"),
    }
}
