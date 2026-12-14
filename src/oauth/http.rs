//! HTTP helpers of the OAuth client: one client per call site, bounded bodies, form
//! encoding, and the only way an authorization server's error body reaches a message.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Url;
use serde_json::Value;

use super::urls;
use super::OAuthEnv;
use crate::error::cap_chars;
use crate::scrub::{base64_encode, percent_encode, Scrubber};

/// Responses are read up to this many bytes.
const MAX_BODY: usize = 64 * 1024;

/// A client without redirects, retries or connection reuse; https only unless the test
/// switch is set.
pub fn build_client(env: &OAuthEnv) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .https_only(!env.insecure_loopback)
        .pool_max_idle_per_host(0)
        .user_agent(concat!("mcp-lazy-gateway/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "cannot build the HTTP client".to_string())
}

/// A network error without the URL (it could carry a code in its query).
pub fn net_error(host: &str, e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "connection failed"
    } else {
        "request failed"
    };
    format!("cannot reach {host}: {kind}")
}

async fn read_capped(mut resp: reqwest::Response, host: &str) -> Result<Vec<u8>, String> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                if buf.len() + c.len() > MAX_BODY {
                    return Err(format!("response from {host} too large"));
                }
                buf.extend_from_slice(&c);
            }
            Ok(None) => return Ok(buf),
            Err(e) => return Err(net_error(host, &e)),
        }
    }
}

/// Status and JSON body. A body that is not JSON is `Value::Null` for a non-2xx status
/// and an error for a 2xx status.
async fn finish(resp: reqwest::Response, host: &str) -> Result<(u16, Value), String> {
    let status = resp.status();
    let bytes = read_capped(resp, host).await?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) => Ok((status.as_u16(), v)),
        Err(_) if status.is_success() => Err(format!("invalid JSON from {host}")),
        Err(_) => Ok((status.as_u16(), Value::Null)),
    }
}

pub async fn get_json(client: &reqwest::Client, url: &Url) -> Result<(u16, Value), String> {
    let host = urls::host_label(url);
    let resp = client
        .get(url.clone())
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| net_error(&host, &e))?;
    finish(resp, &host).await
}

/// `k=v&...` with every value percent-encoded.
pub fn form_body(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The `Authorization` header value of `client_secret_basic`.
pub fn basic_header(id: &str, secret: &str) -> String {
    let raw = format!("{}:{}", percent_encode(id), percent_encode(secret));
    format!("Basic {}", base64_encode(raw.as_bytes(), false, true))
}

/// POST a form. `basic` is the (client id, client secret) of `client_secret_basic`.
pub async fn post_form(
    client: &reqwest::Client,
    url: &Url,
    pairs: &[(String, String)],
    basic: Option<(&str, &str)>,
) -> Result<(u16, Value), String> {
    let host = urls::host_label(url);
    let mut req = client
        .post(url.clone())
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        req = req.header(AUTHORIZATION, basic_header(id, secret));
    }
    let resp = req
        .body(form_body(pairs))
        .send()
        .await
        .map_err(|e| net_error(&host, &e))?;
    finish(resp, &host).await
}

/// POST a JSON body (dynamic client registration).
pub async fn post_json(
    client: &reqwest::Client,
    url: &Url,
    body: &Value,
) -> Result<(u16, Value), String> {
    let host = urls::host_label(url);
    let resp = client
        .post(url.clone())
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| net_error(&host, &e))?;
    finish(resp, &host).await
}

/// The `error` member of an OAuth error body.
pub fn error_code(body: &Value) -> Option<&str> {
    body.get("error").and_then(Value::as_str)
}

/// What an authorization server said, in the one form that may reach a message: printable
/// ASCII only (`error` at most 64 characters), double quotes turned into single quotes so
/// that the text cannot close the wrapper, secrets scrubbed, the description capped at
/// 200 characters, all wrapped as `the authorization server said: "..."`. The wrapper
/// tells a reader (and an agent) whose words these are.
pub fn describe_error(error: &str, description: Option<&str>, sc: &Scrubber) -> String {
    let plain = |s: &str, max: usize| -> String {
        urls::printable_ascii(s, max)
            .chars()
            .map(|c| if c == '"' { '\'' } else { c })
            .collect()
    };
    let mut out = sc.scrub(&plain(error, 64));
    if let Some(d) = description {
        let desc = cap_chars(&sc.scrub(&plain(d, 4000)), 200);
        if !desc.is_empty() {
            out.push_str(": ");
            out.push_str(&desc);
        }
    }
    format!("the authorization server said: \"{out}\"")
}

/// The text for a failed OAuth request. The body never goes anywhere else.
pub fn oauth_error(status: u16, body: &Value, sc: &Scrubber) -> String {
    match error_code(body) {
        Some(e) if !e.is_empty() => {
            let desc = body.get("error_description").and_then(Value::as_str);
            describe_error(e, desc, sc)
        }
        _ => format!("HTTP {status}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn error_text_is_scrubbed_then_capped() {
        let sc = Scrubber::new();
        sc.add_secret("fake-code-9");
        let desc = format!("bad fake-code-9 {}", "x".repeat(1000));
        let body = json!({"error": "invalid_grant", "error_description": desc});
        let t = oauth_error(400, &body, &sc);
        let head = "the authorization server said: \"invalid_grant: bad [redacted] x";
        assert!(t.starts_with(head));
        assert!(!t.contains("fake-code-9"));
        let head = "the authorization server said: \"invalid_grant: ";
        assert!(t.chars().count() <= head.len() + 201 + 1);
        assert!(t.ends_with("…\""));
    }

    #[test]
    fn control_characters_and_non_json() {
        let sc = Scrubber::new();
        let body = json!({"error": "bad\u{7}\nerr", "error_description": "a\u{1b}[31m\r\nb"});
        assert_eq!(
            oauth_error(400, &body, &sc),
            "the authorization server said: \"baderr: a[31mb\""
        );
        let body = json!({"error": "e\"x", "error_description": "caf\u{e9} \u{202e}\"q\""});
        assert_eq!(
            oauth_error(400, &body, &sc),
            "the authorization server said: \"e'x: caf 'q'\""
        );
        assert_eq!(oauth_error(400, &Value::Null, &sc), "HTTP 400");
        assert_eq!(oauth_error(502, &json!({"x": 1}), &sc), "HTTP 502");
    }

    #[test]
    fn basic_header_encodes_both_parts() {
        // base64("a%3Ab:s%20c")
        assert_eq!(basic_header("a:b", "s c"), "Basic YSUzQWI6cyUyMGM=");
    }

    #[test]
    fn form_values_are_encoded() {
        let p = vec![
            ("a".to_string(), "b c&d".to_string()),
            ("e".to_string(), "f".to_string()),
        ];
        assert_eq!(form_body(&p), "a=b%20c%26d&e=f");
    }

    #[tokio::test]
    async fn oversized_body_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = "x".repeat(70 * 1024);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body.as_bytes()).await;
        });
        let env = OAuthEnv {
            insecure_loopback: true,
            ..OAuthEnv::default()
        };
        let client = build_client(&env).unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        let err = get_json(&client, &url).await.unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }
}
