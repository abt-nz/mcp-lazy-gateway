//! Discovery: the probe of the MCP url, the protected resource metadata (RFC 9728) and the
//! authorization server metadata (RFC 8414 or OpenID Connect discovery).

use reqwest::header::{ACCEPT, CONTENT_TYPE, WWW_AUTHENTICATE};
use reqwest::Url;
use serde_json::{json, Value};

use super::{http, urls, AuthFailure, OAuthServer};

/// What discovery found.
#[derive(Debug, Clone)]
pub struct Discovered {
    /// The `resource` string of the protected resource metadata, verbatim.
    pub resource: String,
    pub resource_canon: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub iss_supported: bool,
    pub auth_methods: Option<Vec<String>>,
    pub challenge_scope: Option<String>,
    pub prm_scopes: Option<Vec<String>>,
    pub metadata_source: &'static str,
}

fn fatal<T>(m: String) -> Result<T, AuthFailure> {
    Err(AuthFailure::Fatal(m))
}

fn string_list(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    })
}

/// True when `v` is an array holding the string `want`.
fn lists(v: &Value, key: &str, want: &str) -> bool {
    v.get(key)
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(want)))
}

/// The unauthenticated `initialize` request. Returns the `Bearer` challenge of the 401 or
/// 403 answer.
async fn probe(
    srv: &OAuthServer,
    client: &reqwest::Client,
    mcp: &Url,
) -> Result<(u16, urls::Challenge), AuthFailure> {
    let host = urls::host_label(mcp);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-lazy-gateway", "version": env!("CARGO_PKG_VERSION")}
        }
    });
    let resp = client
        .post(mcp.clone())
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json")
        .header("mcp-protocol-version", "2025-06-18")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| AuthFailure::Transient(http::net_error(&host, &e)))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        return fatal(format!(
            "{host} answered without asking for authorization; remove \"auth\": \"oauth\" from \
             servers.{}",
            srv.name
        ));
    }
    if status != 401 && status != 403 {
        return fatal(format!("probe of {host}: HTTP {status}"));
    }
    let values: Vec<&str> = resp
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let challenge = urls::parse_www_authenticate(&values).unwrap_or_default();
    // The body is not read; the response is dropped.
    Ok((status, challenge))
}

/// The first of `candidates` that answers 200 with a JSON object. When none does, the
/// error is `Some(message)` if every miss was a network error, a timeout or a 5xx (no
/// candidate gave a definitive answer, so trying again later may work), else `None`.
async fn first_object(
    client: &reqwest::Client,
    candidates: &[Url],
) -> Result<(usize, Value), Option<String>> {
    let mut unreachable: Option<String> = None;
    let mut definitive = false;
    for (i, u) in candidates.iter().enumerate() {
        match http::get_json(client, u).await {
            Ok((200, v)) if v.is_object() => return Ok((i, v)),
            Ok((status, _)) if status >= 500 => {
                unreachable.get_or_insert_with(|| {
                    format!("cannot reach {}: HTTP {status}", urls::host_label(u))
                });
            }
            Ok(_) => definitive = true,
            Err(m) if m.starts_with("cannot reach") => {
                unreachable.get_or_insert(m);
            }
            Err(_) => definitive = true,
        }
    }
    Err(unreachable.filter(|_| !definitive))
}

/// Run the discovery for `srv`. Every URL goes through the https-only rule first.
pub async fn discover(srv: &OAuthServer) -> Result<Discovered, AuthFailure> {
    let env = &srv.env;
    let mcp = urls::check_mcp_url(&srv.url, env).map_err(AuthFailure::Fatal)?;
    let client = http::build_client(env).map_err(AuthFailure::Fatal)?;
    let host = urls::host_label(&mcp);

    let (status, challenge) = probe(srv, &client, &mcp).await?;

    // Protected resource metadata.
    let mut prm_urls: Vec<String> = Vec::new();
    if let Some(u) = &challenge.resource_metadata {
        prm_urls.push(u.clone());
    }
    for u in urls::prm_urls(&mcp) {
        if !prm_urls.contains(&u) {
            prm_urls.push(u);
        }
    }
    let mut candidates: Vec<Url> = Vec::new();
    for u in &prm_urls {
        candidates.push(urls::check_endpoint(u, env).map_err(AuthFailure::Fatal)?);
    }
    let prm = match first_object(&client, &candidates).await {
        Ok((_, prm)) => prm,
        Err(Some(m)) => return Err(AuthFailure::Transient(m)),
        Err(None) => {
            let tried: Vec<String> = candidates.iter().map(|u| urls::show(u.as_str())).collect();
            return fatal(format!(
                "no OAuth discovery for {host}: the server answered {status} {} a \
                 resource_metadata challenge and {} returned no metadata; it does not support \
                 MCP OAuth (keep a direct connection)",
                if challenge.resource_metadata.is_some() {
                    "with"
                } else {
                    "without"
                },
                tried.join(", ")
            ));
        }
    };

    let resource = match prm.get("resource").and_then(Value::as_str) {
        Some(r) if urls::visible_ascii_url(r) => r.to_string(),
        Some(_) => return fatal("the metadata resource is not a plain ASCII URL".into()),
        None => return fatal("protected resource metadata has no resource".into()),
    };
    match urls::same_resource(&resource, &srv.url) {
        Ok(true) => {}
        _ => {
            return fatal(format!(
                "protected resource metadata names resource {}, not {}; refused (RFC 9728 3.3)",
                urls::show(&resource),
                urls::show(&srv.url)
            ))
        }
    }
    let resource_canon = urls::canon(&resource).map_err(AuthFailure::Fatal)?;
    let servers = string_list(prm.get("authorization_servers")).unwrap_or_default();
    // Every entry is held to the plain ASCII rule, not only the one used.
    if servers.iter().any(|a| !urls::visible_ascii_url(a)) {
        return fatal("an authorization server URL is not plain ASCII".into());
    }
    let Some(as_id) = servers.into_iter().next() else {
        return fatal("protected resource metadata lists no authorization server".into());
    };
    let prm_scopes = string_list(prm.get("scopes_supported"));

    // Authorization server metadata.
    let as_url = urls::check_endpoint(&as_id, env).map_err(AuthFailure::Fatal)?;
    let as_candidates = urls::as_metadata_urls(&as_url);
    let mut meta_urls: Vec<Url> = Vec::new();
    for (u, _) in &as_candidates {
        meta_urls.push(urls::check_endpoint(u, env).map_err(AuthFailure::Fatal)?);
    }
    let (idx, meta) = match first_object(&client, &meta_urls).await {
        Ok(found) => found,
        Err(Some(m)) => return Err(AuthFailure::Transient(m)),
        Err(None) => {
            let tried: Vec<String> = meta_urls.iter().map(|u| urls::show(u.as_str())).collect();
            return fatal(format!(
                "no authorization server metadata at {}",
                tried.join(", ")
            ));
        }
    };
    let metadata_source = as_candidates[idx].1;

    let issuer = match meta.get("issuer").and_then(Value::as_str) {
        Some(i) if urls::visible_ascii_url(i) && urls::same(i, &as_id) => i.to_string(),
        _ => return fatal("issuer mismatch in AS metadata".into()),
    };
    let endpoint = |key: &str| -> Result<String, AuthFailure> {
        let Some(e) = meta.get(key).and_then(Value::as_str) else {
            return fatal(format!("AS metadata has no {key}"));
        };
        // The parsed serialization is what is stored and shown, never the raw text.
        let u = urls::check_endpoint(e, env).map_err(AuthFailure::Fatal)?;
        Ok(u.as_str().to_string())
    };
    let authorization_endpoint = endpoint("authorization_endpoint")?;
    let token_endpoint = endpoint("token_endpoint")?;
    let registration_endpoint = match meta.get("registration_endpoint") {
        None | Some(Value::Null) => None,
        Some(_) => Some(endpoint("registration_endpoint")?),
    };
    if !lists(&meta, "code_challenge_methods_supported", "S256") {
        return fatal("authorization server does not support PKCE S256; refused".into());
    }
    if meta.get("response_types_supported").is_some()
        && !lists(&meta, "response_types_supported", "code")
    {
        return fatal("authorization server does not support response type code".into());
    }
    if meta.get("grant_types_supported").is_some()
        && !lists(&meta, "grant_types_supported", "authorization_code")
    {
        return fatal("authorization server does not support the authorization_code grant".into());
    }
    Ok(Discovered {
        resource,
        resource_canon,
        issuer,
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        iss_supported: meta
            .get("authorization_response_iss_parameter_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        auth_methods: string_list(meta.get("token_endpoint_auth_methods_supported")),
        challenge_scope: challenge.scope,
        prm_scopes,
        metadata_source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback server answering every request with `reply`; returns its url.
    async fn serve(reply: &'static str) -> Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap()
    }

    async fn closed_port() -> Url {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        Url::parse(&format!("http://127.0.0.1:{port}/m")).unwrap()
    }

    const NOT_FOUND: &str =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const BUSY: &str =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const OBJECT: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                          Content-Length: 2\r\nConnection: close\r\n\r\n{}";
    const LIST: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                        Content-Length: 2\r\nConnection: close\r\n\r\n[]";

    #[tokio::test]
    async fn first_object_tells_unreachable_from_definitive_misses() {
        let client = reqwest::Client::new();
        let down = closed_port().await;
        let busy = serve(BUSY).await;
        let gone = serve(NOT_FOUND).await;
        let list = serve(LIST).await;
        let ok = serve(OBJECT).await;

        // all unreachable or 5xx: transient, naming the host
        let m = first_object(&client, &[down.clone(), busy.clone()])
            .await
            .unwrap_err()
            .unwrap();
        assert!(m.starts_with("cannot reach 127.0.0.1"), "{m}");
        let m = first_object(&client, std::slice::from_ref(&busy))
            .await
            .unwrap_err()
            .unwrap();
        assert!(m.contains("cannot reach") && m.contains("503"), "{m}");
        // any definitive 4xx or non-object answer: not transient
        let miss = first_object(&client, &[down.clone(), gone]).await;
        assert_eq!(miss.unwrap_err(), None);
        let miss = first_object(&client, &[busy, list]).await;
        assert_eq!(miss.unwrap_err(), None);
        // an object still wins after a miss
        let (i, _) = first_object(&client, &[down, ok]).await.unwrap();
        assert_eq!(i, 1);
    }
}
