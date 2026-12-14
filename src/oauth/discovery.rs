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

/// The first of `candidates` that answers 200 with a JSON object.
async fn first_object(client: &reqwest::Client, candidates: &[Url]) -> Option<(usize, Value)> {
    for (i, u) in candidates.iter().enumerate() {
        if let Ok((200, v)) = http::get_json(client, u).await {
            if v.is_object() {
                return Some((i, v));
            }
        }
    }
    None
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
    let Some((_, prm)) = first_object(&client, &candidates).await else {
        let tried: Vec<String> = candidates.iter().map(|u| urls::show(u.as_str())).collect();
        return fatal(format!(
            "no OAuth discovery for {host}: the server answered {status} {} a resource_metadata \
             challenge and {} returned no metadata; it does not support MCP OAuth (keep a \
             direct connection)",
            if challenge.resource_metadata.is_some() {
                "with"
            } else {
                "without"
            },
            tried.join(", ")
        ));
    };

    let resource = match prm.get("resource").and_then(Value::as_str) {
        Some(r) => r.to_string(),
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
    let first_as = string_list(prm.get("authorization_servers")).and_then(|l| l.into_iter().next());
    let Some(as_id) = first_as else {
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
    let Some((idx, meta)) = first_object(&client, &meta_urls).await else {
        let tried: Vec<String> = meta_urls.iter().map(|u| urls::show(u.as_str())).collect();
        return fatal(format!(
            "no authorization server metadata at {}",
            tried.join(", ")
        ));
    };
    let metadata_source = as_candidates[idx].1;

    let issuer = match meta.get("issuer").and_then(Value::as_str) {
        Some(i) if urls::same(i, &as_id) => i.to_string(),
        _ => return fatal("issuer mismatch in AS metadata".into()),
    };
    let endpoint = |key: &str| -> Result<String, AuthFailure> {
        let Some(e) = meta.get(key).and_then(Value::as_str) else {
            return fatal(format!("AS metadata has no {key}"));
        };
        urls::check_endpoint(e, env).map_err(AuthFailure::Fatal)?;
        Ok(e.to_string())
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
