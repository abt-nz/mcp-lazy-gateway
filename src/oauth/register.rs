//! The OAuth client registration: reuse of a stored one, a static `client_id` from the
//! config, or dynamic client registration (RFC 7591).
//!
//! Nothing here writes `client.json`: a new registration travels in `pending.json` and a
//! completed login stores it, so the issuer pin only moves with a completed login.

use serde_json::{json, Value};

use super::discovery::Discovered;
use super::store::{self, ClientRecord};
use super::{http, urls, AuthFailure, OAuthServer};

/// A client registration to use for a login.
#[derive(Debug, Clone)]
pub struct Registered {
    pub record: ClientRecord,
    /// `dynamic`, `static` or `reused`.
    pub kind: &'static str,
    /// True when `complete_login` must write `record` to `client.json` (it is new, or
    /// the stored one differs in its endpoint fields).
    pub store_pending: bool,
}

/// The token endpoint client authentication method to ask for.
pub fn pick_method(offered: &Option<Vec<String>>) -> &'static str {
    match offered {
        None => "none",
        Some(l) if l.iter().any(|m| m == "none") => "none",
        Some(l) if l.iter().any(|m| m == "client_secret_post") => "client_secret_post",
        Some(_) => "client_secret_basic",
    }
}

fn redirect_for(srv: &OAuthServer) -> String {
    srv.opts
        .redirect_uri
        .clone()
        .unwrap_or_else(|| urls::default_redirect(&srv.name))
}

fn reusable(srv: &OAuthServer, disc: &Discovered, rec: &ClientRecord) -> bool {
    if rec.resource_canon != disc.resource_canon
        || !urls::same(&rec.issuer, &disc.issuer)
        || rec.needs_reregistration
    {
        return false;
    }
    let exp = rec.client_secret_expires_at;
    if exp != 0 && exp <= store::now_s() + 3600 {
        return false;
    }
    match &srv.opts.client_id {
        Some(id) => {
            if rec.registration != "static" || rec.client_id != *id {
                return false;
            }
        }
        None => {
            if rec.registration == "static" {
                return false;
            }
        }
    }
    match &srv.opts.redirect_uri {
        Some(u) => rec.redirect_uri == *u,
        None => {
            rec.redirect_uri == urls::default_redirect(&srv.name)
                || rec.redirect_uri == urls::fallback_redirect(&srv.name)
        }
    }
}

/// `rec` with the endpoint fields of the current discovery.
fn with_discovery(rec: &ClientRecord, disc: &Discovered) -> ClientRecord {
    let mut r = rec.clone();
    r.resource = disc.resource.clone();
    r.issuer = disc.issuer.clone();
    r.authorization_endpoint = disc.authorization_endpoint.clone();
    r.token_endpoint = disc.token_endpoint.clone();
    r.registration_endpoint = disc.registration_endpoint.clone();
    r.iss_supported = disc.iss_supported;
    r.metadata_source = disc.metadata_source.to_string();
    r
}

fn new_record(
    disc: &Discovered,
    client_id: String,
    secret: Option<String>,
    secret_expires_at: i64,
    method: &str,
    redirect_uri: String,
    registration: &str,
) -> ClientRecord {
    ClientRecord {
        version: store::VERSION,
        resource: disc.resource.clone(),
        resource_canon: disc.resource_canon.clone(),
        issuer: disc.issuer.clone(),
        authorization_endpoint: disc.authorization_endpoint.clone(),
        token_endpoint: disc.token_endpoint.clone(),
        registration_endpoint: disc.registration_endpoint.clone(),
        iss_supported: disc.iss_supported,
        metadata_source: disc.metadata_source.to_string(),
        client_id,
        client_secret: secret,
        client_secret_expires_at: secret_expires_at,
        token_endpoint_auth_method: method.to_string(),
        redirect_uri,
        registration: registration.to_string(),
        registered_at: store::now_s(),
        needs_reregistration: false,
    }
}

/// Choose the client for a login. `current` is `client.json`, `pending` the
/// `pending_client` of an existing `pending.json`.
pub async fn ensure_client(
    srv: &OAuthServer,
    disc: &Discovered,
    current: Option<&ClientRecord>,
    pending: Option<&ClientRecord>,
) -> Result<Registered, AuthFailure> {
    for (cand, from_client_json) in [(current, true), (pending, false)] {
        let Some(rec) = cand else { continue };
        if !reusable(srv, disc, rec) {
            continue;
        }
        if let Some(s) = &rec.client_secret {
            srv.scrubber.add_secret(s);
        }
        let updated = with_discovery(rec, disc);
        let store_pending = !from_client_json || updated != *rec;
        return Ok(Registered {
            record: updated,
            kind: "reused",
            store_pending,
        });
    }

    if let Some(id) = &srv.opts.client_id {
        let rec = new_record(
            disc,
            id.clone(),
            None,
            0,
            "none",
            redirect_for(srv),
            "static",
        );
        return Ok(Registered {
            record: rec,
            kind: "static",
            store_pending: true,
        });
    }

    let Some(endpoint) = &disc.registration_endpoint else {
        return Err(AuthFailure::Fatal(format!(
            "the authorization server of {name} offers no dynamic client registration; register \
             a client with redirect URI {default} and set servers.{name}.oauth.client_id",
            name = srv.name,
            default = urls::default_redirect(&srv.name)
        )));
    };
    let url = urls::check_endpoint(endpoint, &srv.env).map_err(AuthFailure::Fatal)?;
    let client = http::build_client(&srv.env).map_err(AuthFailure::Fatal)?;
    let method = pick_method(&disc.auth_methods);
    let uris: Vec<String> = match &srv.opts.redirect_uri {
        Some(u) => vec![u.clone()],
        None => vec![
            urls::default_redirect(&srv.name),
            urls::fallback_redirect(&srv.name),
        ],
    };
    for (i, uri) in uris.iter().enumerate() {
        let body = json!({
            "client_name": "mcp-lazy-gateway",
            "redirect_uris": [uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
        });
        let (status, v) = http::post_json(&client, &url, &body)
            .await
            .map_err(AuthFailure::Transient)?;
        if status == 200 || status == 201 {
            let rec = parse_registration(srv, disc, &v, uri).map_err(AuthFailure::Fatal)?;
            return Ok(Registered {
                record: rec,
                kind: "dynamic",
                store_pending: true,
            });
        }
        let retry = matches!(
            http::error_code(&v),
            Some("invalid_redirect_uri") | Some("invalid_client_metadata")
        );
        if retry && i + 1 < uris.len() {
            continue;
        }
        return Err(AuthFailure::Fatal(format!(
            "client registration failed: {}",
            http::oauth_error(status, &v, &srv.scrubber)
        )));
    }
    Err(AuthFailure::Fatal("client registration failed".into()))
}

fn parse_registration(
    srv: &OAuthServer,
    disc: &Discovered,
    v: &Value,
    uri: &str,
) -> Result<ClientRecord, String> {
    let secret = v
        .get("client_secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(s) = &secret {
        srv.scrubber.add_secret(s);
        if s.len() < super::MIN_SECRET_LEN {
            return Err(format!(
                "registration response has a client_secret shorter than {} characters; refused",
                super::MIN_SECRET_LEN
            ));
        }
    }
    let id = v
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|s| (1..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or("registration response has no valid client_id")?;
    if let Some(list) = v.get("redirect_uris").and_then(Value::as_array) {
        if !list.iter().any(|x| x.as_str() == Some(uri)) {
            return Err("registration response does not contain our redirect URI".into());
        }
    }
    let method = match v.get("token_endpoint_auth_method").and_then(Value::as_str) {
        Some(m) => m,
        None if secret.is_some() => "client_secret_basic",
        None => "none",
    };
    if !matches!(
        method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return Err("registration response uses an unsupported token_endpoint_auth_method".into());
    }
    if method != "none" && secret.is_none() {
        return Err("registration response has no client_secret for its auth method".into());
    }
    let expires = v
        .get("client_secret_expires_at")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    Ok(new_record(
        disc,
        id.to_string(),
        secret,
        expires,
        method,
        uri.to_string(),
        "dynamic",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_method_preference() {
        let l = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(pick_method(&None), "none");
        assert_eq!(pick_method(&l(&["client_secret_basic", "none"])), "none");
        assert_eq!(
            pick_method(&l(&["client_secret_basic", "client_secret_post"])),
            "client_secret_post"
        );
        assert_eq!(
            pick_method(&l(&["client_secret_basic"])),
            "client_secret_basic"
        );
    }
}
