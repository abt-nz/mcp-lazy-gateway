//! URL rules of the OAuth client: resource comparison (RFC 9728 3.3), the https-only rule
//! for authorization server endpoints, the well-known URL builders and the parsing of
//! `WWW-Authenticate` challenges.

use std::net::{IpAddr, Ipv4Addr};

use reqwest::Url;

use super::OAuthEnv;
use crate::error::cap_chars;

/// The default redirect URI. No listener ever runs: the operator pastes the address bar.
pub const DEFAULT_REDIRECT: &str = "http://localhost:47613/callback";
/// Used when dynamic registration rejects [`DEFAULT_REDIRECT`].
pub const FALLBACK_REDIRECT: &str = "http://127.0.0.1:47613/callback";

fn parse_plain(s: &str) -> Result<Url, String> {
    let u = Url::parse(s).map_err(|_| "not a valid URL".to_string())?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("a URL with userinfo is refused".into());
    }
    if u.fragment().is_some() {
        return Err("a URL with a fragment is refused".into());
    }
    if u.host_str().is_none() {
        return Err("a URL without a host is refused".into());
    }
    Ok(u)
}

/// The comparison form of a resource URL: scheme, lowercase host, port (default filled in),
/// the path with one trailing `/` removed, and the query exactly.
pub fn canon(s: &str) -> Result<String, String> {
    let u = parse_plain(s)?;
    let host = u.host_str().unwrap_or("");
    let port = u.port_or_known_default().unwrap_or(0);
    let path = u.path();
    let path = path.strip_suffix('/').unwrap_or(path);
    let mut out = format!("{}://{host}:{port}{path}", u.scheme());
    if let Some(q) = u.query() {
        out.push('?');
        out.push_str(q);
    }
    Ok(out)
}

/// RFC 9728 3.3 comparison. A URL with userinfo or a fragment is an error.
pub fn same_resource(a: &str, b: &str) -> Result<bool, String> {
    Ok(canon(a)? == canon(b)?)
}

/// `same_resource` where an unparsable URL simply does not match.
pub(crate) fn same(a: &str, b: &str) -> bool {
    same_resource(a, b).unwrap_or(false)
}

/// A URL for messages: no userinfo, query or fragment. Unparsable text is capped.
pub fn show(s: &str) -> String {
    match Url::parse(s) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            format!("{}://{host}{port}{}", u.scheme(), u.path())
        }
        Err(_) => {
            let clean: String = s.chars().filter(|c| !c.is_control()).collect();
            cap_chars(&clean, 100)
        }
    }
}

/// `host` or `host:port` (the port only when it is written in the URL).
pub fn host_label(u: &Url) -> String {
    let host = u.host_str().unwrap_or("");
    match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// `host_label` of a URL given as text (`"(unknown)"` if it does not parse).
pub fn host_label_of(s: &str) -> String {
    Url::parse(s)
        .map(|u| host_label(&u))
        .unwrap_or_else(|_| "(unknown)".to_string())
}

fn host_ip(u: &Url) -> Option<IpAddr> {
    let h = u.host_str()?;
    let h = h
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(h);
    h.parse::<IpAddr>().ok()
}

/// Loopback, RFC 1918, link-local, unspecified and "this network" (0.0.0.0/8), CGNAT
/// (100.64.0.0/10), unique local, and the IPv6 forms that embed an IPv4 address (mapped,
/// compatible and NAT64 64:ff9b::/96), which are judged by the IPv4 address inside.
fn is_internal_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let seg = a.segments();
            let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
            if seg[..5] == [0; 5] && (seg[5] == 0xffff || seg[5] == 0) {
                // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible)
                return is_internal_ip(&IpAddr::V4(embedded(seg[6], seg[7])));
            }
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6] == [0; 4] {
                return is_internal_ip(&IpAddr::V4(embedded(seg[6], seg[7])));
            }
            a.is_loopback()
                || a.is_unspecified()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Parse and check a URL: https, or (test switch only) http with a loopback IP literal.
/// `endpoint` also refuses https hosts that are internal IP literals (no DNS is done).
fn check(s: &str, env: &OAuthEnv, endpoint: bool) -> Result<Url, String> {
    let u = parse_plain(s).map_err(|e| format!("{}: {e}", show(s)))?;
    match u.scheme() {
        "https" => {}
        "http" => {
            let loopback = host_ip(&u).is_some_and(|ip| ip.is_loopback());
            if !(env.insecure_loopback && loopback) {
                return Err(format!("{}: only https URLs are accepted", show(s)));
            }
        }
        _ => return Err(format!("{}: only https URLs are accepted", show(s))),
    }
    if endpoint && !env.insecure_loopback {
        if let Some(ip) = host_ip(&u) {
            if is_internal_ip(&ip) {
                return Err(format!(
                    "{}: an internal IP address is refused for OAuth endpoints",
                    show(s)
                ));
            }
        }
    }
    Ok(u)
}

/// A PRM, authorization server or other OAuth endpoint URL.
pub fn check_endpoint(s: &str, env: &OAuthEnv) -> Result<Url, String> {
    check(s, env, true)
}

/// The MCP URL of an oauth server (https; internal hosts are allowed here).
pub fn check_mcp_url(s: &str, env: &OAuthEnv) -> Result<Url, String> {
    check(s, env, false)
}

/// `scheme://host[:port]` of a URL.
fn origin_of(u: &Url) -> String {
    let host = u.host_str().unwrap_or("");
    match u.port() {
        Some(p) => format!("{}://{host}:{p}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    }
}

fn path_no_slash(u: &Url) -> &str {
    let p = u.path();
    let p = p.strip_suffix('/').unwrap_or(p);
    if p == "/" {
        ""
    } else {
        p
    }
}

/// Protected resource metadata URLs for an MCP URL: path-inserted first (when it has a
/// path), then the root one.
pub fn prm_urls(mcp: &Url) -> Vec<String> {
    let origin = origin_of(mcp);
    let path = path_no_slash(mcp);
    let mut v = Vec::new();
    if !path.is_empty() {
        v.push(format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ));
    }
    v.push(format!("{origin}/.well-known/oauth-protected-resource"));
    v
}

/// Authorization server metadata URLs for an issuer identifier, with the source label of
/// each: RFC 8414, then OpenID Connect discovery.
pub fn as_metadata_urls(issuer: &Url) -> Vec<(String, &'static str)> {
    const RFC8414: &str = "oauth-authorization-server";
    const OIDC: &str = "openid-configuration";
    let origin = origin_of(issuer);
    let p = path_no_slash(issuer);
    if p.is_empty() {
        vec![
            (
                format!("{origin}/.well-known/oauth-authorization-server"),
                RFC8414,
            ),
            (format!("{origin}/.well-known/openid-configuration"), OIDC),
        ]
    } else {
        vec![
            (
                format!("{origin}/.well-known/oauth-authorization-server{p}"),
                RFC8414,
            ),
            (
                format!("{origin}/.well-known/openid-configuration{p}"),
                OIDC,
            ),
            (
                format!("{origin}{p}/.well-known/openid-configuration"),
                OIDC,
            ),
        ]
    }
}

/// What the `Bearer` challenges of a 401 or 403 say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Challenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
    pub error: Option<String>,
}

type RawChallenge = (String, Vec<(String, String)>);

fn parse_challenges(h: &str) -> Vec<RawChallenge> {
    let b = h.as_bytes();
    let mut i = 0;
    let mut out: Vec<RawChallenge> = Vec::new();
    let is_ws = |c: u8| c == b' ' || c == b'\t';
    while i < b.len() {
        while i < b.len() && (is_ws(b[i]) || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        while i < b.len() && !is_ws(b[i]) && b[i] != b'=' && b[i] != b',' {
            i += 1;
        }
        let tok = h[start..i].to_ascii_lowercase();
        while i < b.len() && is_ws(b[i]) {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && is_ws(b[i]) {
                i += 1;
            }
            let mut val: Vec<u8> = Vec::new();
            if i < b.len() && b[i] == b'"' {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    val.push(b[i]);
                    i += 1;
                }
                i += 1;
            } else {
                while i < b.len() && !is_ws(b[i]) && b[i] != b',' {
                    val.push(b[i]);
                    i += 1;
                }
            }
            if let Some(last) = out.last_mut() {
                last.1
                    .push((tok, String::from_utf8_lossy(&val).into_owned()));
            }
        } else {
            out.push((tok, Vec::new()));
        }
    }
    out
}

/// Read the `Bearer` challenges of all `WWW-Authenticate` header values. `None` when there
/// is no `Bearer` challenge. The first value of each parameter wins.
pub fn parse_www_authenticate(values: &[&str]) -> Option<Challenge> {
    let mut found = false;
    let mut c = Challenge::default();
    for v in values {
        for (scheme, params) in parse_challenges(v) {
            if scheme != "bearer" {
                continue;
            }
            found = true;
            for (k, val) in params {
                let slot = match k.as_str() {
                    "resource_metadata" => &mut c.resource_metadata,
                    "scope" => &mut c.scope,
                    "error" => &mut c.error,
                    _ => continue,
                };
                if slot.is_none() {
                    *slot = Some(val);
                }
            }
        }
    }
    found.then_some(c)
}

/// The decoded query pairs of a URL, in order.
pub fn query_pairs(u: &Url) -> Vec<(String, String)> {
    u.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The value of `key`: `Ok(None)` when absent, an error when it is repeated.
pub fn single<'a>(pairs: &'a [(String, String)], key: &str) -> Result<Option<&'a str>, String> {
    let mut it = pairs.iter().filter(|(k, _)| k == key);
    let first = it.next().map(|(_, v)| v.as_str());
    if it.next().is_some() {
        return Err(format!("the address has a repeated {key} parameter"));
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(insecure: bool) -> OAuthEnv {
        OAuthEnv {
            insecure_loopback: insecure,
            ..OAuthEnv::default()
        }
    }

    #[test]
    fn same_resource_rules() {
        let t = |a: &str, b: &str| same_resource(a, b).unwrap();
        assert!(t("https://mcp.miro.com", "https://mcp.miro.com/"));
        assert!(t(
            "https://H.example.com:443/mcp/",
            "https://h.example.com/mcp"
        ));
        assert!(!t("https://h/mcp", "https://h/mcp2"));
        assert!(!t("https://h/", "https://h/mcp"));
        assert!(!t("http://h/mcp", "https://h/mcp"));
        assert!(!t("https://h:8443/mcp", "https://h/mcp"));
        assert!(!t("https://h/mcp?a=1", "https://h/mcp"));
        assert!(same_resource("https://h/mcp#f", "https://h/mcp").is_err());
        assert!(same_resource("https://u:p@h/mcp", "https://h/mcp").is_err());
    }

    #[test]
    fn well_known_builders() {
        let u = Url::parse("https://h.example/mcp/").unwrap();
        assert_eq!(
            prm_urls(&u),
            vec![
                "https://h.example/.well-known/oauth-protected-resource/mcp",
                "https://h.example/.well-known/oauth-protected-resource"
            ]
        );
        let root = Url::parse("https://h.example:8443/").unwrap();
        assert_eq!(
            prm_urls(&root),
            vec!["https://h.example:8443/.well-known/oauth-protected-resource"]
        );
        let a = as_metadata_urls(&Url::parse("https://as/").unwrap());
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].0, "https://as/.well-known/oauth-authorization-server");
        assert_eq!(a[1].0, "https://as/.well-known/openid-configuration");
        let b = as_metadata_urls(&Url::parse("https://as/t/").unwrap());
        let urls: Vec<&str> = b.iter().map(|(u, _)| u.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://as/.well-known/oauth-authorization-server/t",
                "https://as/.well-known/openid-configuration/t",
                "https://as/t/.well-known/openid-configuration"
            ]
        );
    }

    #[test]
    fn endpoint_rules() {
        assert!(check_endpoint("https://auth.example.com/x", &env(false)).is_ok());
        assert!(check_endpoint("http://example.com/x", &env(false)).is_err());
        assert!(check_endpoint("http://example.com/x", &env(true)).is_err());
        assert!(check_endpoint("http://127.0.0.1:1/x", &env(false)).is_err());
        assert!(check_endpoint("http://127.0.0.1:1/x", &env(true)).is_ok());
        assert!(check_endpoint("http://localhost/x", &env(true)).is_err());
        assert!(check_endpoint("https://10.0.0.1/x", &env(false)).is_err());
        assert!(check_endpoint("https://169.254.1.1/x", &env(false)).is_err());
        assert!(check_endpoint("https://[::1]/x", &env(false)).is_err());
        assert!(check_endpoint("https://[fd00::1]/x", &env(false)).is_err());
        assert!(check_endpoint("https://u:p@example.com/x", &env(false)).is_err());
        assert!(check_mcp_url("https://10.0.0.1/mcp", &env(false)).is_ok());
    }

    #[test]
    fn more_internal_ip_forms_are_refused() {
        for u in [
            "https://0.0.0.0/x",
            "https://0.1.2.3/x",
            "https://100.64.0.1/x",
            "https://100.127.255.254/x",
            "https://[::10.0.0.1]/x",
            "https://[::127.0.0.1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://[64:ff9b::a00:1]/x",
            "https://[64:ff9b::7f00:1]/x",
            "https://[64:ff9b::100.64.0.1]/x",
        ] {
            assert!(check_endpoint(u, &env(false)).is_err(), "{u}");
        }
        for u in [
            "https://100.63.255.255/x",
            "https://100.128.0.1/x",
            "https://8.8.8.8/x",
            "https://[64:ff9b::808:808]/x",
            "https://[64:ff9b:1::a00:1]/x",
            "https://[2606:4700::1111]/x",
        ] {
            assert!(check_endpoint(u, &env(false)).is_ok(), "{u}");
        }
    }

    #[test]
    fn www_authenticate_parsing() {
        let c = parse_www_authenticate(&[
            r#"Basic realm="x", Bearer resource_metadata="https://a/b", scope="r w""#,
        ])
        .unwrap();
        assert_eq!(c.resource_metadata.as_deref(), Some("https://a/b"));
        assert_eq!(c.scope.as_deref(), Some("r w"));
        let c = parse_www_authenticate(&[
            r#"Bearer error="invalid_token", error_description="a \"b\" c", resource_metadata=https://m/p"#,
        ])
        .unwrap();
        assert_eq!(c.error.as_deref(), Some("invalid_token"));
        assert_eq!(c.resource_metadata.as_deref(), Some("https://m/p"));
        assert_eq!(parse_www_authenticate(&[r#"Basic realm="x""#]), None);
        assert_eq!(parse_www_authenticate(&[]), None);
        let miro = r#"Bearer resource_metadata="https://mcp.miro.com/.well-known/oauth-protected-resource""#;
        let c = parse_www_authenticate(&[miro]).unwrap();
        assert!(c
            .resource_metadata
            .unwrap()
            .ends_with("oauth-protected-resource"));
    }

    #[test]
    fn duplicate_query_parameters() {
        let u = Url::parse("http://h/cb?code=a&state=b&state=c&x=%20y").unwrap();
        let p = query_pairs(&u);
        assert_eq!(single(&p, "code").unwrap(), Some("a"));
        assert!(single(&p, "state").is_err());
        assert_eq!(single(&p, "iss").unwrap(), None);
        assert_eq!(single(&p, "x").unwrap(), Some(" y"));
    }
}
