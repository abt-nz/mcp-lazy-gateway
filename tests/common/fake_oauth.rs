//! A fake OAuth 2.1 authorization server: plain HTTP/1.1 over a TCP listener on 127.0.0.1,
//! RFC 8414 / OpenID metadata, dynamic client registration and a token endpoint that checks
//! PKCE, `redirect_uri`, `resource`, client authentication and refresh token rotation.
//! Tokens look like `fake-access-token-N`, `fake-refresh-token-N`, `fake-secret-value-N` and
//! `fake-code-N` (access and refresh tokens and client secrets are at least 16 characters).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};

use super::fake_http::{read_request, respond, FakeHttp, Req};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssMode {
    /// No `iss` in the authorization response.
    Omit,
    /// `iss` is the issuer of this server.
    Correct,
    /// `iss` names another issuer.
    Wrong,
}

pub struct ClientRec {
    pub secret: Option<String>,
    /// `none`, `client_secret_post` or `client_secret_basic`.
    pub method: String,
    /// Empty means any redirect URI is accepted (seeded and static clients).
    pub redirect_uris: Vec<String>,
}

pub struct CodeRec {
    pub challenge: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub used: bool,
}

pub struct St {
    addr: SocketAddr,
    pub serve_8414: AtomicBool,
    pub serve_oidc: AtomicBool,
    pub dcr_enabled: AtomicBool,
    /// Merged over `metadata()`; a `null` value removes the key.
    pub metadata_patch: Mutex<Value>,
    /// A registration whose first redirect URI has one of these hosts gets 400
    /// `invalid_redirect_uri`.
    pub dcr_reject_hosts: Mutex<Vec<String>>,
    pub issue_secret: AtomicBool,
    pub expires_in: Mutex<Option<u64>>,
    pub issue_refresh: AtomicBool,
    /// A refresh token that was used once gets `invalid_grant` when used again.
    pub strict_rotation: AtomicBool,
    pub token_delay_ms: AtomicU64,
    /// Answers the next token requests with these instead of handling them.
    pub next_token_error: Mutex<VecDeque<(u16, Value)>>,
    pub iss_mode: Mutex<IssMode>,
    pub registrations: AtomicUsize,
    pub register_bodies: Mutex<Vec<Value>>,
    pub token_forms: Mutex<Vec<HashMap<String, String>>>,
    pub token_auth_headers: Mutex<Vec<String>>,
    grants: Mutex<HashMap<String, usize>>,
    pub clients: Mutex<HashMap<String, ClientRec>>,
    pub codes: Mutex<HashMap<String, CodeRec>>,
    pub live_access: Mutex<HashSet<String>>,
    /// refresh token -> (client id, used)
    refresh: Mutex<HashMap<String, (String, bool)>>,
    counter: AtomicUsize,
}

pub struct FakeOAuth {
    pub st: Arc<St>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FakeOAuth {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl std::ops::Deref for FakeOAuth {
    type Target = St;
    fn deref(&self) -> &St {
        &self.st
    }
}

impl FakeOAuth {
    pub async fn start() -> FakeOAuth {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::new(St {
            addr,
            serve_8414: AtomicBool::new(true),
            serve_oidc: AtomicBool::new(true),
            dcr_enabled: AtomicBool::new(true),
            metadata_patch: Mutex::new(json!({})),
            dcr_reject_hosts: Mutex::new(vec![]),
            issue_secret: AtomicBool::new(true),
            expires_in: Mutex::new(Some(3600)),
            issue_refresh: AtomicBool::new(true),
            strict_rotation: AtomicBool::new(false),
            token_delay_ms: AtomicU64::new(0),
            next_token_error: Mutex::new(VecDeque::new()),
            iss_mode: Mutex::new(IssMode::Omit),
            registrations: AtomicUsize::new(0),
            register_bodies: Mutex::new(vec![]),
            token_forms: Mutex::new(vec![]),
            token_auth_headers: Mutex::new(vec![]),
            grants: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            live_access: Mutex::new(HashSet::new()),
            refresh: Mutex::new(HashMap::new()),
            counter: AtomicUsize::new(0),
        });
        let s2 = st.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(handle_conn(s2.clone(), sock));
            }
        });
        FakeOAuth { st, handle }
    }
}

/// Make `http` accept exactly the access tokens that `oauth` has issued and not revoked.
pub fn link(http: &FakeHttp, oauth: &FakeOAuth) {
    let st = oauth.st.clone();
    http.set_token_check(Some(Arc::new(move |t: &str| st.is_live(t))));
}

pub fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(h, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn parse_form(body: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(body).to_string();
    let mut m = HashMap::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        m.insert(pct_decode(k), pct_decode(v));
    }
    m
}

fn b64(data: &[u8], url_safe: bool) -> String {
    let std_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let url_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alpha = if url_safe { url_alpha } else { std_alpha };
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(alpha[(n >> 18) as usize & 63] as char);
        out.push(alpha[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alpha[(n >> 6) as usize & 63] as char);
        } else if !url_safe {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alpha[n as usize & 63] as char);
        } else if !url_safe {
            out.push('=');
        }
    }
    out
}

/// The `Authorization` header of `client_secret_basic` for these (unreserved) credentials.
pub fn basic_header(id: &str, secret: &str) -> String {
    format!("Basic {}", b64(format!("{id}:{secret}").as_bytes(), false))
}

fn s256(verifier: &str) -> String {
    b64(&mcp_lazy_gateway::hash::sha256(verifier.as_bytes()), true)
}

fn oauth_err(status: u16, error: &str, desc: &str) -> (u16, Value) {
    (status, json!({"error": error, "error_description": desc}))
}

impl St {
    pub fn issuer(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `host:port` of this server, as the `auth host:` line shows it.
    pub fn host_port(&self) -> String {
        self.addr.to_string()
    }

    pub fn metadata(&self) -> Value {
        let base = format!("http://{}", self.addr);
        let mut m = json!({
            "issuer": self.issuer(),
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "response_types_supported": ["code"]
        });
        let patch = self.metadata_patch.lock().unwrap().clone();
        if let (Some(mo), Some(po)) = (m.as_object_mut(), patch.as_object()) {
            for (k, v) in po {
                if v.is_null() {
                    mo.remove(k);
                } else {
                    mo.insert(k.clone(), v.clone());
                }
            }
        }
        m
    }

    pub fn patch_metadata(&self, patch: Value) {
        *self.metadata_patch.lock().unwrap() = patch;
    }

    fn next(&self) -> usize {
        self.counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Register a client by hand (accepts any redirect URI).
    pub fn add_client(&self, id: &str, secret: Option<&str>, method: &str) {
        self.clients.lock().unwrap().insert(
            id.to_string(),
            ClientRec {
                secret: secret.map(str::to_string),
                method: method.to_string(),
                redirect_uris: vec![],
            },
        );
    }

    /// A public client with a fixed id (no registration), as a static `oauth.client_id`.
    pub fn add_static_client(&self, id: &str) {
        self.add_client(id, None, "none");
    }

    fn mint(&self, client_id: &str, force_refresh: bool) -> (String, Option<String>) {
        let access = format!("fake-access-token-{}", self.next());
        self.live_access.lock().unwrap().insert(access.clone());
        let refresh = if force_refresh || self.issue_refresh.load(Ordering::SeqCst) {
            let r = format!("fake-refresh-token-{}", self.next());
            self.refresh
                .lock()
                .unwrap()
                .insert(r.clone(), (client_id.to_string(), false));
            Some(r)
        } else {
            None
        };
        (access, refresh)
    }

    /// A live access token and a known refresh token for a client (for seeding files).
    pub fn mint_pair(&self, client_id: &str) -> (String, String) {
        let (a, r) = self.mint(client_id, true);
        (a, r.unwrap())
    }

    pub fn is_live(&self, access: &str) -> bool {
        self.live_access.lock().unwrap().contains(access)
    }

    pub fn revoke(&self, access: &str) {
        self.live_access.lock().unwrap().remove(access);
    }

    /// How many token requests of this grant type arrived.
    pub fn grant_count(&self, grant: &str) -> usize {
        self.grants.lock().unwrap().get(grant).copied().unwrap_or(0)
    }

    pub fn registrations(&self) -> usize {
        self.registrations.load(Ordering::SeqCst)
    }

    fn query_of(auth_url: &str) -> HashMap<String, String> {
        let u = reqwest::Url::parse(auth_url).expect("authorization URL parses");
        assert_eq!(u.path(), "/authorize", "authorization endpoint path");
        u.query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    /// The user approves: checks the authorization request and returns the address the
    /// browser ends on.
    pub fn approve(&self, auth_url: &str) -> String {
        let q = Self::query_of(auth_url);
        assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(
            q.get("code_challenge_method").map(String::as_str),
            Some("S256"),
            "PKCE method"
        );
        let cid = q.get("client_id").expect("client_id").clone();
        let redirect = q.get("redirect_uri").expect("redirect_uri").clone();
        {
            let clients = self.clients.lock().unwrap();
            let c = clients.get(&cid).expect("client_id is registered");
            assert!(
                c.redirect_uris.is_empty() || c.redirect_uris.contains(&redirect),
                "redirect_uri {redirect} is registered"
            );
        }
        let resource = q.get("resource").expect("resource parameter").clone();
        assert!(!resource.is_empty());
        let state = q.get("state").expect("state").clone();
        let challenge = q.get("code_challenge").expect("code_challenge").clone();
        let code = format!("fake-code-{}", self.next());
        self.codes.lock().unwrap().insert(
            code.clone(),
            CodeRec {
                challenge,
                client_id: cid,
                redirect_uri: redirect.clone(),
                resource,
                used: false,
            },
        );
        let mut out = format!("{redirect}?code={}&state={}", pct(&code), pct(&state));
        match *self.iss_mode.lock().unwrap() {
            IssMode::Omit => {}
            IssMode::Correct => out.push_str(&format!("&iss={}", pct(&self.issuer()))),
            IssMode::Wrong => out.push_str(&format!("&iss={}", pct("http://evil.example.com/"))),
        }
        out
    }

    /// The user denies: the address the browser ends on (a 1000 character description).
    pub fn deny(&self, auth_url: &str) -> String {
        let q = Self::query_of(auth_url);
        let redirect = q.get("redirect_uri").expect("redirect_uri");
        let state = q.get("state").expect("state");
        format!(
            "{redirect}?error=access_denied&error_description={}&state={}",
            "d".repeat(1000),
            pct(state)
        )
    }

    fn token_response(&self, access: String, refresh: Option<String>) -> Value {
        let mut v = json!({
            "access_token": access,
            "token_type": "Bearer",
            "scope": "boards:read"
        });
        if let Some(n) = *self.expires_in.lock().unwrap() {
            v["expires_in"] = json!(n);
        }
        if let Some(r) = refresh {
            v["refresh_token"] = json!(r);
        }
        v
    }

    /// Everything of a token request except the delay.
    fn token_logic(&self, req: &Req) -> (u16, Value) {
        let form = parse_form(&req.body);
        let header = req.headers.get("authorization").cloned();
        self.token_forms.lock().unwrap().push(form.clone());
        self.token_auth_headers
            .lock()
            .unwrap()
            .push(header.clone().unwrap_or_default());
        let grant = form.get("grant_type").cloned().unwrap_or_default();
        *self
            .grants
            .lock()
            .unwrap()
            .entry(grant.clone())
            .or_insert(0) += 1;
        if let Some(e) = self.next_token_error.lock().unwrap().pop_front() {
            return e;
        }
        // client authentication, per the registered method
        let clients = self.clients.lock().unwrap();
        let cid: Option<String> = if let Some(h) = &header {
            clients
                .iter()
                .find(|(id, c)| {
                    c.method == "client_secret_basic"
                        && c.secret
                            .as_deref()
                            .is_some_and(|s| basic_header(id, s) == *h)
                })
                .map(|(id, _)| id.clone())
        } else {
            let id = form.get("client_id").cloned().unwrap_or_default();
            let ok = match clients
                .get(&id)
                .map(|c| (c.method.as_str(), c.secret.as_deref()))
            {
                Some(("none", _)) => !form.contains_key("client_secret"),
                Some(("client_secret_post", secret)) => {
                    form.get("client_secret").map(String::as_str) == secret
                }
                _ => false,
            };
            ok.then_some(id)
        };
        drop(clients);
        let Some(cid) = cid else {
            return oauth_err(401, "invalid_client", "client authentication failed");
        };
        match grant.as_str() {
            "authorization_code" => {
                let code = form.get("code").cloned().unwrap_or_default();
                let mut codes = self.codes.lock().unwrap();
                let Some(rec) = codes.get_mut(&code) else {
                    return oauth_err(400, "invalid_grant", "unknown code");
                };
                if rec.used {
                    return oauth_err(400, "invalid_grant", "code already used");
                }
                rec.used = true;
                if rec.client_id != cid
                    || form.get("redirect_uri") != Some(&rec.redirect_uri)
                    || form.get("resource") != Some(&rec.resource)
                {
                    return oauth_err(400, "invalid_grant", "code does not match the request");
                }
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                if s256(&verifier) != rec.challenge {
                    return oauth_err(400, "invalid_grant", "PKCE verification failed");
                }
                drop(codes);
                let (a, r) = self.mint(&cid, false);
                (200, self.token_response(a, r))
            }
            "refresh_token" => {
                let rt = form.get("refresh_token").cloned().unwrap_or_default();
                {
                    let mut refresh = self.refresh.lock().unwrap();
                    let Some((owner, used)) = refresh.get_mut(&rt) else {
                        return oauth_err(400, "invalid_grant", "unknown refresh token");
                    };
                    if *owner != cid {
                        return oauth_err(400, "invalid_grant", "refresh token of another client");
                    }
                    if *used && self.strict_rotation.load(Ordering::SeqCst) {
                        return oauth_err(400, "invalid_grant", "refresh token already used");
                    }
                    *used = true;
                }
                let (a, r) = self.mint(&cid, false);
                (200, self.token_response(a, r))
            }
            _ => oauth_err(400, "unsupported_grant_type", "unsupported grant type"),
        }
    }

    fn register_logic(&self, req: &Req) -> (u16, Value) {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        self.registrations.fetch_add(1, Ordering::SeqCst);
        self.register_bodies.lock().unwrap().push(body.clone());
        if !self.dcr_enabled.load(Ordering::SeqCst) {
            return (404, json!({}));
        }
        let uris: Vec<String> = body["redirect_uris"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let host = uris
            .first()
            .and_then(|u| reqwest::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        if self.dcr_reject_hosts.lock().unwrap().contains(&host) {
            return oauth_err(400, "invalid_redirect_uri", "redirect URI not allowed");
        }
        let n = self.next();
        let id = format!("fake-client-{n}");
        let method = body["token_endpoint_auth_method"]
            .as_str()
            .unwrap_or("none")
            .to_string();
        let secret = (self.issue_secret.load(Ordering::SeqCst) && method != "none")
            .then(|| format!("fake-secret-value-{n}"));
        self.clients.lock().unwrap().insert(
            id.clone(),
            ClientRec {
                secret: secret.clone(),
                method: method.clone(),
                redirect_uris: uris.clone(),
            },
        );
        let mut resp = json!({
            "client_id": id,
            "redirect_uris": uris,
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]
        });
        if let Some(s) = secret {
            resp["client_secret"] = json!(s);
            resp["client_secret_expires_at"] = json!(0);
        }
        (201, resp)
    }
}

async fn handle_conn(st: Arc<St>, mut sock: TcpStream) {
    let Some(req) = read_request(&mut sock).await else {
        return;
    };
    let (status, body) = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/.well-known/oauth-authorization-server") => {
            if st.serve_8414.load(Ordering::SeqCst) {
                (200, st.metadata())
            } else {
                (404, Value::Null)
            }
        }
        ("GET", "/.well-known/openid-configuration") => {
            if st.serve_oidc.load(Ordering::SeqCst) {
                (200, st.metadata())
            } else {
                (404, Value::Null)
            }
        }
        ("POST", "/register") => st.register_logic(&req),
        ("POST", "/token") => {
            let r = st.token_logic(&req);
            let d = st.token_delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                tokio::time::sleep(Duration::from_millis(d)).await;
            }
            r
        }
        _ => (404, Value::Null),
    };
    let body = if body.is_null() { None } else { Some(body) };
    respond(&mut sock, status, &[], body).await;
}
