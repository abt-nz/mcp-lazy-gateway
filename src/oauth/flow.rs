//! The OAuth flows: starting and completing a login, keeping a token fresh, logging out
//! and reading the stored state.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use reqwest::Url;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use super::discovery;
use super::register;
use super::store::{self, ClientRecord, Lock, PendingLogin, Tokens};
use super::{http, pkce, urls};
use super::{AuthFailure, AuthStatus, LoginInfo, LoginReason, OAuthEnv, OAuthServer};
use crate::config::ServerConfig;
use crate::error::cap_chars;
use crate::log::ProfileLog;
use crate::scrub::{percent_encode, Scrubber};

/// How long a started login can be completed.
pub const PENDING_TTL_S: i64 = 600;

const NO_PENDING: &str = "no pending login matches this URL (expired, already used, or replaced \
                          by a newer auth login); run auth login <server> again";

/// Who started a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOrigin {
    /// The `auth login` command (may move the issuer pin).
    Cli,
    /// A tool call that found the server logged out (never moves the pin).
    McpCall,
}

impl LoginOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            LoginOrigin::Cli => "cli",
            LoginOrigin::McpCall => "mcp_call",
        }
    }
}

fn pair(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

fn visible_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

/// A token worth keeping: visible ASCII and at least [`super::MIN_SECRET_LEN`] long.
fn token_like(s: &str) -> bool {
    visible_ascii(s) && s.len() >= super::MIN_SECRET_LEN
}

/// Add the client authentication of the registered method to a token request. Returns
/// the (id, secret) of `client_secret_basic`.
fn client_auth(c: &ClientRecord, form: &mut Vec<(String, String)>) -> Option<(String, String)> {
    match (c.token_endpoint_auth_method.as_str(), &c.client_secret) {
        ("client_secret_basic", Some(s)) => Some((c.client_id.clone(), s.clone())),
        ("client_secret_post", Some(s)) => {
            form.push(pair("client_id", &c.client_id));
            form.push(pair("client_secret", s));
            None
        }
        _ => {
            form.push(pair("client_id", &c.client_id));
            None
        }
    }
}

/// The checked members of a token response.
struct ParsedToken {
    access: String,
    refresh: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
}

/// A lifetime in seconds: an integer, a numeric string or a finite float (truncated).
/// Negative and non-numeric values give `None`.
fn lifetime_s(v: &Value) -> Option<u64> {
    let float = |f: f64| (f.is_finite() && f >= 0.0).then_some(f.min(1e12) as u64);
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().and_then(float)),
        Value::String(s) => {
            let s = s.trim();
            s.parse::<u64>()
                .ok()
                .or_else(|| s.parse::<f64>().ok().and_then(float))
        }
        _ => None,
    }
}

fn parse_token_response(v: &Value) -> Result<ParsedToken, String> {
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| token_like(s))
        .ok_or("token response has no valid access_token")?
        .to_string();
    match v.get("token_type").and_then(Value::as_str) {
        Some(t) if t.eq_ignore_ascii_case("bearer") => {}
        _ => return Err("token response has an unsupported token_type (only Bearer)".into()),
    }
    let expires_in = match v.get("expires_in") {
        None | Some(Value::Null) => None,
        Some(x) => match lifetime_s(x) {
            Some(n) if n > 0 => Some(n.min(315_360_000)),
            _ => return Err("token response has an invalid expires_in".into()),
        },
    };
    let refresh = match v.get("refresh_token") {
        None | Some(Value::Null) => None,
        Some(x) => match x.as_str().filter(|s| token_like(s)) {
            Some(s) => Some(s.to_string()),
            None => return Err("token response has an invalid refresh_token".into()),
        },
    };
    let scope = v.get("scope").and_then(Value::as_str).map(|s| {
        let clean = urls::printable_ascii(s, 1000).replace('"', "'");
        cap_chars(&clean, 200)
    });
    Ok(ParsedToken {
        access,
        refresh,
        expires_in,
        scope,
    })
}

/// How long before expiry a token is refreshed: 120 s plus jitter, but at most half of
/// the token's lifetime, so a short-lived token is not refreshed on every call.
fn refresh_margin(jitter_s: u64, obtained_at: i64, exp: i64) -> i64 {
    let base = 120 + i64::try_from(jitter_s).unwrap_or(0);
    base.min((exp - obtained_at) / 2).max(0)
}

fn expires_at(now: i64, expires_in: Option<u64>) -> Option<i64> {
    expires_in.map(|n| now + i64::try_from(n).unwrap_or(0))
}

/// The authorization URL: the endpoint plus the standard query.
pub fn build_auth_url(
    endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
    resource: &str,
    scopes: &[String],
) -> String {
    let mut q = format!(
        "response_type=code&client_id={}&redirect_uri={}&code_challenge={}\
         &code_challenge_method=S256&state={}&resource={}",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(code_challenge),
        percent_encode(state),
        percent_encode(resource)
    );
    if !scopes.is_empty() {
        q.push_str("&scope=");
        q.push_str(&percent_encode(&scopes.join(" ")));
    }
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{sep}{q}")
}

async fn join_refresh(
    h: tokio::task::JoinHandle<Result<String, AuthFailure>>,
) -> Result<String, AuthFailure> {
    match h.await {
        Ok(r) => r,
        Err(_) => Err(AuthFailure::Transient(
            "token refresh task failed".to_string(),
        )),
    }
}

impl OAuthServer {
    fn dir(&self) -> Result<PathBuf, AuthFailure> {
        match &self.env.state_dir {
            Some(d) => Ok(store::server_dir(d, &self.name)),
            None => Err(AuthFailure::Fatal("OAuth needs a state dir".into())),
        }
    }

    async fn lock(&self, dir: &Path) -> Result<Lock, AuthFailure> {
        Lock::acquire(dir, self.env.lock_timeout, &self.name)
            .await
            .map_err(AuthFailure::Transient)
    }

    fn read<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>, AuthFailure> {
        store::read_json(path, &self.log).map_err(AuthFailure::Fatal)
    }

    fn login_required(&self, reason: LoginReason, detail: &str) -> AuthFailure {
        AuthFailure::LoginRequired {
            reason,
            info: None,
            detail: format!("login required: {detail}"),
        }
    }

    fn clear_cell(&self) {
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Put a token into the shared cell. The live tokens are registered with the scrubber
    /// every time (registering again makes them the newest entries, so a flood of other
    /// secrets can never evict a token in use).
    fn publish(&self, t: &Tokens) -> String {
        self.scrubber.add_secret(&t.access_token);
        if let Some(r) = &t.refresh_token {
            self.scrubber.add_secret(r);
        }
        if self.current_token().as_deref() != Some(t.access_token.as_str()) {
            *self.token.write().unwrap_or_else(|e| e.into_inner()) = Some(t.access_token.clone());
        }
        t.access_token.clone()
    }

    /// A refresh outcome that needs a login leaves no token in the shared cell: the
    /// transport must not keep sending a token that is known to be gone or rejected.
    fn clear_on_login_required<T>(&self, r: &Result<T, AuthFailure>) {
        if matches!(r, Err(AuthFailure::LoginRequired { .. })) {
            self.clear_cell();
        }
    }

    /// `tokens.json`, checked against the configured url.
    fn read_tokens(&self) -> Result<Tokens, AuthFailure> {
        let dir = self.dir()?;
        let Some(t) = self.read::<Tokens>(&dir.join(store::TOKENS_FILE))? else {
            return Err(self.login_required(LoginReason::NoTokens, LoginReason::NoTokens.text()));
        };
        let canon = urls::canon(&self.url).map_err(AuthFailure::Fatal)?;
        if t.resource_canon != canon {
            // The token is never sent to another URL.
            return Err(
                self.login_required(LoginReason::UrlChanged, LoginReason::UrlChanged.text())
            );
        }
        Ok(t)
    }

    // ----- login -------------------------------------------------------------------

    /// Discover, register if needed, and write `pending.json`. The returned
    /// [`LoginInfo`] carries the authorization URL. Nothing is ever completed here, and
    /// a login started by a tool call never moves the issuer pin.
    pub async fn start_login(&self, origin: LoginOrigin) -> Result<LoginInfo, AuthFailure> {
        let dir = self.dir()?;
        let disc = discovery::discover(self).await?;
        let lock = self.lock(&dir).await?;
        let client_path = dir.join(store::CLIENT_FILE);
        let pending_path = dir.join(store::PENDING_FILE);
        let current: Option<ClientRecord> = self.read(&client_path)?;
        let old_pending: Option<PendingLogin> = self.read(&pending_path).unwrap_or(None);

        let mut issuer_changed = false;
        let mut old_issuer_host = None;
        if let Some(c) = &current {
            if !urls::same(&c.issuer, &disc.issuer) {
                if origin == LoginOrigin::McpCall {
                    return Err(self.login_required(
                        LoginReason::IssuerChanged,
                        LoginReason::IssuerChanged.text(),
                    ));
                }
                issuer_changed = true;
                old_issuer_host = Some(urls::host_label_of(&c.issuer));
            } else if c.resource_canon != disc.resource_canon && origin == LoginOrigin::McpCall {
                return Err(
                    self.login_required(LoginReason::UrlChanged, LoginReason::UrlChanged.text())
                );
            }
        }

        let reg = register::ensure_client(
            self,
            &disc,
            current.as_ref(),
            old_pending.as_ref().and_then(|p| p.pending_client.as_ref()),
        )
        .await?;

        let scopes: Vec<String> = if let Some(s) = &self.opts.scopes {
            s.clone()
        } else if let Some(s) = &disc.challenge_scope {
            s.split_whitespace().map(str::to_string).collect()
        } else {
            disc.prm_scopes.clone().unwrap_or_default()
        };
        let verifier = pkce::verifier().map_err(AuthFailure::Fatal)?;
        let state = pkce::state().map_err(AuthFailure::Fatal)?;
        let auth_url = build_auth_url(
            &reg.record.authorization_endpoint,
            &reg.record.client_id,
            &reg.record.redirect_uri,
            &pkce::challenge(&verifier),
            &state,
            &disc.resource,
            &scopes,
        );
        let now = store::now_s();
        let pending = PendingLogin {
            version: store::VERSION,
            state,
            verifier,
            created_at: now,
            expires_at: now + PENDING_TTL_S,
            origin: origin.as_str().to_string(),
            issuer: disc.issuer.clone(),
            issuer_changed,
            resource: disc.resource.clone(),
            resource_canon: disc.resource_canon.clone(),
            client_id: reg.record.client_id.clone(),
            redirect_uri: reg.record.redirect_uri.clone(),
            token_endpoint: reg.record.token_endpoint.clone(),
            iss_supported: disc.iss_supported,
            scopes,
            auth_url: auth_url.clone(),
            pending_client: reg.store_pending.then(|| reg.record.clone()),
        };
        store::write_json(&pending_path, &pending).map_err(AuthFailure::Fatal)?;
        drop(lock);

        let auth_host = urls::host_label_of(&reg.record.authorization_endpoint);
        let token_host = urls::host_label_of(&reg.record.token_endpoint);
        let server_host = urls::host_label_of(&self.url);
        self.audit.auth_event(
            "login-start",
            json!({
                "server": self.name,
                "origin": origin.as_str(),
                "issuer": disc.issuer,
                "auth_host": auth_host,
                "token_host": token_host,
                "redirect_uri": reg.record.redirect_uri,
                "registration": reg.kind,
                "issuer_changed": issuer_changed,
                "expires_in_s": PENDING_TTL_S,
            }),
        );
        self.log.write(
            "info",
            Some(&self.name),
            &format!(
                "oauth: login started (origin {}, auth host {auth_host})",
                origin.as_str()
            ),
        );
        Ok(LoginInfo {
            auth_url,
            auth_host,
            token_host,
            server_host,
            expires_in_s: PENDING_TTL_S as u64,
            redirect_uri: reg.record.redirect_uri.clone(),
            issuer: disc.issuer,
            registration: reg.kind.to_string(),
            issuer_changed,
            old_issuer_host,
            replaced_pending: old_pending.is_some(),
        })
    }

    /// A pending login that can be handed out again: not expired, with at least
    /// `min_left_s` seconds left, for the configured url, not one that moves the issuer
    /// pin, and made with what the configuration says now (the same scopes when scopes are
    /// configured, the same static `client_id`, the same `redirect_uri`). Reads the files
    /// without the lock (they are replaced atomically).
    pub fn reusable_login(&self, min_left_s: i64) -> Option<LoginInfo> {
        let dir = self.dir().ok()?;
        let p = self
            .read::<PendingLogin>(&dir.join(store::PENDING_FILE))
            .ok()??;
        let now = store::now_s();
        let canon = urls::canon(&self.url).ok()?;
        if p.issuer_changed || p.resource_canon != canon || now + min_left_s > p.expires_at {
            return None;
        }
        if self.opts.scopes.as_ref().is_some_and(|s| *s != p.scopes) {
            return None;
        }
        let redirect_ok = match &self.opts.redirect_uri {
            Some(u) => p.redirect_uri == *u,
            None => {
                p.redirect_uri == urls::default_redirect(&self.name)
                    || p.redirect_uri == urls::fallback_redirect(&self.name)
            }
        };
        if !redirect_ok {
            return None;
        }
        // The registration this login was made with: its own, or the pinned one.
        let client = match &p.pending_client {
            Some(c) => c.clone(),
            None => match self.read::<ClientRecord>(&dir.join(store::CLIENT_FILE)) {
                Ok(Some(c)) if c.client_id == p.client_id => c,
                _ => return None,
            },
        };
        let client_ok = match &self.opts.client_id {
            Some(id) => client.registration == "static" && client.client_id == *id,
            None => client.registration != "static",
        };
        if !client_ok {
            return None;
        }
        Some(LoginInfo {
            auth_host: urls::host_label_of(&p.auth_url),
            token_host: urls::host_label_of(&p.token_endpoint),
            server_host: urls::host_label_of(&self.url),
            expires_in_s: u64::try_from(p.expires_at - now).unwrap_or(0),
            redirect_uri: p.redirect_uri,
            issuer: p.issuer,
            registration: "reused".to_string(),
            issuer_changed: false,
            old_issuer_host: None,
            replaced_pending: false,
            auth_url: p.auth_url,
        })
    }

    // ----- refresh -----------------------------------------------------------------

    /// A valid access token: the stored one, refreshed first when it is about to expire.
    /// The shared token cell holds the result.
    pub async fn ensure_fresh(&self) -> Result<String, AuthFailure> {
        let _guard = self.refresh_mx.lock().await;
        let r = self.ensure_fresh_locked().await;
        self.clear_on_login_required(&r);
        r
    }

    async fn ensure_fresh_locked(&self) -> Result<String, AuthFailure> {
        let t1 = self.read_tokens()?;
        let now = store::now_s();
        let Some(exp) = t1.expires_at else {
            return Ok(self.publish(&t1));
        };
        let margin = refresh_margin(self.jitter_s, t1.obtained_at, exp);
        if now < exp - margin {
            return Ok(self.publish(&t1));
        }
        if t1.refresh_token.is_none() {
            if now < exp {
                return Ok(self.publish(&t1));
            }
            return Err(self.login_required(
                LoginReason::ExpiredNoRefresh,
                LoginReason::ExpiredNoRefresh.text(),
            ));
        }
        self.refresh_locked(&t1.access_token, None).await
    }

    /// Refresh because the server rejected `rejected`, whatever the expiry says. When
    /// another process already stored a different token, that one is returned.
    pub async fn force_refresh(&self, rejected: &str) -> Result<String, AuthFailure> {
        let _guard = self.refresh_mx.lock().await;
        let r = self.force_refresh_locked(rejected).await;
        self.clear_on_login_required(&r);
        r
    }

    async fn force_refresh_locked(&self, rejected: &str) -> Result<String, AuthFailure> {
        let t1 = self.read_tokens()?;
        self.refresh_locked(&t1.access_token, Some(rejected)).await
    }

    /// [`Self::ensure_fresh`] on a task of its own. A caller that is dropped or times out
    /// (a gateway call gives up, an upstream cancel arrives) must not abort a refresh that
    /// already sent its token request: the authorization server may have rotated the
    /// refresh token, and the new one exists only in that response. The task runs to the
    /// end and writes the new tokens; dropping the handle does not stop it.
    pub async fn ensure_fresh_detached(self: &Arc<Self>) -> Result<String, AuthFailure> {
        let this = self.clone();
        let h = tokio::spawn(async move { this.ensure_fresh().await });
        join_refresh(h).await
    }

    /// [`Self::force_refresh`] on a task of its own (see [`Self::ensure_fresh_detached`]).
    pub async fn force_refresh_detached(
        self: &Arc<Self>,
        rejected: String,
    ) -> Result<String, AuthFailure> {
        let this = self.clone();
        let h = tokio::spawn(async move { this.force_refresh(&rejected).await });
        join_refresh(h).await
    }

    async fn refresh_locked(
        &self,
        seen: &str,
        rejected: Option<&str>,
    ) -> Result<String, AuthFailure> {
        let dir = self.dir()?;
        let lock = self.lock(&dir).await?;
        let t2 = self.read_tokens()?;
        let now = store::now_s();
        let differs = match rejected {
            Some(r) => t2.access_token != r,
            None => t2.access_token != seen,
        };
        if differs && t2.expires_at.is_none_or(|e| now < e - 10) {
            drop(lock);
            return Ok(self.publish(&t2));
        }
        let Some(rt) = t2.refresh_token.clone() else {
            let reason = if rejected.is_some() {
                LoginReason::Rejected
            } else {
                LoginReason::ExpiredNoRefresh
            };
            return Err(self.login_required(reason, reason.text()));
        };
        self.scrubber.add_secret(&t2.access_token);
        self.scrubber.add_secret(&rt);
        let client_path = dir.join(store::CLIENT_FILE);
        let Some(mut cr) = self.read::<ClientRecord>(&client_path)? else {
            return Err(self.login_required(
                LoginReason::ClientRejected,
                "no client registration is stored",
            ));
        };
        if cr.client_id != t2.client_id || !urls::same(&cr.issuer, &t2.issuer) {
            return Err(self.login_required(
                LoginReason::ClientRejected,
                "stored tokens do not match the client registration",
            ));
        }
        if let Some(s) = &cr.client_secret {
            self.scrubber.add_secret(s);
        }
        let url =
            urls::check_endpoint(&cr.token_endpoint, &self.env).map_err(AuthFailure::Fatal)?;
        let client = http::build_client(&self.env).map_err(AuthFailure::Fatal)?;
        let mut form = vec![
            pair("grant_type", "refresh_token"),
            pair("refresh_token", &rt),
            pair("resource", &t2.resource),
        ];
        let basic = client_auth(&cr, &mut form);
        let res = http::post_form(
            &client,
            &url,
            &form,
            basic.as_ref().map(|(i, s)| (i.as_str(), s.as_str())),
        )
        .await;

        let (error, msg) = match res {
            Ok((status, v)) if (200..300).contains(&status) => match parse_token_response(&v) {
                Ok(p) => {
                    let tokens = Tokens {
                        access_token: p.access,
                        refresh_token: p.refresh.or(Some(rt)),
                        expires_at: expires_at(now, p.expires_in),
                        scope: p.scope.or_else(|| t2.scope.clone()),
                        obtained_at: now,
                        ..t2
                    };
                    store::write_json(&dir.join(store::TOKENS_FILE), &tokens)
                        .map_err(AuthFailure::Fatal)?;
                    drop(lock);
                    let access = self.publish(&tokens);
                    let left = tokens.expires_at.map(|e| e - now);
                    self.log.write(
                        "info",
                        Some(&self.name),
                        &match left {
                            Some(n) => format!("oauth: token refreshed (expires in {n}s)"),
                            None => "oauth: token refreshed".to_string(),
                        },
                    );
                    return Ok(access);
                }
                Err(m) => ("bad-response".to_string(), m),
            },
            Ok((status, v)) => {
                let text = http::oauth_error(status, &v, &self.scrubber);
                match http::error_code(&v) {
                    Some("invalid_grant") => {
                        store::remove(&dir.join(store::TOKENS_FILE)).map_err(AuthFailure::Fatal)?;
                        self.clear_cell();
                        self.refresh_failure("invalid_grant", true);
                        return Err(self.login_required(
                            LoginReason::RefreshRejected,
                            &format!("refresh rejected ({text})"),
                        ));
                    }
                    Some("invalid_client") => {
                        store::remove(&dir.join(store::TOKENS_FILE)).map_err(AuthFailure::Fatal)?;
                        self.clear_cell();
                        if cr.registration != "static" {
                            cr.needs_reregistration = true;
                            store::write_json(&client_path, &cr).map_err(AuthFailure::Fatal)?;
                        }
                        self.refresh_failure("invalid_client", true);
                        return Err(self.login_required(
                            LoginReason::ClientRejected,
                            &format!("client rejected ({text})"),
                        ));
                    }
                    _ => (format!("http-{status}"), text),
                }
            }
            Err(m) => ("network".to_string(), m),
        };

        self.refresh_failure(&error, false);
        let still_valid = rejected.is_none() && t2.expires_at.is_none_or(|e| now < e);
        if still_valid {
            self.log.write(
                "warn",
                Some(&self.name),
                &format!("oauth: token refresh failed ({error}); the current token is still valid"),
            );
            return Ok(self.publish(&t2));
        }
        Err(AuthFailure::Transient(format!(
            "token refresh failed: {}",
            self.scrubber.scrub(&msg)
        )))
    }

    fn refresh_failure(&self, error: &str, login_required: bool) {
        self.audit.auth_event(
            "refresh-failure",
            json!({
                "server": self.name,
                "error": error,
                "login_required": login_required,
            }),
        );
    }
}

// ----- complete ---------------------------------------------------------------------

/// Why `complete_login` failed. `server` and `reason` are set once a pending login was
/// matched (the CLI audits those failures as `login-complete`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteError {
    pub message: String,
    pub server: Option<String>,
    pub reason: Option<&'static str>,
}

impl CompleteError {
    fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            server: None,
            reason: None,
        }
    }
}

impl std::fmt::Display for CompleteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CompleteError {}

/// What a completed login gives the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteReport {
    pub server: String,
    pub issuer_host: String,
    pub scope: Option<String>,
    pub expires_in: Option<u64>,
    pub has_refresh: bool,
}

fn one<'a>(pairs: &'a [(String, String)], key: &str) -> Result<Option<&'a str>, CompleteError> {
    urls::single(pairs, key).map_err(CompleteError::plain)
}

fn same_redirect(pasted: &Url, expected: &str) -> bool {
    let Ok(e) = Url::parse(expected) else {
        return false;
    };
    pasted.scheme() == e.scheme()
        && pasted.host_str() == e.host_str()
        && pasted.port_or_known_default() == e.port_or_known_default()
        && pasted.path() == e.path()
}

/// The server whose `pending.json` holds `state`.
fn find_pending(state_dir: &Path, state: &str, log: &ProfileLog) -> Option<String> {
    let entries = std::fs::read_dir(store::root_dir(state_dir)).ok()?;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !crate::config::valid_name(&name) {
            continue;
        }
        let path = e.path().join(store::PENDING_FILE);
        if let Ok(Some(p)) = store::read_json::<PendingLogin>(&path, log) {
            if p.state == state {
                return Some(name);
            }
        }
    }
    None
}

/// Complete a login from the address the browser ended on. The pending login is used up
/// as soon as it is matched. The pasted text is never echoed.
pub async fn complete_login(env: &OAuthEnv, pasted: &str) -> Result<CompleteReport, CompleteError> {
    let sc = Arc::new(Scrubber::new());
    let log = ProfileLog::discard(sc.clone());
    let Some(state_dir) = env.state_dir.as_deref() else {
        return Err(CompleteError::plain("no state dir"));
    };
    let url = Url::parse(pasted.trim())
        .map_err(|_| CompleteError::plain("not a URL; paste the full address from the browser"))?;
    let pairs = urls::query_pairs(&url);
    let Some(state) = one(&pairs, "state")? else {
        return Err(CompleteError::plain(
            "the address has no state parameter; paste the full address from the browser",
        ));
    };
    let code = one(&pairs, "code")?.filter(|c| !c.is_empty());
    let error = one(&pairs, "error")?;
    let description = one(&pairs, "error_description")?;
    let iss = one(&pairs, "iss")?;
    if let Some(c) = code {
        sc.add_secret(c);
    }

    let server =
        find_pending(state_dir, state, &log).ok_or_else(|| CompleteError::plain(NO_PENDING))?;
    let dir = store::server_dir(state_dir, &server);
    let lock = Lock::acquire(&dir, env.lock_timeout, &server)
        .await
        .map_err(CompleteError::plain)?;
    let pending_path = dir.join(store::PENDING_FILE);
    let pending: PendingLogin = match store::read_json::<PendingLogin>(&pending_path, &log) {
        Ok(Some(p)) if p.state == state => p,
        _ => return Err(CompleteError::plain(NO_PENDING)),
    };
    // Single use, whatever happens next.
    store::remove(&pending_path).map_err(CompleteError::plain)?;

    let fail = |reason: &'static str, m: String| CompleteError {
        message: sc.scrub(&m),
        server: Some(server.clone()),
        reason: Some(reason),
    };
    sc.add_secret(&pending.verifier);

    let now = store::now_s();
    if now > pending.expires_at {
        return Err(fail(
            "expired",
            format!("the login request expired (10 minutes); run auth login {server} again"),
        ));
    }
    if !same_redirect(&url, &pending.redirect_uri) {
        return Err(fail(
            "redirect-mismatch",
            format!(
                "this is not the redirect address of the pending login (expected {})",
                urls::show(&pending.redirect_uri)
            ),
        ));
    }
    if let Some(e) = error {
        return Err(fail(
            "as-error",
            format!(
                "the login was refused; {}",
                http::describe_error(e, description, &sc)
            ),
        ));
    }
    match iss {
        None if pending.iss_supported => {
            return Err(fail(
                "iss-missing",
                "the authorization response has no iss parameter; refused (RFC 9207)".into(),
            ));
        }
        Some(i) if !urls::same(i, &pending.issuer) => {
            return Err(fail(
                "iss-mismatch",
                "issuer mismatch in the authorization response; refused (possible mix-up)".into(),
            ));
        }
        _ => {}
    }
    let Some(code) = code else {
        return Err(fail(
            "no-code",
            "the authorization response has no code".into(),
        ));
    };

    let client_rec: ClientRecord = match &pending.pending_client {
        Some(c) => c.clone(),
        None => match store::read_json::<ClientRecord>(&dir.join(store::CLIENT_FILE), &log) {
            Ok(Some(c)) if c.client_id == pending.client_id => c,
            _ => {
                return Err(fail(
                    "token-error",
                    format!("no client registration for this login; run auth login {server} again"),
                ))
            }
        },
    };
    if let Some(s) = &client_rec.client_secret {
        sc.add_secret(s);
    }
    let token_url =
        urls::check_endpoint(&pending.token_endpoint, env).map_err(|e| fail("token-error", e))?;
    let client = http::build_client(env).map_err(|e| fail("token-error", e))?;
    let mut form = vec![
        pair("grant_type", "authorization_code"),
        pair("code", code),
        pair("redirect_uri", &pending.redirect_uri),
        pair("code_verifier", &pending.verifier),
        pair("resource", &pending.resource),
    ];
    let basic = client_auth(&client_rec, &mut form);
    let (status, v) = http::post_form(
        &client,
        &token_url,
        &form,
        basic.as_ref().map(|(i, s)| (i.as_str(), s.as_str())),
    )
    .await
    .map_err(|e| fail("token-error", format!("token request failed: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(fail(
            "token-error",
            format!(
                "token request failed: {}",
                http::oauth_error(status, &v, &sc)
            ),
        ));
    }
    let parsed = parse_token_response(&v).map_err(|m| fail("bad-token-response", m))?;
    sc.add_secret(&parsed.access);
    if let Some(r) = &parsed.refresh {
        sc.add_secret(r);
    }

    let tokens = Tokens {
        version: store::VERSION,
        access_token: parsed.access,
        refresh_token: parsed.refresh,
        token_type: "Bearer".to_string(),
        expires_at: expires_at(now, parsed.expires_in),
        scope: parsed.scope.clone(),
        issuer: pending.issuer.clone(),
        resource: pending.resource.clone(),
        resource_canon: pending.resource_canon.clone(),
        client_id: pending.client_id.clone(),
        obtained_at: now,
    };
    // The client record first: tokens must never be stored without their registration.
    if let Some(pc) = &pending.pending_client {
        store::write_json(&dir.join(store::CLIENT_FILE), pc).map_err(|e| fail("token-error", e))?;
    }
    store::write_json(&dir.join(store::TOKENS_FILE), &tokens)
        .map_err(|e| fail("token-error", e))?;
    drop(lock);
    Ok(CompleteReport {
        issuer_host: urls::host_label_of(&pending.issuer),
        server,
        scope: parsed.scope,
        expires_in: parsed.expires_in,
        has_refresh: tokens.refresh_token.is_some(),
    })
}

// ----- logout and status ------------------------------------------------------------

/// Delete the tokens and the pending login of a server (and the client registration and
/// issuer pin with `forget_client`). The authorization server is not contacted.
pub async fn logout(env: &OAuthEnv, name: &str, forget_client: bool) -> Result<(), String> {
    let state_dir = env.state_dir.as_deref().ok_or("no state dir")?;
    let dir = store::server_dir(state_dir, name);
    if !dir.exists() {
        return Ok(());
    }
    let _lock = Lock::acquire(&dir, env.lock_timeout, name).await?;
    store::remove(&dir.join(store::TOKENS_FILE))?;
    store::remove(&dir.join(store::PENDING_FILE))?;
    if forget_client {
        store::remove(&dir.join(store::CLIENT_FILE))?;
    }
    Ok(())
}

/// The stored state of a server: files only, no network, no lock.
pub fn status(env: &OAuthEnv, name: &str, cfg: &ServerConfig) -> AuthStatus {
    status_of_url(env, name, cfg.url.as_deref().unwrap_or(""))
}

/// [`status`] for a server whose configured url is at hand.
pub fn status_of_url(env: &OAuthEnv, name: &str, url: &str) -> AuthStatus {
    let mk = |state: &'static str, reason: Option<&str>| AuthStatus {
        state,
        expires_in_s: None,
        refresh: false,
        issuer_host: None,
        auth_host: None,
        pending_expires_in_s: None,
        reason: reason.map(str::to_string),
    };
    let Some(state_dir) = env.state_dir.as_deref() else {
        return mk("login-required", Some("no-state-dir"));
    };
    let dir = store::server_dir(state_dir, name);
    let log = ProfileLog::discard(Arc::new(Scrubber::new()));
    let canon = urls::canon(url).ok();
    let now = store::now_s();
    match store::read_json::<Tokens>(&dir.join(store::TOKENS_FILE), &log) {
        Err(_) => mk("login-required", Some("unreadable-tokens")),
        Ok(Some(t)) => {
            if canon.as_deref() != Some(t.resource_canon.as_str()) {
                return mk("login-required", Some("url-changed"));
            }
            let mut s = mk("logged-in", None);
            s.refresh = t.refresh_token.is_some();
            s.issuer_host = Some(urls::host_label_of(&t.issuer));
            if let Some(e) = t.expires_at {
                s.expires_in_s = Some(e - now);
                if now >= e {
                    if s.refresh {
                        s.state = "expired";
                    } else {
                        s.state = "login-required";
                        s.reason = Some("expired-no-refresh".to_string());
                    }
                }
            }
            s
        }
        Ok(None) => {
            if let Ok(Some(c)) =
                store::read_json::<ClientRecord>(&dir.join(store::CLIENT_FILE), &log)
            {
                if canon.as_deref() != Some(c.resource_canon.as_str()) {
                    return mk("login-required", Some("url-changed"));
                }
            }
            if let Ok(Some(p)) =
                store::read_json::<PendingLogin>(&dir.join(store::PENDING_FILE), &log)
            {
                if now < p.expires_at {
                    let mut s = mk("login-pending", None);
                    s.pending_expires_in_s = Some(p.expires_at - now);
                    s.auth_host = Some(urls::host_label_of(&p.auth_url));
                    s.issuer_host = Some(urls::host_label_of(&p.issuer));
                    return s;
                }
            }
            mk("login-required", Some("no-tokens"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_response_checks() {
        let ok = json!({"access_token": "fake-access-token-1", "token_type": "bearer",
            "expires_in": 3600, "refresh_token": "fake-refresh-token-1", "scope": "a b"});
        let p = parse_token_response(&ok).unwrap();
        assert_eq!(p.access, "fake-access-token-1");
        assert_eq!(p.expires_in, Some(3600));
        assert_eq!(p.refresh.as_deref(), Some("fake-refresh-token-1"));
        assert_eq!(p.scope.as_deref(), Some("a b"));
        let bare = json!({"access_token": "fake-access-token-1", "token_type": "Bearer"});
        let p = parse_token_response(&bare).unwrap();
        assert!(p.expires_in.is_none() && p.refresh.is_none());
        for bad in [
            json!({"access_token": "", "token_type": "Bearer"}),
            json!({"access_token": "a b", "token_type": "Bearer"}),
            json!({"access_token": "x", "token_type": "mac"}),
            json!({"access_token": "x"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": 0}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": "abc"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": "-5"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": "0"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": -1}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": -1.5}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": 0.5}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": "inf"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": "NaN"}),
            json!({"access_token": "x", "token_type": "Bearer", "expires_in": true}),
            json!({"access_token": "x", "token_type": "Bearer", "refresh_token": 5}),
            // shorter than 16 characters
            json!({"access_token": "fake-access-123", "token_type": "Bearer"}),
            json!({"access_token": "fake-access-token-1", "token_type": "Bearer",
                "refresh_token": "fake-refresh-12"}),
        ] {
            assert!(parse_token_response(&bad).is_err(), "{bad}");
        }
        let sixteen = json!({"access_token": "fake-access-1234", "token_type": "Bearer",
            "refresh_token": "fake-refresh-123"});
        assert!(parse_token_response(&sixteen).is_ok());
    }

    #[test]
    fn scope_text_is_printable_ascii_without_quotes() {
        let v = json!({"access_token": "fake-access-token-1", "token_type": "Bearer",
            "scope": "a \"b\"\n\u{202e}c\u{e9}"});
        let scope = parse_token_response(&v).unwrap().scope;
        assert_eq!(scope.as_deref(), Some("a 'b'c"));
    }

    #[test]
    fn expires_in_accepts_integer_string_and_float() {
        let with = |x: Value| {
            let v = json!({"access_token": "fake-access-token-1", "token_type": "Bearer",
                "expires_in": x});
            parse_token_response(&v).map(|p| p.expires_in)
        };
        assert_eq!(with(json!(3600)), Ok(Some(3600)));
        assert_eq!(with(json!("3600")), Ok(Some(3600)));
        assert_eq!(with(json!(" 60 ")), Ok(Some(60)));
        assert_eq!(with(json!(3600.0)), Ok(Some(3600)));
        assert_eq!(with(json!(3599.9)), Ok(Some(3599)));
        assert_eq!(with(json!("3599.9")), Ok(Some(3599)));
        assert_eq!(with(json!(1e15)), Ok(Some(315_360_000)));
    }

    #[test]
    fn refresh_margin_is_at_most_half_the_lifetime() {
        // a long-lived token: 120 s plus the jitter
        assert_eq!(refresh_margin(30, 1_000, 1_000 + 3600), 150);
        // a 60 s token: half of it, not 120 s
        assert_eq!(refresh_margin(30, 1_000, 1_060), 30);
        assert_eq!(refresh_margin(0, 1_000, 1_001), 0);
        // never negative
        assert_eq!(refresh_margin(10, 1_000, 900), 0);
    }

    #[test]
    fn authorization_url_shape() {
        let u = build_auth_url(
            "https://as.example/authorize",
            "cid",
            "http://localhost:47613/callback",
            "chal",
            "st",
            "https://h/",
            &["a".to_string(), "b c".to_string()],
        );
        assert_eq!(
            u,
            "https://as.example/authorize?response_type=code&client_id=cid\
             &redirect_uri=http%3A%2F%2Flocalhost%3A47613%2Fcallback&code_challenge=chal\
             &code_challenge_method=S256&state=st&resource=https%3A%2F%2Fh%2F&scope=a%20b%20c"
        );
        let u = build_auth_url("https://as/a?x=1", "c", "r", "h", "s", "u", &[]);
        assert!(u.starts_with("https://as/a?x=1&response_type=code"));
        assert!(!u.contains("scope="));
    }

    #[test]
    fn redirect_comparison_ignores_the_query_only() {
        let p = |s: &str| Url::parse(s).unwrap();
        let exp = "http://localhost:47613/callback";
        assert!(same_redirect(
            &p("http://localhost:47613/callback?code=a"),
            exp
        ));
        assert!(!same_redirect(
            &p("http://localhost:47614/callback?code=a"),
            exp
        ));
        assert!(!same_redirect(
            &p("http://localhost:47613/other?code=a"),
            exp
        ));
        assert!(!same_redirect(&p("http://127.0.0.1:47613/callback"), exp));
    }

    #[test]
    fn a_redirect_of_another_server_is_not_this_login() {
        let exp = urls::default_redirect("alpha");
        let ok = |u: &str| same_redirect(&Url::parse(u).unwrap(), &exp);
        assert!(ok("http://localhost:47613/callback/alpha?code=a"));
        assert!(!ok("http://localhost:47613/callback/beta?code=a"));
        assert!(!ok("http://localhost:47613/callback?code=a"));
        assert!(!ok("http://localhost:47613/callback/alpha/x?code=a"));
        let exp = urls::fallback_redirect("alpha");
        let ok = |u: &str| same_redirect(&Url::parse(u).unwrap(), &exp);
        assert!(ok("http://127.0.0.1:47613/callback/alpha?code=a"));
        assert!(!ok("http://localhost:47613/callback/alpha?code=a"));
    }

    #[test]
    fn client_auth_methods() {
        let mut rec = ClientRecord {
            version: 1,
            resource: String::new(),
            resource_canon: String::new(),
            issuer: String::new(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            registration_endpoint: None,
            iss_supported: false,
            metadata_source: String::new(),
            client_id: "cid".into(),
            client_secret: Some("fake-secret-1".into()),
            client_secret_expires_at: 0,
            token_endpoint_auth_method: "client_secret_post".into(),
            redirect_uri: String::new(),
            registration: "dynamic".into(),
            registered_at: 0,
            needs_reregistration: false,
        };
        let mut f = Vec::new();
        assert_eq!(client_auth(&rec, &mut f), None);
        assert_eq!(f.len(), 2);
        rec.token_endpoint_auth_method = "client_secret_basic".into();
        let mut f = Vec::new();
        assert_eq!(
            client_auth(&rec, &mut f),
            Some(("cid".to_string(), "fake-secret-1".to_string()))
        );
        assert!(f.is_empty());
        rec.token_endpoint_auth_method = "none".into();
        let mut f = Vec::new();
        assert_eq!(client_auth(&rec, &mut f), None);
        assert_eq!(f, vec![pair("client_id", "cid")]);
    }
}
