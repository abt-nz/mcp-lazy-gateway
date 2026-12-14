//! A client-side OAuth 2.1 implementation for http servers (`"auth": "oauth"`):
//! protected resource and authorization server discovery, dynamic client registration,
//! authorization code with PKCE (S256), RFC 8707 `resource`, RFC 9207 `iss`, an issuer
//! pin, and token refresh under a cross-process lock.
//!
//! No listener ever runs. A login prints an authorization URL; the browser ends on a
//! redirect address that does not load, and the operator pastes that address into
//! `auth complete`. State lives in files of mode 0600 under `<state_dir>/oauth/<server>/`
//! (see [`store`]). Secrets (tokens, client secrets, codes) never reach logs, audit
//! records or error text; the only place an authorization server's error body can reach a
//! message is [`http::oauth_error`].

pub mod discovery;
pub mod flow;
pub mod http;
pub mod pkce;
pub mod register;
pub mod store;
pub mod transport;
pub mod urls;

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::audit::AuditSink;
use crate::config::{OAuthOptions, ServerConfig};
use crate::log::ProfileLog;
use crate::scrub::Scrubber;

pub use flow::{
    complete_login, logout, status, status_of_url, CompleteError, CompleteReport, LoginOrigin,
};

/// Access tokens, refresh tokens and client secrets shorter than this are refused: the
/// scrubber could not keep such a value out of text without shredding unrelated words, and
/// a value that short is no secret.
pub const MIN_SECRET_LEN: usize = 16;

/// What the OAuth code needs from its surroundings.
#[derive(Debug, Clone)]
pub struct OAuthEnv {
    /// Where `oauth/<server>/` lives. `None`: oauth servers fail with a gateway error.
    pub state_dir: Option<PathBuf>,
    /// The test switch: `http://` is accepted for IP-literal loopback hosts only.
    pub insecure_loopback: bool,
    /// ` --config <p> --state-dir <d>` (each only when given), for command hints; else "".
    pub hint_flags: String,
    /// How long to wait for the per-server file lock.
    pub lock_timeout: Duration,
}

impl Default for OAuthEnv {
    fn default() -> Self {
        Self {
            state_dir: None,
            insecure_loopback: false,
            hint_flags: String::new(),
            lock_timeout: Duration::from_secs(30),
        }
    }
}

/// The OAuth state of one server (name and config). Cheap to share through an `Arc`.
pub struct OAuthServer {
    pub name: String,
    pub url: String,
    pub opts: OAuthOptions,
    env: OAuthEnv,
    scrubber: Arc<Scrubber>,
    log: Arc<ProfileLog>,
    audit: Arc<dyn AuditSink>,
    /// The access token in use; shared with the HTTP client of the transport.
    token: Arc<RwLock<Option<String>>>,
    /// The token of the latest request the server answered with 401 (written by the HTTP
    /// client).
    rejected: Arc<RwLock<Option<String>>>,
    /// Serializes refreshes inside this process.
    refresh_mx: tokio::sync::Mutex<()>,
    /// 0 to 60 s, so that processes do not refresh in lock step.
    jitter_s: u64,
}

impl OAuthServer {
    pub fn new(
        name: &str,
        cfg: &ServerConfig,
        env: OAuthEnv,
        scrubber: Arc<Scrubber>,
        log: Arc<ProfileLog>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            name: name.to_string(),
            url: cfg.url.clone().unwrap_or_default(),
            opts: cfg.oauth.clone().unwrap_or_default(),
            env,
            scrubber,
            log,
            audit,
            token: Arc::new(RwLock::new(None)),
            rejected: Arc::new(RwLock::new(None)),
            refresh_mx: tokio::sync::Mutex::new(()),
            jitter_s: pkce::jitter_s(),
        }
    }

    /// The cell holding the access token in use (the transport reads it per request).
    pub fn token_cell(&self) -> Arc<RwLock<Option<String>>> {
        self.token.clone()
    }

    /// The cell the transport records the token of a 401-answered request in.
    pub fn rejected_cell(&self) -> Arc<RwLock<Option<String>>> {
        self.rejected.clone()
    }

    /// The access token of the latest request the server answered with 401, if any.
    pub fn last_rejected_token(&self) -> Option<String> {
        self.rejected
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The access token currently in the cell.
    pub fn current_token(&self) -> Option<String> {
        self.token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn env(&self) -> &OAuthEnv {
        &self.env
    }
}

/// Why an interactive login is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginReason {
    NoTokens,
    ExpiredNoRefresh,
    RefreshRejected,
    ClientRejected,
    UrlChanged,
    IssuerChanged,
    RejectedAfterRefresh,
    /// The server rejected the access token and there is no refresh token to replace it.
    Rejected,
}

impl LoginReason {
    /// The kebab-case label.
    pub fn as_str(self) -> &'static str {
        match self {
            LoginReason::NoTokens => "no-tokens",
            LoginReason::ExpiredNoRefresh => "expired-no-refresh",
            LoginReason::RefreshRejected => "refresh-rejected",
            LoginReason::ClientRejected => "client-rejected",
            LoginReason::UrlChanged => "url-changed",
            LoginReason::IssuerChanged => "issuer-changed",
            LoginReason::RejectedAfterRefresh => "rejected-after-refresh",
            LoginReason::Rejected => "rejected",
        }
    }

    /// A sentence fragment for people.
    pub fn text(self) -> &'static str {
        match self {
            LoginReason::NoTokens => "no tokens are stored",
            LoginReason::ExpiredNoRefresh => {
                "the access token expired and there is no refresh token"
            }
            LoginReason::RefreshRejected => "the authorization server rejected the refresh token",
            LoginReason::ClientRejected => "the authorization server rejected the client",
            LoginReason::UrlChanged => "the server url changed since the last login",
            LoginReason::IssuerChanged => "the authorization server changed since the last login",
            LoginReason::RejectedAfterRefresh => "the server rejected a freshly refreshed token",
            LoginReason::Rejected => {
                "the server rejected the access token and there is no refresh token"
            }
        }
    }
}

/// A started login, for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginInfo {
    pub auth_url: String,
    /// `host[:port]` of the authorization endpoint.
    pub auth_host: String,
    /// `host[:port]` of the token endpoint.
    pub token_host: String,
    /// `host[:port]` of the MCP url.
    pub server_host: String,
    pub expires_in_s: u64,
    pub redirect_uri: String,
    pub issuer: String,
    /// `dynamic`, `static` or `reused`.
    pub registration: String,
    /// Completing this login moves the issuer pin.
    pub issuer_changed: bool,
    /// The host of the pinned issuer when `issuer_changed`.
    pub old_issuer_host: Option<String>,
    /// An earlier pending login was overwritten.
    pub replaced_pending: bool,
}

impl LoginInfo {
    /// Gateway-authored lines for the operator about where the login goes, shown whenever
    /// a host other than the authorization host takes part: the issuer, the token endpoint
    /// (where the code and the client credentials are sent), and a warning when the
    /// authorization and token endpoints are on different hosts.
    pub fn host_lines(&self) -> Vec<String> {
        let issuer_host = urls::host_label_of(&self.issuer);
        let mut v = Vec::new();
        if issuer_host != self.auth_host {
            v.push(format!("issuer host: {issuer_host}"));
        }
        if self.token_host != self.auth_host {
            v.push(format!("token host: {}", self.token_host));
            v.push(format!(
                "WARNING: the authorization endpoint ({}) and the token endpoint ({}) are on \
                 different hosts; approve only if that is expected for this server",
                self.auth_host, self.token_host
            ));
        }
        v
    }

    /// [`Self::host_lines`], each line preceded by a line break.
    pub fn host_text(&self) -> String {
        let mut out = String::new();
        for line in self.host_lines() {
            out.push('\n');
            out.push_str(&line);
        }
        out
    }
}

/// Why a token could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    /// An interactive login is needed. `info` is `Some` when a pending login (a URL) is
    /// available (boxed to keep the error small).
    LoginRequired {
        reason: LoginReason,
        info: Option<Box<LoginInfo>>,
        detail: String,
    },
    /// Temporary (network, 5xx, lock timeout); tokens are kept.
    Transient(String),
    /// Misconfiguration or a protocol violation (discovery failed, https rule, resource
    /// mismatch, ...).
    Fatal(String),
}

impl AuthFailure {
    pub fn message(&self) -> String {
        match self {
            AuthFailure::LoginRequired { detail, .. } => detail.clone(),
            AuthFailure::Transient(m) | AuthFailure::Fatal(m) => m.clone(),
        }
    }
}

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// The stored state of a server, from files only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthStatus {
    /// `logged-in`, `expired`, `login-required` or `login-pending`.
    pub state: &'static str,
    pub expires_in_s: Option<i64>,
    pub refresh: bool,
    pub issuer_host: Option<String>,
    pub auth_host: Option<String>,
    pub pending_expires_in_s: Option<i64>,
    pub reason: Option<String>,
}
