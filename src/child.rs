//! One child server: lazy connection, tool cache, circuit breaker, the single `tools/call` /
//! `resources/read` primitive and the rmcp client handler that refuses everything a child may
//! ask of us.
//!
//! Replay rule: a call is "sent" once it was handed to the transport and is never sent
//! again by the gateway. The only resend is rmcp's own re-initialize-and-resend-once after
//! an HTTP 404 that directly answers that POST while a session id was in use (the request
//! was then not processed, per the MCP transport specification). An OAuth server that
//! answers a call with 401 gets its token refreshed and its connection replaced, but the
//! call itself is never resent either.

#![allow(deprecated)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue as HttpHeaderValue};
use rmcp::model::{
    CallToolRequestParams, CancelledNotificationParam, ClientCapabilities, ClientConfig,
    ClientRequest, CreateMessageRequestParams, CreateMessageResult, ElicitRequestParams,
    ElicitResult, ErrorCode, Implementation, ListRootsResult, ListToolsRequest,
    LoggingMessageNotificationParam, NotificationMetaObject, ProgressNotificationParam,
    ReadResourceRequestParams, Request, ResourceUpdatedNotificationParam, ServerResult,
    SubscribeRequestParams, UnsubscribeRequestParams,
};
use rmcp::service::{
    NotificationContext, Peer, PeerRequestOptions, RequestContext, RoleClient, RunningService,
    ServiceError,
};
use rmcp::transport::common::client_side_sse::ExponentialBackoff;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use rmcp::{ClientHandler, ErrorData as McpError, ServiceExt};
use serde_json::{json, Map, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::time::Instant;

use crate::audit::AuditSink;
use crate::config::{AuthKind, HeaderValue, OAuthOptions, ServerConfig, Transport};
use crate::error::{cap_chars, AuthHint, GwError};
use crate::headers::HeaderResolver;
use crate::log::ProfileLog;
use crate::oauth::flow::LoginOrigin;
use crate::oauth::transport::BearerClient;
use crate::oauth::urls;
use crate::oauth::{AuthFailure, LoginReason, OAuthEnv, OAuthServer};
use crate::resources::RESOURCES_READ;
use crate::scrub::Scrubber;
use crate::updates::{LossReason, Updates};
use crate::watch_client::WatchClient;

/// Longest delay between two attempts to reopen a notification stream; rmcp's default
/// backoff doubles without a cap.
pub const SSE_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
const SUBSCRIBE: &str = "resources/subscribe";
const UNSUBSCRIBE: &str = "resources/unsubscribe";

/// Tunables shared by all children of a gateway.
#[derive(Debug, Clone)]
pub struct Knobs {
    /// Time allowed for connect + initialize of one attempt.
    pub connect_timeout: Duration,
    /// Consecutive connect/initialize failures that open the breaker.
    pub breaker_threshold: u32,
    /// How long an open breaker refuses new connect attempts.
    pub breaker_cooldown: Duration,
    /// Concurrent calls per child.
    pub permits: usize,
    /// Idle time after which a stdio child is closed.
    pub idle_close: Duration,
    /// Where the OAuth files live and how the OAuth client behaves (`"auth": "oauth"`).
    pub oauth: OAuthEnv,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            breaker_threshold: 3,
            breaker_cooldown: Duration::from_secs(30),
            permits: 4,
            idle_close: Duration::from_secs(300),
            oauth: OAuthEnv::default(),
        }
    }
}

/// Everything a child needs from the gateway.
pub struct Deps {
    pub scrubber: Arc<Scrubber>,
    pub log: Arc<ProfileLog>,
    pub knobs: Knobs,
    /// The audit sink; OAuth servers write `login-start` and `refresh-failure` through it.
    pub audit: Arc<dyn AuditSink>,
}

impl std::fmt::Debug for Deps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deps")
            .field("knobs", &self.knobs)
            .finish_non_exhaustive()
    }
}

/// Whether a connect may start an interactive login (create a pending login with an
/// authorization URL) when the server needs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStart {
    /// `mcp_call` and `mcp_tools` naming one server.
    Allow,
    /// Everything else: report that a login is needed, start nothing.
    ReportOnly,
}

/// A pending login with at least this many seconds left is handed out again.
const REUSE_PENDING_MIN_S: i64 = 180;
/// Longest wait for the token refresh after a call was rejected with 401.
const REFRESH_AFTER_REJECT: Duration = Duration::from_secs(45);

/// The part of a server config whose change means a new connection generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnSpec {
    pub transport: Transport,
    pub url: Option<String>,
    pub headers: BTreeMap<String, HeaderValue>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub auth: Option<AuthKind>,
    pub oauth: Option<OAuthOptions>,
}

impl ConnSpec {
    pub fn from_config(s: &ServerConfig) -> Self {
        Self {
            transport: s.transport,
            url: s.url.clone(),
            headers: s.headers.clone(),
            command: s.command.clone(),
            args: s.args.clone(),
            env: s.env.clone(),
            auth: s.auth,
            oauth: s.oauth.clone(),
        }
    }
}

// ---------------------------------------------------------------------------------------
// circuit breaker

/// Counts connect/initialize failures only; tool-call failures never reach it.
#[derive(Debug, Default)]
pub struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
    last_error: Option<String>,
}

impl Breaker {
    /// `Err(reason)` while the breaker is open.
    pub fn check(&self, now: Instant) -> Result<(), String> {
        match self.open_until {
            Some(until) if now < until => Err(format!(
                "circuit breaker open after {} failed connect attempts, retry in {}s; last error: {}",
                self.failures,
                until.saturating_duration_since(now).as_secs() + 1,
                self.last_error.as_deref().unwrap_or("unknown")
            )),
            _ => Ok(()),
        }
    }

    pub fn on_failure(&mut self, now: Instant, threshold: u32, cooldown: Duration, err: &str) {
        self.failures = self.failures.saturating_add(1);
        self.last_error = Some(err.to_string());
        if self.failures >= threshold {
            self.open_until = Some(now + cooldown);
        }
    }

    pub fn on_success(&mut self) {
        *self = Breaker::default();
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

// ---------------------------------------------------------------------------------------
// client handler

/// A progress notification of the child, forwarded upstream by the caller.
#[derive(Debug, Clone)]
pub struct ProgressMsg {
    pub progress: f64,
    pub total: Option<f64>,
    pub message: Option<String>,
}

/// Routes child progress notifications to the call that owns the token. A notification
/// can arrive before the call registered its sink (the token is only known after the
/// request is queued), so unmatched ones are kept briefly and handed over on registration.
#[derive(Default)]
struct ProgressRouter {
    sinks: HashMap<String, mpsc::UnboundedSender<ProgressMsg>>,
    pending: VecDeque<(String, ProgressMsg)>,
}

impl ProgressRouter {
    fn deliver(&mut self, key: String, msg: ProgressMsg) {
        if let Some(tx) = self.sinks.get(&key) {
            let _ = tx.send(msg);
        } else {
            if self.pending.len() >= 64 {
                self.pending.pop_front();
            }
            self.pending.push_back((key, msg));
        }
    }

    fn register(&mut self, key: String, tx: mpsc::UnboundedSender<ProgressMsg>) {
        let mut rest = VecDeque::new();
        for (k, m) in self.pending.drain(..) {
            if k == key {
                let _ = tx.send(m);
            } else {
                rest.push_back((k, m));
            }
        }
        self.pending = rest;
        self.sinks.insert(key, tx);
    }

    fn unregister(&mut self, key: &str) {
        self.sinks.remove(key);
    }
}

type ProgressMap = Mutex<ProgressRouter>;

/// How long a finished call's progress route stays registered for late notifications.
const PROGRESS_GRACE: Duration = Duration::from_millis(500);

/// The gateway advertises no client capabilities. Anything a child asks of us is answered
/// with method-not-found; its log notifications go to the profile log.
#[derive(Clone)]
pub struct ChildHandler {
    name: String,
    log: Arc<ProfileLog>,
    tools_gen: Arc<AtomicU64>,
    progress: Arc<ProgressMap>,
    updates: Arc<Updates>,
    /// The number of this connection in `updates`.
    conn: u64,
}

fn not_found(method: &str) -> McpError {
    McpError::new(
        ErrorCode::METHOD_NOT_FOUND,
        format!("{method}: not supported by this client"),
        None,
    )
}

impl ClientHandler for ChildHandler {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("mcp-lazy-gateway", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn create_message(
        &self,
        _params: CreateMessageRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<CreateMessageResult, McpError> {
        self.log.write(
            "warn",
            Some(&self.name),
            "child asked for sampling; refused",
        );
        Err(not_found("sampling/createMessage"))
    }

    async fn list_roots(
        &self,
        _context: RequestContext<RoleClient>,
    ) -> Result<ListRootsResult, McpError> {
        self.log
            .write("warn", Some(&self.name), "child asked for roots; refused");
        Err(not_found("roots/list"))
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        self.log.write(
            "warn",
            Some(&self.name),
            "child asked for elicitation; refused",
        );
        Err(not_found("elicitation/create"))
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let key = serde_json::to_string(&params.progress_token).unwrap_or_default();
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deliver(
                key,
                ProgressMsg {
                    progress: params.progress,
                    total: params.total,
                    message: params.message,
                },
            );
    }

    async fn on_logging_message(
        &self,
        params: LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let data = match &params.data {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        self.log.write(
            "child-log",
            Some(&self.name),
            &format!(
                "{:?} {}: {}",
                params.level,
                params.logger.as_deref().unwrap_or("-"),
                data
            ),
        );
    }

    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        context: NotificationContext<RoleClient>,
    ) {
        // rmcp 3.12.1 takes the wire `_meta` out of the params, and moves the extensions out of
        // the notification before it fills `context.meta` from them: it stays in the extensions.
        let carried = context.extensions.get::<NotificationMetaObject>();
        let meta = serde_json::to_value(carried.unwrap_or(&context.meta))
            .ok()
            .filter(|m| m.as_object().is_some_and(|o| !o.is_empty()));
        self.updates.update(self.conn, &params.uri, meta);
    }

    async fn on_tool_list_changed(&self, _context: NotificationContext<RoleClient>) {
        self.tools_gen.fetch_add(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------------------
// connection

struct Conn {
    service: RunningService<RoleClient, ChildHandler>,
    peer: Peer<RoleClient>,
}

enum ConnectFailure {
    /// Failure of the gateway itself (header command); not counted by the breaker.
    Gateway(GwError),
    /// The child answered 401 at connect/initialize.
    Auth(String),
    /// An OAuth server answered 403 (insufficient scope or forbidden); not counted by the breaker.
    Scope(String),
    /// The OAuth state needs attention (login, refresh failure); not counted by the breaker.
    OAuth(Box<AuthFailure>),
    Other(String),
}

pub(crate) fn looks_like_401(s: &str) -> bool {
    s.contains("HTTP 401") || s.contains("401 Unauthorized") || s.contains("authorization required")
}

fn looks_like_403(s: &str) -> bool {
    s.contains("HTTP 403") || s.contains("403 Forbidden")
}

/// Environment variables a stdio child gets besides the explicitly configured ones.
const BASELINE_ENV: [&str; 7] = [
    "PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "LOGNAME",
];

/// A call outcome as seen at the transport level.
#[derive(Debug)]
pub enum SendOutcome {
    /// The result as JSON: of `tools/call` (`content`, `structuredContent`, `isError`,
    /// `_meta`) or of `resources/read` (`contents`, `_meta`).
    Done(Value),
    /// The child answered with a JSON-RPC error.
    ChildRpcError(String),
    /// The request never reached the transport.
    NotSent(String),
    /// Sent, then the transport failed.
    TransportError(String),
    Timeout,
    Cancelled,
    Aborted,
    /// The transport reported a 401 (or 403 insufficient scope) for the call of an OAuth
    /// server. The gateway never resends it. The 401 normally answered the POST of the call
    /// (the server then did not run it), but rmcp does not tell the POST apart from a later
    /// request of the same call, so the outcome is unknown if a 401 came after the POST was
    /// accepted. For a 401 the token was refreshed meanwhile: `refresh_failure` is `None`
    /// when that worked.
    AuthRejected {
        detail: String,
        /// 403 insufficient scope: no refresh was tried.
        scope: bool,
        refresh_failure: Option<Box<AuthFailure>>,
    },
}

/// The one request [`ChildSlot::send_call`] hands to the child.
#[derive(Debug)]
pub enum ChildRequest {
    Tool {
        name: String,
        args: Option<Map<String, Value>>,
    },
    /// `resources/read`; the URI goes out verbatim.
    ReadResource {
        uri: String,
    },
    /// `resources/subscribe`, for `resources/wait`.
    Subscribe {
        uri: String,
    },
    Unsubscribe {
        uri: String,
    },
}

impl ChildRequest {
    fn method(&self) -> &'static str {
        match self {
            Self::Tool { .. } => "tools/call",
            Self::ReadResource { .. } => RESOURCES_READ,
            Self::Subscribe { .. } => SUBSCRIBE,
            Self::Unsubscribe { .. } => UNSUBSCRIBE,
        }
    }

    fn into_client_request(self) -> ClientRequest {
        match self {
            Self::Tool { name, args } => {
                let mut params = CallToolRequestParams::new(name);
                if let Some(a) = args {
                    params = params.with_arguments(a);
                }
                ClientRequest::CallToolRequest(Request::new(params))
            }
            Self::ReadResource { uri } => {
                let params = ReadResourceRequestParams::new(uri);
                ClientRequest::ReadResourceRequest(Request::new(params))
            }
            Self::Subscribe { uri } => {
                let params = SubscribeRequestParams::new(uri);
                ClientRequest::SubscribeRequest(Request::new(params))
            }
            Self::Unsubscribe { uri } => {
                let params = UnsubscribeRequestParams::new(uri);
                ClientRequest::UnsubscribeRequest(Request::new(params))
            }
        }
    }
}

pub type CancelFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct ChildSlot {
    pub name: String,
    pub generation: u64,
    pub spec: ConnSpec,
    deps: Arc<Deps>,
    pub sem: Arc<Semaphore>,
    conn: tokio::sync::Mutex<Option<Conn>>,
    /// The cached tool list with the generation its fetch started in; it is current only
    /// while `tools_gen` still holds that number.
    tools: Mutex<Option<(u64, Arc<Vec<Value>>)>>,
    /// Bumped whenever the list is invalidated: `list_changed`, a failed fetch, a new
    /// connection.
    tools_gen: Arc<AtomicU64>,
    breaker: Mutex<Breaker>,
    last_error: Mutex<Option<String>>,
    instructions: Mutex<Option<String>>,
    /// The child advertised resources at the last connect.
    resources: AtomicBool,
    /// The child advertised resource subscriptions at the last connect.
    subscribe_cap: AtomicBool,
    /// What `resources/wait` knows about this child.
    pub updates: Arc<Updates>,
    resolver: HeaderResolver,
    progress: Arc<ProgressMap>,
    retired: AtomicBool,
    inflight: AtomicUsize,
    /// A stdio call ended in a transport error: the child is treated as dead until reconnected.
    stdio_dead: AtomicBool,
    /// Bumped on every successful connect; lets a late transport error of an older
    /// connection be told apart from the current one.
    conn_epoch: AtomicU64,
    last_used: Mutex<Instant>,
    /// The OAuth state of an `"auth": "oauth"` server (None for other servers).
    oauth: Option<Arc<OAuthServer>>,
    /// The `conn_epoch` of a connection to be replaced by the next connect (0: none): a call
    /// on it was answered 401, or [`ChildSlot::mark_stale`] found its stream down.
    auth_stale: AtomicU64,
    /// Serializes starting a login, so concurrent calls share one pending login.
    login_mx: tokio::sync::Mutex<()>,
}

/// Keeps a slot alive and counted as busy; a retired slot closes when the last guard drops.
pub struct InflightGuard {
    slot: Arc<ChildSlot>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        *self
            .slot
            .last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();
        let left = self.slot.inflight.fetch_sub(1, Ordering::SeqCst) - 1;
        if left == 0 && self.slot.retired.load(Ordering::SeqCst) {
            self.slot.spawn_close();
        }
    }
}

impl ChildSlot {
    pub fn new(name: &str, generation: u64, cfg: &ServerConfig, deps: Arc<Deps>) -> Arc<Self> {
        let resolver = HeaderResolver::new(
            name,
            cfg.headers.clone(),
            deps.scrubber.clone(),
            deps.log.clone(),
        );
        let oauth = (cfg.auth == Some(AuthKind::Oauth) && deps.knobs.oauth.state_dir.is_some())
            .then(|| {
                Arc::new(OAuthServer::new(
                    name,
                    cfg,
                    deps.knobs.oauth.clone(),
                    deps.scrubber.clone(),
                    deps.log.clone(),
                    deps.audit.clone(),
                ))
            });
        Arc::new(Self {
            name: name.to_string(),
            generation,
            spec: ConnSpec::from_config(cfg),
            sem: Arc::new(Semaphore::new(deps.knobs.permits.max(1))),
            deps,
            conn: tokio::sync::Mutex::new(None),
            tools: Mutex::new(None),
            tools_gen: Arc::new(AtomicU64::new(0)),
            breaker: Mutex::new(Breaker::default()),
            last_error: Mutex::new(None),
            instructions: Mutex::new(None),
            resources: AtomicBool::new(false),
            subscribe_cap: AtomicBool::new(false),
            updates: Arc::new(Updates::new()),
            resolver,
            progress: Arc::new(Mutex::new(ProgressRouter::default())),
            retired: AtomicBool::new(false),
            inflight: AtomicUsize::new(0),
            stdio_dead: AtomicBool::new(false),
            conn_epoch: AtomicU64::new(0),
            last_used: Mutex::new(Instant::now()),
            oauth,
            auth_stale: AtomicU64::new(0),
            login_mx: tokio::sync::Mutex::new(()),
        })
    }

    pub fn begin(self: &Arc<Self>) -> InflightGuard {
        self.inflight.fetch_add(1, Ordering::SeqCst);
        InflightGuard { slot: self.clone() }
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    /// Mark as retired: no new calls are routed here; the connection closes once drained.
    pub fn retire(self: &Arc<Self>) {
        self.retired.store(true, Ordering::SeqCst);
        // Even while other calls keep the connection open: nobody waits on a retired slot.
        self.updates.lost(LossReason::ConnectionLost);
        if self.inflight.load(Ordering::SeqCst) == 0 {
            self.spawn_close();
        }
    }

    /// [`Self::retire`] for a caller that waits for the close. No close is spawned: it could
    /// take the connection first, and this one would then return before the child is closed.
    pub async fn retire_and_close(&self) {
        self.retired.store(true, Ordering::SeqCst);
        self.close().await;
    }

    fn spawn_close(self: &Arc<Self>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let me = self.clone();
            handle.spawn(async move { me.close().await });
        }
    }

    /// Close the connection (if any) and forget the tool cache.
    pub async fn close(&self) {
        let conn = {
            let mut guard = self.conn.lock().await;
            self.updates.lost(LossReason::ConnectionLost);
            guard.take()
        };
        self.forget_tools();
        if let Some(mut c) = conn {
            let _ = c.service.close_with_timeout(Duration::from_secs(3)).await;
        }
    }

    /// Close a stdio child that has been idle for `idle`. Returns true if closed.
    pub async fn idle_close(&self, idle: Duration) -> bool {
        if self.spec.transport != Transport::Stdio {
            return false;
        }
        // Hold the connection lock from the in-flight check through the take: a call that
        // starts meanwhile waits for the lock and then reconnects instead of using a
        // connection that is being closed.
        let mut guard = match self.conn.try_lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if self.inflight.load(Ordering::SeqCst) > 0 {
            return false;
        }
        let stale = self
            .last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
            >= idle;
        if !stale {
            return false;
        }
        let Some(mut conn) = guard.take() else {
            return false;
        };
        self.forget_tools();
        self.updates.lost(LossReason::ConnectionLost);
        drop(guard);
        let _ = conn
            .service
            .close_with_timeout(Duration::from_secs(3))
            .await;
        true
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// `connected`, `error: <scrubbed>` or `not yet connected`; never connects.
    pub fn state(&self) -> String {
        if let Ok(g) = self.conn.try_lock() {
            if let Some(c) = g.as_ref() {
                if !c.peer.is_transport_closed() {
                    return "connected".to_string();
                }
            }
        }
        match self
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
        {
            Some(e) => format!("error: {e}"),
            None => "not yet connected".to_string(),
        }
    }

    pub fn instructions(&self) -> Option<String> {
        self.instructions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Whether the child advertised resources at the last connect (false before the first).
    pub fn has_resources(&self) -> bool {
        self.resources.load(Ordering::SeqCst)
    }

    /// Whether the child advertised resource subscriptions at the last connect.
    pub fn can_subscribe(&self) -> bool {
        self.subscribe_cap.load(Ordering::SeqCst)
    }

    /// Have the next connect replace the current connection, unless other calls still run
    /// on it: a call on it was answered 401, or its notification stream is down.
    pub fn mark_stale(&self) {
        let epoch = self.conn_epoch.load(Ordering::SeqCst);
        self.auth_stale.store(epoch, Ordering::SeqCst);
    }

    /// The cached tool list, unless it is absent or invalidated.
    pub fn cached_tools(&self) -> Option<Arc<Vec<Value>>> {
        let cache = self.tools.lock().unwrap_or_else(|e| e.into_inner());
        let (generation, list) = cache.as_ref()?;
        (*generation == self.tools_gen.load(Ordering::SeqCst)).then(|| list.clone())
    }

    /// Drop the tool cache: it must not be answered from as current any more. A fetch
    /// that is still in flight will not install its list either.
    pub fn forget_tools(&self) {
        self.tools_gen.fetch_add(1, Ordering::SeqCst);
        self.tools.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    pub fn failures(&self) -> u32 {
        self.breaker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failures()
    }

    fn sanitize(&self, msg: &str) -> String {
        let one_line = msg.replace(['\r', '\n'], " ");
        cap_chars(&self.deps.scrubber.scrub(&one_line), 300)
    }

    // ----- connect -------------------------------------------------------------------

    /// A live peer, connecting first if needed. Never forces a connect for state queries.
    pub async fn ensure_connected(
        &self,
        connect_timeout: Duration,
        login: LoginStart,
    ) -> Result<Peer<RoleClient>, GwError> {
        // OAuth first: a missing or unusable login is reported before anything is sent and
        // never touches the breaker.
        self.oauth_pre(login).await?;
        let mut guard = self.conn.lock().await;
        // This connection is marked stale (a 401, or a dead notification stream). Replace
        // it, unless other calls still run on it (dropping it would abort them); a later
        // call retries.
        let epoch = self.auth_stale.load(Ordering::SeqCst);
        let stale = epoch != 0
            && epoch == self.conn_epoch.load(Ordering::SeqCst)
            && self.inflight.load(Ordering::SeqCst) <= 1;
        if let Some(c) = guard.as_ref() {
            if !c.peer.is_transport_closed() && !self.stdio_dead.load(Ordering::SeqCst) && !stale {
                return Ok(c.peer.clone());
            }
        }
        if stale {
            self.auth_stale.store(0, Ordering::SeqCst);
        }
        // A dead connection is dropped and its cache is stale.
        if let Some(old) = guard.take() {
            drop(old);
            self.updates.lost(LossReason::ConnectionLost);
        }
        self.forget_tools();

        let now = Instant::now();
        if let Err(reason) = self
            .breaker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(now)
        {
            return Err(GwError::transport_not_sent(format!(
                "{reason}; see mcp_log(server=\"{}\")",
                self.name
            )));
        }
        match self.connect_with_retry(connect_timeout).await {
            Ok(conn) => {
                self.breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_success();
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                let info = conn.peer.peer_info();
                let resources = info
                    .as_ref()
                    .is_some_and(|i| i.capabilities.resources.is_some());
                self.resources.store(resources, Ordering::SeqCst);
                let subscribe = info.as_ref().is_some_and(|i| {
                    let resources = i.capabilities.resources.as_ref();
                    resources.and_then(|r| r.subscribe) == Some(true)
                });
                self.subscribe_cap.store(subscribe, Ordering::SeqCst);
                *self.instructions.lock().unwrap_or_else(|e| e.into_inner()) =
                    info.and_then(|i| i.instructions.clone());
                let peer = conn.peer.clone();
                self.conn_epoch.fetch_add(1, Ordering::SeqCst);
                self.stdio_dead.store(false, Ordering::SeqCst);
                *guard = Some(conn);
                Ok(peer)
            }
            Err(ConnectFailure::Gateway(e)) => {
                // e.g. a header command failure: mcp_servers shows it as the state.
                *self.last_error.lock().unwrap_or_else(|x| x.into_inner()) =
                    Some(self.sanitize(&e.message));
                Err(e)
            }
            Err(ConnectFailure::OAuth(f)) => {
                // Starting a login talks to the network; do not hold the connection lock.
                drop(guard);
                let e = self.auth_failure_to_gw(*f, login).await;
                self.set_auth_error(&e);
                Err(e)
            }
            Err(ConnectFailure::Scope(m)) => {
                let e = GwError::auth(
                    format!(
                        "the server refused access: {m}; if a scope is missing, add it to \
                         servers.{}.oauth.scopes and run: {}",
                        self.name,
                        self.login_command()
                    ),
                    None,
                );
                self.set_auth_error(&e);
                Err(e)
            }
            Err(ConnectFailure::Auth(m)) | Err(ConnectFailure::Other(m)) => {
                let m = self.sanitize(&m);
                self.deps
                    .log
                    .write("error", Some(&self.name), &format!("connect failed: {m}"));
                self.breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_failure(
                        Instant::now(),
                        self.deps.knobs.breaker_threshold,
                        self.deps.knobs.breaker_cooldown,
                        &m,
                    );
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
                Err(GwError::transport_not_sent(format!(
                    "cannot connect (call not sent): {m}; see mcp_log(server=\"{}\")",
                    self.name
                )))
            }
        }
    }

    // ----- OAuth ---------------------------------------------------------------------

    /// `mcp-lazy-gateway auth login <server>` with the flags of this gateway.
    fn login_command(&self) -> String {
        format!(
            "mcp-lazy-gateway{} auth login {}",
            self.deps.knobs.oauth.hint_flags, self.name
        )
    }

    fn set_auth_error(&self, e: &GwError) {
        *self.last_error.lock().unwrap_or_else(|x| x.into_inner()) =
            Some(self.sanitize(&e.message));
    }

    /// For a listing that must not connect: the "login required" error of an OAuth server
    /// that has no usable token, else None. Reads the stored files only: no refresh, no
    /// login started, nothing sent to any server.
    pub async fn login_required_error(&self) -> Option<GwError> {
        self.oauth.as_ref()?;
        let st = crate::oauth::status_of_url(
            &self.deps.knobs.oauth,
            &self.name,
            self.spec.url.as_deref().unwrap_or(""),
        );
        let reason = match (st.state, st.reason.as_deref()) {
            ("login-pending", _) => LoginReason::NoTokens,
            ("login-required", Some("no-tokens")) => LoginReason::NoTokens,
            ("login-required", Some("url-changed")) => LoginReason::UrlChanged,
            ("login-required", Some("expired-no-refresh")) => LoginReason::ExpiredNoRefresh,
            ("login-required", other) => {
                let e = GwError::auth(
                    format!(
                        "the OAuth state of {} cannot be used ({}); run: {}",
                        self.name,
                        other.unwrap_or("unknown"),
                        self.login_command()
                    ),
                    None,
                );
                self.set_auth_error(&e);
                return Some(e);
            }
            _ => return None,
        };
        let f = AuthFailure::LoginRequired {
            reason,
            info: None,
            detail: format!("login required: {}", reason.text()),
        };
        let e = self.auth_failure_to_gw(f, LoginStart::ReportOnly).await;
        self.set_auth_error(&e);
        Some(e)
    }

    /// Before every connect or call: a usable access token is in the shared cell (refreshed
    /// first when it is about to expire). Nothing is sent to the MCP server on failure.
    async fn oauth_pre(&self, login: LoginStart) -> Result<(), GwError> {
        if self.spec.auth.is_none() {
            return Ok(());
        }
        let Some(oauth) = &self.oauth else {
            return Err(GwError::gateway("OAuth needs a state dir"));
        };
        // On a task of its own: a caller that gives up must not abort a refresh that already
        // sent its token request (the rotated refresh token would be lost).
        match oauth.ensure_fresh_detached().await {
            Ok(_) => Ok(()),
            Err(f) => {
                let e = self.auth_failure_to_gw(f, login).await;
                self.set_auth_error(&e);
                Err(e)
            }
        }
    }

    /// The error reply for an OAuth failure. When a login is needed and `login` allows it,
    /// a pending login is started (or an existing one with time left is reused) and its
    /// authorization URL goes into the hint. A changed issuer or url never gets a URL.
    async fn auth_failure_to_gw(&self, f: AuthFailure, login: LoginStart) -> GwError {
        let (reason, detail, info) = match f {
            AuthFailure::Transient(m) | AuthFailure::Fatal(m) => return GwError::auth(m, None),
            AuthFailure::LoginRequired {
                reason,
                info,
                detail,
            } => (reason, detail, info),
        };
        let login_command = self.login_command();
        let hint = |info| AuthHint {
            state: "login-required",
            reason: reason.as_str().to_string(),
            info,
            login_command: login_command.clone(),
            complete_command: format!(
                "mcp-lazy-gateway{} auth complete -",
                self.deps.knobs.oauth.hint_flags
            ),
        };
        let cause = detail.strip_prefix("login required: ").unwrap_or(&detail);
        let head = format!("login required for {}: {cause}", self.name);
        if let Some(info) = info {
            return GwError::auth(head, Some(hint(Some(*info))));
        }
        match reason {
            LoginReason::IssuerChanged | LoginReason::UrlChanged => {
                return GwError::auth(
                    format!("{head}; the operator must run: {login_command}"),
                    Some(hint(None)),
                );
            }
            LoginReason::RejectedAfterRefresh => {
                return GwError::auth(
                    format!(
                        "{head}; check the account and servers.{}.oauth.scopes, then run: \
                         {login_command}",
                        self.name
                    ),
                    Some(hint(None)),
                );
            }
            _ => {}
        }
        let (LoginStart::Allow, Some(oauth)) = (login, &self.oauth) else {
            return GwError::auth(
                format!(
                    "{head}; call mcp_call on {} or run: {login_command}",
                    self.name
                ),
                Some(hint(None)),
            );
        };
        let _one_login_at_a_time = self.login_mx.lock().await;
        let started = match oauth.reusable_login(REUSE_PENDING_MIN_S) {
            Some(info) => Ok(info),
            None => oauth.start_login(LoginOrigin::McpCall).await,
        };
        match started {
            Ok(info) => GwError::auth(head, Some(hint(Some(info)))),
            Err(AuthFailure::LoginRequired {
                reason: r @ (LoginReason::IssuerChanged | LoginReason::UrlChanged),
                ..
            }) => GwError::auth(
                format!(
                    "login required for {}: {}; the operator must run: {login_command}",
                    self.name,
                    r.text()
                ),
                Some(AuthHint {
                    reason: r.as_str().to_string(),
                    ..hint(None)
                }),
            ),
            Err(e) => GwError::auth(
                format!(
                    "{head}; a login could not be started ({}); the operator can run: \
                     {login_command}",
                    e.message()
                ),
                Some(hint(None)),
            ),
        }
    }

    /// Connect an OAuth server. A 401 at connect refreshes the token and connects once more;
    /// a second 401 is reported as a rejected fresh token, never as a login to start.
    async fn connect_oauth(
        &self,
        oauth: &Arc<OAuthServer>,
        timeout: Duration,
    ) -> Result<Conn, ConnectFailure> {
        let first = match self.connect_once(timeout).await {
            Err(ConnectFailure::Auth(first)) => first,
            other => return other,
        };
        self.deps.log.write(
            "warn",
            Some(&self.name),
            &format!(
                "401 at connect ({}); refreshing the token and retrying once",
                self.sanitize(&first)
            ),
        );
        // The token the 401 was for is the one the transport recorded as rejected.
        let used = oauth.last_rejected_token().unwrap_or_default();
        if let Err(e) = oauth.force_refresh_detached(used).await {
            return Err(ConnectFailure::OAuth(Box::new(e)));
        }
        match self.connect_once(timeout).await {
            Err(ConnectFailure::Auth(_)) => Err(ConnectFailure::OAuth(Box::new(
                AuthFailure::LoginRequired {
                    reason: LoginReason::RejectedAfterRefresh,
                    info: None,
                    detail: format!(
                        "login required: {}",
                        LoginReason::RejectedAfterRefresh.text()
                    ),
                },
            ))),
            other => other,
        }
    }

    async fn connect_with_retry(&self, timeout: Duration) -> Result<Conn, ConnectFailure> {
        if let Some(oauth) = &self.oauth {
            return self.connect_oauth(oauth, timeout).await;
        }
        match self.connect_once(timeout).await {
            Err(ConnectFailure::Auth(first))
                if self.spec.transport == Transport::Http && self.resolver.has_commands() =>
            {
                // 401 at connect/initialize: re-resolve the header command once and retry
                // the connect. A sent tools/call never gets this treatment.
                self.deps.log.write(
                    "warn",
                    Some(&self.name),
                    &format!(
                        "401 at connect ({first}); re-resolving header commands and retrying once"
                    ),
                );
                self.resolver.invalidate().await;
                self.connect_once(timeout).await
            }
            other => other,
        }
    }

    fn handler(&self, conn: u64) -> ChildHandler {
        ChildHandler {
            name: self.name.clone(),
            log: self.deps.log.clone(),
            tools_gen: self.tools_gen.clone(),
            progress: self.progress.clone(),
            updates: self.updates.clone(),
            conn,
        }
    }

    async fn connect_once(&self, timeout: Duration) -> Result<Conn, ConnectFailure> {
        match self.spec.transport {
            Transport::Http => self.connect_http(timeout).await,
            Transport::Stdio => self.connect_stdio(timeout).await,
        }
    }

    async fn connect_http(&self, timeout: Duration) -> Result<Conn, ConnectFailure> {
        let url = self.spec.url.clone().unwrap_or_default();
        let headers = self
            .resolver
            .resolve()
            .await
            .map_err(ConnectFailure::Gateway)?;
        let mut map: HashMap<HeaderName, HttpHeaderValue> = HashMap::new();
        for (n, v) in headers {
            let name = HeaderName::from_bytes(n.as_bytes()).map_err(|_| {
                ConnectFailure::Gateway(GwError::gateway(format!("invalid header name {n:?}")))
            })?;
            let mut val = HttpHeaderValue::from_str(&v).map_err(|_| {
                ConnectFailure::Gateway(GwError::gateway(format!(
                    "the value of header {n} is not a valid HTTP header value"
                )))
            })?;
            val.set_sensitive(true);
            map.insert(name, val);
        }
        // Connect timeout only: no total request timeout (calls can run for minutes), no
        // redirects (a followed redirect could resend a POST), no hidden retries.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|e| {
                ConnectFailure::Gateway(GwError::gateway(format!("cannot build HTTP client: {e}")))
            })?;
        let mut config = StreamableHttpClientTransportConfig::with_uri(url)
            .custom_headers(map)
            .reinit_on_expired_session(true);
        let mut backoff = ExponentialBackoff::default();
        backoff.max_delay = Some(SSE_RECONNECT_MAX_DELAY);
        config.retry_config = Arc::new(backoff);
        let conn = self.updates.open(false);
        if let Some(oauth) = &self.oauth {
            // The bearer token is read from the shared cell on every request, so a refresh
            // never needs a new connection.
            let bearer = BearerClient::new(client, oauth.token_cell(), oauth.rejected_cell());
            let watched = WatchClient::new(bearer, self.updates.clone(), conn);
            let transport = StreamableHttpClientTransport::with_client(watched, config);
            return self.serve(transport, conn, timeout).await;
        }
        let watched = WatchClient::new(client, self.updates.clone(), conn);
        let transport = StreamableHttpClientTransport::with_client(watched, config);
        self.serve(transport, conn, timeout).await
    }

    async fn connect_stdio(&self, timeout: Duration) -> Result<Conn, ConnectFailure> {
        let program = self.spec.command.clone().unwrap_or_default();
        let mut cmd = tokio::process::Command::new(&program);
        // kill_on_drop: a child must never outlive the gateway (shutdown, runtime drop).
        cmd.args(&self.spec.args).env_clear().kill_on_drop(true);
        for k in BASELINE_ENV {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        for (k, v) in &self.spec.env {
            cmd.env(k, v);
        }
        let (transport, stderr) = TokioChildProcess::builder(cmd)
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ConnectFailure::Other(format!("cannot start command: {}", e.kind())))?;
        if let Some(stderr) = stderr {
            spawn_stderr_pump(stderr, self.name.clone(), self.deps.log.clone());
        }
        let conn = self.updates.open(true);
        self.serve(transport, conn, timeout).await
    }

    async fn serve<T, E, A>(
        &self,
        transport: T,
        conn: u64,
        timeout: Duration,
    ) -> Result<Conn, ConnectFailure>
    where
        T: rmcp::transport::IntoTransport<RoleClient, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let fut = self.handler(conn).serve(transport);
        match tokio::time::timeout(timeout, fut).await {
            Err(_) => Err(ConnectFailure::Other(format!(
                "initialize timed out after {}s",
                timeout.as_secs()
            ))),
            Ok(Err(e)) => {
                let text = format!("{e}");
                let oauth = self.oauth.is_some();
                if oauth
                    && e.auth_challenge()
                        .is_some_and(|c| c.contains("insufficient_scope"))
                {
                    Err(ConnectFailure::Scope(
                        "insufficient scope (HTTP 403)".to_string(),
                    ))
                } else if e.is_authorization_required() || looks_like_401(&text) {
                    Err(ConnectFailure::Auth(text))
                } else if oauth && looks_like_403(&text) {
                    Err(ConnectFailure::Scope("forbidden (HTTP 403)".to_string()))
                } else {
                    Err(ConnectFailure::Other(text))
                }
            }
            Ok(Ok(service)) => {
                let peer = service.peer().clone();
                Ok(Conn { service, peer })
            }
        }
    }

    // ----- tools/list ----------------------------------------------------------------

    /// Fetch the full tool list (all pages) and install it as the cache. All of it, the
    /// handling of a 401 included, ends by `deadline`.
    pub async fn fetch_tools(
        &self,
        peer: &Peer<RoleClient>,
        deadline: Instant,
        login: LoginStart,
    ) -> Result<Arc<Vec<Value>>, GwError> {
        // Taken before the fetch: an invalidation during it keeps its list out of the cache.
        let generation = self.tools_gen.load(Ordering::SeqCst);
        // A token refresh after a 401 runs on its own task, so giving up here loses nothing.
        let r = tokio::time::timeout_at(deadline, self.fetch_tools_inner(peer, deadline, login))
            .await
            .unwrap_or_else(|_| Err(GwError::transport_not_sent("tools/list timed out")));
        match &r {
            Ok(list) => {
                let mut cache = self.tools.lock().unwrap_or_else(|e| e.into_inner());
                if generation == self.tools_gen.load(Ordering::SeqCst) {
                    *cache = Some((generation, list.clone()));
                }
            }
            // A failed fetch drops the list: an old one is never current again.
            Err(_) => self.forget_tools(),
        }
        r
    }

    async fn fetch_tools_inner(
        &self,
        peer: &Peer<RoleClient>,
        deadline: Instant,
        login: LoginStart,
    ) -> Result<Arc<Vec<Value>>, GwError> {
        let epoch = self.conn_epoch.load(Ordering::SeqCst);
        let mut all: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen: Vec<String> = Vec::new();
        for _page in 0..200 {
            let params = cursor
                .as_ref()
                .and_then(|c| serde_json::from_value(json!({ "cursor": c })).ok());
            let req = ClientRequest::ListToolsRequest(ListToolsRequest {
                method: Default::default(),
                params,
                extensions: Default::default(),
            });
            let res = match tokio::time::timeout_at(deadline, peer.send_request(req)).await {
                Err(_) => return Err(GwError::transport_not_sent("tools/list timed out")),
                Ok(Err(e)) => {
                    // A 401 is the server saying no to the token, not a broken transport.
                    if self.oauth.is_some()
                        && (e.is_authorization_required() || looks_like_401(&e.to_string()))
                    {
                        return Err(self.tools_list_rejected(epoch, login).await);
                    }
                    return Err(GwError::transport_not_sent(format!(
                        "tools/list failed: {}",
                        self.sanitize(&e.to_string())
                    )));
                }
                Ok(Ok(r)) => r,
            };
            let ServerResult::ListToolsResult(list) = res else {
                return Err(GwError::transport_not_sent(
                    "tools/list: unexpected response type",
                ));
            };
            let v = serde_json::to_value(&list).unwrap_or(Value::Null);
            if let Some(tools) = v.get("tools").and_then(Value::as_array) {
                all.extend(tools.iter().cloned());
            }
            match v.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => {
                    if seen.iter().any(|s| s == next) {
                        break; // a child looping on its own cursors
                    }
                    seen.push(next.to_string());
                    cursor = Some(next.to_string());
                }
                _ => break,
            }
            if all.len() > 50_000 {
                break;
            }
        }
        Ok(Arc::new(all))
    }

    /// `tools/list` was answered with 401. Nothing was run (it is a read). Mark the
    /// connection stale, so that the next call reconnects, and refresh the token that was
    /// rejected; a refresh that needs a login is reported as the login-required error.
    async fn tools_list_rejected(&self, epoch: u64, login: LoginStart) -> GwError {
        if epoch != 0 && self.conn_epoch.load(Ordering::SeqCst) == epoch {
            self.auth_stale.store(epoch, Ordering::SeqCst);
        }
        let Some(oauth) = &self.oauth else {
            return GwError::transport_not_sent("tools/list was refused with 401");
        };
        let rejected = oauth.last_rejected_token().unwrap_or_default();
        let refresh = oauth.force_refresh_detached(rejected);
        let e = match tokio::time::timeout(REFRESH_AFTER_REJECT, refresh).await {
            Ok(Ok(_)) => GwError::auth(
                "the server rejected the token for tools/list (HTTP 401); the token was \
                 refreshed and nothing was sent; repeat the call, it reconnects first",
                None,
            ),
            Ok(Err(f)) => self.auth_failure_to_gw(f, login).await,
            Err(_) => GwError::auth(
                "the server rejected the token for tools/list (HTTP 401) and the token \
                 refresh timed out; nothing was sent",
                None,
            ),
        };
        self.set_auth_error(&e);
        e
    }

    /// Connect (if needed) and fetch the tool list; used by `refresh=true` and first use.
    pub async fn refresh_tools(
        self: Arc<Self>,
        connect_timeout: Duration,
        login: LoginStart,
    ) -> Result<Arc<Vec<Value>>, GwError> {
        let deadline = Instant::now() + connect_timeout;
        let peer =
            match tokio::time::timeout_at(deadline, self.ensure_connected(connect_timeout, login))
                .await
            {
                Err(_) => Err(GwError::transport_not_sent(format!(
                    "connect timed out after {}s",
                    connect_timeout.as_secs()
                ))),
                Ok(r) => r,
            };
        match peer {
            Ok(peer) => self.fetch_tools(&peer, deadline, login).await,
            Err(e) => {
                self.forget_tools();
                Err(e)
            }
        }
    }

    /// The peer of the current connection if it is usable; never connects.
    pub(crate) async fn live_peer(&self) -> Option<Peer<RoleClient>> {
        let guard = self.conn.lock().await;
        let c = guard.as_ref()?;
        (!c.peer.is_transport_closed() && !self.stdio_dead.load(Ordering::SeqCst))
            .then(|| c.peer.clone())
    }

    /// Fetch the tool list again on the live connection; `None` when there is none (also
    /// while one is only being set up). Never connects and never starts a login.
    pub async fn reread_tools(
        &self,
        timeout: Duration,
    ) -> Option<Result<Arc<Vec<Value>>, GwError>> {
        let deadline = Instant::now() + timeout;
        let peer = tokio::time::timeout_at(deadline, self.live_peer())
            .await
            .ok()??;
        // A due token refresh counts against the same deadline.
        let ready = tokio::time::timeout_at(deadline, self.oauth_pre(LoginStart::ReportOnly))
            .await
            .unwrap_or_else(|_| Err(GwError::transport_not_sent("tools/list timed out")));
        if let Err(e) = ready {
            self.forget_tools();
            return Some(Err(e));
        }
        Some(
            self.fetch_tools(&peer, deadline, LoginStart::ReportOnly)
                .await,
        )
    }

    // ----- tools/call, resources/read, resources/subscribe ---------------------------

    /// Hand one [`ChildRequest`] to the transport and wait for the outcome. The gateway
    /// never sends it twice. On timeout, upstream cancel or shutdown a
    /// `notifications/cancelled` goes to the child.
    pub async fn send_call(
        &self,
        peer: &Peer<RoleClient>,
        req: ChildRequest,
        deadline: Instant,
        mut cancel: CancelFuture,
        mut shutdown: watch::Receiver<bool>,
        progress_out: Option<mpsc::UnboundedSender<ProgressMsg>>,
    ) -> SendOutcome {
        let epoch = self.conn_epoch.load(Ordering::SeqCst);
        // The token this call goes out with; a 401 for it asks for a refresh of that token.
        let token_used = self.oauth.as_ref().and_then(|o| o.current_token());
        let method = req.method();
        let is_call = matches!(
            req,
            ChildRequest::Tool { .. } | ChildRequest::ReadResource { .. }
        );
        let req = req.into_client_request();
        // rmcp attaches its own progressToken to every request it sends.
        let handle = match peer
            .send_request_with_option(req, PeerRequestOptions::no_options())
            .await
        {
            Ok(h) => h,
            Err(e) => return SendOutcome::NotSent(e.to_string()),
        };
        let id = handle.id.clone();
        let key = serde_json::to_string(&handle.progress_token).unwrap_or_default();
        let has_sink = progress_out.is_some();
        if let Some(tx) = progress_out {
            self.progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .register(key.clone(), tx);
        }
        let fut = handle.await_response();
        tokio::pin!(fut);
        let outcome = tokio::select! {
            r = &mut fut => classify(r, method, self.oauth.is_some()),
            _ = tokio::time::sleep_until(deadline) => SendOutcome::Timeout,
            _ = &mut cancel => SendOutcome::Cancelled,
            _ = async { let _ = shutdown.wait_for(|v| *v).await; } => SendOutcome::Aborted,
        };
        // rmcp runs notification handlers in their own tasks, so progress sent just before
        // the response may still be in flight: keep the route for a short grace period.
        if has_sink {
            let router = self.progress.clone();
            tokio::spawn(async move {
                tokio::time::sleep(PROGRESS_GRACE).await;
                router
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .unregister(&key);
            });
        }
        if matches!(
            outcome,
            SendOutcome::Timeout | SendOutcome::Cancelled | SendOutcome::Aborted
        ) {
            let reason = match outcome {
                SendOutcome::Timeout => "gateway timeout",
                SendOutcome::Cancelled => "cancelled by the caller",
                _ => "gateway shutting down",
            };
            let note = CancelledNotificationParam::new(Some(id), Some(reason.to_string()));
            let _ = tokio::time::timeout(Duration::from_secs(2), peer.notify_cancelled(note)).await;
        }
        if self.spec.transport == Transport::Stdio
            && matches!(outcome, SendOutcome::TransportError(_))
            && self.conn_epoch.load(Ordering::SeqCst) == epoch
        {
            // Only the connection this call ran on may be marked dead; a late error from
            // a replaced connection must not kill the healthy new one.
            self.stdio_dead.store(true, Ordering::SeqCst);
        }
        if is_call
            && matches!(
                outcome,
                SendOutcome::Done(_) | SendOutcome::ChildRpcError(_)
            )
            && self.conn_epoch.load(Ordering::SeqCst) == epoch
        {
            self.updates.call_finished();
        }
        match outcome {
            SendOutcome::AuthRejected {
                detail,
                scope: false,
                ..
            } => {
                self.refresh_after_rejection(detail, epoch, token_used, shutdown)
                    .await
            }
            other => other,
        }
    }

    /// The server answered a call with 401. The call is rejected, never resent. Mark the
    /// connection stale (the next connect replaces it) and refresh the token it was
    /// rejected for, so the next call has a good one.
    async fn refresh_after_rejection(
        &self,
        detail: String,
        epoch: u64,
        token_used: Option<String>,
        mut shutdown: watch::Receiver<bool>,
    ) -> SendOutcome {
        if epoch != 0 && self.conn_epoch.load(Ordering::SeqCst) == epoch {
            self.auth_stale.store(epoch, Ordering::SeqCst);
        }
        let refresh_failure = match &self.oauth {
            Some(oauth) => {
                // The token of the request the transport saw answered with 401; the one
                // read before the call may have been replaced since.
                let rejected = oauth
                    .last_rejected_token()
                    .or(token_used)
                    .unwrap_or_default();
                let refresh = oauth.force_refresh_detached(rejected);
                // The call is rejected whatever the refresh yields, so a shutdown does not
                // wait for it: the audit record must be written at once.
                tokio::select! {
                    r = tokio::time::timeout(REFRESH_AFTER_REJECT, refresh) => match r {
                        Ok(Ok(_)) => None,
                        Ok(Err(f)) => Some(Box::new(f)),
                        Err(_) => Some(Box::new(AuthFailure::Transient(
                            "token refresh timed out".to_string(),
                        ))),
                    },
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => {
                        Some(Box::new(AuthFailure::Transient(
                            "the gateway is shutting down".to_string(),
                        )))
                    }
                }
            }
            None => None,
        };
        SendOutcome::AuthRejected {
            detail,
            scope: false,
            refresh_failure,
        }
    }

    /// Start a login after a 401 whose refresh failed (the gateway shows the URL).
    pub async fn login_error(&self, f: AuthFailure) -> GwError {
        self.auth_failure_to_gw(f, LoginStart::Allow).await
    }
}

fn classify(r: Result<ServerResult, ServiceError>, method: &str, oauth: bool) -> SendOutcome {
    match r {
        // An empty result; `ServerResult` is untagged, so it need not parse as one.
        Ok(_) if method == SUBSCRIBE || method == UNSUBSCRIBE => SendOutcome::Done(json!({})),
        // The guards: a result of the other request's type stays an error.
        Ok(ServerResult::CallToolResult(res)) if method != RESOURCES_READ => {
            SendOutcome::Done(serde_json::to_value(&res).unwrap_or(Value::Null))
        }
        Ok(ServerResult::ReadResourceResult(res)) if method == RESOURCES_READ => {
            SendOutcome::Done(serde_json::to_value(&res).unwrap_or(Value::Null))
        }
        Ok(_) => SendOutcome::TransportError(format!("unexpected response type to {method}")),
        Err(ServiceError::McpError(e)) => SendOutcome::ChildRpcError(e.to_string()),
        Err(ServiceError::TransportClosed) => {
            SendOutcome::TransportError("connection to the child closed".into())
        }
        Err(e) => {
            // On an OAuth server a 401 (or 403 insufficient_scope) is reported for the call:
            // normally the answer to its POST, so the server did not run it. rmcp's worker
            // ends a response stream that fails later (a 401 on a resumption GET) with a
            // closed-transport error, not with this one, but "did not run" is not promised.
            if oauth {
                if let Some(ch) = e
                    .auth_challenge()
                    .filter(|c| c.contains("insufficient_scope"))
                {
                    return SendOutcome::AuthRejected {
                        detail: format!(
                            "insufficient scope; the server said: \"{}\"",
                            cap_chars(&urls::printable_ascii(ch, 400).replace('"', "'"), 200)
                        ),
                        scope: true,
                        refresh_failure: None,
                    };
                }
                let text = e.to_string();
                if e.is_authorization_required() || looks_like_401(&text) {
                    return SendOutcome::AuthRejected {
                        detail: text,
                        scope: false,
                        refresh_failure: None,
                    };
                }
            }
            SendOutcome::TransportError(e.to_string())
        }
    }
}

/// Copy a stdio child's stderr into the profile log, line by line (lines are cut at 4 KiB).
fn spawn_stderr_pump(mut stderr: tokio::process::ChildStderr, name: String, log: Arc<ProfileLog>) {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut line: Vec<u8> = Vec::new();
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for &b in &buf[..n] {
                        if b == b'\n' {
                            log.write("stderr", Some(&name), &String::from_utf8_lossy(&line));
                            line.clear();
                        } else if line.len() < 4096 {
                            line.push(b);
                        }
                    }
                }
            }
        }
        if !line.is_empty() {
            log.write("stderr", Some(&name), &String::from_utf8_lossy(&line));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_opens_after_threshold_and_half_opens() {
        let now = Instant::now();
        let mut b = Breaker::default();
        let cd = Duration::from_secs(30);
        assert!(b.check(now).is_ok());
        b.on_failure(now, 3, cd, "boom 1");
        b.on_failure(now, 3, cd, "boom 2");
        assert!(b.check(now).is_ok(), "below threshold stays closed");
        b.on_failure(now, 3, cd, "boom 3");
        let err = b.check(now).unwrap_err();
        assert!(err.contains("boom 3") && err.contains("3 failed"));
        assert!(b.check(now + Duration::from_secs(10)).is_err());
        // cooldown over: one more attempt is allowed; a failure re-opens at once
        let later = now + Duration::from_secs(31);
        assert!(b.check(later).is_ok());
        b.on_failure(later, 3, cd, "boom 4");
        assert!(b.check(later).is_err());
        b.on_success();
        assert!(b.check(later).is_ok());
        assert_eq!(b.failures(), 0);
    }

    #[test]
    fn detects_403_text() {
        assert!(looks_like_403("HTTP 403 Forbidden"));
        assert!(looks_like_403("client error 403 Forbidden for url"));
        assert!(!looks_like_403("HTTP 401 Unauthorized"));
    }

    #[test]
    fn detects_401_text() {
        assert!(looks_like_401(
            "Send message error HTTP 401 Unauthorized: x"
        ));
        assert!(!looks_like_401("HTTP 500"));
    }
}
