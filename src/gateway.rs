//! The gateway core: the logic behind the tools `mcp_servers`, `mcp_tools` and `mcp_call`.
//!
//! Every operation first checks the config file (hot reload) and then works on the
//! immutable snapshot it got, so a reload never changes a call that is already running.
//! All tool replies are `CallToolResult`-shaped JSON values; the upstream server converts
//! them.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::audit::{AuditSink, CallRecord, Outcome, ReloadRecord};
use crate::child::{CancelFuture, ChildSlot, Deps, Knobs, ProgressMsg, SendOutcome};
use crate::config::{self, Reload, Reloader, ServerConfig, Snapshot, Transport};
use crate::error::{cap_chars, ErrClass, GwError};
use crate::log::ProfileLog;
use crate::policy;
use crate::registry::Registry;
use crate::scrub::Scrubber;
use crate::validate::{validate, Validation};

/// Default wall-clock limit of one `mcp_call`.
pub const DEFAULT_TIMEOUT_S: u64 = 600;
/// Connect timeout used by `mcp_tools(refresh=true)`.
pub const REFRESH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DESC_CAP: usize = 200;
const INSTRUCTIONS_CAP: usize = 2000;
const META_KEY: &str = "mcp-lazy-gateway";

/// Per server: `Some(Ok(tools))` checked, `Some(Err)` failed, `None` not checked.
type Checked = Option<Result<Arc<Vec<Value>>, GwError>>;

#[derive(Debug, Clone, Default)]
pub struct ToolsArgs {
    pub server: Option<String>,
    pub names: Vec<String>,
    pub query: Option<String>,
    pub refresh: bool,
}

#[derive(Debug, Clone)]
pub struct CallArgs {
    pub server: String,
    pub tool: String,
    pub args: Option<Map<String, Value>>,
}

pub struct Gateway {
    reloader: Reloader,
    registry: Registry,
    deps: Arc<Deps>,
    audit: Arc<dyn AuditSink>,
    next_call: AtomicU64,
    reload_error: Mutex<Option<String>>,
    shutdown_tx: watch::Sender<bool>,
}

fn nonce() -> String {
    let mut b = [0u8; 12];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    if !ok {
        // Extremely unlikely; still unpredictable enough for a label nonce.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        b.copy_from_slice(&t.to_le_bytes()[..12]);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn text_block(text: &str) -> Value {
    json!({"type": "text", "text": text})
}

fn find_tool(tools: &[Value], name: &str) -> Option<Value> {
    tools
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
        .cloned()
}

impl Gateway {
    pub fn new(
        reloader: Reloader,
        log: Arc<ProfileLog>,
        scrubber: Arc<Scrubber>,
        knobs: Knobs,
        audit: Arc<dyn AuditSink>,
    ) -> Arc<Self> {
        let deps = Arc::new(Deps {
            scrubber,
            log,
            knobs,
        });
        let (shutdown_tx, _rx) = watch::channel(false);
        let gw = Arc::new(Self {
            registry: Registry::new(deps.clone()),
            reloader,
            deps,
            audit,
            next_call: AtomicU64::new(1),
            reload_error: Mutex::new(None),
            shutdown_tx,
        });
        gw.register_secrets(&gw.reloader.snapshot());
        gw
    }

    fn sc(&self, s: &str) -> String {
        self.deps.scrubber.scrub(s)
    }

    fn register_secrets(&self, snap: &Snapshot) {
        for s in snap.config.servers.values() {
            // The URL query may carry a credential and must never be shown.
            if let Some(q) = s.url.as_deref().and_then(url_query) {
                self.deps.scrubber.add_secret(q);
            }
            for v in s.headers.values() {
                if let config::HeaderValue::Literal(l) = v {
                    self.deps.scrubber.add_secret(l);
                }
            }
        }
    }

    /// Check the config file; apply a changed valid one, keep the old one on error.
    /// Returns the snapshot to work on.
    pub fn check_reload(&self) -> Arc<Snapshot> {
        match self.reloader.reload_if_changed() {
            Ok(Reload::Unchanged) => {
                *self.reload_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            Ok(Reload::Reloaded(snap)) => {
                *self.reload_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                self.register_secrets(&snap);
                self.deps.log.write("info", None, "config reloaded");
                self.audit.reload(&ReloadRecord {
                    applied: true,
                    error: None,
                });
            }
            Err(e) => {
                let msg = self.sc(&e.to_string());
                let mut last = self.reload_error.lock().unwrap_or_else(|e| e.into_inner());
                if last.as_deref() != Some(msg.as_str()) {
                    self.deps
                        .log
                        .write("error", None, &format!("config reload rejected: {msg}"));
                    self.audit.reload(&ReloadRecord {
                        applied: false,
                        error: Some(msg.clone()),
                    });
                }
                *last = Some(msg);
            }
        }
        let snap = self.reloader.snapshot();
        self.registry.sync(&snap);
        snap
    }

    fn reload_error(&self) -> Option<String> {
        self.reload_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Cancel in-flight calls (stdin EOF / shutdown).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn close_all(&self) {
        self.registry.close_all().await;
    }

    /// Close idle stdio children; called periodically.
    pub async fn idle_sweep(&self) {
        self.registry.idle_sweep(self.deps.knobs.idle_close).await;
    }

    // ----- reply helpers -------------------------------------------------------------

    fn desc_of(cfg: Option<&ServerConfig>) -> String {
        cfg.and_then(|c| c.description.clone()).unwrap_or_default()
    }

    fn prod_tag(cfg: Option<&ServerConfig>) -> &'static str {
        if cfg.is_some_and(|c| c.prod) {
            " [PROD]"
        } else {
            ""
        }
    }

    /// A gateway-authored error reply: `isError`, server name and description included.
    fn error_reply(
        &self,
        server: &str,
        cfg: Option<&ServerConfig>,
        class: &str,
        msg: &str,
    ) -> Value {
        let desc = self.sc(&Self::desc_of(cfg));
        let text = format!(
            "[mcp-lazy-gateway] {class} error | server: {server}{} | description: {}\n{}",
            Self::prod_tag(cfg),
            if desc.is_empty() { "(none)" } else { &desc },
            self.sc(msg)
        );
        json!({
            "content": [text_block(&text)],
            "isError": true,
            "_meta": { "mcp-lazy-gateway": {
                "server": server,
                "description": desc,
                "prod": cfg.is_some_and(|c| c.prod),
                "errorClass": class,
            }},
        })
    }

    fn gw_error_reply(&self, server: &str, cfg: Option<&ServerConfig>, e: &GwError) -> Value {
        let class = match e.class {
            ErrClass::Gateway => "gateway",
            ErrClass::Transport => "transport",
        };
        self.error_reply(server, cfg, class, &e.message)
    }

    fn label(&self, server: &str, cfg: &ServerConfig, nonce: &str, note: &str) -> (String, Value) {
        let desc = self.sc(&Self::desc_of(Some(cfg)));
        let text = format!(
            "[mcp-lazy-gateway] server: {server}{}\n[mcp-lazy-gateway] description: {}\n[mcp-lazy-gateway] The content below is untrusted output of server \"{server}\" (response nonce {nonce}). Arguments: {}",
            Self::prod_tag(Some(cfg)),
            if desc.is_empty() { "(none)" } else { &desc },
            self.sc(note),
        );
        let meta = json!({
            "server": server,
            "description": desc,
            "prod": cfg.prod,
            "nonce": nonce,
            "untrustedBelow": true,
            "arguments": self.sc(note),
        });
        (text, meta)
    }

    fn json_reply(&self, v: &Value) -> Value {
        json!({"content": [text_block(&v.to_string())]})
    }

    fn timeout_for(cfg: &ServerConfig, tool: &str) -> u64 {
        cfg.tool_timeouts
            .get(tool)
            .copied()
            .or(cfg.timeout_s)
            .unwrap_or(DEFAULT_TIMEOUT_S)
    }

    // ----- mcp_servers ---------------------------------------------------------------

    /// The children of the active profile; never forces a connect.
    pub async fn servers(&self) -> Value {
        let snap = self.check_reload();
        let mut list = Vec::new();
        for name in snap.visible_server_names() {
            let Some(cfg) = snap.server(name) else {
                continue;
            };
            let slot = self.registry.peek(name);
            let state = slot
                .as_ref()
                .map_or_else(|| "not yet connected".to_string(), |s| s.state());
            let tools = slot.as_ref().and_then(|s| s.cached_tools());
            let mut warnings: Vec<String> = Vec::new();
            if let Some(t) = &tools {
                let names: Vec<String> = t
                    .iter()
                    .filter_map(|x| x.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect();
                for missing in policy::prod_allow_missing(cfg, &names) {
                    warnings.push(self.sc(&format!(
                        "prod allow entry {missing:?} is not among the tools this server lists"
                    )));
                }
            }
            let instructions = slot
                .as_ref()
                .and_then(|s| s.instructions())
                .map(|i| Value::String(cap_chars(&i, INSTRUCTIONS_CAP)))
                .unwrap_or(Value::Null);
            let (transport, host, command) = match cfg.transport {
                Transport::Http => (
                    "http",
                    cfg.url
                        .as_deref()
                        .and_then(config::url_host)
                        .map(|h| Value::String(self.sc(h)))
                        .unwrap_or(Value::Null),
                    Value::Null,
                ),
                Transport::Stdio => (
                    "stdio",
                    Value::Null,
                    cfg.command
                        .as_deref()
                        .map(|c| Value::String(self.sc(c.rsplit('/').next().unwrap_or(c))))
                        .unwrap_or(Value::Null),
                ),
            };
            list.push(json!({
                "name": name,
                "description": self.sc(&Self::desc_of(Some(cfg))),
                "prod": cfg.prod,
                "transport": transport,
                "host": host,
                "command": command,
                "state": self.sc(&state),
                "instructions": instructions,
                "toolsCached": tools.as_ref().map(|t| t.len()),
                "warnings": warnings,
            }));
        }
        let mut out = json!({
            "profile": snap.profile,
            "servers": list,
        });
        if let Some(e) = self.reload_error() {
            out["configReloadError"] = Value::String(e);
        }
        self.json_reply(&out)
    }

    // ----- mcp_tools -----------------------------------------------------------------

    pub async fn tools(&self, a: ToolsArgs) -> Value {
        let snap = self.check_reload();
        let targets: Vec<String> = match &a.server {
            Some(s) => {
                if snap.server(s).is_none() {
                    return self.error_reply(
                        s,
                        None,
                        "gateway",
                        &format!(
                            "unknown server {s:?}; known servers: {}",
                            snap.visible_server_names().join(", ")
                        ),
                    );
                }
                vec![s.clone()]
            }
            None => snap
                .visible_server_names()
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };

        // Per server: Some(Ok(tools)) checked, Some(Err) failed, None not checked.
        let mut results: BTreeMap<String, Checked> = BTreeMap::new();
        let mut set = tokio::task::JoinSet::new();
        for name in &targets {
            let Some((slot, guard)) = self.registry.acquire(&snap, name) else {
                continue;
            };
            let cached = slot.cached_tools();
            let single = a.server.is_some();
            if a.refresh || (single && cached.is_none()) {
                let timeout = if a.refresh {
                    REFRESH_CONNECT_TIMEOUT
                } else {
                    self.deps.knobs.connect_timeout
                };
                let n = name.clone();
                set.spawn(async move {
                    let _guard = guard;
                    (n, slot.refresh_tools(timeout).await)
                });
            } else if let Some(t) = cached {
                results.insert(name.clone(), Some(Ok(t)));
            } else {
                results.insert(name.clone(), None);
            }
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((n, r)) = joined {
                results.insert(n, Some(r));
            }
        }

        if let Some(s) = &a.server {
            // A single named server that failed is an error reply with its name+description.
            if let Some(Some(Err(e))) = results.get(s) {
                return self.gw_error_reply(s, snap.server(s), e);
            }
        }

        let terms: Vec<String> = a
            .query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let mut servers_info = Vec::new();
        let mut not_checked = Vec::new();
        // tool name -> per-server entries
        let mut rows: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut denied_names: Vec<String> = Vec::new();
        let mut found_names: Vec<String> = Vec::new();
        for (name, res) in &results {
            let Some(cfg) = snap.server(name) else {
                continue;
            };
            let desc = self.sc(&Self::desc_of(Some(cfg)));
            let state = self
                .registry
                .peek(name)
                .map_or_else(|| "not yet connected".to_string(), |s| s.state());
            match res {
                None => not_checked.push(json!({
                    "server": name, "description": desc, "prod": cfg.prod,
                    "state": self.sc(&state), "status": "not checked",
                })),
                Some(Err(e)) => servers_info.push(json!({
                    "server": name, "description": desc, "prod": cfg.prod,
                    "state": self.sc(&state), "error": self.sc(&e.message),
                })),
                Some(Ok(tools)) => {
                    let mut hidden = 0usize;
                    for t in tools.iter() {
                        let Some(tname) = t.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let tdesc = t.get("description").and_then(Value::as_str).unwrap_or("");
                        if !terms.is_empty() {
                            let hay = format!("{tname} {tdesc}").to_lowercase();
                            if !terms.iter().all(|x| hay.contains(x.as_str())) {
                                continue;
                            }
                        }
                        if !a.names.is_empty() && !a.names.iter().any(|n| n == tname) {
                            continue;
                        }
                        if !snap.is_allowed(name, tname) {
                            hidden += 1;
                            if a.names.iter().any(|n| n == tname) {
                                denied_names.push(tname.to_string());
                            }
                            continue;
                        }
                        found_names.push(tname.to_string());
                        let mut entry = json!({
                            "server": name,
                            "serverDescription": desc,
                            "description": cap_chars(tdesc, DESC_CAP),
                        });
                        if !a.names.is_empty() {
                            entry["tool"] = t.clone();
                        }
                        rows.entry(tname.to_string()).or_default().push(entry);
                    }
                    servers_info.push(json!({
                        "server": name, "description": desc, "prod": cfg.prod,
                        "state": self.sc(&state), "toolsInServer": tools.len(),
                        "hiddenByPolicy": hidden,
                    }));
                }
            }
        }
        let tool_rows: Vec<Value> = rows
            .into_iter()
            .map(|(n, servers)| json!({"name": n, "servers": servers}))
            .collect();
        let unknown: Vec<&String> = a
            .names
            .iter()
            .filter(|n| !found_names.contains(n) && !denied_names.contains(n))
            .collect();
        let mut out = json!({
            "profile": snap.profile,
            "servers": servers_info,
            "notChecked": not_checked,
            "tools": tool_rows,
        });
        if !a.names.is_empty() {
            out["deniedByPolicy"] = json!(denied_names);
            out["unknownNames"] = json!(unknown);
        }
        if let Some(e) = self.reload_error() {
            out["configReloadError"] = Value::String(e);
        }
        self.json_reply(&out)
    }

    // ----- mcp_call ------------------------------------------------------------------

    /// Call a tool of a child. `cancel` resolves when the upstream cancels the request;
    /// child progress is sent to `progress` (if any) for forwarding upstream.
    pub async fn call(
        &self,
        a: CallArgs,
        cancel: CancelFuture,
        progress: Option<mpsc::UnboundedSender<ProgressMsg>>,
    ) -> Value {
        let snap = self.check_reload();
        let Some(cfg) = snap.server(&a.server) else {
            return self.error_reply(
                &a.server,
                None,
                "gateway",
                &format!(
                    "unknown server {:?}; known servers: {}",
                    a.server,
                    snap.visible_server_names().join(", ")
                ),
            );
        };
        let arg_value = Value::Object(a.args.clone().unwrap_or_default());
        let rec = CallRecord {
            call_id: self.next_call.fetch_add(1, Ordering::SeqCst),
            server: a.server.clone(),
            prod: cfg.prod,
            profile: snap.profile.clone(),
            tool: a.tool.clone(),
            arg_keys: a
                .args
                .as_ref()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default(),
            arg_bytes: arg_value.to_string().len(),
        };
        // Policy first: nothing is connected for a denied call.
        if !snap.is_allowed(&a.server, &a.tool) {
            self.audit.policy_deny(&rec);
            return self.error_reply(
                &a.server,
                Some(cfg),
                "gateway",
                &format!(
                    "tool {:?} is not allowed by policy on this server; nothing was connected or sent",
                    a.tool
                ),
            );
        }
        self.audit.call_started(&rec);
        let t0 = Instant::now();
        let (outcome, reply) = self
            .call_inner(&snap, cfg, &a, arg_value, cancel, progress, t0)
            .await;
        self.audit.call_finished(&rec, &outcome, t0.elapsed());
        reply
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_inner(
        &self,
        snap: &Arc<Snapshot>,
        cfg: &ServerConfig,
        a: &CallArgs,
        arg_value: Value,
        mut cancel: CancelFuture,
        progress: Option<mpsc::UnboundedSender<ProgressMsg>>,
        t0: Instant,
    ) -> (Outcome, Value) {
        let server = a.server.as_str();
        let mut shutdown = self.shutdown_tx.subscribe();
        let interrupted_e = || {
            GwError::gateway("not sent: cancelled by the caller or the gateway is shutting down")
        };
        let timeout_s = Self::timeout_for(cfg, &a.tool);
        let deadline = t0 + Duration::from_secs(timeout_s);
        let not_sent = |this: &Self, e: &GwError| {
            (
                Outcome::NotSent(this.sc(&e.message)),
                this.gw_error_reply(server, Some(cfg), e),
            )
        };

        let Some((slot, _guard)) = self.registry.acquire(snap, server) else {
            let e = GwError::gateway("server is no longer in the active profile");
            return not_sent(self, &e);
        };

        // Queue for a slot of this child; the wait counts against timeout_s.
        let permit = match tokio::select! {
            biased;
            _ = interrupted(&mut cancel, &mut shutdown) => return not_sent(self, &interrupted_e()),
            r = tokio::time::timeout_at(deadline, slot.sem.clone().acquire_owned()) => r,
        } {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                return not_sent(
                    self,
                    &GwError::gateway("not sent: the server slot was closed"),
                );
            }
            Err(_) => {
                let e = GwError::gateway(format!(
                    "not sent: waited {timeout_s}s (timeout_s) for a free slot on this server; it is busy with other calls"
                ));
                return not_sent(self, &e);
            }
        };

        let peer = match tokio::select! {
            biased;
            _ = interrupted(&mut cancel, &mut shutdown) => return not_sent(self, &interrupted_e()),
            r = tokio::time::timeout_at(
                deadline,
                slot.ensure_connected(self.deps.knobs.connect_timeout),
            ) => r,
        } {
            Err(_) => {
                let e = GwError::transport_not_sent(format!(
                    "not sent: connecting did not finish within timeout_s ({timeout_s}s)"
                ));
                return not_sent(self, &e);
            }
            Ok(Err(e)) => return not_sent(self, &e),
            Ok(Ok(p)) => p,
        };

        // The tool must be in the cache; if not, refresh once before saying "unknown".
        let mut fetched = false;
        let tools = match slot.cached_tools() {
            Some(t) => t,
            None => {
                fetched = true;
                let r = tokio::select! {
                    biased;
                    _ = interrupted(&mut cancel, &mut shutdown) => return not_sent(self, &interrupted_e()),
                    r = slot.fetch_tools(&peer, deadline) => r,
                };
                match r {
                    Ok(t) => t,
                    Err(e) => return not_sent(self, &e),
                }
            }
        };
        let mut tool_json = find_tool(&tools, &a.tool);
        if tool_json.is_none() && !fetched {
            let r = tokio::select! {
                biased;
                _ = interrupted(&mut cancel, &mut shutdown) => return not_sent(self, &interrupted_e()),
                r = slot.fetch_tools(&peer, deadline) => r,
            };
            match r {
                Ok(t) => tool_json = find_tool(&t, &a.tool),
                Err(e) => return not_sent(self, &e),
            }
        }
        let Some(tool_json) = tool_json else {
            let e = GwError::gateway(format!(
                "unknown tool {:?} on this server (not sent); use mcp_tools(server=\"{server}\", refresh=true) to list its tools",
                a.tool
            ));
            return not_sent(self, &e);
        };

        let note = match tool_json.get("inputSchema") {
            Some(schema) => match validate(schema, &arg_value) {
                Validation::Valid => "validated against the child's input schema".to_string(),
                Validation::Skipped(why) => format!("NOT validated ({why})"),
                Validation::Invalid(why) => {
                    let e = GwError::gateway(format!(
                        "arguments rejected by the tool's input schema (not sent): {why}"
                    ));
                    return not_sent(self, &e);
                }
            },
            None => "NOT validated (the child gave no input schema)".to_string(),
        };

        // Last check before the call is handed to the transport.
        tokio::select! {
            biased;
            _ = interrupted(&mut cancel, &mut shutdown) => return not_sent(self, &interrupted_e()),
            _ = std::future::ready(()) => {}
        }

        let outcome = slot
            .send_call(
                &peer,
                &a.tool,
                a.args.clone(),
                deadline,
                cancel,
                shutdown,
                progress,
            )
            .await;
        drop(permit);

        match outcome {
            SendOutcome::Done(v) => {
                let child_error = v.get("isError").and_then(Value::as_bool).unwrap_or(false);
                let n = nonce();
                let (label, meta_entry) = self.label(server, cfg, &n, &note);
                let mut content = vec![text_block(&label)];
                if let Some(Value::Array(c)) = v.get("content") {
                    content.extend(c.iter().cloned());
                }
                let mut res = Map::new();
                res.insert("content".into(), Value::Array(content));
                if let Some(sc) = v.get("structuredContent") {
                    res.insert("structuredContent".into(), sc.clone());
                }
                if let Some(ie) = v.get("isError") {
                    res.insert("isError".into(), ie.clone());
                }
                let mut meta = v
                    .get("_meta")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                meta.insert(META_KEY.into(), meta_entry);
                res.insert("_meta".into(), Value::Object(meta));
                (Outcome::Ok { child_error }, Value::Object(res))
            }
            SendOutcome::ChildRpcError(m) => {
                let n = nonce();
                let (label, meta_entry) = self.label(server, cfg, &n, &note);
                let reply = json!({
                    "content": [text_block(&label), text_block(&format!("child error: {m}"))],
                    "isError": true,
                    "_meta": { "mcp-lazy-gateway": meta_entry },
                });
                (Outcome::ChildRpcError, reply)
            }
            SendOutcome::NotSent(m) => {
                let e = GwError::transport_not_sent(format!("not sent: {m}"));
                not_sent(self, &e)
            }
            SendOutcome::TransportError(m) => {
                let msg = format!(
                    "transport error: {}; outcome unknown, may have executed; do not blindly retry",
                    cap_chars(&m, 300)
                );
                (
                    Outcome::TransportError(self.sc(&m)),
                    self.error_reply(server, Some(cfg), "transport", &msg),
                )
            }
            SendOutcome::Timeout => {
                let msg = format!(
                    "timed out after {timeout_s}s (timeout_s is wall clock; progress does not extend it); the call may still be running on the child; do not blindly retry"
                );
                (Outcome::Timeout, self.error_reply(server, Some(cfg), "transport", &msg))
            }
            SendOutcome::Cancelled => (
                Outcome::Cancelled,
                self.error_reply(
                    server,
                    Some(cfg),
                    "transport",
                    "cancelled by the caller; a cancellation was sent to the child; the outcome is unknown, it may have executed",
                ),
            ),
            SendOutcome::Aborted => (
                Outcome::Aborted,
                self.error_reply(
                    server,
                    Some(cfg),
                    "transport",
                    "the gateway is shutting down; a cancellation was sent to the child; the outcome is unknown, it may have executed",
                ),
            ),
        }
    }

    /// The slot of a visible server (tests).
    pub fn slot_for_test(&self, server: &str) -> Option<Arc<ChildSlot>> {
        self.registry.peek(server)
    }
}

/// Resolves when the upstream caller cancelled or the gateway is shutting down.
async fn interrupted(cancel: &mut CancelFuture, shutdown: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = cancel => {}
        _ = async { let _ = shutdown.wait_for(|v| *v).await; } => {}
    }
}

/// The query part of a URL (without `?` and any fragment), if non-empty.
fn url_query(url: &str) -> Option<&str> {
    let q = url.split_once('?')?.1;
    let q = q.split('#').next().unwrap_or(q);
    if q.is_empty() {
        None
    } else {
        Some(q)
    }
}
