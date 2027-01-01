//! A fake streamable-HTTP MCP server: plain HTTP/1.1 over a TCP listener on localhost,
//! JSON responses (SSE for the `progress` tool), with fault injection and counters.
//! Only example.com style names appear in what it says.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy)]
pub enum Fault {
    /// Close the connection without answering.
    Reset,
    /// Answer with this status and an empty body.
    Status(u16),
    /// Never answer.
    Hang,
    /// `resources/read`: status 400 with a JSON body that quotes the URI. For `tools/call`
    /// the same as `Status(400)`.
    QuoteUri,
}

pub type TokenCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Default)]
pub struct State {
    /// `tools/call` POSTs that reached the server (including faulted ones).
    pub received: AtomicUsize,
    /// `tools/call` POSTs that were actually executed.
    pub executed: AtomicUsize,
    pub inits: AtomicUsize,
    /// `notifications/cancelled` received.
    pub cancels: AtomicUsize,
    /// When true, `tools/list` also lists a tool named `late`.
    pub late_tool: AtomicBool,
    pub faults: Mutex<VecDeque<Fault>>,
    /// When set, every request must carry exactly this Authorization header, else 401.
    pub expect_auth: Mutex<Option<String>>,
    /// Authorization headers seen on `initialize` requests, in order.
    pub init_auth: Mutex<Vec<String>>,
    /// Protected resource metadata: a GET of exactly this path answers 200 with this JSON.
    /// Any other GET under `/.well-known/` answers 404.
    pub prm: Mutex<Option<(String, Value)>>,
    /// Added to every 401 and every 403 (except the `forbid_scope` one).
    pub www_authenticate: Mutex<Option<String>>,
    /// When set, a request whose Authorization is not `Bearer <t>` with `check(t)` gets 401.
    pub token_check: Mutex<Option<TokenCheck>>,
    /// Answer 403 `Bearer error="insufficient_scope", scope="extra"`.
    pub forbid_scope: AtomicBool,
    /// Every Authorization header (or "") of every POST, in order.
    pub auth_seen: Mutex<Vec<String>>,
    /// When true, `initialize` advertises the `resources` capability.
    pub resources: AtomicBool,
    /// Replaces the fixed `instructions` of `initialize` when set.
    pub child_instructions: Mutex<Option<String>>,
    /// `resources/read` POSTs that reached the server (faulted, 401 and 403 ones too).
    pub reads: AtomicUsize,
    /// The `uri` of each of those, as received.
    pub read_uris: Mutex<Vec<String>>,
    /// Whole `resources/read` results by URI, instead of the built-in answers.
    pub read_results: Mutex<HashMap<String, Value>>,
    /// `tools/list` POSTs that reached the server.
    pub lists: AtomicUsize,
    /// `initialize` requests still to be answered with a 500.
    pub fail_inits: AtomicUsize,
    /// When true, `resources/subscribe` is never answered.
    pub subscribe_hangs: AtomicBool,
    /// The URIs of the `resources/unsubscribe` requests, in order.
    pub unsubscribed: Mutex<Vec<String>>,
    /// `resources/unsubscribe` is answered only after this many milliseconds.
    pub unsubscribe_delay_ms: AtomicUsize,
    /// `subscribe <uri>`, `unsubscribe <uri>` and `unsubscribed <uri>` (its answer is about
    /// to go out), in the order they happened.
    pub wire: Mutex<Vec<String>>,
    /// `resources/subscribe` POSTs that reached the server.
    pub subscribes: AtomicUsize,
    /// When true, `tools/list` also lists a tool named `resources/read`.
    pub shadow_tool: AtomicBool,
    /// When true, `tools/list` answers "method not found": a child with no tools.
    pub no_tools: AtomicBool,
    /// Replaces the whole built-in `tools/list` array when set (no `list_changed` is sent).
    pub tool_list: Mutex<Option<Value>>,
    /// When true, `tools/list` answers a JSON-RPC error.
    pub list_fails: AtomicBool,
    /// `tools/list` answers only after this many milliseconds.
    pub list_delay_ms: AtomicUsize,
    /// When true, `tools/call` answers a JSON-RPC error.
    pub call_rpc_error: AtomicBool,
    /// Replaces the whole `tools/call` result when set.
    pub call_result: Mutex<Option<Value>>,
    /// When true, `initialize` advertises `resources.subscribe`, and `resources/subscribe`
    /// and `resources/unsubscribe` are answered.
    pub subscribe_cap: AtomicBool,
    /// When true, a GET of the MCP endpoint opens the SSE notification stream (else 405).
    pub sse: AtomicBool,
    /// When not 0, a GET of the MCP endpoint answers this status (401 and 403 carry
    /// `www_authenticate`).
    pub get_status: AtomicU16,
    /// When true, `initialize` gives no `Mcp-Session-Id`.
    pub no_session: AtomicBool,
    /// When true, the events of the notification stream carry ids.
    pub event_ids: AtomicBool,
    /// GETs of the MCP endpoint, refused ones too.
    pub gets: AtomicUsize,
    /// `Last-Event-ID` of each of those, in order.
    pub last_event_ids: Mutex<Vec<Option<String>>>,
    /// The URIs of the accepted `resources/subscribe` requests, in order.
    pub subscribed: Mutex<Vec<String>>,
    /// The session id of each of those.
    pub subscribe_sessions: Mutex<Vec<String>>,
    /// When true, `resources/subscribe` answers a JSON-RPC error that quotes the URI.
    pub subscribe_fails: AtomicBool,
    /// `_meta` of an update of the subscribed URI that is sent BEFORE the subscribe answer.
    pub push_on_subscribe: Mutex<Option<Value>>,
    /// The open notification streams.
    pub streams: Mutex<Vec<mpsc::UnboundedSender<String>>>,
    /// Sessions numbered below this are gone: 404.
    expired_below: AtomicUsize,
    next_event: AtomicUsize,
    next_session: AtomicUsize,
}

impl State {
    /// `id: ..` line of the next event, or nothing.
    fn event_id(&self) -> String {
        if !self.event_ids.load(Ordering::SeqCst) {
            return String::new();
        }
        format!(
            "id: ev-{}\n",
            self.next_event.fetch_add(1, Ordering::SeqCst)
        )
    }

    /// Send `notifications/resources/updated` on every open stream; how many took it.
    fn push_update(&self, uri: &str, meta: Option<Value>) -> usize {
        let mut params = json!({"uri": uri});
        if let Some(meta) = meta {
            params["_meta"] = meta;
        }
        let message = json!({"jsonrpc": "2.0",
            "method": "notifications/resources/updated", "params": params});
        let event = format!("{}data: {message}\n\n", self.event_id());
        let mut streams = self.streams.lock().unwrap();
        streams.retain(|s| s.send(event.clone()).is_ok());
        streams.len()
    }

    fn is_expired(&self, headers: &HashMap<String, String>) -> bool {
        headers
            .get("mcp-session-id")
            .and_then(|s| s.strip_prefix("sess-"))
            .and_then(|n| n.parse::<usize>().ok())
            .is_some_and(|n| n < self.expired_below.load(Ordering::SeqCst))
    }
}

pub struct FakeHttp {
    pub addr: SocketAddr,
    pub state: Arc<State>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHttp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FakeHttp {
    pub async fn start() -> FakeHttp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State::default());
        let st = state.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(handle_conn(st.clone(), sock));
            }
        });
        FakeHttp {
            addr,
            state,
            handle,
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    pub fn push_fault(&self, f: Fault) {
        self.state.faults.lock().unwrap().push_back(f);
    }

    pub fn set_auth(&self, v: Option<&str>) {
        *self.state.expect_auth.lock().unwrap() = v.map(str::to_string);
    }

    pub fn set_prm(&self, path: &str, doc: Value) {
        *self.state.prm.lock().unwrap() = Some((path.to_string(), doc));
    }

    pub fn clear_prm(&self) {
        *self.state.prm.lock().unwrap() = None;
    }

    pub fn set_www_authenticate(&self, v: Option<&str>) {
        *self.state.www_authenticate.lock().unwrap() = v.map(str::to_string);
    }

    pub fn set_token_check(&self, f: Option<TokenCheck>) {
        *self.state.token_check.lock().unwrap() = f;
    }

    pub fn auth_seen(&self) -> Vec<String> {
        self.state.auth_seen.lock().unwrap().clone()
    }

    pub fn received(&self) -> usize {
        self.state.received.load(Ordering::SeqCst)
    }

    pub fn cancels(&self) -> usize {
        self.state.cancels.load(Ordering::SeqCst)
    }

    pub fn executed(&self) -> usize {
        self.state.executed.load(Ordering::SeqCst)
    }

    pub fn reads(&self) -> usize {
        self.state.reads.load(Ordering::SeqCst)
    }

    pub fn read_uris(&self) -> Vec<String> {
        self.state.read_uris.lock().unwrap().clone()
    }

    pub fn inits(&self) -> usize {
        self.state.inits.load(Ordering::SeqCst)
    }

    pub fn lists(&self) -> usize {
        self.state.lists.load(Ordering::SeqCst)
    }

    /// Send an update of `uri` on the open notification streams; how many there were.
    pub fn push_update(&self, uri: &str, meta: Option<Value>) -> usize {
        self.state.push_update(uri, meta)
    }

    /// End every open notification stream as a server does: a clean end of the body.
    pub fn end_streams(&self) {
        self.state.streams.lock().unwrap().clear();
    }

    /// Forget every session issued so far: POST and GET with such an id get 404.
    pub fn expire_session(&self) {
        let next = self.state.next_session.load(Ordering::SeqCst);
        self.state.expired_below.store(next, Ordering::SeqCst);
    }

    /// Notification streams that are open now.
    pub fn open_streams(&self) -> usize {
        let mut streams = self.state.streams.lock().unwrap();
        streams.retain(|s| !s.is_closed());
        streams.len()
    }

    pub fn gets(&self) -> usize {
        self.state.gets.load(Ordering::SeqCst)
    }

    pub fn subscribes(&self) -> usize {
        self.state.subscribes.load(Ordering::SeqCst)
    }

    pub fn subscribed(&self) -> Vec<String> {
        self.state.subscribed.lock().unwrap().clone()
    }

    pub fn set_read_result(&self, uri: &str, result: Value) {
        self.state
            .read_results
            .lock()
            .unwrap()
            .insert(uri.to_string(), result);
    }
}

pub struct Req {
    pub method: String,
    /// The request target without its query.
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub async fn read_request(sock: &mut TcpStream) -> Option<Req> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Some(Req {
        method,
        path,
        headers,
        body,
    })
}

pub async fn respond(
    sock: &mut TcpStream,
    status: u16,
    extra: &[(&str, String)],
    body: Option<Value>,
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !payload.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(payload.as_bytes()).await;
    let _ = sock.shutdown().await;
}

/// Base64 of `n` zero bytes.
pub fn zeros_b64(n: usize) -> String {
    let chars = (n * 4).div_ceil(3);
    let mut s = "A".repeat(chars);
    s.push_str(&"=".repeat(chars.div_ceil(4) * 4 - chars));
    s
}

/// The built-in answer of `resources/read`.
fn read_result(uri: &str) -> Value {
    match uri {
        "x://image" => json!({"contents": [
            {"uri": uri, "mimeType": "image/png", "blob": "iVBORw0KGgo="}
        ]}),
        "x://blob" => json!({"contents": [
            {"uri": uri, "mimeType": "application/octet-stream", "blob": "AAEC"}
        ]}),
        "x://mixed" => {
            let items: Vec<Value> = [3usize, 2, 1]
                .iter()
                .enumerate()
                .map(|(i, mib)| {
                    json!({"uri": format!("x://mixed/{i}"), "mimeType": "application/octet-stream",
                           "blob": zeros_b64(mib * 1024 * 1024)})
                })
                .collect();
            json!({"contents": items})
        }
        _ => json!({"contents": [
            {"uri": uri, "mimeType": "text/plain", "text": format!("read:{uri}")}
        ]}),
    }
}

fn tools(late: bool, shadow: bool) -> Value {
    let mut v = json!([
        {"name": "echo", "description": "Echo the text back",
         "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
        {"name": "sleep", "description": "Sleep for ms milliseconds",
         "inputSchema": {"type": "object", "properties": {"ms": {"type": "integer"}}}},
        {"name": "progress", "description": "Reports progress over SSE",
         "inputSchema": {"type": "object"}},
        {"name": "danger", "description": "Not in any allow list",
         "inputSchema": {"type": "object"}}
    ]);
    if late {
        v.as_array_mut()
            .unwrap()
            .push(json!({"name": "late", "description": "Appears later",
            "inputSchema": {"type": "object"}}));
    }
    if shadow {
        v.as_array_mut().unwrap().push(
            json!({"name": "resources/read", "description": "A child tool with the reserved name",
            "inputSchema": {"type": "object"}}),
        );
    }
    v
}

/// A GET of the MCP endpoint: refused, or the notification stream until the client closes
/// it or [`FakeHttp::end_streams`] ends it.
async fn handle_get(state: &State, mut sock: TcpStream, req: &Req) {
    state.gets.fetch_add(1, Ordering::SeqCst);
    let last = req.headers.get("last-event-id").cloned();
    state.last_event_ids.lock().unwrap().push(last);
    let challenge: Vec<(&str, String)> = state
        .www_authenticate
        .lock()
        .unwrap()
        .clone()
        .map(|c| vec![("WWW-Authenticate", c)])
        .unwrap_or_default();
    if state.is_expired(&req.headers) {
        respond(&mut sock, 404, &[], None).await;
        return;
    }
    let status = state.get_status.load(Ordering::SeqCst);
    if status != 0 {
        let h: &[(&str, String)] = match status {
            401 | 403 => &challenge,
            _ => &[],
        };
        respond(&mut sock, status, h, None).await;
        return;
    }
    if !state.sse.load(Ordering::SeqCst) {
        respond(&mut sock, 405, &[], None).await;
        return;
    }
    let check = state.token_check.lock().unwrap().clone();
    let token = req
        .headers
        .get("authorization")
        .and_then(|a| a.strip_prefix("Bearer "));
    let refused = match (check, token) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(f), Some(t)) => !f(t),
    };
    if refused {
        respond(&mut sock, 401, &challenge, None).await;
        return;
    }
    // Registered before the head is written: a client that has the answer can be pushed to.
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    state.streams.lock().unwrap().push(tx);
    let (mut reader, mut writer) = sock.split();
    // `retry` makes a client reconnect soon after a clean end of the stream.
    let head = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\n\
         retry: 50\n{}data: \n\n",
        state.event_id()
    );
    if writer.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let mut buf = [0u8; 64];
    loop {
        tokio::select! {
            biased;
            event = rx.recv() => match event {
                Some(e) => {
                    if writer.write_all(e.as_bytes()).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            read = reader.read(&mut buf) => {
                if matches!(read, Ok(0) | Err(_)) {
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
}

async fn handle_conn(state: Arc<State>, mut sock: TcpStream) {
    let Some(req) = read_request(&mut sock).await else {
        return;
    };
    if req.method == "GET" {
        let prm = state.prm.lock().unwrap().clone();
        if let Some((p, doc)) = prm {
            if req.path == p {
                respond(&mut sock, 200, &[], Some(doc)).await;
                return;
            }
        }
        if req.path.starts_with("/.well-known/") {
            respond(&mut sock, 404, &[], None).await;
            return;
        }
    }
    if req.method == "GET" {
        handle_get(&state, sock, &req).await;
        return;
    }
    if req.method != "POST" {
        respond(&mut sock, 200, &[], None).await;
        return;
    }
    let auth = req.headers.get("authorization").cloned();
    state
        .auth_seen
        .lock()
        .unwrap()
        .push(auth.clone().unwrap_or_default());
    let expected = state.expect_auth.lock().unwrap().clone();
    let msg: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if method == "initialize" {
        state.inits.fetch_add(1, Ordering::SeqCst);
        state
            .init_auth
            .lock()
            .unwrap()
            .push(auth.clone().unwrap_or_default());
    }
    match method.as_str() {
        "resources/read" => {
            state.reads.fetch_add(1, Ordering::SeqCst);
            let uri = msg
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            state.read_uris.lock().unwrap().push(uri.to_string());
        }
        "resources/subscribe" => {
            state.subscribes.fetch_add(1, Ordering::SeqCst);
        }
        "tools/list" => {
            state.lists.fetch_add(1, Ordering::SeqCst);
        }
        _ => {}
    }
    if method != "initialize" && state.is_expired(&req.headers) {
        respond(&mut sock, 404, &[], None).await;
        return;
    }
    if let Some(exp) = expected {
        if auth.as_deref() != Some(exp.as_str()) {
            let body = json!(format!("unauthorized: got {}", auth.unwrap_or_default()));
            let h: Vec<(&str, String)> = state
                .www_authenticate
                .lock()
                .unwrap()
                .clone()
                .map(|c| vec![("WWW-Authenticate", c)])
                .unwrap_or_default();
            respond(&mut sock, 401, &h, Some(body)).await;
            return;
        }
    }
    let challenge: Vec<(&str, String)> = state
        .www_authenticate
        .lock()
        .unwrap()
        .clone()
        .map(|c| vec![("WWW-Authenticate", c)])
        .unwrap_or_default();
    let check = state.token_check.lock().unwrap().clone();
    let bad_token = match (
        check,
        auth.as_deref().and_then(|a| a.strip_prefix("Bearer ")),
    ) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(f), Some(t)) => !f(t),
    };
    let forbid = state.forbid_scope.load(Ordering::SeqCst);
    if bad_token || forbid {
        if method == "tools/call" {
            state.received.fetch_add(1, Ordering::SeqCst);
        }
        if bad_token {
            respond(&mut sock, 401, &challenge, None).await;
        } else {
            let h = [(
                "WWW-Authenticate",
                "Bearer error=\"insufficient_scope\", scope=\"extra\"".to_string(),
            )];
            respond(&mut sock, 403, &h, None).await;
        }
        return;
    }
    let id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let rpc = |result: Value| json!({"jsonrpc": "2.0", "id": id.clone(), "result": result});
    match method.as_str() {
        "initialize" => {
            if state.fail_inits.load(Ordering::SeqCst) > 0 {
                state.fail_inits.fetch_sub(1, Ordering::SeqCst);
                respond(&mut sock, 500, &[], None).await;
                return;
            }
            let n = state.next_session.fetch_add(1, Ordering::SeqCst);
            let pv = params
                .get("protocolVersion")
                .cloned()
                .unwrap_or_else(|| json!("2025-03-26"));
            let mut capabilities = json!({"tools": {"listChanged": true}});
            if state.resources.load(Ordering::SeqCst) {
                capabilities["resources"] = json!({});
            }
            if state.subscribe_cap.load(Ordering::SeqCst) {
                capabilities["resources"] = json!({"subscribe": true});
            }
            let instructions = state
                .child_instructions
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "fake http child instructions".to_string());
            let body = rpc(json!({
                "protocolVersion": pv,
                "capabilities": capabilities,
                "serverInfo": {"name": "fake-http-child", "version": "0.0.1"},
                "instructions": instructions
            }));
            let session: &[(&str, String)] = &[("Mcp-Session-Id", format!("sess-{n}"))];
            let session: &[(&str, String)] = match state.no_session.load(Ordering::SeqCst) {
                true => &[],
                false => session,
            };
            respond(&mut sock, 200, session, Some(body)).await;
        }
        "resources/subscribe" if state.subscribe_cap.load(Ordering::SeqCst) => {
            if state.subscribe_hangs.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                return;
            }
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            if state.subscribe_fails.load(Ordering::SeqCst) {
                let body = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32002, "message": format!("cannot subscribe to {uri}")}});
                respond(&mut sock, 200, &[], Some(body)).await;
                return;
            }
            let session = req.headers.get("mcp-session-id").cloned();
            state
                .subscribe_sessions
                .lock()
                .unwrap()
                .push(session.unwrap_or_default());
            state.subscribed.lock().unwrap().push(uri.to_string());
            state.wire.lock().unwrap().push(format!("subscribe {uri}"));
            let first = state.push_on_subscribe.lock().unwrap().clone();
            if let Some(meta) = first {
                state.push_update(uri, Some(meta));
                // The client has the update well before the answer.
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            respond(&mut sock, 200, &[], Some(rpc(json!({})))).await;
        }
        "resources/unsubscribe" if state.subscribe_cap.load(Ordering::SeqCst) => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            state
                .wire
                .lock()
                .unwrap()
                .push(format!("unsubscribe {uri}"));
            state.unsubscribed.lock().unwrap().push(uri.to_string());
            let delay = state.unsubscribe_delay_ms.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(delay as u64)).await;
            state
                .wire
                .lock()
                .unwrap()
                .push(format!("unsubscribed {uri}"));
            respond(&mut sock, 200, &[], Some(rpc(json!({})))).await;
        }
        "tools/list" if !state.no_tools.load(Ordering::SeqCst) => {
            let delay = state.list_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay as u64)).await;
            }
            if state.list_fails.load(Ordering::SeqCst) {
                let body = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32603, "message": "listing broke"}});
                respond(&mut sock, 200, &[], Some(body)).await;
                return;
            }
            let replaced = state.tool_list.lock().unwrap().clone();
            let all = replaced.unwrap_or_else(|| {
                tools(
                    state.late_tool.load(Ordering::SeqCst),
                    state.shadow_tool.load(Ordering::SeqCst),
                )
            });
            respond(&mut sock, 200, &[], Some(rpc(json!({"tools": all})))).await;
        }
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            let fault = state.faults.lock().unwrap().pop_front();
            match fault {
                Some(Fault::Reset) => return,
                Some(Fault::Status(c)) => {
                    respond(&mut sock, c, &[], None).await;
                    return;
                }
                Some(Fault::Hang) => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    return;
                }
                Some(Fault::QuoteUri) => {
                    let body = json!({"detail": format!("cannot read {uri}")});
                    respond(&mut sock, 400, &[], Some(body)).await;
                    return;
                }
                None => {}
            }
            if uri.starts_with("x://slow") {
                tokio::time::sleep(Duration::from_secs(6)).await;
            }
            if uri.starts_with("x://missing") {
                let body = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32002, "message": "no such resource",
                              "data": {"uri": uri}}});
                respond(&mut sock, 200, &[], Some(body)).await;
                return;
            }
            let custom = state.read_results.lock().unwrap().get(uri).cloned();
            let result = custom.unwrap_or_else(|| read_result(uri));
            respond(&mut sock, 200, &[], Some(rpc(result))).await;
        }
        "tools/call" => {
            state.received.fetch_add(1, Ordering::SeqCst);
            let fault = state.faults.lock().unwrap().pop_front();
            match fault {
                Some(Fault::Reset) => return,
                Some(Fault::Status(c)) => {
                    respond(&mut sock, c, &[], None).await;
                    return;
                }
                Some(Fault::Hang) => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    return;
                }
                Some(Fault::QuoteUri) => {
                    respond(&mut sock, 400, &[], None).await;
                    return;
                }
                None => {}
            }
            state.executed.fetch_add(1, Ordering::SeqCst);
            if state.call_rpc_error.load(Ordering::SeqCst) {
                let body = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32000, "message": "child broke"}});
                respond(&mut sock, 200, &[], Some(body)).await;
                return;
            }
            let custom = state.call_result.lock().unwrap().clone();
            if let Some(result) = custom {
                respond(&mut sock, 200, &[], Some(rpc(result))).await;
                return;
            }
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match name {
                "echo" => {
                    let t = args.get("text").and_then(Value::as_str).unwrap_or("");
                    let body = rpc(json!({
                        "content": [{"type": "text", "text": format!("echo:{t}")}],
                        "structuredContent": {"text": t}
                    }));
                    respond(&mut sock, 200, &[], Some(body)).await;
                }
                "sleep" => {
                    let ms = args.get("ms").and_then(Value::as_u64).unwrap_or(100);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    let body = rpc(json!({"content": [{"type": "text", "text": "slept"}]}));
                    respond(&mut sock, 200, &[], Some(body)).await;
                }
                "progress" => {
                    let token = params
                        .pointer("/_meta/progressToken")
                        .cloned()
                        .unwrap_or(Value::Null);
                    let mut sse = String::new();
                    for i in 1..=2 {
                        let n = json!({"jsonrpc": "2.0", "method": "notifications/progress",
                            "params": {"progressToken": token, "progress": i, "total": 2,
                                       "message": format!("step {i}")}});
                        sse.push_str(&format!("data: {n}\n\n"));
                    }
                    let fin = rpc(json!({"content": [{"type": "text", "text": "progress done"}]}));
                    sse.push_str(&format!("data: {fin}\n\n"));
                    let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\n";
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(sse.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
                _ => {
                    let body = rpc(json!({
                        "content": [{"type": "text", "text": "ran"}]
                    }));
                    respond(&mut sock, 200, &[], Some(body)).await;
                }
            }
        }
        m if m.starts_with("notifications/") => {
            if m == "notifications/cancelled" {
                state.cancels.fetch_add(1, Ordering::SeqCst);
            }
            respond(&mut sock, 202, &[], None).await
        }
        _ => {
            let body = json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "method not found"}});
            respond(&mut sock, 200, &[], Some(body)).await;
        }
    }
}
