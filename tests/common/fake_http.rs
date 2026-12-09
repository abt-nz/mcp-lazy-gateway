//! A fake streamable-HTTP MCP server: plain HTTP/1.1 over a TCP listener on localhost,
//! JSON responses (SSE for the `progress` tool), with fault injection and counters.
//! Only example.com style names appear in what it says.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Copy)]
pub enum Fault {
    /// Close the connection without answering.
    Reset,
    /// Answer with this status and an empty body.
    Status(u16),
    /// Never answer.
    Hang,
}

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
    next_session: AtomicUsize,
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

    pub fn received(&self) -> usize {
        self.state.received.load(Ordering::SeqCst)
    }

    pub fn cancels(&self) -> usize {
        self.state.cancels.load(Ordering::SeqCst)
    }

    pub fn executed(&self) -> usize {
        self.state.executed.load(Ordering::SeqCst)
    }
}

struct Req {
    method: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(sock: &mut TcpStream) -> Option<Req> {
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
    let method = lines.next()?.split_whitespace().next()?.to_string();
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
        headers,
        body,
    })
}

async fn respond(sock: &mut TcpStream, status: u16, extra: &[(&str, String)], body: Option<Value>) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        401 => "Unauthorized",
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

fn tools(late: bool) -> Value {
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
    v
}

async fn handle_conn(state: Arc<State>, mut sock: TcpStream) {
    let Some(req) = read_request(&mut sock).await else {
        return;
    };
    if req.method != "POST" {
        let status = if req.method == "GET" { 405 } else { 200 };
        respond(&mut sock, status, &[], None).await;
        return;
    }
    let auth = req.headers.get("authorization").cloned();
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
    if let Some(exp) = expected {
        if auth.as_deref() != Some(exp.as_str()) {
            let body = json!(format!("unauthorized: got {}", auth.unwrap_or_default()));
            respond(&mut sock, 401, &[], Some(body)).await;
            return;
        }
    }
    let id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let rpc = |result: Value| json!({"jsonrpc": "2.0", "id": id.clone(), "result": result});
    match method.as_str() {
        "initialize" => {
            let n = state.next_session.fetch_add(1, Ordering::SeqCst);
            let pv = params
                .get("protocolVersion")
                .cloned()
                .unwrap_or_else(|| json!("2025-03-26"));
            let body = rpc(json!({
                "protocolVersion": pv,
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {"name": "fake-http-child", "version": "0.0.1"},
                "instructions": "fake http child instructions"
            }));
            respond(
                &mut sock,
                200,
                &[("Mcp-Session-Id", format!("sess-{n}"))],
                Some(body),
            )
            .await;
        }
        "tools/list" => {
            respond(
                &mut sock,
                200,
                &[],
                Some(rpc(
                    json!({"tools": tools(state.late_tool.load(Ordering::SeqCst))}),
                )),
            )
            .await;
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
                None => {}
            }
            state.executed.fetch_add(1, Ordering::SeqCst);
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
