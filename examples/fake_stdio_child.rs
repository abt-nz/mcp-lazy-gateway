//! A fake stdio MCP server for the gateway tests (example.com names only, no network).
//! Line-delimited JSON-RPC on stdin/stdout, no dependency on the MCP SDK.

use std::io::{BufRead, Write};

use serde_json::{json, Value};

const PAGE: usize = 3;

fn tool_defs(late: bool) -> Vec<Value> {
    let mut v = vec![
        json!({"name": "echo", "description": "Echo the text back",
               "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}),
        json!({"name": "slow", "description": "Sleep for secs seconds",
               "inputSchema": {"type": "object", "properties": {"secs": {"type": "integer"}}}}),
        json!({"name": "fail", "description": "Always reports a tool error",
               "inputSchema": {"type": "object"}}),
        json!({"name": "progress", "description": "Reports progress, then answers",
               "inputSchema": {"type": "object"}}),
        json!({"name": "die", "description": "Exits without answering",
               "inputSchema": {"type": "object"}}),
        json!({"name": "count", "description": "How many tools/call were received",
               "inputSchema": {"type": "object"}}),
        json!({"name": "bump", "description": "Adds a tool and sends list_changed",
               "inputSchema": {"type": "object"}}),
        json!({"name": "danger", "description": "Not in any allow list",
               "inputSchema": {"type": "object"}}),
    ];
    if std::env::var_os("FAKE_BAD_SCHEMA").is_some() {
        v.push(
            json!({"name": "badschema", "description": "Has an unusable input schema",
                      "inputSchema": {"type": "wat", "required": ["x"]}}),
        );
        v.push(json!({"name": "refschema", "description": "Schema with a $ref",
                      "inputSchema": {"type": "object", "required": ["a"],
                                      "properties": {"a": {"$ref": "https://example.com/a.json"}}}}));
    }
    if std::env::var_os("FAKE_SUBSCRIBE").is_some() {
        v.push(
            json!({"name": "touch", "description": "Sends an update of a resource",
                      "inputSchema": {"type": "object", "required": ["uri"],
                                      "properties": {"uri": {"type": "string"}, "meta": {"type": "object"}}}}),
        );
    }
    if std::env::var_os("FAKE_RECORD").is_some() {
        v.push(
            json!({"name": "hang", "description": "Never answers, keeps reading",
                      "inputSchema": {"type": "object"}}),
        );
    }
    if late {
        v.push(json!({"name": "late", "description": "Appears after bump",
                      "inputSchema": {"type": "object"}}));
    }
    v
}

fn send(v: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// With `FAKE_RECORD=<file>`: append one line to that file.
fn record(line: &str) {
    let Some(path) = std::env::var_os("FAKE_RECORD") else {
        return;
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path);
    if let Ok(mut file) = file {
        let _ = file.write_all(format!("{line}\n").as_bytes());
    }
}

fn main() {
    let mut calls = 0u64;
    let mut late = false;
    eprintln!("fake-stderr: started");
    if let Ok(v) = std::env::var("FAKE_ECHO_ENV") {
        eprintln!("fake-stderr: env value {v}");
    }
    record(&json!({"pid": std::process::id()}).to_string());
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        record(&line);
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let reply = |result: Value| {
            if let Some(id) = &id {
                send(&json!({"jsonrpc": "2.0", "id": id, "result": result}));
            }
        };
        match method {
            "initialize" => {
                let pv = params
                    .get("protocolVersion")
                    .cloned()
                    .unwrap_or_else(|| json!("2025-03-26"));
                let mut capabilities = json!({"tools": {"listChanged": true}});
                if std::env::var_os("FAKE_RESOURCES").is_some() {
                    capabilities["resources"] = json!({});
                }
                if std::env::var_os("FAKE_SUBSCRIBE").is_some() {
                    capabilities["resources"] = json!({"subscribe": true});
                }
                reply(json!({
                    "protocolVersion": pv,
                    "capabilities": capabilities,
                    "serverInfo": {"name": "fake-stdio-child", "version": "0.0.1"},
                    "instructions": "fake stdio child instructions"
                }));
            }
            "ping" => reply(json!({})),
            "resources/subscribe" if std::env::var_os("FAKE_SUBSCRIBE").is_some() => {
                // The URI is not printed: the gateway logs this line.
                eprintln!("fake-stderr: resources/subscribe received");
                reply(json!({}));
            }
            "resources/unsubscribe" if std::env::var_os("FAKE_SUBSCRIBE").is_some() => {
                reply(json!({}));
            }
            "resources/read" if std::env::var_os("FAKE_RESOURCES").is_some() => {
                let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
                let item = match uri {
                    "x://die" => std::process::exit(1),
                    "x://image" => {
                        json!({"uri": uri, "mimeType": "image/png", "blob": "iVBORw0KGgo="})
                    }
                    "x://blob" => {
                        json!({"uri": uri, "mimeType": "application/octet-stream", "blob": "AAEC"})
                    }
                    _ => {
                        json!({"uri": uri, "mimeType": "text/plain", "text": format!("read:{uri}")})
                    }
                };
                reply(json!({"contents": [item]}));
            }
            "tools/list" => {
                // Dies instead of answering once the named file exists.
                if std::env::var_os("FAKE_DIE_ON_LIST_FILE")
                    .is_some_and(|f| std::path::Path::new(&f).exists())
                {
                    std::process::exit(1);
                }
                let all = tool_defs(late);
                let start = params
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|c| c.parse::<usize>().ok())
                    .unwrap_or(0);
                let end = (start + PAGE).min(all.len());
                let mut res = json!({"tools": all[start..end].to_vec()});
                if end < all.len() {
                    res["nextCursor"] = json!(end.to_string());
                }
                reply(res);
            }
            "tools/call" => {
                calls += 1;
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                match name {
                    "echo" => {
                        // a request of the child while the call is in flight: must be refused
                        send(
                            &json!({"jsonrpc": "2.0", "id": 9002, "method": "sampling/createMessage",
                            "params": {"messages": [], "maxTokens": 1}}),
                        );
                        let t = args.get("text").and_then(Value::as_str).unwrap_or("");
                        reply(json!({
                            "content": [{"type": "text", "text": format!("echo:{t}")}],
                            "structuredContent": {"text": t}
                        }));
                    }
                    "slow" => {
                        let secs = args.get("secs").and_then(Value::as_u64).unwrap_or(1);
                        std::thread::sleep(std::time::Duration::from_secs(secs));
                        reply(json!({"content": [{"type": "text", "text": "slept"}]}));
                    }
                    "fail" => reply(json!({
                        "content": [{"type": "text", "text": "child says no"}],
                        "isError": true
                    })),
                    "progress" => {
                        let token = params
                            .pointer("/_meta/progressToken")
                            .cloned()
                            .unwrap_or(Value::Null);
                        for i in 1..=2 {
                            send(
                                &json!({"jsonrpc": "2.0", "method": "notifications/progress",
                                "params": {"progressToken": token, "progress": i, "total": 2,
                                           "message": format!("step {i}")}}),
                            );
                        }
                        reply(json!({"content": [{"type": "text", "text": "progress done"}]}));
                    }
                    "die" => std::process::exit(1),
                    "hang" => {}
                    "touch" => {
                        let mut update = json!({"uri": args.get("uri").cloned()});
                        if let Some(meta) = args.get("meta") {
                            update["_meta"] = meta.clone();
                        }
                        send(&json!({"jsonrpc": "2.0",
                            "method": "notifications/resources/updated", "params": update}));
                        reply(json!({"content": [{"type": "text", "text": "touched"}]}));
                    }
                    "badschema" | "refschema" => reply(json!({
                        "content": [{"type": "text", "text": format!("ran:{name}")}]
                    })),
                    "count" => reply(json!({
                        "content": [{"type": "text", "text": format!("calls:{calls}")}]
                    })),
                    "bump" => {
                        late = true;
                        reply(json!({"content": [{"type": "text", "text": "bumped"}]}));
                        send(
                            &json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
                        );
                    }
                    _ => {
                        if let Some(id) = &id {
                            send(&json!({"jsonrpc": "2.0", "id": id,
                                "error": {"code": -32602, "message": "unknown tool"}}));
                        }
                    }
                }
            }
            "notifications/initialized" => {
                // A child that asks things of the client: it must be refused.
                send(
                    &json!({"jsonrpc": "2.0", "id": 9001, "method": "sampling/createMessage",
                    "params": {"messages": [], "maxTokens": 1}}),
                );
                send(&json!({"jsonrpc": "2.0", "method": "notifications/message",
                    "params": {"level": "info", "logger": "fake", "data": "fake child log line"}}));
            }
            m if m.starts_with("notifications/") => {}
            _ if id.is_some() && msg.get("method").is_none() => {
                // a response to a request of ours
                if let Some(code) = msg.pointer("/error/code") {
                    eprintln!(
                        "fake-stderr: sampling answered with code {code} (id {})",
                        id.as_ref().unwrap()
                    );
                } else {
                    eprintln!("fake-stderr: sampling was ANSWERED OK");
                }
            }
            _ => {
                if let Some(id) = &id {
                    send(&json!({"jsonrpc": "2.0", "id": id,
                        "error": {"code": -32601, "message": "method not found"}}));
                }
            }
        }
    }
    // The end of stdin, noted a while later: a child that is killed right away leaves no note.
    if std::env::var_os("FAKE_RECORD").is_some() {
        std::thread::sleep(std::time::Duration::from_millis(300));
        record(&json!({"eof": true}).to_string());
    }
}
