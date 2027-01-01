//! Background calls on the wire: the real binary over stdio, the tasks extension and its
//! methods, and the answers to a client that does not declare it.

mod common;

use common::fake_http::FakeHttp;
use common::wire::{meta, Wire};
use common::*;
use mcp_lazy_gateway::background::FOREGROUND_SUFFIX;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, GetTaskParams,
    Implementation, TaskPayload, TaskStatus,
};
use rmcp::transport::TokioChildProcess;
use rmcp::ServiceExt;
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");
const LONG_MS: u64 = 60_000;

struct Rig {
    wire: Wire,
    fake: FakeHttp,
    dir: TmpDir,
    next_id: u64,
}

/// The HTTP server `web` (all tools but `danger`) and the stdio server `local`.
fn config(fake: &FakeHttp) -> String {
    config_of(json!({
        "web": http_server(&fake.url(), json!({"allow": ["*"], "deny": ["danger"]})),
        "local": stdio_server(json!({})),
    }))
}

impl Rig {
    async fn new() -> Rig {
        let fake = FakeHttp::start().await;
        let dir = TmpDir::new("wire");
        let cfg = dir.path("servers.json");
        write600(&cfg, &config(&fake));
        let wire = Wire::start(&cfg, &dir.path("state"));
        Rig {
            wire,
            fake,
            dir,
            next_id: 0,
        }
    }

    /// Send one request with `_meta` and return its id.
    async fn send(&mut self, method: &str, mut params: Value, tasks: bool) -> u64 {
        self.next_id += 1;
        params["_meta"] = meta(tasks);
        let id = self.next_id;
        self.wire
            .send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    async fn request(&mut self, method: &str, params: Value, tasks: bool) -> Value {
        let id = self.send(method, params, tasks).await;
        self.wire.recv_id(id).await
    }

    /// The `result` of an answer that is not a JSON-RPC error.
    async fn ok(&mut self, method: &str, params: Value, tasks: bool) -> Value {
        let mut answer = self.request(method, params, tasks).await;
        assert!(answer.get("error").is_none(), "{method}: {answer}");
        answer["result"].take()
    }

    /// One `mcp_call`; `background` is left out when null.
    async fn call(
        &mut self,
        server: &str,
        tool: &str,
        args: Value,
        background: Value,
        tasks: bool,
    ) -> Value {
        let params = mcp_call(server, tool, args, background);
        self.ok("tools/call", params, tasks).await
    }

    /// Start a background call and return its task id.
    async fn task(&mut self, server: &str, tool: &str, args: Value) -> String {
        let r = self.call(server, tool, args, json!(true), true).await;
        assert_eq!(r["resultType"], "task", "{r}");
        r["taskId"].as_str().unwrap().to_string()
    }

    async fn get(&mut self, id: &str) -> Value {
        self.ok("tasks/get", json!({"taskId": id}), true).await
    }

    /// `tasks/get` until the task is no longer working.
    async fn ended(&mut self, id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let r = self.get(id).await;
            if r["status"] != "working" {
                return r;
            }
            assert!(Instant::now() < deadline, "still working: {r}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn received(&self, n: usize) {
        wait_until("the call reaches the child", || self.fake.received() >= n).await;
    }
}

fn mcp_call(server: &str, tool: &str, args: Value, background: Value) -> Value {
    let mut arguments = json!({"server": server, "tool": tool, "args": args});
    if !background.is_null() {
        arguments["background"] = background;
    }
    json!({"name": "mcp_call", "arguments": arguments})
}

fn label(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

fn first_line(result: &Value) -> &str {
    label(result).lines().next().unwrap()
}

fn suffix(id: &str, tool: &str) -> String {
    format!("; background task {id}, tool \"{tool}\"")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_lists_the_tasks_extension_and_there_are_still_four_tools() {
    let mut rig = Rig::new().await;
    let r = rig.ok("server/discover", json!({}), true).await;
    assert!(
        r["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object(),
        "{r}"
    );
    let instructions = r["instructions"].as_str().unwrap();
    assert!(instructions.contains("background=true"), "{instructions}");

    let r = rig.ok("tools/list", json!({}), true).await;
    let tools = r["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["mcp_servers", "mcp_tools", "mcp_call", "mcp_log"]);
    assert_eq!(
        tools[2]["inputSchema"]["properties"]["background"]["type"],
        "boolean"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_is_answered_while_the_child_works_and_outlives_the_request() {
    let mut rig = Rig::new().await;
    rig.ok("server/discover", json!({}), true).await;

    let t0 = Instant::now();
    let params = mcp_call("web", "sleep", json!({"ms": 4000}), json!(true));
    let create = rig.send("tools/call", params, true).await;
    let mut answer = rig.wire.recv_id(create).await;
    let r = answer["result"].take();
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "answered before the child: {:?}",
        t0.elapsed()
    );
    assert_eq!(r["resultType"], "task", "{r}");
    assert_eq!(r["status"], "working");
    assert_eq!(r["ttlMs"].as_u64(), Some((600 + 3600) * 1000), "{r}");
    assert_eq!(r["pollIntervalMs"], 1000);
    assert!(
        r["createdAt"].is_string() && r["lastUpdatedAt"].is_string(),
        "{r}"
    );
    assert!(r.get("content").is_none(), "{r}");
    let id = r["taskId"].as_str().unwrap().to_string();
    assert!(id.starts_with("bg-"), "{id}");

    // neither the answer nor a late cancel of the request ends the task
    rig.wire
        .send(
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                     "params": {"requestId": create, "reason": "late"}}),
        )
        .await;
    rig.received(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.get(&id).await["status"], "working");

    let done = rig.ended(&id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["taskId"], id.as_str());
    let result = &done["result"];
    assert_ne!(result["isError"], true, "{done}");
    assert_eq!(result["content"][1]["text"], "slept");
    assert!(
        first_line(result).ends_with(&suffix(&id, "sleep")),
        "{done}"
    );
    assert_eq!(rig.fake.cancels(), 0);
    assert_eq!(rig.fake.received(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_completed_task_carries_the_label_in_both_places() {
    let mut rig = Rig::new().await;
    let id = rig
        .task("web", "echo", json!({"text": "over the wire"}))
        .await;
    let done = rig.ended(&id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["resultType"], "complete");
    let result = &done["result"];
    assert!(label(result).ends_with(&suffix(&id, "echo")), "{done}");
    assert_eq!(
        result["structuredContent"]["gateway"]["label"],
        label(result)
    );
    assert_eq!(
        result["structuredContent"]["result"]["text"],
        "over the wire"
    );
    let nonce = result["_meta"]["mcp-lazy-gateway"]["nonce"]
        .as_str()
        .unwrap();
    assert!(label(result).contains(nonce), "{done}");
    let again = rig.get(&id).await;
    assert_eq!(again["result"], done["result"], "nothing is consumed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_error_completes_the_task_and_does_not_fail_it() {
    let mut rig = Rig::new().await;
    let id = rig.task("local", "fail", json!({})).await;
    let done = rig.ended(&id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["result"]["isError"], true);
    assert!(done.get("error").is_none(), "{done}");
    assert!(
        first_line(&done["result"]).ends_with(&suffix(&id, "fail")),
        "{done}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tasks_cancel_is_acknowledged_and_the_task_ends_cancelled() {
    let mut rig = Rig::new().await;
    let id = rig.task("web", "sleep", json!({"ms": LONG_MS})).await;
    rig.received(1).await;
    let ack = rig.ok("tasks/cancel", json!({"taskId": id}), true).await;
    assert_eq!(ack["resultType"], "complete", "{ack}");
    assert!(ack.get("status").is_none(), "{ack}");

    let done = rig.ended(&id).await;
    assert_eq!(done["status"], "cancelled", "{done}");
    assert!(
        done["statusMessage"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "{done}"
    );
    assert!(done.get("result").is_none(), "{done}");
    wait_until("the child got the cancel", || rig.fake.cancels() == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_id_is_invalid_params_and_is_not_echoed() {
    let mut rig = Rig::new().await;
    for method in ["tasks/get", "tasks/cancel"] {
        let params = json!({"taskId": "bg-canary-unknown"});
        let answer = rig.request(method, params, true).await;
        assert_eq!(answer["error"]["code"], -32602, "{method}: {answer}");
        assert!(!answer.to_string().contains("canary"), "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_task_methods_need_the_extension_on_the_request() {
    let mut rig = Rig::new().await;
    let id = rig.task("web", "echo", json!({"text": "x"})).await;
    for method in ["tasks/get", "tasks/cancel"] {
        let answer = rig.request(method, json!({"taskId": id}), false).await;
        assert_eq!(answer["error"]["code"], -32021, "{method}: {answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_extension_the_call_is_ordinary_and_the_label_says_so() {
    let mut rig = Rig::new().await;
    // declared on discover, but not on the calls
    rig.ok("server/discover", json!({}), true).await;
    let args = json!({"text": "x"});
    let r = rig
        .call("web", "echo", args.clone(), json!(true), false)
        .await;
    assert_ne!(r["resultType"], "task", "{r}");
    assert!(r.get("taskId").is_none(), "{r}");
    assert_eq!(r["content"][1]["text"], "echo:x");
    assert!(label(&r).ends_with(FOREGROUND_SUFFIX), "{r}");
    assert_eq!(r["structuredContent"]["gateway"]["label"], label(&r));

    // refusals say it too
    for (server, tool) in [("web", "danger"), ("nope", "echo")] {
        let r = rig.call(server, tool, json!({}), json!(true), false).await;
        assert_eq!(r["isError"], true, "{r}");
        assert!(first_line(&r).ends_with(FOREGROUND_SUFFIX), "{r}");
    }

    // and without background=true nothing changes
    for (background, tasks) in [
        (Value::Null, true),
        (json!(false), true),
        (json!(null), false),
        (json!(false), false),
    ] {
        let r = rig
            .call("web", "echo", args.clone(), background, tasks)
            .await;
        assert_ne!(r["resultType"], "task", "{r}");
        assert!(!r.to_string().contains(FOREGROUND_SUFFIX), "{r}");
        assert!(!r.to_string().contains("background task"), "{r}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_background_argument_that_is_no_boolean_is_refused() {
    let mut rig = Rig::new().await;
    let r = rig
        .call("web", "echo", json!({"text": "x"}), json!("yes"), true)
        .await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(r.get("taskId").is_none(), "{r}");
    assert!(
        label(&r).contains("argument \"background\" must be a boolean"),
        "{r}"
    );
    assert_eq!(rig.fake.received(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_an_ordinary_answer_and_no_task() {
    let mut rig = Rig::new().await;
    let cases = [
        ("nope", "echo", json!({})),
        ("web", "danger", json!({})),
        ("web", "resources/read", json!({"url": "x://a"})),
    ];
    for (server, tool, args) in cases {
        let r = rig.call(server, tool, args, json!(true), true).await;
        assert_eq!(r["isError"], true, "{tool}: {r}");
        assert_ne!(r["resultType"], "task", "{r}");
        assert!(r.get("taskId").is_none(), "{r}");
    }
    assert_eq!(rig.fake.received(), 0);
}

fn audit_records(state: &Path) -> Vec<Value> {
    let file = audit_file(state);
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn audit_file(state: &Path) -> std::path::PathBuf {
    std::fs::read_dir(state)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("audit-"))
        })
        .expect("an audit file")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_stdin_aborts_a_running_task_and_the_process_ends() {
    let mut rig = Rig::new().await;
    let r = rig
        .call("web", "echo", json!({"text": "x"}), Value::Null, true)
        .await;
    assert_ne!(r["isError"], true, "{r}");
    let id = rig.task("web", "sleep", json!({"ms": LONG_MS})).await;
    rig.received(2).await;

    // the id finds the call in mcp_log
    let params = json!({"name": "mcp_log", "arguments": {"kind": "audit", "query": id}});
    let found = rig.ok("tools/call", params, true).await;
    assert!(label(&found).contains("call-started"), "{found}");

    rig.wire.close_stdin();
    rig.wire.wait_exit(Duration::from_secs(10)).await;

    let state = rig.dir.path("state");
    let (of_task, ordinary): (Vec<Value>, Vec<Value>) = audit_records(&state)
        .into_iter()
        .filter(|r| r["kind"].as_str().unwrap().starts_with("call-"))
        .partition(|r| r["data"]["task_id"] == id.as_str());
    assert_eq!(of_task.len(), 2, "{of_task:?}");
    for record in &of_task {
        assert_eq!(record["data"]["background"], true, "{record}");
    }
    assert_eq!(of_task[1]["kind"], "call-finished");
    assert_eq!(of_task[1]["data"]["outcome"], "aborted");
    assert_eq!(ordinary.len(), 2, "{ordinary:?}");
    for record in &ordinary {
        assert!(record["data"].get("background").is_none(), "{record}");
        assert!(record["data"].get("task_id").is_none(), "{record}");
    }

    let verify = std::process::Command::new(BIN)
        .arg("audit-verify")
        .arg(audit_file(&state))
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initialize_client_that_declares_tasks_gets_a_task() {
    let dir = TmpDir::new("wire-init");
    let cfg = dir.path("servers.json");
    write600(&cfg, &config_of(json!({"local": stdio_server(json!({}))})));
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.arg("--config")
        .arg(&cfg)
        .arg("--state-dir")
        .arg(dir.path("state"));
    let config = ClientConfig::new(
        ClientCapabilities::builder().enable_tasks().build(),
        Implementation::new("wire-test", "0.0.1"),
    );
    let client = config
        .serve(TokioChildProcess::new(cmd).unwrap())
        .await
        .unwrap();

    let arguments = json!({"server": "local", "tool": "echo", "args": {"text": "init"},
                           "background": true});
    let params = CallToolRequestParams::new("mcp_call")
        .with_arguments(arguments.as_object().unwrap().clone());
    let response = client.peer().call_tool_once(params).await.unwrap();
    let CallToolResponse::Task(created) = response else {
        panic!("not a task: {response:?}");
    };
    let id = created.task.task_id;

    let deadline = Instant::now() + Duration::from_secs(20);
    let done = loop {
        let got = client
            .peer()
            .get_task(GetTaskParams::new(id.clone()))
            .await
            .unwrap();
        if got.task.status() != TaskStatus::Working {
            break got;
        }
        assert!(Instant::now() < deadline, "still working");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let TaskPayload::Completed { result } = done.task.payload else {
        panic!("not completed: {done:?}");
    };
    let result = Value::Object(result);
    assert!(label(&result).ends_with(&suffix(&id, "echo")), "{result}");
    assert_eq!(result["structuredContent"]["result"]["text"], "init");

    let _ = client.cancel().await;
}
