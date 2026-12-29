//! The real binary over stdio, driven by an rmcp client.

mod common;

use common::*;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::TokioChildProcess;
use rmcp::ServiceExt;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_tools_mcp_log_stub_and_end_to_end_call() {
    let dir = TmpDir::new("e2e");
    let cfg = dir.path("servers.json");
    write600(
        &cfg,
        &config_of(json!({"local": stdio_server(json!({"description": "Example stdio child"}))})),
    );
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.arg("--config")
        .arg(&cfg)
        .arg("--state-dir")
        .arg(dir.path("state"));
    let transport = TokioChildProcess::new(cmd).unwrap();
    let client = ().serve(transport).await.unwrap();

    let tools = client.peer().list_all_tools().await.unwrap();
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names, ["mcp_servers", "mcp_tools", "mcp_call", "mcp_log"]);

    let info = client.peer().peer_info().unwrap();
    let instructions = info.instructions.clone().unwrap_or_default();
    assert!(instructions.contains("untrusted"));

    let r = client
        .peer()
        .call_tool(CallToolRequestParams::new("mcp_log"))
        .await
        .unwrap();
    let t = serde_json::to_string(&r).unwrap();
    assert!(t.contains("entries") && t.contains("untrusted"), "{t}");

    let r = client
        .peer()
        .call_tool(CallToolRequestParams::new("mcp_servers"))
        .await
        .unwrap();
    let text = serde_json::to_string(&r).unwrap();
    assert!(
        text.contains("Example stdio child") && text.contains("not yet connected"),
        "{text}"
    );

    let args = json!({"server": "local", "tool": "echo", "args": {"text": "over mcp"}});
    let r = client
        .peer()
        .call_tool(
            CallToolRequestParams::new("mcp_call")
                .with_arguments(args.as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["structuredContent"]["result"]["text"], "over mcp");
    assert!(v["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("untrusted output of server \"local\""));
    assert!(v["content"][1]["text"]
        .as_str()
        .unwrap()
        .contains("echo:over mcp"));
    assert!(v["_meta"]["mcp-lazy-gateway"]["nonce"].is_string());

    let r = client
        .peer()
        .call_tool(
            CallToolRequestParams::new("mcp_log")
                .with_arguments(json!({"kind": "audit"}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    let t = serde_json::to_string(&r).unwrap();
    assert!(
        t.contains("call-started") && t.contains("call-finished"),
        "{t}"
    );
    assert!(
        !t.contains("over mcp"),
        "argument values are never audited: {t}"
    );

    let _ = client.cancel().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resources_read_over_the_real_binary() {
    let dir = TmpDir::new("e2e-res");
    let cfg = dir.path("servers.json");
    write600(
        &cfg,
        &config_of(json!({"local": stdio_server(json!({"env": {"FAKE_RESOURCES": "1"}}))})),
    );
    let state = dir.path("state");
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.arg("--config").arg(&cfg).arg("--state-dir").arg(&state);
    let transport = TokioChildProcess::new(cmd).unwrap();
    let client = ().serve(transport).await.unwrap();

    // the gateway itself offers no resources and still has four tools
    let info = client.peer().peer_info().unwrap();
    assert!(info.capabilities.resources.is_none());
    let tools = client.peer().list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 4);

    let call = |name: &'static str, args: Value| {
        let params = CallToolRequestParams::new(name)
            .with_arguments(args.as_object().unwrap().clone());
        let peer = client.peer().clone();
        async move { serde_json::to_value(peer.call_tool(params).await.unwrap()).unwrap() }
    };
    let read = |uri: &str| {
        call(
            "mcp_call",
            json!({"server": "local", "tool": "resources/read", "args": {"uri": uri}}),
        )
    };

    let v = read("x://e2e/uri-canary-text").await;
    assert_ne!(v["isError"], true, "{v}");
    assert!(v["structuredContent"].is_null(), "{v}");
    let nonce = v["_meta"]["mcp-lazy-gateway"]["nonce"].as_str().unwrap();
    assert!(v["content"][0]["text"].as_str().unwrap().contains(nonce));
    assert_eq!(
        v["content"][1]["text"],
        format!(
            "[mcp-lazy-gateway] resource \"x://e2e/uri-canary-text\" (response nonce {nonce}):"
        )
    );
    assert_eq!(v["content"][2]["text"], "read:x://e2e/uri-canary-text");

    let v = read("x://image").await;
    assert_eq!(v["content"][2]["type"], "image", "{v}");
    assert_eq!(v["content"][2]["data"], "iVBORw0KGgo=");
    assert_eq!(v["content"][2]["mimeType"], "image/png");
    assert!(v["structuredContent"].is_null(), "{v}");

    let v = read("x://blob").await;
    assert_eq!(v["content"][2]["type"], "resource", "{v}");
    assert_eq!(v["content"][2]["resource"]["uri"], "x://blob");
    assert_eq!(v["content"][2]["resource"]["blob"], "AAEC");
    assert_eq!(
        v["content"][2]["resource"]["mimeType"],
        "application/octet-stream"
    );

    let v = call("mcp_tools", json!({"server": "local"})).await;
    let doc: Value = serde_json::from_str(v["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        doc["servers"][0]["resourcesHint"]
            .as_str()
            .is_some_and(|h| h.contains("resources/read")),
        "{doc}"
    );
    assert_eq!(doc["servers"][0]["childInstructions"]["untrusted"], true);
    assert_eq!(
        doc["servers"][0]["childInstructions"]["text"],
        "fake stdio child instructions"
    );

    let v = read("x://die").await;
    assert_eq!(v["isError"], true, "{v}");
    assert!(
        v.to_string()
            .contains("outcome unknown, may have executed; do not blindly retry"),
        "{v}"
    );

    let audit = call("mcp_log", json!({"kind": "audit"})).await.to_string();
    assert!(audit.contains("resources/read"), "{audit}");
    assert!(!audit.contains("x://"), "the URI is never audited: {audit}");
    let log = call("mcp_log", json!({"kind": "log"})).await.to_string();
    assert!(
        !log.contains("uri-canary") && !log.contains("x://die"),
        "{log}"
    );
    for file in std::fs::read_dir(&state).unwrap().flatten() {
        if file.path().is_file() {
            let text = std::fs::read_to_string(file.path()).unwrap();
            assert!(
                !text.contains("uri-canary") && !text.contains("x://die"),
                "{}: {text}",
                file.path().display()
            );
        }
    }

    let _ = client.cancel().await;
}

#[test]
fn subcommands_without_arguments_exit_non_zero() {
    for sub in ["import-claude", "audit-verify"] {
        let out = std::process::Command::new(BIN).arg(sub).output().unwrap();
        assert!(!out.status.success(), "{sub}");
    }
}
