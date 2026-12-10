//! The real binary over stdio, driven by an rmcp client.

mod common;

use common::*;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::TokioChildProcess;
use rmcp::ServiceExt;
use serde_json::json;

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

#[test]
fn subcommands_without_arguments_exit_non_zero() {
    for sub in ["import-claude", "audit-verify"] {
        let out = std::process::Command::new(BIN).arg(sub).output().unwrap();
        assert!(!out.status.success(), "{sub}");
    }
}
