//! The `audit-verify` and `import-claude` subcommands of the real binary.

mod common;

use common::*;
use mcp_lazy_gateway::audit::{AuditSink, CallRecord, FileAudit};
use mcp_lazy_gateway::config;
use mcp_lazy_gateway::hash::sha256_hex;
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};
use std::sync::Arc;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn s(o: &[u8]) -> String {
    String::from_utf8_lossy(o).to_string()
}

#[test]
fn audit_verify_accepts_an_intact_file_and_names_the_first_broken_line() {
    let dir = TmpDir::new("cli-audit");
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    let a = FileAudit::create(
        &dir.path("state"),
        Some("p"),
        &sha256_hex(b"c"),
        scrubber,
        log,
    )
    .unwrap();
    for i in 0..3 {
        a.call_started(&CallRecord {
            call_id: i,
            server: "docs".into(),
            prod: false,
            profile: Some("p".into()),
            tool: "get_page".into(),
            arg_keys: vec!["id".into()],
            arg_bytes: 8,
            task_id: None,
        })
        .unwrap();
    }
    let path = a.path().display().to_string();
    let ok = run(&["audit-verify", &path]);
    assert!(ok.status.success(), "{}", s(&ok.stderr));
    assert!(s(&ok.stdout).contains("4 record"), "{}", s(&ok.stdout));

    // change a value in the third line: the first broken line is 3
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[2] = lines[2].replacen("docs", "dxcs", 1);
    let bad = dir.path("bad.jsonl");
    std::fs::write(&bad, lines.join("\n") + "\n").unwrap();
    let o = run(&["audit-verify", &bad.display().to_string()]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("line 3"), "{}", s(&o.stderr));

    // a missing file is a failure too
    let o = run(&[
        "audit-verify",
        &dir.path("nope.jsonl").display().to_string(),
    ]);
    assert!(!o.status.success());
}

fn claude_fixture(dir: &TmpDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let project = dir.path("project");
    std::fs::create_dir_all(&project).unwrap();
    let claude = dir.path("claude.json");
    let v = json!({
        "mcpServers": {
            "docs": {"type": "http", "url": "https://mcp.example.com/mcp?key=canary-import-query",
                     "headers": {"Authorization": "Bearer canary-import-secret"}},
            "tools": {"type": "stdio", "command": "example-cmd"},
            "envy": {"type": "http", "url": "https://mcp.example.com/mcp",
                     "headers": {"Authorization": "Bearer ${EXAMPLE_TOKEN}"}}
        }
    });
    std::fs::write(&claude, v.to_string()).unwrap();
    (claude, project)
}

#[test]
fn import_claude_writes_a_loadable_config_and_prints_only_names_and_hosts() {
    let dir = TmpDir::new("cli-import");
    let (claude, project) = claude_fixture(&dir);
    let target = dir.path("config/servers.json");
    let o = run(&[
        "--config",
        &target.display().to_string(),
        "import-claude",
        "--claude-config",
        &claude.display().to_string(),
        "--project",
        &project.display().to_string(),
        "--server",
        "docs",
    ]);
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(o.status.success(), "{err}");
    assert!(
        out.contains("docs") && out.contains("mcp.example.com"),
        "{out}"
    );
    for text in [&out, &err] {
        assert!(!text.contains("canary-import"), "{text}");
    }
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // the gateway's own loader accepts the result
    let snap = config::load(&target, None).unwrap();
    assert_eq!(
        snap.config.servers["docs"].allow,
        Some(vec!["*".to_string()])
    );
    assert!(
        snap.is_allowed("docs", "anything"),
        "imported non-prod servers allow every tool"
    );

    // the same name again is refused without --force and the file is untouched
    let before = std::fs::read_to_string(&target).unwrap();
    let args = [
        "--config",
        &target.display().to_string(),
        "import-claude",
        "--claude-config",
        &claude.display().to_string(),
        "--project",
        &project.display().to_string(),
        "--server",
        "docs",
    ];
    let o = run(&args);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("--force"), "{}", s(&o.stderr));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), before);
    let mut forced = args.to_vec();
    forced.push("--force");
    let o = run(&forced);
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert!(!s(&o.stdout).contains("canary-import"));
}

#[test]
fn import_claude_refuses_stdio_unexpanded_variables_and_unknown_names() {
    let dir = TmpDir::new("cli-import-refuse");
    let (claude, project) = claude_fixture(&dir);
    let target = dir.path("servers.json");
    for (name, needle) in [
        ("tools", "stdio"),
        ("envy", "${VAR}"),
        ("missing", "available"),
    ] {
        let o = run(&[
            "--config",
            &target.display().to_string(),
            "import-claude",
            "--claude-config",
            &claude.display().to_string(),
            "--project",
            &project.display().to_string(),
            "--server",
            name,
        ]);
        assert!(!o.status.success(), "{name}");
        let err = s(&o.stderr);
        assert!(err.contains(needle), "{name}: {err}");
        assert!(
            !err.contains("canary-import") && !err.contains("EXAMPLE_TOKEN"),
            "{err}"
        );
        assert!(!target.exists(), "{name}: nothing is written");
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&claude).unwrap()).unwrap();
    assert!(
        v["mcpServers"]["docs"].is_object(),
        "the Claude config is only read"
    );
}
