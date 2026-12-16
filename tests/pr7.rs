//! PR 7: prod parity, the `policy` command, profiles selected by project directory, and
//! import-claude `--as` / `--profile`. Public API and the real binary. example.com only.

mod common;

use common::*;
use mcp_lazy_gateway::config::{self, Reload, Reloader, SelectedBy};
use mcp_lazy_gateway::logview::{self, Filter};
use serde_json::{json, Value};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");
const HEADER_CANARY: &str = "Bearer canary-pr7-header-value-1"; // gitleaks:allow
const QUERY_CANARY: &str = "key=canary-pr7-query-value-2"; // gitleaks:allow

fn s(o: &[u8]) -> String {
    String::from_utf8_lossy(o).to_string()
}

fn canon(p: &Path) -> String {
    std::fs::canonicalize(p).unwrap().display().to_string()
}

fn stdio(extra: Value) -> Value {
    let mut v = json!({"transport": "stdio", "command": "example-cmd"});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// Servers a, b, c (stdio) and docs (http with a header and a url query).
fn servers() -> Value {
    json!({
        "a": stdio(json!({})),
        "b": stdio(json!({})),
        "c": stdio(json!({})),
        "docs": {
            "transport": "http",
            "url": format!("https://mcp.example.com/secret-path?{QUERY_CANARY}"),
            "headers": {"Authorization": HEADER_CANARY},
            "description": "Example docs",
            "prod": true,
            "deny": ["drop_*"],
            "tool_timeouts": {"long": 900}
        }
    })
}

fn write_cfg(path: &Path, v: &Value) {
    write600(path, &serde_json::to_string_pretty(v).unwrap());
}

// ------------------------------------------------------------------ profile selection

struct Tree {
    root: TmpDir,
}

impl Tree {
    fn new(tag: &str) -> Self {
        let root = TmpDir::new(tag);
        for d in ["p/work/sub/deeper", "p/work2/x", "elsewhere"] {
            std::fs::create_dir_all(root.path(d)).unwrap();
        }
        Self { root }
    }
    fn dir(&self, rel: &str) -> PathBuf {
        self.root.path(rel)
    }
    fn cfg(&self) -> PathBuf {
        self.root.path("servers.json")
    }
}

fn profiled(t: &Tree) -> Value {
    json!({
        "servers": servers(),
        "common": ["c"],
        "profiles": {
            "work": {"servers": ["a"], "projects": [t.dir("p/work").display().to_string()]},
            "work2": {"servers": ["b"], "projects": [t.dir("p/work2").display().to_string()]},
            "deep": {"servers": ["docs"], "projects": [t.dir("p/work/sub").display().to_string()]}
        }
    })
}

fn start(t: &Tree, flag: Option<&str>, cwd: &Path) -> Reloader {
    Reloader::start(t.cfg(), flag, Some(cwd)).unwrap()
}

#[test]
fn cwd_match_is_component_wise() {
    let t = Tree::new("p7-comp");
    write_cfg(&t.cfg(), &profiled(&t));
    let r = start(&t, None, &t.dir("p/work2/x"));
    let snap = r.snapshot();
    assert_eq!(
        snap.profile.as_deref(),
        Some("work2"),
        "not work: /p/work is no prefix of /p/work2"
    );
    assert_eq!(snap.selected_by, SelectedBy::Cwd);
    assert_eq!(snap.visible_server_names(), vec!["c", "b"]);
    let r = start(&t, None, &t.dir("p/work"));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
    assert_eq!(
        r.snapshot().matched_project.as_deref(),
        Some(t.dir("p/work").display().to_string().as_str())
    );
}

#[test]
fn longest_match_wins_and_no_match_is_common_only() {
    let t = Tree::new("p7-long");
    write_cfg(&t.cfg(), &profiled(&t));
    let r = start(&t, None, &t.dir("p/work/sub/deeper"));
    assert_eq!(r.snapshot().profile.as_deref(), Some("deep"));
    assert_eq!(r.snapshot().visible_server_names(), vec!["c", "docs"]);
    let r = start(&t, None, &t.dir("elsewhere"));
    let snap = r.snapshot();
    assert_eq!(snap.profile, None);
    assert_eq!(snap.selected_by, SelectedBy::None);
    assert_eq!(snap.visible_server_names(), vec!["c"]);
    assert!(!snap.is_allowed("a", "x"));
    // the flag beats the working directory
    let r = start(&t, Some("work2"), &t.dir("p/work/sub"));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work2"));
    assert_eq!(r.snapshot().selected_by, SelectedBy::Flag);
    // an unknown flag is still an error
    assert!(Reloader::start(t.cfg(), Some("nope"), None).is_err());
}

#[test]
fn symlinked_cwd_and_symlinked_project_match() {
    let t = Tree::new("p7-link");
    write_cfg(&t.cfg(), &profiled(&t));
    let link = t.dir("link-to-work");
    symlink(t.dir("p/work"), &link).unwrap();
    let r = start(&t, None, &link.join("sub/.."));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
    // a project written through a symlink matches the real directory
    let mut v = profiled(&t);
    v["profiles"]["work"]["projects"] = json!([link.display().to_string()]);
    write_cfg(&t.cfg(), &v);
    let r = start(&t, None, &t.dir("p/work"));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
    // a project that does not exist is matched lexically
    let mut v = profiled(&t);
    v["profiles"]["work"]["projects"] = json!(["/nonexistent-mlg-pr7/q/./r/../r"]);
    write_cfg(&t.cfg(), &v);
    let sel = config::select_profile(
        &config::parse_config(
            &std::fs::read_to_string(t.cfg()).unwrap(),
            "t",
            config::LoadOptions::default(),
        )
        .unwrap(),
        None,
        Some(Path::new("/nonexistent-mlg-pr7/q/r/s")),
    )
    .unwrap();
    assert_eq!(sel.profile.as_deref(), Some("work"));
}

#[test]
fn the_same_project_in_two_profiles_is_a_config_error() {
    let t = Tree::new("p7-dup");
    let mut v = profiled(&t);
    v["profiles"]["work2"]["projects"] = json!([t.dir("p/work/").display().to_string()]);
    write_cfg(&t.cfg(), &v);
    let e = config::load(&t.cfg(), None).unwrap_err().to_string();
    assert!(e.contains("one profile"), "{e}");
    // the same directory through a symlink is the same project
    let link = t.dir("alias");
    symlink(t.dir("p/work"), &link).unwrap();
    let mut v = profiled(&t);
    v["profiles"]["work2"]["projects"] = json!([link.display().to_string()]);
    write_cfg(&t.cfg(), &v);
    assert!(config::load(&t.cfg(), None).is_err());
    // an unknown server in common
    let mut v = profiled(&t);
    v["common"] = json!(["ghost"]);
    write_cfg(&t.cfg(), &v);
    let e = config::load(&t.cfg(), None).unwrap_err().to_string();
    assert!(e.contains("ghost"), "{e}");
}

#[test]
fn no_profiles_and_no_common_still_shows_every_server() {
    let t = Tree::new("p7-compat");
    write_cfg(&t.cfg(), &json!({"servers": servers()}));
    let r = start(&t, None, &t.dir("elsewhere"));
    assert_eq!(
        r.snapshot().visible_server_names(),
        vec!["a", "b", "c", "docs"]
    );
    assert_eq!(r.snapshot().selected_by, SelectedBy::None);
}

#[test]
fn the_profile_is_pinned_across_reloads() {
    let t = Tree::new("p7-pin");
    write_cfg(&t.cfg(), &profiled(&t));
    let r = start(&t, None, &t.dir("p/work"));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
    // move the project to another profile: a reload does not select again
    let mut v = profiled(&t);
    v["profiles"]["work"]["projects"] = json!([]);
    v["profiles"]["work2"]["projects"] = json!([
        t.dir("p/work2").display().to_string(),
        t.dir("p/work").display().to_string()
    ]);
    std::thread::sleep(Duration::from_millis(20));
    write_cfg(&t.cfg(), &v);
    assert!(matches!(
        r.reload_if_changed().unwrap(),
        Reload::Reloaded(_)
    ));
    let snap = r.snapshot();
    assert_eq!(snap.profile.as_deref(), Some("work"));
    assert_eq!(snap.selected_by, SelectedBy::Cwd);
    // the pinned profile vanishes: the reload is rejected, the old config stays
    let mut v = profiled(&t);
    v["profiles"].as_object_mut().unwrap().remove("work");
    std::thread::sleep(Duration::from_millis(20));
    write_cfg(&t.cfg(), &v);
    assert!(r.reload_if_changed().is_err());
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));

    // no profile at startup stays no profile even if a later file would match
    write_cfg(&t.cfg(), &json!({"servers": servers(), "common": ["c"]}));
    let r = start(&t, None, &t.dir("p/work"));
    assert_eq!(r.snapshot().profile, None);
    std::thread::sleep(Duration::from_millis(20));
    write_cfg(&t.cfg(), &profiled(&t));
    assert!(matches!(
        r.reload_if_changed().unwrap(),
        Reload::Reloaded(_)
    ));
    assert_eq!(r.snapshot().profile, None);
    assert_eq!(r.snapshot().visible_server_names(), vec!["c"]);
}

#[test]
fn the_binary_selects_by_cwd_and_records_it_in_the_genesis() {
    let t = Tree::new("p7-bin");
    write_cfg(&t.cfg(), &profiled(&t));
    let link = t.dir("link");
    symlink(t.dir("p/work/sub"), &link).unwrap();
    let state = t.dir("state");
    let mut child = Command::new(BIN)
        .args([
            "--config",
            &t.cfg().display().to_string(),
            "--state-dir",
            &state.display().to_string(),
        ])
        .current_dir(&link)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let err = s(&out.stderr);
    assert!(err.contains("profile deep (selected by cwd"), "{err}");
    let file = std::fs::read_dir(&state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("audit-")
        })
        .expect("audit file");
    let text = std::fs::read_to_string(file).unwrap();
    let g: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(g["kind"], "genesis");
    assert_eq!(g["data"]["profile"], "deep");
    assert_eq!(g["data"]["selected_by"], "cwd");
    assert_eq!(
        g["data"]["matched_project"],
        json!(t.dir("p/work/sub").display().to_string())
    );
}

// ------------------------------------------------------------------------ policy CLI

fn policy(cfg: &Path, state: &Path, args: &[&str]) -> Output {
    let mut all = vec![
        "--config".to_string(),
        cfg.display().to_string(),
        "--state-dir".to_string(),
        state.display().to_string(),
        "policy".to_string(),
    ];
    all.extend(args.iter().map(|a| a.to_string()));
    Command::new(BIN).args(&all).output().unwrap()
}

fn read_json(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn audit_files(state: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(state)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    v.retain(|p| {
        let n = p.file_name().unwrap().to_string_lossy().to_string();
        n.starts_with("audit-") && n.ends_with(".jsonl")
    });
    v.sort();
    v
}

#[test]
fn show_prints_policy_and_never_values() {
    let d = TmpDir::new("p7-show");
    let cfg = d.path("servers.json");
    write_cfg(&cfg, &json!({"servers": servers()}));
    let o = policy(&cfg, &d.path("state"), &["show"]);
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(o.status.success(), "{err}");
    assert!(out.contains("docs [PROD]  host mcp.example.com"), "{out}");
    assert!(out.contains(r#"deny:  ["drop_*"]"#), "{out}");
    assert!(out.contains("(not set: every tool)"), "{out}");
    for text in [&out, &err] {
        assert!(!text.contains("canary-pr7"), "{text}");
        assert!(!text.contains("secret-path"), "{text}");
        assert!(!text.contains("Authorization"), "{text}");
    }
    let o = policy(&cfg, &d.path("state"), &["show", "docs"]);
    assert!(o.status.success());
    assert!(!s(&o.stdout).contains("canary-pr7"));
    assert!(!s(&o.stdout).contains("\na "), "only the named server");
    let o = policy(&cfg, &d.path("state"), &["show", "ghost"]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("unknown server"), "{}", s(&o.stderr));
    assert!(!d.path("state").exists(), "show writes no audit file");
}

#[test]
fn deny_edits_only_the_list_keeps_mode_and_is_audited() {
    let d = TmpDir::new("p7-deny");
    let cfg = d.path("servers.json");
    let state = d.path("state");
    let original = json!({"servers": servers(), "common": ["c"],
        "profiles": {"p": {"servers": ["docs"], "overrides": {"docs": {"deny": ["x"]}}}}});
    write_cfg(&cfg, &original);

    let o = policy(&cfg, &state, &["deny", "docs", "delete_*", "purge"]);
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(o.status.success(), "{err}");
    assert!(
        out.contains(r#"before: allow (not set: every tool) deny ["drop_*"]"#),
        "{out}"
    );
    assert!(
        out.contains(r#"after:  allow (not set: every tool) deny ["drop_*", "delete_*", "purge"]"#),
        "{out}"
    );
    assert!(
        !out.contains("canary-pr7") && !err.contains("canary-pr7"),
        "{out}{err}"
    );

    let v = read_json(&cfg);
    let mut expect = original.clone();
    expect["servers"]["docs"]["deny"] = json!(["drop_*", "delete_*", "purge"]);
    assert_eq!(v, expect, "every other key is kept");
    let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let lock = d.path("servers.json.lock");
    assert!(lock.is_file(), "the sibling lock file is used");
    assert_eq!(
        std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let snap = config::load(&cfg, Some("p")).unwrap();
    assert!(!snap.is_allowed("docs", "delete_all"));
    assert!(snap.is_allowed("docs", "get_page"));

    // the audit record: verifies with audit-verify and names server, op, globs, pid
    let files = audit_files(&state);
    assert_eq!(files.len(), 1);
    let text = std::fs::read_to_string(&files[0]).unwrap();
    assert!(!text.contains("canary-pr7"));
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["data"]["source"], "cli");
    assert_eq!(lines[0]["data"]["profile"], Value::Null);
    assert_eq!(lines[1]["kind"], "policy-edit");
    assert_eq!(lines[1]["data"]["server"], "docs");
    assert_eq!(lines[1]["data"]["op"], "deny");
    assert_eq!(lines[1]["data"]["globs"], json!(["delete_*", "purge"]));
    assert!(lines[1]["data"]["pid"].is_u64());
    let ok = Command::new(BIN)
        .args(["audit-verify", &files[0].display().to_string()])
        .output()
        .unwrap();
    assert!(ok.status.success(), "{}", s(&ok.stderr));
    assert!(s(&ok.stdout).contains("2 record"), "{}", s(&ok.stdout));

    // mcp_log kind=audit of any profile shows it
    for profile in [Some("p"), None] {
        let sel = logview::read_audit(
            &state,
            profile,
            &Filter {
                lines: 50,
                ..Default::default()
            },
            &|x: &str| x.to_string(),
        );
        assert!(
            sel.entries.iter().any(|e| e["kind"] == "policy-edit"),
            "{profile:?}"
        );
    }

    // the same glob again: no-op with a message, nothing written, no audit file
    let before = std::fs::read_to_string(&cfg).unwrap();
    let o = policy(&cfg, &state, &["deny", "docs", "purge"]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert!(s(&o.stdout).contains("already denied"), "{}", s(&o.stdout));
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), before);
    assert_eq!(audit_files(&state).len(), 1);
}

#[test]
fn undeny_reset_and_errors() {
    let d = TmpDir::new("p7-undeny");
    let cfg = d.path("servers.json");
    let state = d.path("state");
    let mut v = json!({"servers": servers()});
    v["servers"]["a"]["allow"] = json!(["get_*"]);
    v["servers"]["a"]["deny"] = json!(["get_secret", "get_x*"]);
    write_cfg(&cfg, &v);

    // undeny of an absent glob is an error and changes nothing
    let before = std::fs::read_to_string(&cfg).unwrap();
    let o = policy(&cfg, &state, &["undeny", "a", "get_secret", "nope"]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("\"nope\""), "{}", s(&o.stderr));
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), before);

    let o = policy(&cfg, &state, &["undeny", "a", "get_secret"]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert_eq!(read_json(&cfg)["servers"]["a"]["deny"], json!(["get_x*"]));
    assert_eq!(read_json(&cfg)["servers"]["a"]["allow"], json!(["get_*"]));

    let o = policy(&cfg, &state, &["reset", "a"]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    let out = s(&o.stdout);
    assert!(
        out.contains(r#"after:  allow (not set: every tool) deny []"#),
        "{out}"
    );
    let a = read_json(&cfg)["servers"]["a"].clone();
    assert!(a.get("allow").is_none() && a.get("deny").is_none(), "{a}");
    assert_eq!(a["command"], "example-cmd");
    assert_eq!(audit_files(&state).len(), 2);
    for f in audit_files(&state) {
        let ok = Command::new(BIN)
            .args(["audit-verify", &f.display().to_string()])
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", s(&ok.stderr));
    }

    // unknown server
    let o = policy(&cfg, &state, &["deny", "ghost", "x"]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("unknown server"), "{}", s(&o.stderr));
    // a config with group access is refused
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
    let o = policy(&cfg, &state, &["deny", "a", "x"]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("chmod 600"), "{}", s(&o.stderr));
}

#[test]
fn an_edit_waits_for_the_lock() {
    let d = TmpDir::new("p7-lock");
    let cfg = d.path("servers.json");
    write_cfg(&cfg, &json!({"servers": servers()}));
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(d.path("servers.json.lock"))
        .unwrap();
    // SAFETY: a valid descriptor.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let mut child = Command::new(BIN)
        .args([
            "--config",
            &cfg.display().to_string(),
            "--state-dir",
            &d.path("state").display().to_string(),
            "policy",
            "deny",
            "b",
            "x",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the edit waits while the lock is held"
    );
    assert!(read_json(&cfg)["servers"]["b"].get("deny").is_none());
    drop(lock);
    let st = child.wait().unwrap();
    assert!(st.success());
    assert_eq!(read_json(&cfg)["servers"]["b"]["deny"], json!(["x"]));
}

// ---------------------------------------------------------------- import-claude --as / --profile

#[test]
fn import_claude_as_and_profile() {
    let d = TmpDir::new("p7-import");
    let project = d.path("projects/work");
    std::fs::create_dir_all(&project).unwrap();
    let claude = d.path("claude.json");
    std::fs::write(
        &claude,
        json!({"projects": {(project.display().to_string()): {"mcpServers": {
            "sessions": {"type": "http", "url": "https://sessions.example.com/mcp"}
        }}}})
        .to_string(),
    )
    .unwrap();
    let target = d.path("cfg/servers.json");
    let run = |extra: &[&str]| {
        let mut args = vec![
            "--config".to_string(),
            target.display().to_string(),
            "import-claude".to_string(),
            "--claude-config".to_string(),
            claude.display().to_string(),
            "--project".to_string(),
            project.display().to_string(),
        ];
        args.extend(extra.iter().map(|a| a.to_string()));
        Command::new(BIN).args(&args).output().unwrap()
    };
    let o = run(&[
        "--server",
        "sessions",
        "--as",
        "sessions-work",
        "--profile",
        "work",
    ]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    let v = read_json(&target);
    assert_eq!(v["servers"]["sessions-work"]["allow"], json!(["*"]));
    assert!(v["servers"].get("sessions").is_none());
    assert_eq!(v["profiles"]["work"]["servers"], json!(["sessions-work"]));
    assert_eq!(v["profiles"]["work"]["projects"], json!([canon(&project)]));
    // the gateway started in that project selects the profile
    let r = Reloader::start(target.clone(), None, Some(&project)).unwrap();
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
    assert_eq!(r.snapshot().visible_server_names(), vec!["sessions-work"]);

    // --as needs exactly one --server; --prod is gone
    let o = run(&["--server", "sessions", "other", "--as", "x"]);
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("exactly one"), "{}", s(&o.stderr));
    let o = run(&["--server", "sessions", "--prod"]);
    assert!(!o.status.success());
}
