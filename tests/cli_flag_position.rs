//! `--config` and `--state-dir` are accepted only BEFORE the subcommand. After a subcommand
//! they must be a usage error and must not change anything: a Claude Code allow rule such as
//! `Bash(mcp-lazy-gateway policy deny:*)` must not be able to redirect the edit to another file.

mod common;

use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

fn cfg_text() -> String {
    format!(
        r#"{{"servers":{{"srv":{}}},"common":[],"profiles":{{"p1":{{"projects":[],"servers":["srv"]}}}}}}"#,
        http("")
    )
}

struct Fx {
    d: TmpDir,
    home: PathBuf,
    default_cfg: PathBuf,
    other_cfg: PathBuf,
    state: PathBuf,
}

fn fx() -> Fx {
    let d = TmpDir::new("flagpos");
    let home = d.path("home");
    let default_cfg = home.join(".config/mcp-lazy-gateway/servers.json");
    std::fs::create_dir_all(default_cfg.parent().unwrap()).unwrap();
    write600(&default_cfg, &cfg_text());
    let other_cfg = d.path("other.json");
    write600(&other_cfg, &cfg_text());
    let state = d.path("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(d.path("proj")).unwrap();
    write600(&d.path("claude.json"), "{}");
    Fx {
        d,
        home,
        default_cfg,
        other_cfg,
        state,
    }
}

/// Every path under `p` (directories included) with its bytes (None for a directory).
fn snapshot(p: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(p: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        if p.is_dir() {
            out.insert(p.to_path_buf(), None);
            for e in std::fs::read_dir(p).unwrap() {
                walk(&e.unwrap().path(), out);
            }
        } else {
            out.insert(p.to_path_buf(), Some(std::fs::read(p).unwrap()));
        }
    }
    let mut out = BTreeMap::new();
    walk(p, &mut out);
    out
}

fn audit_files(p: &Path) -> Vec<PathBuf> {
    snapshot(p)
        .into_keys()
        .filter(|f| {
            let n = f.file_name().unwrap().to_string_lossy().to_string();
            n.starts_with("audit-") && n.ends_with(".jsonl")
        })
        .collect()
}

impl Fx {
    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .env("HOME", &self.home)
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .args(args)
            .output()
            .unwrap()
    }

    /// The run must fail with a usage error naming `flag`, and change nothing under the
    /// fixture root (HOME with the default config, the other config, the state dir).
    fn rejected(&self, args: &[&str], flag: &str) {
        let before = snapshot(&self.d.0);
        let o = self.run(args);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(
            !o.status.success(),
            "{args:?} must fail; stdout: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert!(err.contains(flag), "{args:?}: stderr lacks {flag}: {err}");
        assert!(
            err.contains("Usage") || err.contains("unexpected argument"),
            "{args:?}: not a clap usage error: {err}"
        );
        assert_eq!(before, snapshot(&self.d.0), "{args:?}: files changed");
        let audits = audit_files(&self.d.0);
        assert!(audits.is_empty(), "{args:?}: audit written");
    }

    fn deny_list(&self, cfg: &Path) -> Vec<String> {
        let v: Value = serde_json::from_slice(&std::fs::read(cfg).unwrap()).unwrap();
        serde_json::from_value(v["servers"]["srv"]["deny"].clone()).unwrap_or_default()
    }
}

/// Each verb of the README allow lists, as (words before the flag, words after it).
fn verbs(f: &Fx) -> Vec<(Vec<String>, Vec<String>)> {
    let proj = f.d.path("proj").display().to_string();
    let v = |a: &[&str], b: &[&str]| {
        (
            a.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
            b.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
        )
    };
    vec![
        v(&["policy"], &["show"]),
        v(&["policy"], &["deny", "srv", "g"]),
        v(&["profile"], &["show"]),
        v(&["profile"], &["create", "newp"]),
        (
            vec!["profile".into()],
            vec!["add-project".into(), "p1".into(), proj],
        ),
        v(&["profile"], &["add-server", "p1", "srv"]),
        v(&["common"], &["add", "srv"]),
    ]
}

/// `verb... FLAG VALUE rest...` (flag after the whole verb), `verb... FLAG=VALUE rest...`
/// (placed after the verb, before the positionals) and `verb... rest... FLAG VALUE`.
///
/// The value points INSIDE the fixture tree that `rejected` compares (the other config, the
/// state dir), so a regression that honours the flag writes there and is caught.
fn check_flag(flag: &str) {
    let f = fx();
    let value = match flag {
        "--config" => f.other_cfg.display().to_string(),
        "--state-dir" => f.state.display().to_string(),
        _ => panic!("no fixture path for {flag}"),
    };
    let value = value.as_str();
    for (head, tail) in verbs(&f) {
        let h: Vec<&str> = head.iter().map(String::as_str).collect();
        let t: Vec<&str> = tail.iter().map(String::as_str).collect();
        let eq = format!("{flag}={value}");
        // after the whole command line
        let mut a = [h.clone(), t.clone(), vec![flag, value]].concat();
        f.rejected(&a, flag);
        a = [h.clone(), t.clone(), vec![eq.as_str()]].concat();
        f.rejected(&a, flag);
        // between the levels (after the group, before the action)
        a = [h.clone(), vec![flag, value], t.clone()].concat();
        f.rejected(&a, flag);
        a = [h.clone(), vec![eq.as_str()], t.clone()].concat();
        f.rejected(&a, flag);
        // after the action word, before its positionals
        if t.len() > 1 {
            a = [
                h.clone(),
                t[..1].to_vec(),
                vec![flag, value],
                t[1..].to_vec(),
            ]
            .concat();
            f.rejected(&a, flag);
        }
    }
}

#[test]
fn config_after_subcommand_is_rejected() {
    check_flag("--config");
}

#[test]
fn state_dir_after_subcommand_is_rejected() {
    check_flag("--state-dir");
}

#[test]
fn named_levels_with_flags_between_are_rejected() {
    let f = fx();
    let x = f.other_cfg.display().to_string();
    let d = f.state.display().to_string();
    f.rejected(&["policy", "--config", &x, "deny", "srv", "g"], "--config");
    f.rejected(&["profile", "--config", &x, "create", "p"], "--config");
    f.rejected(&["common", "--state-dir", &d, "add", "srv"], "--state-dir");
}

#[test]
fn import_claude_with_config_is_rejected() {
    let f = fx();
    let x = f.other_cfg.display().to_string();
    let cc = f.d.path("claude.json").display().to_string();
    let proj = f.d.path("proj").display().to_string();
    for extra in [vec!["--config", x.as_str()], vec!["--config=x.json"]] {
        let mut a = vec![
            "import-claude",
            "--claude-config",
            cc.as_str(),
            "--project",
            proj.as_str(),
            "--server",
            "srv",
        ];
        a.extend(extra);
        f.rejected(&a, "--config");
    }
}

#[test]
fn flags_before_subcommand_still_work() {
    let f = fx();
    let x = f.other_cfg.display().to_string();
    let d = f.state.display().to_string();
    let default_before = std::fs::read(&f.default_cfg).unwrap();
    let o = f.run(&[
        "--config",
        &x,
        "--state-dir",
        &d,
        "policy",
        "deny",
        "srv",
        "g",
    ]);
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(f.deny_list(&f.other_cfg), vec!["g".to_string()]);
    assert_eq!(default_before, std::fs::read(&f.default_cfg).unwrap());
    assert_eq!(
        audit_files(&f.state).len(),
        1,
        "one audit file in --state-dir"
    );
    assert!(audit_files(&f.home).is_empty(), "nothing under HOME");
}

#[test]
fn double_dash_makes_config_a_glob_argument() {
    // Expected: after `--` the word is a positional glob, not a flag. It is stored as a glob
    // named "--config" in the deny list of srv in the config chosen BEFORE the subcommand.
    let f = fx();
    let x = f.other_cfg.display().to_string();
    let d = f.state.display().to_string();
    let default_before = std::fs::read(&f.default_cfg).unwrap();
    let o = f.run(&[
        "--config",
        &x,
        "--state-dir",
        &d,
        "policy",
        "deny",
        "srv",
        "--",
        "--config",
    ]);
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(f.deny_list(&f.other_cfg), vec!["--config".to_string()]);
    assert_eq!(default_before, std::fs::read(&f.default_cfg).unwrap());
}

#[test]
fn double_dash_glob_goes_to_the_default_config() {
    let f = fx();
    let x_before = std::fs::read(&f.other_cfg).unwrap();
    let o = f.run(&["policy", "deny", "srv", "--", "--config"]);
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(f.deny_list(&f.default_cfg), vec!["--config".to_string()]);
    assert_eq!(x_before, std::fs::read(&f.other_cfg).unwrap());
    assert!(audit_files(&f.state).is_empty());
}
