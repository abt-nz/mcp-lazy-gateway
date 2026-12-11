//! `profile` and `common` CLI verbs, written from the spec. Real binary, temp configs only.

mod common;

use common::*;
use mcp_lazy_gateway::config;
use mcp_lazy_gateway::logview::{self, Filter};
use serde_json::{json, Value};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");
const HEADER_CANARY: &str = "Bearer canary-pcli-header-1"; // gitleaks:allow
const ENV_CANARY: &str = "canary-pcli-env-2"; // gitleaks:allow
const URL_CANARY: &str = "canary-pcli-path-3"; // gitleaks:allow
const QUERY_CANARY: &str = "canary-pcli-query-4"; // gitleaks:allow

fn s(o: &[u8]) -> String {
    String::from_utf8_lossy(o).to_string()
}

struct Fx {
    d: TmpDir,
    cfg: PathBuf,
    state: PathBuf,
}

fn base(d: &TmpDir) -> Value {
    json!({
        "servers": {
            "a": {"transport": "stdio", "command": "example-cmd", "env": {"TOKEN": ENV_CANARY}},
            "b": {"transport": "stdio", "command": "example-cmd"},
            "c": {"transport": "stdio", "command": "example-cmd"},
            "docs": {
                "transport": "http",
                "url": format!("https://mcp.example.com/{URL_CANARY}?key={QUERY_CANARY}"),
                "headers": {"Authorization": HEADER_CANARY},
                "prod": true,
                "deny": ["drop_*"]
            }
        },
        "common": ["a"],
        "profiles": {
            "p1": {"projects": [d.path("proj1").display().to_string()], "servers": ["b"]},
            "p2": {"projects": [], "servers": []},
            "full": {"projects": [], "servers": ["docs"], "overrides": {"docs": {"deny": ["x_*"]}}}
        }
    })
}

fn fx() -> Fx {
    let d = TmpDir::new("pcli");
    std::fs::create_dir_all(d.path("proj1")).unwrap();
    std::fs::create_dir_all(d.path("proj2/sub")).unwrap();
    let cfg = d.path("servers.json");
    let v = base(&d);
    write600(&cfg, &serde_json::to_string_pretty(&v).unwrap());
    let state = d.path("state");
    Fx { d, cfg, state }
}

impl Fx {
    fn run(&self, args: &[&str]) -> Output {
        let mut all = vec![
            "--config".to_string(),
            self.cfg.display().to_string(),
            "--state-dir".to_string(),
            self.state.display().to_string(),
        ];
        all.extend(args.iter().map(|a| a.to_string()));
        Command::new(BIN).args(&all).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?}: {}", s(&o.stderr));
        s(&o.stdout)
    }
    fn fail(&self, args: &[&str]) -> String {
        let before = self.bytes();
        let o = self.run(args);
        assert!(
            !o.status.success(),
            "{args:?} should fail: {}",
            s(&o.stdout)
        );
        assert_eq!(before, self.bytes(), "{args:?}: file changed on failure");
        s(&o.stderr)
    }
    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.cfg).unwrap()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes()).unwrap()
    }
    fn audits(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.state)
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        v.retain(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.starts_with("audit-") && n.ends_with(".jsonl")
        });
        v.sort();
        v
    }
    fn profile_edits(&self) -> Vec<Value> {
        let mut out = vec![];
        for f in self.audits() {
            for l in std::fs::read_to_string(f).unwrap().lines() {
                let v: Value = serde_json::from_str(l).unwrap();
                if v["kind"] == "profile-edit" {
                    out.push(v);
                }
            }
        }
        out
    }
}

fn canon(p: &Path) -> String {
    std::fs::canonicalize(p).unwrap().display().to_string()
}

fn no_secrets(t: &str) {
    for c in [
        HEADER_CANARY,
        ENV_CANARY,
        URL_CANARY,
        QUERY_CANARY,
        "Authorization",
    ] {
        assert!(!t.contains(c), "secret {c:?} leaked: {t}");
    }
}

#[test]
fn show_lists_profiles_and_common_without_any_secret() {
    let f = fx();
    let o = f.run(&["profile", "show"]);
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(o.status.success(), "{err}");
    for n in ["p1", "p2", "full", "proj1"] {
        assert!(out.contains(n), "{n}: {out}");
    }
    no_secrets(&out);
    no_secrets(&err);
    let one = f.ok(&["profile", "show", "p1"]);
    assert!(one.contains("p1") && one.contains("proj1"), "{one}");
    assert!(
        !one.contains("p2") && !one.contains("full"),
        "only the named profile: {one}"
    );
    no_secrets(&one);
    let full = f.ok(&["profile", "show", "full"]);
    no_secrets(&full);
    let e = f.fail(&["profile", "show", "ghost"]);
    assert!(e.contains("ghost"), "{e}");
    assert!(f.audits().is_empty(), "show writes no audit");
}

#[test]
fn create_makes_an_empty_profile_and_rejects_a_duplicate() {
    let f = fx();
    f.ok(&["profile", "create", "newp"]);
    let v = f.json();
    let p = &v["profiles"]["newp"];
    assert!(p.is_object());
    assert!(p["projects"].as_array().is_none_or(|a| a.is_empty()));
    assert!(p["servers"].as_array().is_none_or(|a| a.is_empty()));
    assert!(config::load(&f.cfg, Some("newp")).is_ok());
    let e = f.fail(&["profile", "create", "newp"]);
    assert!(e.contains("newp"), "{e}");
    let e = f.fail(&["profile", "create", "p1"]);
    assert!(e.contains("p1"), "{e}");
}

#[test]
fn add_and_remove_project_canonicalize_relative_and_symlink_paths() {
    let f = fx();
    // relative path with .. segments, resolved against the process cwd
    let o = Command::new(BIN)
        .current_dir(f.d.path("proj2/sub"))
        .args([
            "--config",
            &f.cfg.display().to_string(),
            "--state-dir",
            &f.state.display().to_string(),
            "profile",
            "add-project",
            "p2",
            "../sub/..",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert_eq!(
        f.json()["profiles"]["p2"]["projects"],
        json!([canon(&f.d.path("proj2"))])
    );

    // symlink: stored canonicalized
    std::fs::create_dir_all(f.d.path("proj3")).unwrap();
    symlink(f.d.path("proj3"), f.d.path("link3")).unwrap();
    f.ok(&[
        "profile",
        "add-project",
        "p2",
        &f.d.path("link3").display().to_string(),
    ]);
    let projs = f.json()["profiles"]["p2"]["projects"].clone();
    assert!(
        projs
            .as_array()
            .unwrap()
            .contains(&json!(canon(&f.d.path("proj3")))),
        "{projs}"
    );
}

#[test]
fn add_project_symlink_to_other_profiles_dir_is_a_conflict_naming_it() {
    let f = fx();
    symlink(f.d.path("proj1"), f.d.path("link1")).unwrap();
    let e = f.fail(&[
        "profile",
        "add-project",
        "p2",
        &f.d.path("link1").display().to_string(),
    ]);
    assert!(e.contains("p1"), "names the other profile: {e}");
    let e = f.fail(&[
        "profile",
        "add-project",
        "p2",
        &f.d.path("proj1").display().to_string(),
    ]);
    assert!(e.contains("p1"), "{e}");
    assert!(f.audits().is_empty() && f.profile_edits().is_empty());
}

#[test]
fn add_project_is_idempotent_and_missing_profile_errors() {
    let f = fx();
    let p1 = f.d.path("proj1").display().to_string();
    let before = f.bytes();
    let o = f.run(&["profile", "add-project", "p1", &p1]);
    // no-op with a message or an error: either way, no duplicate and unchanged content
    assert_eq!(f.json(), serde_json::from_slice::<Value>(&before).unwrap());
    let _ = o;
    let e = f.fail(&["profile", "add-project", "ghost", &p1]);
    assert!(e.contains("ghost"), "{e}");
    assert!(
        f.json()["profiles"].get("ghost").is_none(),
        "a typo never creates a profile"
    );
}

#[test]
fn remove_project_works_and_errors_when_absent_or_profile_missing() {
    let f = fx();
    let p1 = f.d.path("proj1").display().to_string();
    let e = f.fail(&[
        "profile",
        "remove-project",
        "p1",
        &f.d.path("proj2").display().to_string(),
    ]);
    assert!(!e.is_empty());
    let e = f.fail(&["profile", "remove-project", "ghost", &p1]);
    assert!(e.contains("ghost"), "{e}");
    // via a symlink to the stored directory
    symlink(f.d.path("proj1"), f.d.path("link1")).unwrap();
    f.ok(&[
        "profile",
        "remove-project",
        "p1",
        &f.d.path("link1").display().to_string(),
    ]);
    assert_eq!(f.json()["profiles"]["p1"]["projects"], json!([]));
    f.fail(&["profile", "remove-project", "p1", &p1]);
}

#[test]
fn add_and_remove_server_and_reject_unknown() {
    let f = fx();
    f.ok(&["profile", "add-server", "p2", "b", "c"]);
    assert_eq!(f.json()["profiles"]["p2"]["servers"], json!(["b", "c"]));
    let e = f.fail(&["profile", "add-server", "p2", "nope"]);
    assert!(e.contains("nope"), "{e}");
    let e = f.fail(&["profile", "add-server", "p2", "a", "nope"]);
    assert!(e.contains("nope"), "{e}");
    let e = f.fail(&["profile", "add-server", "ghost", "a"]);
    assert!(e.contains("ghost"), "{e}");
    f.ok(&["profile", "remove-server", "p2", "b"]);
    assert_eq!(f.json()["profiles"]["p2"]["servers"], json!(["c"]));
    f.fail(&["profile", "remove-server", "ghost", "c"]);
    assert!(f.json()["profiles"].get("ghost").is_none());
}

#[test]
fn delete_refuses_non_empty_without_force_and_force_removes_only_that_profile() {
    let f = fx();
    for n in ["p1", "full"] {
        let e = f.fail(&["profile", "delete", n]);
        assert!(e.contains(n) || e.contains("force"), "{e}");
    }
    // empty profile deletes without --force
    f.ok(&["profile", "delete", "p2"]);
    assert!(f.json()["profiles"].get("p2").is_none());
    let servers_before = f.json()["servers"].clone();
    let out = f.ok(&["profile", "delete", "full", "--force"]);
    no_secrets(&out);
    assert!(out.contains("docs"), "before shows what was removed: {out}");
    let v = f.json();
    assert!(v["profiles"].get("full").is_none());
    assert_eq!(v["servers"], servers_before, "servers untouched");
    let rec = f.profile_edits();
    let last = rec.last().unwrap();
    assert_eq!(last["data"]["profile"], "full");
    assert!(
        last.to_string().contains("docs"),
        "audit records what was removed: {last}"
    );
    f.ok(&["profile", "delete", "p1", "--force"]);
    let e = f.fail(&["profile", "delete", "ghost", "--force"]);
    assert!(e.contains("ghost"), "{e}");
}

#[test]
fn common_add_and_remove() {
    let f = fx();
    f.ok(&["common", "add", "b", "c"]);
    assert_eq!(f.json()["common"], json!(["a", "b", "c"]));
    let e = f.fail(&["common", "add", "nope"]);
    assert!(e.contains("nope"), "{e}");
    f.ok(&["common", "remove", "b"]);
    assert_eq!(f.json()["common"], json!(["a", "c"]));
    let e = f.fail(&["common", "remove", "docs"]);
    assert!(!e.is_empty());
    let recs = f.profile_edits();
    assert!(recs.iter().all(|r| r["data"]["profile"] == "common"));
    assert_eq!(recs.len(), 2);
}

#[test]
fn other_keys_and_other_profiles_are_preserved() {
    let f = fx();
    let before = f.json();
    f.ok(&["profile", "add-server", "p2", "c"]);
    f.ok(&["profile", "create", "z"]);
    f.ok(&["common", "add", "b"]);
    let after = f.json();
    assert_eq!(after["servers"], before["servers"]);
    assert_eq!(
        after["profiles"]["p1"], before["profiles"]["p1"],
        "other profile kept"
    );
    assert_eq!(after["profiles"]["full"], before["profiles"]["full"]);
    let mut a = after.clone();
    let mut b = before.clone();
    for v in [&mut a, &mut b] {
        v.as_object_mut().unwrap().remove("profiles");
        v.as_object_mut().unwrap().remove("common");
    }
    assert_eq!(a, b);
}

#[test]
fn edits_are_audited_hash_linked_and_visible_in_mcp_log() {
    let f = fx();
    f.ok(&["profile", "add-server", "p2", "b"]);
    f.ok(&["profile", "create", "q"]);
    f.ok(&["common", "add", "c"]);
    let recs = f.profile_edits();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0]["data"]["profile"], "p2");
    assert!(recs[0]["data"]["op"].is_string());
    assert!(recs[0]["data"]["args"].to_string().contains("b"));
    assert!(recs[0]["data"]["pid"].is_u64());
    assert_eq!(recs[1]["data"]["profile"], "q");
    assert_eq!(recs[2]["data"]["profile"], "common");
    for t in recs.iter() {
        no_secrets(&t.to_string());
    }
    let files = f.audits();
    assert!(!files.is_empty());
    for file in &files {
        let o = Command::new(BIN)
            .args(["audit-verify", &file.display().to_string()])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", s(&o.stderr));
    }
    let sel = logview::read_audit(
        &f.state,
        None,
        &Filter {
            lines: 50,
            ..Default::default()
        },
        &|x: &str| x.to_string(),
    );
    assert!(sel.entries.iter().any(|e| e["kind"] == "profile-edit"));
    // failed edits and show leave no profile-edit
    f.fail(&["profile", "add-server", "p2", "nope"]);
    f.ok(&["profile", "show"]);
    assert_eq!(f.profile_edits().len(), 3);
}

#[test]
fn file_keeps_mode_0600_and_a_success_prints_the_restart_reminder() {
    let f = fx();
    let out = f.ok(&["profile", "add-server", "p2", "b"]);
    assert_eq!(
        std::fs::metadata(&f.cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(out.to_lowercase().contains("restart"), "{out}");
    no_secrets(&out);
    let lock = f.d.path("servers.json.lock");
    assert!(lock.is_file());
    f.ok(&["profile", "create", "w"]);
    assert_eq!(
        std::fs::metadata(&f.cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

// The fixture first carried an unknown top-level key and an unknown profile key. The
// gateway's loader rejects unknown keys (`deny_unknown_fields`), and the spec has every
// edit validated with that loader, so such a file is refused, unchanged, with no audit.
#[test]
fn a_file_the_loader_rejects_is_refused_unchanged() {
    let f = fx();
    let mut v = f.json();
    v["extra_top"] = json!({"keep": [1, 2, 3]});
    write600(&f.cfg, &serde_json::to_string_pretty(&v).unwrap());
    let e = f.fail(&["profile", "create", "z"]);
    assert!(e.contains("extra_top"), "{e}");
    no_secrets(&e);
    let e = f.fail(&["common", "add", "b"]);
    no_secrets(&e);
    assert!(f.audits().is_empty());
}
