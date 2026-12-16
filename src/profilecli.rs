//! `mcp-lazy-gateway profile` and `mcp-lazy-gateway common`: show and edit the profiles
//! and the top-level `common` list of servers.json without anyone reading the file.
//!
//! The mechanics are those of the `policy` CLI ([`crate::policycli`]): an exclusive `flock`
//! on the sibling `<config>.lock`, the file read with the loader's checks, only the
//! `profiles` / `common` keys changed, the result validated with the gateway's own loader,
//! an atomic write (0600 temp file, fsync, rename) and a hash-linked `profile-edit` record
//! in a new audit file of the CLI in the state dir. Output carries profile names, project
//! directories and server names only: never header, env or argument values, url paths or
//! queries. The profile of a running gateway is pinned at its start, so every successful
//! edit ends with a reminder to restart the sessions.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::audit::{self, FileAudit};
use crate::config::{self, Config, LoadOptions, Profile};
use crate::hash::sha256_hex;
use crate::import::write_atomic;
use crate::log::ProfileLog;
use crate::policycli::{list, load, scrubber_for, Lock};
use crate::scrub::Scrubber;

/// One `profile` or `common` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileOp {
    Show(Option<String>),
    Create(String),
    AddProject(String, PathBuf),
    RemoveProject(String, PathBuf),
    AddServer(String, Vec<String>),
    RemoveServer(String, Vec<String>),
    Delete { name: String, force: bool },
    CommonAdd(Vec<String>),
    CommonRemove(Vec<String>),
}

/// Printed after every edit that changed the file.
pub const RESTART_REMINDER: &str =
    "note: a running gateway keeps the profile it started with; restart its sessions to apply this change\n";

fn unknown_profile(name: &str, cfg: &Config) -> String {
    let names: Vec<&str> = cfg.profiles.keys().map(String::as_str).collect();
    format!(
        "unknown profile {name:?}; profiles: {} (create one with `profile create {name}`)",
        if names.is_empty() {
            "(none)".to_string()
        } else {
            names.join(", ")
        }
    )
}

fn unknown_servers(names: &[&String], cfg: &Config) -> String {
    let known: Vec<&str> = cfg.servers.keys().map(String::as_str).collect();
    format!(
        "unknown server(s) {}; servers: {}; nothing changed",
        names
            .iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join(", "),
        if known.is_empty() {
            "(none)".to_string()
        } else {
            known.join(", ")
        }
    )
}

fn describe_profile(name: &str, p: &Profile, indent: &str) -> String {
    let mut out = format!(
        "{indent}{name}\n{indent}  projects: {}\n{indent}  servers:  {}\n",
        list(&p.projects),
        list(&p.servers)
    );
    for (srv, o) in &p.overrides {
        out.push_str(&format!(
            "{indent}  override {srv}: allow {} deny {}\n",
            o.allow.as_deref().map_or("(not set)".to_string(), list),
            o.deny.as_deref().map_or("(not set)".to_string(), list),
        ));
    }
    out
}

fn describe_common(cfg: &Config, indent: &str) -> String {
    format!("{indent}common: {}\n", list(&cfg.common))
}

/// The directory as the profile selector compares it: absolute (relative to the working
/// directory), then [`config::project_key`].
fn canonical_dir(dir: &Path) -> Result<String, String> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot read the working directory: {}", e.kind()))?
            .join(dir)
    };
    let key = config::project_key(&abs);
    key.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{} is not valid UTF-8", key.display()))
}

/// Run a `profile` / `common` command. `Ok` is the text for stdout, `Err` the message for
/// stderr.
pub fn run(
    config_path: &Path,
    state_dir: &Path,
    op: &ProfileOp,
    opts: LoadOptions,
) -> Result<String, String> {
    if let ProfileOp::Show(name) = op {
        let (_, cfg) = load(config_path, opts)?;
        let sc = scrubber_for(&cfg);
        let mut out = String::new();
        match name {
            Some(n) => {
                let p = cfg
                    .profiles
                    .get(n)
                    .ok_or_else(|| unknown_profile(n, &cfg))?;
                out.push_str(&describe_profile(n, p, ""));
            }
            None => {
                for (n, p) in &cfg.profiles {
                    out.push_str(&describe_profile(n, p, ""));
                }
                if cfg.profiles.is_empty() {
                    out.push_str("no profiles\n");
                }
                out.push_str(&describe_common(&cfg, ""));
            }
        }
        return Ok(sc.scrub(&out));
    }
    edit(config_path, state_dir, op, opts)
}

/// What an operation did to the raw JSON.
struct Change {
    /// Arguments recorded in the audit (canonical dirs, server names, `--force`).
    args: Vec<String>,
    /// Messages for parts that changed nothing.
    notes: String,
    /// For `delete`: the profile as it was.
    removed: Option<Value>,
}

impl Change {
    fn is_empty(&self) -> bool {
        self.args.is_empty() && self.removed.is_none()
    }
}

fn op_name(op: &ProfileOp) -> (&'static str, &'static str) {
    match op {
        ProfileOp::Show(_) => ("profile", "show"),
        ProfileOp::Create(_) => ("profile", "create"),
        ProfileOp::AddProject(..) => ("profile", "add-project"),
        ProfileOp::RemoveProject(..) => ("profile", "remove-project"),
        ProfileOp::AddServer(..) => ("profile", "add-server"),
        ProfileOp::RemoveServer(..) => ("profile", "remove-server"),
        ProfileOp::Delete { .. } => ("profile", "delete"),
        ProfileOp::CommonAdd(_) => ("common", "add"),
        ProfileOp::CommonRemove(_) => ("common", "remove"),
    }
}

/// The profile (or `"common"`) an operation edits.
fn target(op: &ProfileOp) -> &str {
    match op {
        ProfileOp::Show(_) | ProfileOp::CommonAdd(_) | ProfileOp::CommonRemove(_) => "common",
        ProfileOp::Create(n)
        | ProfileOp::AddProject(n, _)
        | ProfileOp::RemoveProject(n, _)
        | ProfileOp::AddServer(n, _)
        | ProfileOp::RemoveServer(n, _)
        | ProfileOp::Delete { name: n, .. } => n.as_str(),
    }
}

fn invalid_name(n: &str) -> String {
    format!("profile name {n:?} is not valid (lowercase letters, digits, `_`, `-`; at most 64)")
}

fn check_names(verb: &str, names: &[String]) -> Result<(), String> {
    if names.is_empty() {
        return Err(format!("{verb}: name at least one server"));
    }
    if names.iter().any(|n| n.is_empty()) {
        return Err("a server name must not be empty".into());
    }
    Ok(())
}

fn edit(
    config_path: &Path,
    state_dir: &Path,
    op: &ProfileOp,
    opts: LoadOptions,
) -> Result<String, String> {
    let (cmd, verb) = op_name(op);
    let target = target(op).to_string();
    match op {
        ProfileOp::AddServer(_, s)
        | ProfileOp::RemoveServer(_, s)
        | ProfileOp::CommonAdd(s)
        | ProfileOp::CommonRemove(s) => check_names(&format!("{cmd} {verb}"), s)?,
        ProfileOp::Create(n) if !config::valid_name(n) => return Err(invalid_name(n)),
        _ => {}
    }
    // Resolve the directory before taking the lock: it does not depend on the file.
    let dir = match op {
        ProfileOp::AddProject(_, d) | ProfileOp::RemoveProject(_, d) => {
            let c = canonical_dir(d)?;
            if matches!(op, ProfileOp::AddProject(..)) && !Path::new(&c).is_dir() {
                return Err(format!("{c} is not a directory; nothing changed"));
            }
            Some(c)
        }
        _ => None,
    };

    let _lock = Lock::take(config_path)?;
    let (text, cfg) = load(config_path, opts)?;
    let sc = scrubber_for(&cfg);
    let is_common = cmd == "common";
    if !is_common && !matches!(op, ProfileOp::Create(_)) && !cfg.profiles.contains_key(&target) {
        return Err(sc.scrub(&unknown_profile(&target, &cfg)));
    }

    let mut root: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let obj = root
        .as_object_mut()
        .ok_or("the config is not a JSON object")?;
    let change = apply(op, &cfg, obj, dir.as_deref()).map_err(|e| sc.scrub(&e))?;
    if change.is_empty() {
        return Ok(sc.scrub(&change.notes));
    }

    let mut new_text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    new_text.push('\n');
    let new_cfg = config::parse_config(&new_text, &config_path.display().to_string(), opts)
        .map_err(|e| sc.scrub(&format!("the result would not load: {e}; nothing changed")))?;

    let before = if is_common {
        describe_common(&cfg, "    ")
    } else {
        match cfg.profiles.get(&target) {
            Some(p) => describe_profile(&target, p, "    "),
            None => "    (none)\n".to_string(),
        }
    };
    let after = if is_common {
        describe_common(&new_cfg, "    ")
    } else {
        match new_cfg.profiles.get(&target) {
            Some(p) => describe_profile(&target, p, "    "),
            None => "    (deleted)\n".to_string(),
        }
    };

    // The audit file exists before the config changes: an edit that cannot be audited is
    // not made.
    let scrubber: Arc<Scrubber> = Arc::new(sc);
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    let mut extra = Map::new();
    extra.insert("source".into(), json!("cli"));
    extra.insert("command".into(), json!(cmd));
    let audit = FileAudit::create_with(
        state_dir,
        &audit::file_name(),
        None,
        &sha256_hex(text.as_bytes()),
        extra,
        scrubber.clone(),
        log,
    )
    .map_err(|e| {
        format!(
            "cannot create the audit file in {}: {}; nothing changed",
            state_dir.display(),
            e.kind()
        )
    })?;
    write_atomic(config_path, &new_text)?;
    let flip = fallback_flip(&cfg, &new_cfg);
    let audited = audit.profile_edit(
        &target,
        verb,
        &change.args,
        change.removed,
        flip.map(Flip::as_str),
    );

    let mut out = change.notes;
    let head = if is_common {
        format!("common {verb}")
    } else {
        format!("profile {verb} {target}")
    };
    out.push_str(&format!("{head}\n  before:\n{before}  after:\n{after}"));
    out.push_str(&format!(
        "wrote {}; audit {}\n",
        config_path.display(),
        audit.path().display()
    ));
    if let Some(f) = flip {
        out.push_str(&flip_warning(f, &new_cfg));
    }
    out.push_str(RESTART_REMINDER);
    let out = scrubber.scrub(&out);
    match audited {
        Ok(()) => Ok(out),
        Err(e) => Err(format!(
            "{out}the config was changed but the profile-edit record was not written: {e}"
        )),
    }
}

/// A change of the loader's fallback for sessions that match no profile: a config with
/// neither profiles nor `common` exposes every server, otherwise such sessions see only
/// `common`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flip {
    /// Unmatched sessions went from `common` only to every server.
    Widened,
    /// Unmatched sessions went from every server to `common` only.
    Narrowed,
}

impl Flip {
    /// The value of the `fallback` field of the `profile-edit` audit record.
    pub fn as_str(self) -> &'static str {
        match self {
            Flip::Widened => "widened",
            Flip::Narrowed => "narrowed",
        }
    }
}

fn fallback_on(cfg: &Config) -> bool {
    cfg.profiles.is_empty() && cfg.common.is_empty()
}

/// Whether the edit from `before` to `after` flipped the fallback; `None` when it did not.
pub fn fallback_flip(before: &Config, after: &Config) -> Option<Flip> {
    match (fallback_on(before), fallback_on(after)) {
        (false, true) => Some(Flip::Widened),
        (true, false) => Some(Flip::Narrowed),
        _ => None,
    }
}

/// The `WARNING:` line for a flip; server names only.
fn flip_warning(flip: Flip, after: &Config) -> String {
    let list = |names: Vec<&str>| {
        if names.is_empty() {
            "(none)".to_string()
        } else {
            names.join(", ")
        }
    };
    match flip {
        Flip::Widened => {
            let mut names: Vec<&str> = after.servers.keys().map(String::as_str).collect();
            names.sort_unstable();
            format!(
                "WARNING: sessions that match no profile now see every server: {}; changes apply after a session restart\n",
                list(names)
            )
        }
        Flip::Narrowed => {
            let mut kept: Vec<&str> = after.common.iter().map(String::as_str).collect();
            kept.sort_unstable();
            let mut lost: Vec<&str> = after
                .servers
                .keys()
                .map(String::as_str)
                .filter(|n| !kept.contains(n))
                .collect();
            lost.sort_unstable();
            format!(
                "WARNING: sessions that match no profile no longer see every server; they lose: {}; they still see only common: {}; changes apply after a session restart\n",
                list(lost),
                list(kept)
            )
        }
    }
}

/// The `profiles.<name>` object of the raw config.
fn raw_profile<'a>(
    obj: &'a mut Map<String, Value>,
    name: &str,
) -> Result<&'a mut Map<String, Value>, String> {
    obj.get_mut("profiles")
        .and_then(|p| p.get_mut(name))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| format!("profile {name:?} is not an object in the file"))
}

/// The string list `key` of a raw object, created empty when missing.
fn raw_list<'a>(o: &'a mut Map<String, Value>, key: &str) -> Result<&'a mut Vec<Value>, String> {
    o.entry(key.to_string())
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| format!("`{key}` is not a list in the file"))
}

/// A member counts as content unless it is null or an empty list or object.
fn has_content(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

fn add_servers(
    have: &[String],
    names: &[String],
    cfg: &Config,
    whose: &str,
    raw: &mut Vec<Value>,
) -> Result<Change, String> {
    let unknown: Vec<&String> = names
        .iter()
        .filter(|n| !cfg.servers.contains_key(*n))
        .collect();
    if !unknown.is_empty() {
        return Err(unknown_servers(&unknown, cfg));
    }
    let mut args: Vec<String> = Vec::new();
    let mut notes = String::new();
    for n in names {
        if have.contains(n) || args.contains(n) {
            notes.push_str(&format!("{n:?} is already in {whose}; no change\n"));
        } else {
            raw.push(json!(n));
            args.push(n.clone());
        }
    }
    Ok(Change {
        args,
        notes,
        removed: None,
    })
}

fn remove_servers(
    have: &[String],
    names: &[String],
    whose: &str,
    raw: &mut Vec<Value>,
) -> Result<Change, String> {
    let absent: Vec<String> = names
        .iter()
        .filter(|n| !have.contains(n))
        .map(|n| format!("{n:?}"))
        .collect();
    if !absent.is_empty() {
        return Err(format!(
            "{} not in {whose} ({}); nothing changed",
            absent.join(", "),
            list(have)
        ));
    }
    raw.retain(|v| !v.as_str().is_some_and(|s| names.iter().any(|n| n == s)));
    let mut args: Vec<String> = Vec::new();
    for n in names {
        if !args.contains(n) {
            args.push(n.clone());
        }
    }
    Ok(Change {
        args,
        notes: String::new(),
        removed: None,
    })
}

fn apply(
    op: &ProfileOp,
    cfg: &Config,
    obj: &mut Map<String, Value>,
    dir: Option<&str>,
) -> Result<Change, String> {
    let none = |args: Vec<String>| Change {
        args,
        notes: String::new(),
        removed: None,
    };
    match op {
        ProfileOp::Show(_) => Ok(none(vec![])),
        ProfileOp::Create(name) => {
            if cfg.profiles.contains_key(name) {
                return Err(format!("profile {name:?} already exists; nothing changed"));
            }
            let profiles = obj
                .entry("profiles".to_string())
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("`profiles` is not an object in the file")?;
            profiles.insert(name.clone(), json!({"projects": [], "servers": []}));
            Ok(none(vec![name.clone()]))
        }
        ProfileOp::AddProject(name, _) => {
            let dir = dir.ok_or("no directory")?;
            let key = PathBuf::from(dir);
            for (pn, p) in &cfg.profiles {
                for proj in &p.projects {
                    if config::project_key(Path::new(proj)) != key {
                        continue;
                    }
                    if pn == name {
                        return Ok(Change {
                            args: vec![],
                            notes: format!(
                                "{dir} is already a project of profile {name:?} (as {proj:?}); no change\n"
                            ),
                            removed: None,
                        });
                    }
                    return Err(format!(
                        "{dir} is already a project of profile {pn:?} (as {proj:?}); a project belongs to one profile: run `profile remove-project {pn} {proj}` first; nothing changed"
                    ));
                }
            }
            raw_list(raw_profile(obj, name)?, "projects")?.push(json!(dir));
            Ok(none(vec![dir.to_string()]))
        }
        ProfileOp::RemoveProject(name, _) => {
            let dir = dir.ok_or("no directory")?;
            let key = PathBuf::from(dir);
            let matches = |proj: &str| proj == dir || config::project_key(Path::new(proj)) == key;
            let p = &cfg.profiles[name];
            if !p.projects.iter().any(|proj| matches(proj)) {
                return Err(format!(
                    "{dir} is not a project of profile {name:?} (projects: {}); nothing changed",
                    list(&p.projects)
                ));
            }
            raw_list(raw_profile(obj, name)?, "projects")?
                .retain(|v| !v.as_str().is_some_and(&matches));
            Ok(none(vec![dir.to_string()]))
        }
        ProfileOp::AddServer(name, names) => {
            let have = cfg.profiles[name].servers.clone();
            let raw = raw_list(raw_profile(obj, name)?, "servers")?;
            add_servers(&have, names, cfg, &format!("profile {name:?}"), raw)
        }
        ProfileOp::RemoveServer(name, names) => {
            let have = cfg.profiles[name].servers.clone();
            let raw = raw_list(raw_profile(obj, name)?, "servers")?;
            remove_servers(&have, names, &format!("profile {name:?}"), raw)
        }
        ProfileOp::Delete { name, force } => {
            let raw = Value::Object(raw_profile(obj, name)?.clone());
            let non_empty = raw.as_object().is_some_and(|o| o.values().any(has_content));
            if non_empty && !force {
                return Err(format!(
                    "profile {name:?} is not empty:\n{}refusing to delete it without --force; nothing changed",
                    describe_profile(name, &cfg.profiles[name], "  ")
                ));
            }
            obj.get_mut("profiles")
                .and_then(Value::as_object_mut)
                .ok_or("`profiles` is not an object in the file")?
                .remove(name);
            Ok(Change {
                args: if *force {
                    vec!["--force".into()]
                } else {
                    vec![]
                },
                notes: String::new(),
                removed: Some(raw),
            })
        }
        ProfileOp::CommonAdd(names) => {
            let raw = raw_list(obj, "common")?;
            add_servers(&cfg.common, names, cfg, "common", raw)
        }
        ProfileOp::CommonRemove(names) => {
            let raw = raw_list(obj, "common")?;
            remove_servers(&cfg.common, names, "common", raw)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_detection() {
        assert!(!has_content(&json!([])));
        assert!(!has_content(&json!({})));
        assert!(!has_content(&Value::Null));
        assert!(has_content(&json!(["x"])));
        assert!(has_content(&json!({"docs": {}})));
    }

    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const URL_CANARY: &str = "canary-flip-path-1"; // gitleaks:allow
    const QUERY_CANARY: &str = "canary-flip-query-2"; // gitleaks:allow
    const HEADER_CANARY: &str = "Bearer canary-flip-header-3"; // gitleaks:allow
    const ENV_CANARY: &str = "canary-flip-env-4"; // gitleaks:allow

    struct Fx {
        dir: PathBuf,
        cfg: PathBuf,
        state: PathBuf,
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn servers() -> Value {
        json!({
            "zeta": {"transport": "stdio", "command": "example-cmd", "env": {"TOKEN": ENV_CANARY}},
            "alpha": {"transport": "stdio", "command": "example-cmd"},
            "docs": {
                "transport": "http",
                "url": format!("https://mcp.example.com/{URL_CANARY}?key={QUERY_CANARY}"),
                "headers": {"Authorization": HEADER_CANARY},
                "prod": true
            }
        })
    }

    fn fx(root: Value) -> Fx {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mlg-flip-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir); // stale leftover from an earlier run with a reused pid
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("servers.json");
        std::fs::write(&cfg, serde_json::to_string_pretty(&root).unwrap()).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let state = dir.join("state");
        Fx { dir, cfg, state }
    }

    impl Fx {
        fn run(&self, op: ProfileOp) -> String {
            run(&self.cfg, &self.state, &op, LoadOptions::default()).unwrap()
        }
        /// The `profile-edit` records, in order.
        fn edits(&self) -> Vec<Value> {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&self.state)
                .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
                .unwrap_or_default();
            files.sort();
            let mut out = vec![];
            for f in files {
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

    fn warning_lines(out: &str) -> Vec<&str> {
        out.lines().filter(|l| l.starts_with("WARNING:")).collect()
    }

    fn assert_no_flip(f: &Fx, out: &str) {
        assert!(warning_lines(out).is_empty(), "{out}");
        let recs = f.edits();
        let last = recs.last().expect("an audit record");
        assert!(
            last["data"].get("fallback").is_none_or(Value::is_null),
            "{last}"
        );
    }

    fn assert_widened(f: &Fx, out: &str, names: &str) {
        let w = warning_lines(out);
        assert_eq!(w.len(), 1, "{out}");
        assert!(
            w[0].contains(&format!(
                "sessions that match no profile now see every server: {names}"
            )),
            "{}",
            w[0]
        );
        assert!(w[0].contains("restart"), "{}", w[0]);
        assert_eq!(f.edits().last().unwrap()["data"]["fallback"], "widened");
    }

    fn assert_narrowed(f: &Fx, out: &str, lost: &str, kept: &str) {
        let w = warning_lines(out);
        assert_eq!(w.len(), 1, "{out}");
        assert!(
            w[0].contains(&format!(
                "sessions that match no profile no longer see every server; they lose: {lost}; they still see only common: {kept};"
            )),
            "{}",
            w[0]
        );
        assert!(w[0].contains("restart"), "{}", w[0]);
        assert_eq!(f.edits().last().unwrap()["data"]["fallback"], "narrowed");
    }

    fn assert_clean(t: &str) {
        for c in [URL_CANARY, QUERY_CANARY, HEADER_CANARY, ENV_CANARY] {
            assert!(!t.contains(c), "leaked {c}: {t}");
        }
    }

    #[test]
    fn flip_function_covers_all_transitions() {
        let parse =
            |v: Value| config::parse_config(&v.to_string(), "t", LoadOptions::default()).unwrap();

        let off = parse(json!({"servers": servers(), "common": ["alpha"]}));
        let on = parse(json!({"servers": servers()}));
        assert_eq!(fallback_flip(&off, &on), Some(Flip::Widened));
        assert_eq!(fallback_flip(&on, &off), Some(Flip::Narrowed));
        assert_eq!(fallback_flip(&on, &on), None);
        assert_eq!(fallback_flip(&off, &off), None);
        assert_eq!(Flip::Widened.as_str(), "widened");
        assert_eq!(Flip::Narrowed.as_str(), "narrowed");
    }

    #[test]
    fn deleting_the_last_profile_with_empty_common_widens() {
        let f =
            fx(json!({"servers": servers(), "profiles": {"p": {"projects": [], "servers": []}}}));
        let out = f.run(ProfileOp::Delete {
            name: "p".into(),
            force: false,
        });
        assert_widened(&f, &out, "alpha, docs, zeta");
        assert!(out.contains(RESTART_REMINDER));
        assert_clean(&out);
        assert_clean(&serde_json::to_string(&f.edits()).unwrap());
    }

    #[test]
    fn removing_the_last_common_entry_without_profiles_widens() {
        let f = fx(json!({"servers": servers(), "common": ["alpha"]}));
        let out = f.run(ProfileOp::CommonRemove(vec!["alpha".into()]));
        assert_widened(&f, &out, "alpha, docs, zeta");
    }

    #[test]
    fn first_profile_create_on_an_empty_config_narrows() {
        let f = fx(json!({"servers": servers()}));
        let out = f.run(ProfileOp::Create("p".into()));
        assert_narrowed(&f, &out, "alpha, docs, zeta", "(none)");
        assert_clean(&out);
    }

    #[test]
    fn first_common_add_on_an_empty_config_narrows() {
        let f = fx(json!({"servers": servers()}));
        let out = f.run(ProfileOp::CommonAdd(vec!["alpha".into()]));
        assert_narrowed(&f, &out, "docs, zeta", "alpha");
    }

    #[test]
    fn forced_delete_of_the_last_non_empty_profile_widens() {
        let f = fx(json!({
            "servers": servers(),
            "profiles": {"p": {"projects": [], "servers": ["alpha", "docs"]}}
        }));
        let out = f.run(ProfileOp::Delete {
            name: "p".into(),
            force: true,
        });
        assert_widened(&f, &out, "alpha, docs, zeta");
        let root: Value = serde_json::from_str(&std::fs::read_to_string(&f.cfg).unwrap()).unwrap();
        assert!(root["profiles"].as_object().is_none_or(|m| m.is_empty()));
    }

    #[test]
    fn common_remove_of_several_entries_emptying_it_widens() {
        let f = fx(json!({"servers": servers(), "common": ["alpha", "zeta"]}));
        let out = f.run(ProfileOp::CommonRemove(vec!["alpha".into(), "zeta".into()]));
        assert_widened(&f, &out, "alpha, docs, zeta");
    }

    #[test]
    fn partial_common_remove_does_not_flip() {
        let f = fx(json!({"servers": servers(), "common": ["alpha", "zeta"]}));
        let out = f.run(ProfileOp::CommonRemove(vec!["alpha".into()]));
        assert_no_flip(&f, &out);
    }

    #[test]
    fn profile_create_with_common_entries_does_not_flip() {
        let f = fx(json!({"servers": servers(), "common": ["alpha"]}));
        let out = f.run(ProfileOp::Create("p".into()));
        assert_no_flip(&f, &out);
        assert!(out.contains(RESTART_REMINDER));
    }

    #[test]
    fn deleting_one_of_two_profiles_does_not_flip() {
        let f = fx(json!({
            "servers": servers(),
            "profiles": {"p": {"projects": [], "servers": []}, "q": {"projects": [], "servers": []}}
        }));
        let out = f.run(ProfileOp::Delete {
            name: "p".into(),
            force: false,
        });
        assert_no_flip(&f, &out);
    }

    #[test]
    fn ordinary_edit_prints_no_warning_and_no_flip_field() {
        let f = fx(json!({
            "servers": servers(),
            "common": ["alpha"],
            "profiles": {"p": {"projects": [], "servers": []}}
        }));
        let out = f.run(ProfileOp::AddServer("p".into(), vec!["zeta".into()]));
        assert!(!out.contains("WARNING"), "{out}");
        assert_no_flip(&f, &out);
        let rec = &f.edits()[0];
        assert!(rec["data"].get("fallback").is_none(), "{rec}");
    }

    #[test]
    fn the_flip_edit_is_applied_and_each_flip_is_recorded() {
        let f = fx(json!({"servers": servers(), "common": ["alpha"]}));
        f.run(ProfileOp::CommonRemove(vec!["alpha".into()]));
        // audit file names have one-second resolution; wait for a new second
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let root: Value = serde_json::from_str(&std::fs::read_to_string(&f.cfg).unwrap()).unwrap();
        assert!(root["common"].as_array().is_none_or(|a| a.is_empty()));
        f.run(ProfileOp::Create("p".into()));
        let recs = f.edits();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0]["data"]["fallback"], "widened");
        assert_eq!(recs[1]["data"]["fallback"], "narrowed");
        assert_eq!(recs[0]["data"]["profile"], "common");
        assert_eq!(recs[1]["data"]["profile"], "p");
    }

    #[test]
    fn widen_on_a_config_without_servers_lists_none() {
        let f = fx(json!({"servers": {}, "profiles": {"p": {"projects": [], "servers": []}}}));
        let out = f.run(ProfileOp::Delete {
            name: "p".into(),
            force: false,
        });
        assert_widened(&f, &out, "(none)");
    }

    #[test]
    fn canonical_dir_resolves_dots() {
        assert_eq!(canonical_dir(Path::new("/")).unwrap(), "/");
        let c = canonical_dir(Path::new("/nonexistent-mlg/a/../b")).unwrap();
        assert_eq!(c, "/nonexistent-mlg/b");
    }
}
