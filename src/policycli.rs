//! `mcp-lazy-gateway policy`: show and edit the server-level `allow` / `deny` lists.
//!
//! A convenience and audit path, not an enforcement point: the gateway reads whatever the
//! file says. Edits take an exclusive `flock` on the sibling `<config>.lock`, read the file
//! with the loader's checks, change only `servers.<name>.allow` / `deny`, validate the
//! result with the gateway's own loader, write it atomically (0600 temp file, fsync,
//! rename) and append a hash-linked `policy-edit` record to a new audit file of the CLI in
//! the state dir. Output carries names, hosts and the policy lists only: never header,
//! env or argument values, url paths or queries.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::audit::{self, FileAudit};
use crate::config::{self, Config, HeaderValue, LoadOptions, ServerConfig, Transport};
use crate::hash::sha256_hex;
use crate::import::write_atomic;
use crate::log::ProfileLog;
use crate::scrub::Scrubber;

/// One `policy` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOp {
    Show(Option<String>),
    Deny(String, Vec<String>),
    Undeny(String, Vec<String>),
    Reset(String),
}

/// The lock file next to the config: `<config>.lock`.
pub fn lock_path(config: &Path) -> PathBuf {
    let mut name = config
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "servers.json".into());
    name.push(".lock");
    config.with_file_name(name)
}

/// An exclusive `flock` held until drop.
pub(crate) struct Lock(File);

impl Lock {
    pub(crate) fn take(config: &Path) -> Result<Self, String> {
        let path = lock_path(config);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| format!("cannot open the lock file {}: {}", path.display(), e.kind()))?;
        loop {
            // SAFETY: the descriptor is valid for the life of `file`.
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if r == 0 {
                return Ok(Self(file));
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("cannot lock {}: {}", path.display(), e.kind()));
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is valid; closing it would release the lock anyway.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(crate) fn list(v: &[String]) -> String {
    let items: Vec<String> = v.iter().map(|g| format!("{g:?}")).collect();
    format!("[{}]", items.join(", "))
}

fn allow_text(allow: Option<&[String]>) -> String {
    match allow {
        None => "(not set: every tool)".to_string(),
        Some(a) => list(a),
    }
}

fn where_text(s: &ServerConfig) -> String {
    match s.transport {
        Transport::Http => format!(
            "host {}",
            s.url
                .as_deref()
                .and_then(config::url_host)
                .unwrap_or("(unknown)")
        ),
        Transport::Stdio => "stdio".to_string(),
    }
}

fn describe(name: &str, s: &ServerConfig) -> String {
    format!(
        "{name}{}  {}\n  allow: {}\n  deny:  {}\n",
        if s.prod { " [PROD]" } else { "" },
        where_text(s),
        allow_text(s.allow.as_deref()),
        list(&s.deny)
    )
}

fn unknown_server(name: &str, cfg: &Config) -> String {
    let names: Vec<&str> = cfg.servers.keys().map(String::as_str).collect();
    format!(
        "unknown server {name:?}; servers: {}",
        if names.is_empty() {
            "(none)".to_string()
        } else {
            names.join(", ")
        }
    )
}

pub(crate) fn load(config_path: &Path, opts: LoadOptions) -> Result<(String, Config), String> {
    let text = config::read_text_checked(config_path).map_err(|e| e.to_string())?;
    let cfg = config::parse_config(&text, &config_path.display().to_string(), opts)
        .map_err(|e| format!("{e}; fix the file first"))?;
    Ok((text, cfg))
}

pub(crate) fn scrubber_for(cfg: &Config) -> Scrubber {
    let s = Scrubber::new();
    for srv in cfg.servers.values() {
        if let Some((_, q)) = srv.url.as_deref().and_then(|u| u.split_once('?')) {
            s.add_secret(q.split('#').next().unwrap_or(q));
        }
        for v in srv.headers.values() {
            if let HeaderValue::Literal(l) = v {
                s.add_secret(l);
            }
        }
    }
    s
}

/// Run a `policy` command. `Ok` is the text for stdout, `Err` the message for stderr.
pub fn run(
    config_path: &Path,
    state_dir: &Path,
    op: &PolicyOp,
    opts: LoadOptions,
) -> Result<String, String> {
    match op {
        PolicyOp::Show(server) => {
            let (_, cfg) = load(config_path, opts)?;
            let sc = scrubber_for(&cfg);
            let mut out = String::new();
            match server {
                Some(n) => {
                    let s = cfg.servers.get(n).ok_or_else(|| unknown_server(n, &cfg))?;
                    out.push_str(&describe(n, s));
                }
                None => {
                    for (n, s) in &cfg.servers {
                        out.push_str(&describe(n, s));
                    }
                    if cfg.servers.is_empty() {
                        out.push_str("no servers\n");
                    }
                }
            }
            Ok(sc.scrub(&out))
        }
        PolicyOp::Deny(server, globs) => edit(config_path, state_dir, server, "deny", globs, opts),
        PolicyOp::Undeny(server, globs) => {
            edit(config_path, state_dir, server, "undeny", globs, opts)
        }
        PolicyOp::Reset(server) => edit(config_path, state_dir, server, "reset", &[], opts),
    }
}

fn edit(
    config_path: &Path,
    state_dir: &Path,
    server: &str,
    op: &str,
    globs: &[String],
    opts: LoadOptions,
) -> Result<String, String> {
    if globs.iter().any(|g| g.is_empty()) {
        return Err("a glob must not be empty".into());
    }
    if (op == "deny" || op == "undeny") && globs.is_empty() {
        return Err(format!("policy {op}: name at least one glob"));
    }
    let _lock = Lock::take(config_path)?;
    let (text, cfg) = load(config_path, opts)?;
    let sc = scrubber_for(&cfg);
    let before = cfg
        .servers
        .get(server)
        .ok_or_else(|| unknown_server(server, &cfg))?;

    let mut deny = before.deny.clone();
    let mut notes = String::new();
    let mut changed: Vec<String> = Vec::new();
    match op {
        "deny" => {
            for g in globs {
                if deny.contains(g) || changed.contains(g) {
                    notes.push_str(&format!("{g:?} is already denied on {server}; no change\n"));
                } else {
                    deny.push(g.clone());
                    changed.push(g.clone());
                }
            }
        }
        "undeny" => {
            let absent: Vec<&String> = globs.iter().filter(|g| !deny.contains(g)).collect();
            if !absent.is_empty() {
                return Err(sc.scrub(&format!(
                    "{} not in the deny list of {server} (deny: {}); nothing changed",
                    absent
                        .iter()
                        .map(|g| format!("{g:?}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    list(&deny)
                )));
            }
            deny.retain(|d| !globs.contains(d));
            changed = globs.to_vec();
        }
        _ => {
            if before.allow.is_none() && deny.is_empty() {
                notes.push_str(&format!("{server} has no allow or deny list; no change\n"));
            } else {
                deny.clear();
                changed.push("*".into());
            }
        }
    }
    if changed.is_empty() {
        return Ok(sc.scrub(&notes));
    }

    // Change only servers.<name>.allow / deny of the file as it is.
    let mut root: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let entry = root
        .get_mut("servers")
        .and_then(|s| s.get_mut(server))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| unknown_server(server, &cfg))?;
    set_list(entry, "deny", Some(deny.as_slice()));
    if op == "reset" {
        set_list(entry, "allow", None);
    }
    let mut new_text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    new_text.push('\n');
    let new_cfg = config::parse_config(&new_text, &config_path.display().to_string(), opts)
        .map_err(|e| sc.scrub(&format!("the result would not load: {e}")))?;
    let after = &new_cfg.servers[server];

    // The audit file exists before the config changes: an edit that cannot be audited is
    // not made.
    let scrubber = Arc::new(sc);
    let log = Arc::new(ProfileLog::discard(scrubber.clone()));
    let mut extra = Map::new();
    extra.insert("source".into(), json!("cli"));
    extra.insert("command".into(), json!("policy"));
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
    let audited = audit.policy_edit(server, op, &changed);

    let mut out = notes;
    out.push_str(&format!(
        "policy {op} {server}\n  before: allow {} deny {}\n  after:  allow {} deny {}\n",
        allow_text(before.allow.as_deref()),
        list(&before.deny),
        allow_text(after.allow.as_deref()),
        list(&after.deny),
    ));
    out.push_str(&format!(
        "wrote {}; audit {}\n",
        config_path.display(),
        audit.path().display()
    ));
    let out = scrubber.scrub(&out);
    match audited {
        Ok(()) => Ok(out),
        Err(e) => Err(format!(
            "{out}the config was changed but the policy-edit record was not written: {e}"
        )),
    }
}

/// Set (or with `None` / an empty list remove) a string-list member of a server object.
fn set_list(entry: &mut Map<String, Value>, key: &str, v: Option<&[String]>) {
    match v {
        Some(l) if !l.is_empty() => {
            entry.insert(key.into(), json!(l));
        }
        _ => {
            entry.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_path_is_a_sibling() {
        assert_eq!(
            lock_path(Path::new("/x/y/servers.json")),
            PathBuf::from("/x/y/servers.json.lock")
        );
    }

    #[test]
    fn lists_render() {
        assert_eq!(list(&["a".into(), "b_*".into()]), r#"["a", "b_*"]"#);
        assert_eq!(allow_text(None), "(not set: every tool)");
        assert_eq!(allow_text(Some(Vec::<String>::new().as_slice())), "[]");
    }
}
