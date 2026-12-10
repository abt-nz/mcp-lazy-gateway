//! Configuration: shape, validation, secure loading and hot reload.
//!
//! The file is opened once, the opened descriptor is checked (regular file, owned by the
//! effective uid, no group/world access) and the content is parsed from that descriptor.
//! A [`Snapshot`] is immutable; a [`Reloader`] swaps snapshots when the change key moves.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Deserialize;

use crate::policy;

/// Upper bound on the config file size we are willing to read.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {reason}")]
    Io { path: String, reason: String },
    #[error("refusing config {path}: {reason}")]
    Insecure { path: String, reason: String },
    #[error("invalid config {path}: {reason}")]
    Parse { path: String, reason: String },
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("profile error: {0}")]
    Profile(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Http,
    Stdio,
}

/// A header value command: argv (no shell) whose stdout is the value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderCommand {
    pub command: Vec<String>,
    #[serde(default)]
    pub ttl_s: Option<u64>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
}

/// A header value: a literal string or a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderValue {
    Literal(String),
    Command(HeaderCommand),
}

impl<'de> Deserialize<'de> for HeaderValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let v = serde_json::Value::deserialize(d)?;
        match v {
            serde_json::Value::String(s) => Ok(HeaderValue::Literal(s)),
            serde_json::Value::Object(map) => {
                if !map.contains_key("command") {
                    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
                    keys.sort_unstable();
                    return Err(D::Error::custom(format!(
                        "a header value object needs a `command` key (an argv array); found keys: {}",
                        keys.join(", ")
                    )));
                }
                let cmd: HeaderCommand = serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(|e| {
                        D::Error::custom(format!(
                            "invalid header command: {}",
                            redact_serde_message(&e.to_string())
                        ))
                    })?;
                Ok(HeaderValue::Command(cmd))
            }
            _ => Err(D::Error::custom(
                "a header value must be a string or an object with a `command` argv array",
            )),
        }
    }
}

/// Replace every double-quoted segment of a serde message with `"<redacted>"`, so a
/// secret value that serde would echo back (`invalid type: string "..."`) never reaches
/// an error message. Field names are backtick-quoted by serde and stay readable.
pub fn redact_serde_message(msg: &str) -> String {
    // `unknown variant `<value>`` echoes a value of the file in backticks.
    let mut owned = msg.to_string();
    const VARIANT: &str = "unknown variant `";
    if let Some(i) = owned.find(VARIANT) {
        let start = i + VARIANT.len();
        if let Some(len) = owned[start..].find('`') {
            owned.replace_range(start..start + len, "<redacted>");
        }
    }
    let msg = owned.as_str();
    let mut out = String::with_capacity(msg.len());
    let mut in_quote = false;
    let mut escaped = false;
    for c in msg.chars() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_quote = false;
                out.push_str("<redacted>\"");
            }
        } else {
            out.push(c);
            if c == '"' {
                in_quote = true;
            }
        }
    }
    if in_quote {
        out.push_str("<redacted>\"");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub transport: Transport,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderValue>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub tool_timeouts: BTreeMap<String, u64>,
    #[serde(default)]
    pub prod: bool,
    /// Tool allow list. Missing: every tool of a non-prod server, nothing of a prod server.
    /// Present (even empty): exactly what it lists.
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub deny: Vec<String>,
    /// Reserved for v2 (pinned tools); accepted and ignored.
    #[serde(default)]
    pub pin: Option<serde_json::Value>,
}

/// Per-server policy override of a profile. It can only narrow the server policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub deny: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, Override>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

/// Server and profile names: `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first_ok
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// The authority part of an http(s) URL (between the scheme and the first `/`, `?`, `#`).
fn url_authority(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// True if the URL authority carries userinfo (`user[:pass]@host`).
fn url_has_userinfo(url: &str) -> Option<bool> {
    url_authority(url).map(|a| a.contains('@'))
}

/// The host of an http(s) URL, without port, userinfo, path or query. `None` if the URL
/// has no http(s) scheme or the host is empty.
pub fn url_host(url: &str) -> Option<&str> {
    let auth = url_authority(url)?;
    let auth = auth.rsplit('@').next().unwrap_or(auth);
    let host = if auth.starts_with('[') {
        let end = auth.find(']')?;
        &auth[..end + 1]
    } else {
        auth.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host == "[]" {
        None
    } else {
        Some(host)
    }
}

impl Config {
    /// Structural validation of the whole config.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (name, s) in &self.servers {
            validate_server(name, s)
                .map_err(|e| ConfigError::Invalid(format!("server {name:?}: {e}")))?;
        }
        for (pname, p) in &self.profiles {
            if !valid_name(pname) {
                return Err(ConfigError::Invalid(format!(
                    "profile name {pname:?} is not valid"
                )));
            }
            for sn in &p.servers {
                if !self.servers.contains_key(sn) {
                    return Err(ConfigError::Invalid(format!(
                        "profile {pname:?} refers to unknown server {sn:?}"
                    )));
                }
            }
            for sn in p.overrides.keys() {
                if !p.servers.contains(sn) {
                    return Err(ConfigError::Invalid(format!(
                        "profile {pname:?} overrides server {sn:?} that is not in its servers list"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn validate_server(name: &str, s: &ServerConfig) -> Result<(), String> {
    if !valid_name(name) {
        return Err("name must match ^[a-z0-9][a-z0-9_-]{0,63}$".into());
    }
    match s.transport {
        Transport::Http => {
            let url = s.url.as_deref().ok_or("transport http requires url")?;
            match url_has_userinfo(url) {
                None => return Err("url must start with http:// or https://".into()),
                Some(true) => return Err("url must not contain userinfo (user:password@)".into()),
                Some(false) => {}
            }
            if url_host(url).is_none() {
                return Err("url has an empty host".into());
            }
            if s.command.is_some() || !s.args.is_empty() || !s.env.is_empty() {
                return Err("command, args and env are only valid for transport stdio".into());
            }
        }
        Transport::Stdio => {
            match s.command.as_deref() {
                None | Some("") => {
                    return Err("transport stdio requires a non-empty command".into())
                }
                Some(_) => {}
            }
            if s.url.is_some() || !s.headers.is_empty() {
                return Err("url and headers are only valid for transport http".into());
            }
        }
    }
    for (h, v) in &s.headers {
        let ok = !h.is_empty() && h.bytes().all(|c| c.is_ascii_graphic() && c != b':');
        if !ok {
            return Err(format!("invalid header name {h:?}"));
        }
        if let HeaderValue::Command(c) = v {
            if c.command.is_empty() || c.command[0].is_empty() {
                return Err(format!("header {h:?}: command must be a non-empty argv"));
            }
            if c.timeout_s == Some(0) {
                return Err(format!("header {h:?}: timeout_s must be positive"));
            }
        }
    }
    if s.timeout_s == Some(0) || s.tool_timeouts.values().any(|t| *t == 0) {
        return Err("timeouts must be positive".into());
    }
    if s.prod {
        if let Some(g) = s.allow.iter().flatten().find(|a| policy::has_glob(a)) {
            return Err(format!(
                "prod server: allow entries must be exact tool names, got glob {g:?}"
            ));
        }
    }
    Ok(())
}

/// Identity of a config file version: (mtime_ns, size, inode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeKey {
    pub mtime_ns: i128,
    pub size: u64,
    pub inode: u64,
}

/// An immutable, validated configuration with the resolved active profile.
#[derive(Debug)]
pub struct Snapshot {
    pub config: Config,
    pub profile: Option<String>,
    pub key: ChangeKey,
    /// Hex SHA-256 of the config file text this snapshot was parsed from.
    pub hash: String,
}

impl Snapshot {
    /// Names of servers visible in the active profile (all servers if no profiles exist).
    pub fn visible_server_names(&self) -> Vec<&str> {
        match self
            .profile
            .as_deref()
            .and_then(|p| self.config.profiles.get(p))
        {
            Some(p) => {
                let mut seen = BTreeSet::new();
                p.servers
                    .iter()
                    .filter(|s| seen.insert(s.as_str()))
                    .map(String::as_str)
                    .collect()
            }
            None => self.config.servers.keys().map(String::as_str).collect(),
        }
    }

    /// A server by name, only if visible in the active profile.
    pub fn server(&self, name: &str) -> Option<&ServerConfig> {
        if self.visible_server_names().contains(&name) {
            self.config.servers.get(name)
        } else {
            None
        }
    }

    /// Effective permission of a tool call (false for unknown or invisible servers).
    pub fn is_allowed(&self, server: &str, tool: &str) -> bool {
        let Some(s) = self.server(server) else {
            return false;
        };
        let ov = self
            .profile
            .as_deref()
            .and_then(|p| self.config.profiles.get(p))
            .and_then(|p| p.overrides.get(server));
        policy::is_allowed(s, ov, tool)
    }
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Open once, fstat the descriptor, enforce ownership and mode.
pub fn open_checked(path: &Path) -> Result<(File, ChangeKey), ConfigError> {
    let p = path.display().to_string();
    // O_NONBLOCK so that opening a FIFO or device fails fast (the fstat below rejects it)
    // instead of blocking the gateway.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| ConfigError::Io {
            path: p.clone(),
            reason: e.kind().to_string(),
        })?;
    let meta = file.metadata().map_err(|e| ConfigError::Io {
        path: p.clone(),
        reason: e.kind().to_string(),
    })?;
    let insecure = |reason: &str| ConfigError::Insecure {
        path: p.clone(),
        reason: reason.to_string(),
    };
    if !meta.is_file() {
        return Err(insecure("not a regular file"));
    }
    if meta.uid() != euid() {
        return Err(insecure("not owned by the current user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(insecure("accessible by group or others (chmod 600 it)"));
    }
    let key = ChangeKey {
        mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        size: meta.size(),
        inode: meta.ino(),
    };
    Ok((file, key))
}

/// Resolve the active profile against a validated config.
fn resolve_profile(config: &Config, profile: Option<&str>) -> Result<Option<String>, ConfigError> {
    if config.profiles.is_empty() {
        return match profile {
            None => Ok(None),
            Some(p) => Err(ConfigError::Profile(format!(
                "profile {p:?} requested but the config defines no profiles"
            ))),
        };
    }
    match profile {
        None => {
            let names: Vec<&str> = config.profiles.keys().map(String::as_str).collect();
            Err(ConfigError::Profile(format!(
                "--profile is required; available profiles: {}",
                names.join(", ")
            )))
        }
        Some(p) if config.profiles.contains_key(p) => Ok(Some(p.to_string())),
        Some(p) => Err(ConfigError::Profile(format!("unknown profile {p:?}"))),
    }
}

/// Parse and validate config text and resolve the profile.
pub fn parse_snapshot(
    text: &str,
    profile: Option<&str>,
    key: ChangeKey,
    path_for_errors: &str,
) -> Result<Snapshot, ConfigError> {
    let config: Config = serde_json::from_str(text).map_err(|e| ConfigError::Parse {
        path: path_for_errors.to_string(),
        reason: redact_serde_message(&e.to_string()),
    })?;
    config.validate()?;
    let profile = resolve_profile(&config, profile)?;
    Ok(Snapshot {
        config,
        profile,
        key,
        hash: crate::hash::sha256_hex(text.as_bytes()),
    })
}

fn read_text(path: &Path, file: File) -> Result<String, ConfigError> {
    let p = path.display().to_string();
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| ConfigError::Io {
            path: p.clone(),
            reason: e.kind().to_string(),
        })?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::Parse {
            path: p,
            reason: "file too large".into(),
        });
    }
    Ok(text)
}

/// Read a config file with the loader's checks (regular file, owned by the current user,
/// no group/world access) and return its text.
pub fn read_text_checked(path: &Path) -> Result<String, ConfigError> {
    let (file, _key) = open_checked(path)?;
    read_text(path, file)
}

fn read_snapshot(
    path: &Path,
    file: File,
    key: ChangeKey,
    profile: Option<&str>,
) -> Result<Snapshot, ConfigError> {
    let text = read_text(path, file)?;
    parse_snapshot(&text, profile, key, &path.display().to_string())
}

/// Load a config file securely and resolve the profile.
pub fn load(path: &Path, profile: Option<&str>) -> Result<Snapshot, ConfigError> {
    let (file, key) = open_checked(path)?;
    read_snapshot(path, file, key, profile)
}

/// Result of a successful reload check.
#[derive(Debug)]
pub enum Reload {
    Unchanged,
    Reloaded(Arc<Snapshot>),
}

/// Holds the current snapshot and swaps it when the file changes.
#[derive(Debug)]
pub struct Reloader {
    path: PathBuf,
    profile: Option<String>,
    current: Mutex<Arc<Snapshot>>,
}

impl Reloader {
    pub fn new(path: PathBuf, profile: Option<String>) -> Result<Self, ConfigError> {
        let snap = load(&path, profile.as_deref())?;
        Ok(Self {
            path,
            profile,
            current: Mutex::new(Arc::new(snap)),
        })
    }

    /// The current immutable snapshot (in-flight calls keep the one they took).
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.lock().clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Arc<Snapshot>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Re-check the change key; on change parse and swap. On any error the old snapshot
    /// is kept and the error is returned.
    ///
    /// The key is compared under a short lock, the file is parsed outside the lock and the
    /// swap happens after re-checking that nobody swapped in the meantime.
    pub fn reload_if_changed(&self) -> Result<Reload, ConfigError> {
        self.reload_detailed().0
    }

    /// Like [`Reloader::reload_if_changed`], and also returns the hash of the file text that
    /// THIS call read and rejected (parse or validation error), so concurrent callers never
    /// see each other's hash.
    pub fn reload_detailed(&self) -> (Result<Reload, ConfigError>, Option<String>) {
        let mut rejected = None;
        let r = self.reload_inner(&mut rejected);
        (r, rejected)
    }

    fn reload_inner(&self, rejected: &mut Option<String>) -> Result<Reload, ConfigError> {
        for _ in 0..3 {
            let (file, key) = open_checked(&self.path)?;
            let seen = self.lock().key;
            if key == seen {
                return Ok(Reload::Unchanged);
            }
            let text = read_text(&self.path, file)?;
            let parsed = parse_snapshot(
                &text,
                self.profile.as_deref(),
                key,
                &self.path.display().to_string(),
            );
            let snap = match parsed {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    *rejected = Some(crate::hash::sha256_hex(text.as_bytes()));
                    return Err(e);
                }
            };
            let mut guard = self.lock();
            if guard.key == seen {
                *guard = snap.clone();
                return Ok(Reload::Reloaded(snap));
            }
            if guard.key == key {
                // a concurrent reload already installed this very version
                return Ok(Reload::Unchanged);
            }
            // someone installed another version while we parsed: look again
        }
        Ok(Reload::Unchanged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const KEY: ChangeKey = ChangeKey {
        mtime_ns: 0,
        size: 0,
        inode: 0,
    };

    fn parse(text: &str, profile: Option<&str>) -> Result<Snapshot, ConfigError> {
        parse_snapshot(text, profile, KEY, "test")
    }

    const BASIC: &str = r#"{"servers":{"a":{"transport":"http","url":"https://example.com/mcp","allow":["x"]},
        "b":{"transport":"stdio","command":"example-cmd"}}}"#;

    #[test]
    fn names() {
        assert!(valid_name("a"));
        assert!(valid_name("0a_b-c"));
        assert!(!valid_name(""));
        assert!(!valid_name("-a"));
        assert!(!valid_name("A"));
        assert!(!valid_name(&"a".repeat(65)));
        assert!(valid_name(&"a".repeat(64)));
    }

    #[test]
    fn basic_ok_and_all_visible() {
        let s = parse(BASIC, None).unwrap();
        assert_eq!(s.visible_server_names(), vec!["a", "b"]);
        assert!(s.is_allowed("a", "x"));
        assert!(!s.is_allowed("a", "y"));
        assert!(
            s.is_allowed("b", "x"),
            "missing allow on a non-prod server allows every tool"
        );
        assert!(!s.is_allowed("nope", "x"));
    }

    #[test]
    fn unknown_keys_rejected() {
        assert!(parse(r#"{"servers":{},"extra":1}"#, None).is_err());
        assert!(parse(
            r#"{"servers":{"a":{"transport":"http","url":"https://example.com","bogus":1}}}"#,
            None
        )
        .is_err());
        assert!(parse(
            r#"{"servers":{"a":{"transport":"http","url":"https://example.com","headers":{"X":{"command":["c"],"nope":1}}}}}"#,
            None
        )
        .is_err());
    }

    #[test]
    fn url_userinfo_rejected() {
        let t = r#"{"servers":{"a":{"transport":"http","url":"https://user:pw@example.com/x"}}}"#;
        assert!(parse(t, None).is_err());
        let ok = r#"{"servers":{"a":{"transport":"http","url":"https://example.com/x?e=a@b"}}}"#;
        assert!(parse(ok, None).is_ok());
    }

    #[test]
    fn bad_server_name_rejected() {
        let t = r#"{"servers":{"Bad":{"transport":"stdio","command":"c"}}}"#;
        assert!(parse(t, None).is_err());
    }

    #[test]
    fn prod_glob_in_allow_rejected_but_deny_ok() {
        let bad = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","prod":true,"allow":["get_*"]}}}"#;
        assert!(parse(bad, None).is_err());
        let ok = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","prod":true,"allow":["get_x"],"deny":["del_*"]}}}"#;
        assert!(parse(ok, None).is_ok());
    }

    const PROFILED: &str = r#"{"servers":{
        "a":{"transport":"http","url":"https://example.com","allow":["*"]},
        "b":{"transport":"http","url":"https://example.org","allow":["*"]}},
        "profiles":{"p":{"servers":["a"],"overrides":{"a":{"deny":["bad"]}}}}}"#;

    #[test]
    fn profile_rules() {
        assert!(matches!(
            parse(PROFILED, None),
            Err(ConfigError::Profile(_))
        ));
        assert!(matches!(
            parse(PROFILED, Some("zzz")),
            Err(ConfigError::Profile(_))
        ));
        let s = parse(PROFILED, Some("p")).unwrap();
        assert_eq!(s.visible_server_names(), vec!["a"]);
        assert!(s.server("b").is_none());
        assert!(s.is_allowed("a", "ok"));
        assert!(!s.is_allowed("a", "bad"));
        assert!(!s.is_allowed("b", "ok"));
        assert!(matches!(
            parse(BASIC, Some("p")),
            Err(ConfigError::Profile(_))
        ));
    }

    #[test]
    fn profile_unknown_server_rejected() {
        let t = r#"{"servers":{},"profiles":{"p":{"servers":["ghost"]}}}"#;
        assert!(parse(t, Some("p")).is_err());
    }

    fn tmp_file(tag: &str, mode: u32, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mlg-test-{}-{}", std::process::id(), tag));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.json");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn mode_is_enforced() {
        let p = tmp_file("mode", 0o644, BASIC);
        assert!(matches!(load(&p, None), Err(ConfigError::Insecure { .. })));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&p, None).is_ok());
        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }

    #[test]
    fn reload_swaps_and_keeps_old_on_error() {
        let p = tmp_file("reload", 0o600, PROFILED);
        let r = Reloader::new(p.clone(), Some("p".into())).unwrap();
        assert!(matches!(r.reload_if_changed().unwrap(), Reload::Unchanged));

        // valid change: swap
        let v2 = PROFILED.replace("\"bad\"", "\"worse\"");
        std::fs::write(&p, &v2).unwrap();
        assert!(matches!(
            r.reload_if_changed().unwrap(),
            Reload::Reloaded(_)
        ));
        assert!(!r.snapshot().is_allowed("a", "worse"));

        // invalid change: keep old, report error
        std::fs::write(&p, "{ not json").unwrap();
        let (res, rej) = r.reload_detailed();
        assert!(res.is_err());
        assert_eq!(
            rej.as_deref(),
            Some(crate::hash::sha256_hex(b"{ not json").as_str())
        );
        assert!(!r.snapshot().is_allowed("a", "worse"));
        assert!(r.snapshot().is_allowed("a", "ok"));

        // active profile vanished: keep old, report error
        std::fs::write(&p, BASIC).unwrap();
        assert!(r.reload_if_changed().is_err());
        assert_eq!(r.snapshot().profile.as_deref(), Some("p"));

        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }
}
