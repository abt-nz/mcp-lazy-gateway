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
    /// Tool allow list. Missing: every tool (prod or not). Present (even empty): exactly
    /// what it lists.
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub deny: Vec<String>,
    /// Reserved for v2 (pinned tools); accepted and ignored.
    #[serde(default)]
    pub pin: Option<serde_json::Value>,
    /// How the gateway authenticates to an http server. Only `oauth` exists.
    #[serde(default)]
    pub auth: Option<AuthKind>,
    /// OAuth options; only valid with `"auth": "oauth"`.
    #[serde(default)]
    pub oauth: Option<OAuthOptions>,
}

/// The value of `servers.<name>.auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    Oauth,
}

/// `servers.<name>.oauth`: optional overrides for the OAuth client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthOptions {
    /// Scopes to request; the first of this list, the 401 challenge and the server's
    /// metadata that exists is used.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// A client id registered by hand (a public client), instead of dynamic registration.
    #[serde(default)]
    pub client_id: Option<String>,
    /// The loopback redirect URI to register and use (default `http://localhost:47613/callback`).
    #[serde(default)]
    pub redirect_uri: Option<String>,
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
    /// Absolute project directories; a gateway started inside one of them (without
    /// `--profile`) selects this profile.
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, Override>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    /// Servers visible in every profile and when no profile is selected.
    #[serde(default)]
    pub common: Vec<String>,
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

/// Options of the config loader. The default is the strict setting of production.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadOptions {
    /// Accept an `http://` url with a loopback IP literal for a server with
    /// `"auth": "oauth"`. Tests only: the binary sets it from the test switch
    /// `MCP_LAZY_GATEWAY_TEST_OAUTH_HTTP_LOOPBACK`; the loader never reads the environment.
    pub allow_loopback_http: bool,
}

impl Config {
    /// Structural validation of the whole config.
    pub fn validate(&self, opts: LoadOptions) -> Result<(), ConfigError> {
        for (name, s) in &self.servers {
            validate_server(name, s, opts)
                .map_err(|e| ConfigError::Invalid(format!("server {name:?}: {e}")))?;
        }
        for sn in &self.common {
            if !self.servers.contains_key(sn) {
                return Err(ConfigError::Invalid(format!(
                    "common refers to unknown server {sn:?}"
                )));
            }
        }
        // canonical project path -> (profile, path as written)
        let mut projects: BTreeMap<PathBuf, (&str, &str)> = BTreeMap::new();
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
                if !p.servers.contains(sn) && !self.common.contains(sn) {
                    return Err(ConfigError::Invalid(format!(
                        "profile {pname:?} overrides server {sn:?} that is neither in its servers list nor in common"
                    )));
                }
            }
            for proj in &p.projects {
                if !proj.starts_with('/') {
                    return Err(ConfigError::Invalid(format!(
                        "profile {pname:?}: project {proj:?} must be an absolute path"
                    )));
                }
                let key = project_key(Path::new(proj));
                match projects.get(&key) {
                    Some((other, other_path)) if *other != pname.as_str() => {
                        return Err(ConfigError::Invalid(format!(
                            "project {proj:?} of profile {pname:?} is the same directory as {other_path:?} of profile {other:?}; a project belongs to one profile"
                        )));
                    }
                    Some(_) => {}
                    None => {
                        projects.insert(key, (pname.as_str(), proj.as_str()));
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_server(name: &str, s: &ServerConfig, opts: LoadOptions) -> Result<(), String> {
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
    validate_auth(s, opts)
}

/// True for `127.0.0.0/8` and `::1` written as an IP literal (`[::1]` with brackets).
fn is_loopback_literal(host: &str) -> bool {
    match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|a| a.is_loopback()),
        None => host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback()),
    }
}

const OAUTH_URL_MSG: &str =
    "with \"auth\": \"oauth\" https is required: the url must start with https://";
const OAUTH_URL_QUERY_MSG: &str =
    "with \"auth\": \"oauth\" the url must not have a query or fragment";
const OAUTH_SCOPE_MSG: &str = "oauth.scopes entries must be 1 to 128 printable ASCII \
     characters without space, quote or backslash";
const OAUTH_REDIRECT_MSG: &str = "oauth.redirect_uri must be http://localhost:<port>/<path>, \
     http://127.0.0.1:<port>/<path> or http://[::1]:<port>/<path>, without query or fragment";

fn scope_char_ok(b: u8) -> bool {
    b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)
}

fn validate_auth(s: &ServerConfig, opts: LoadOptions) -> Result<(), String> {
    if s.auth.is_none() && s.oauth.is_none() {
        return Ok(());
    }
    if s.transport != Transport::Http {
        return Err("auth and oauth are only valid for transport http".into());
    }
    if s.auth.is_none() {
        return Err("oauth options need \"auth\": \"oauth\"".into());
    }
    let url = s.url.as_deref().unwrap_or("");
    let loopback_http = opts.allow_loopback_http
        && url.starts_with("http://")
        && url_host(url).is_some_and(is_loopback_literal);
    if !url.starts_with("https://") && !loopback_http {
        return Err(OAUTH_URL_MSG.into());
    }
    if url.contains(['?', '#']) {
        return Err(OAUTH_URL_QUERY_MSG.into());
    }
    if s.headers
        .keys()
        .any(|h| h.eq_ignore_ascii_case("authorization"))
    {
        return Err("header Authorization conflicts with \"auth\": \"oauth\"".into());
    }
    let Some(opts) = &s.oauth else {
        return Ok(());
    };
    if let Some(scopes) = &opts.scopes {
        if scopes.is_empty() {
            return Err("oauth.scopes must not be empty; omit it instead".into());
        }
        for sc in scopes {
            if !(1..=128).contains(&sc.len()) || !sc.bytes().all(scope_char_ok) {
                return Err(OAUTH_SCOPE_MSG.into());
            }
        }
    }
    if let Some(id) = &opts.client_id {
        if id.is_empty() || id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("oauth.client_id must be 1 to 256 visible ASCII characters".into());
        }
    }
    match &opts.redirect_uri {
        Some(r) if !redirect_uri_ok(r) => Err(OAUTH_REDIRECT_MSG.into()),
        _ => Ok(()),
    }
}

/// `http://` + `localhost` | `127.0.0.1` | `[::1]` + an explicit port, no query or fragment.
fn redirect_uri_ok(r: &str) -> bool {
    let Some(rest) = r.strip_prefix("http://") else {
        return false;
    };
    if r.contains(['?', '#', '@']) {
        return false;
    }
    let auth = &rest[..rest.find('/').unwrap_or(rest.len())];
    let split = match auth.strip_prefix('[') {
        Some(_) => auth.find(']').and_then(|i| {
            let port = auth[i + 1..].strip_prefix(':')?;
            Some((&auth[..=i], port))
        }),
        None => auth.split_once(':'),
    };
    let Some((host, port)) = split else {
        return false;
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Resolve `.` and `..` and drop repeated separators without touching the filesystem.
pub fn normalize_lexically(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // `..` of the root is the root
                if !out.pop() && !out.has_root() {
                    out.push(c.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The form a project path or a working directory is compared in: canonical (symlinks
/// resolved) when the path exists, otherwise lexically normalized.
pub fn project_key(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| normalize_lexically(p))
}

/// How the active profile was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedBy {
    /// `--profile`.
    Flag,
    /// The working directory is inside one of the profile's `projects`.
    Cwd,
    /// No profile: only `common` servers (every server if the config has neither
    /// profiles nor `common`).
    None,
}

impl SelectedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            SelectedBy::Flag => "flag",
            SelectedBy::Cwd => "cwd",
            SelectedBy::None => "none",
        }
    }
}

/// The profile chosen at startup. It is pinned: a reload never selects again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub profile: Option<String>,
    pub selected_by: SelectedBy,
    /// The `projects` entry (as written in the config) that matched the working directory.
    pub matched_project: Option<String>,
}

impl Selection {
    pub fn none() -> Self {
        Self {
            profile: None,
            selected_by: SelectedBy::None,
            matched_project: None,
        }
    }
}

/// Choose the profile: `flag` if given; else the profile with the longest `projects` entry
/// that contains `cwd` (component-wise, both sides canonicalized); else no profile.
pub fn select_profile(
    config: &Config,
    flag: Option<&str>,
    cwd: Option<&Path>,
) -> Result<Selection, ConfigError> {
    if let Some(p) = flag {
        if config.profiles.is_empty() {
            return Err(ConfigError::Profile(format!(
                "profile {p:?} requested but the config defines no profiles"
            )));
        }
        if !config.profiles.contains_key(p) {
            let names: Vec<&str> = config.profiles.keys().map(String::as_str).collect();
            return Err(ConfigError::Profile(format!(
                "unknown profile {p:?}; available profiles: {}",
                names.join(", ")
            )));
        }
        return Ok(Selection {
            profile: Some(p.to_string()),
            selected_by: SelectedBy::Flag,
            matched_project: None,
        });
    }
    let Some(cwd) = cwd else {
        return Ok(Selection::none());
    };
    let here = project_key(cwd);
    let mut best: Option<(usize, &str, &str)> = None;
    for (pname, p) in &config.profiles {
        for proj in &p.projects {
            let key = project_key(Path::new(proj));
            if !here.starts_with(&key) {
                continue;
            }
            let depth = key.components().count();
            if best.is_none_or(|(d, _, _)| depth > d) {
                best = Some((depth, pname.as_str(), proj.as_str()));
            }
        }
    }
    Ok(match best {
        Some((_, pname, proj)) => Selection {
            profile: Some(pname.to_string()),
            selected_by: SelectedBy::Cwd,
            matched_project: Some(proj.to_string()),
        },
        None => Selection::none(),
    })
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
    /// How the (pinned) profile was chosen at startup.
    pub selected_by: SelectedBy,
    /// The matched `projects` entry when `selected_by` is `Cwd`.
    pub matched_project: Option<String>,
    pub key: ChangeKey,
    /// Hex SHA-256 of the config file text this snapshot was parsed from.
    pub hash: String,
}

impl Snapshot {
    /// Names of servers visible in the active profile: `common` plus the profile's
    /// servers; without a profile only `common`. A config that defines neither profiles nor
    /// `common` exposes every server.
    pub fn visible_server_names(&self) -> Vec<&str> {
        let profile = self
            .profile
            .as_deref()
            .and_then(|p| self.config.profiles.get(p));
        if profile.is_none() && self.config.profiles.is_empty() && self.config.common.is_empty() {
            return self.config.servers.keys().map(String::as_str).collect();
        }
        let mut seen = BTreeSet::new();
        self.config
            .common
            .iter()
            .chain(profile.into_iter().flat_map(|p| p.servers.iter()))
            .filter(|s| seen.insert(s.as_str()))
            .map(String::as_str)
            .collect()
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

/// Parse and validate config text: the gateway's own loader, without profile selection.
pub fn parse_config(
    text: &str,
    path_for_errors: &str,
    opts: LoadOptions,
) -> Result<Config, ConfigError> {
    let config: Config = serde_json::from_str(text).map_err(|e| ConfigError::Parse {
        path: path_for_errors.to_string(),
        reason: redact_serde_message(&e.to_string()),
    })?;
    config.validate(opts)?;
    Ok(config)
}

fn build_snapshot(
    config: Config,
    sel: &Selection,
    key: ChangeKey,
    text: &str,
) -> Result<Snapshot, ConfigError> {
    if let Some(p) = &sel.profile {
        if !config.profiles.contains_key(p) {
            return Err(ConfigError::Profile(format!(
                "the active profile {p:?} is not in the config"
            )));
        }
    }
    Ok(Snapshot {
        config,
        profile: sel.profile.clone(),
        selected_by: sel.selected_by,
        matched_project: sel.matched_project.clone(),
        key,
        hash: crate::hash::sha256_hex(text.as_bytes()),
    })
}

/// Parse and validate config text and resolve the profile from `profile` (a `--profile`
/// value) only, without a working-directory match.
pub fn parse_snapshot(
    text: &str,
    profile: Option<&str>,
    key: ChangeKey,
    path_for_errors: &str,
    opts: LoadOptions,
) -> Result<Snapshot, ConfigError> {
    let config = parse_config(text, path_for_errors, opts)?;
    let sel = select_profile(&config, profile, None)?;
    build_snapshot(config, &sel, key, text)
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
    opts: LoadOptions,
) -> Result<Snapshot, ConfigError> {
    let text = read_text(path, file)?;
    parse_snapshot(&text, profile, key, &path.display().to_string(), opts)
}

/// Load a config file securely and resolve the profile from `profile` only (see
/// [`Reloader::start`] for the selection by working directory).
pub fn load(path: &Path, profile: Option<&str>) -> Result<Snapshot, ConfigError> {
    let (file, key) = open_checked(path)?;
    read_snapshot(path, file, key, profile, LoadOptions::default())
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
    selection: Selection,
    opts: LoadOptions,
    current: Mutex<Arc<Snapshot>>,
}

impl Reloader {
    /// Load with `--profile` semantics only (no working-directory match) and the strict
    /// default [`LoadOptions`].
    pub fn new(path: PathBuf, profile: Option<String>) -> Result<Self, ConfigError> {
        Self::new_with(path, profile, LoadOptions::default())
    }

    /// Like [`Reloader::new`], with explicit [`LoadOptions`] (used for every reload too).
    pub fn new_with(
        path: PathBuf,
        profile: Option<String>,
        opts: LoadOptions,
    ) -> Result<Self, ConfigError> {
        Self::start_with(path, profile.as_deref(), None, opts)
    }

    /// Load and select the profile: `flag`, else the longest `projects` match of `cwd`,
    /// else none. The selection is pinned for the life of the reloader. Strict default
    /// [`LoadOptions`].
    pub fn start(
        path: PathBuf,
        flag: Option<&str>,
        cwd: Option<&Path>,
    ) -> Result<Self, ConfigError> {
        Self::start_with(path, flag, cwd, LoadOptions::default())
    }

    /// Like [`Reloader::start`], with explicit [`LoadOptions`] (used for every reload too).
    pub fn start_with(
        path: PathBuf,
        flag: Option<&str>,
        cwd: Option<&Path>,
        opts: LoadOptions,
    ) -> Result<Self, ConfigError> {
        let (file, key) = open_checked(&path)?;
        let text = read_text(&path, file)?;
        let config = parse_config(&text, &path.display().to_string(), opts)?;
        let selection = select_profile(&config, flag, cwd)?;
        let snap = build_snapshot(config, &selection, key, &text)?;
        Ok(Self {
            path,
            selection,
            opts,
            current: Mutex::new(Arc::new(snap)),
        })
    }

    /// The profile selection made at startup.
    pub fn selection(&self) -> &Selection {
        &self.selection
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
            // The pinned selection is reused: a reload never selects again.
            let parsed = parse_config(&text, &self.path.display().to_string(), self.opts)
                .and_then(|c| build_snapshot(c, &self.selection, key, &text));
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
        parse_snapshot(text, profile, KEY, "test", LoadOptions::default())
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
    fn prod_is_a_label_globs_and_missing_allow_are_fine() {
        let t = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","prod":true,"allow":["get_*"],"deny":["del_*"]},
            "b":{"transport":"http","url":"https://example.com","prod":true}}}"#;
        let s = parse(t, None).unwrap();
        assert!(s.is_allowed("a", "get_x"));
        assert!(!s.is_allowed("a", "del_x"));
        assert!(
            s.is_allowed("b", "anything"),
            "missing allow on prod = every tool"
        );
    }

    #[test]
    fn lexical_normalization() {
        assert_eq!(
            normalize_lexically(Path::new("/a/./b//c/../d/")),
            PathBuf::from("/a/b/d")
        );
        assert_eq!(normalize_lexically(Path::new("/../x")), PathBuf::from("/x"));
    }

    fn profiles_cfg(profiles: &str, common: &str) -> Config {
        let t = format!(
            r#"{{"servers":{{"a":{{"transport":"stdio","command":"c"}},"b":{{"transport":"stdio","command":"c"}},"c":{{"transport":"stdio","command":"c"}}}},
                "common":{common},"profiles":{profiles}}}"#
        );
        parse_config(&t, "test", LoadOptions::default()).unwrap()
    }

    #[test]
    fn select_by_cwd_component_wise_and_longest() {
        let cfg = profiles_cfg(
            r#"{"work":{"servers":["a"],"projects":["/nonexistent-mlg/p/work"]},
                "deep":{"servers":["b"],"projects":["/nonexistent-mlg/p/work/sub/"]},
                "other":{"servers":["c"],"projects":["/nonexistent-mlg/p/work2"]}}"#,
            "[]",
        );
        let sel = |cwd: &str| select_profile(&cfg, None, Some(Path::new(cwd))).unwrap();
        let s = sel("/nonexistent-mlg/p/work");
        assert_eq!(s.profile.as_deref(), Some("work"));
        assert_eq!(s.selected_by, SelectedBy::Cwd);
        assert_eq!(
            s.matched_project.as_deref(),
            Some("/nonexistent-mlg/p/work")
        );
        assert_eq!(
            sel("/nonexistent-mlg/p/work/x/y").profile.as_deref(),
            Some("work")
        );
        assert_eq!(
            sel("/nonexistent-mlg/p/work2/x").profile.as_deref(),
            Some("other")
        );
        assert_eq!(
            sel("/nonexistent-mlg/p/work/sub/z").profile.as_deref(),
            Some("deep")
        );
        assert_eq!(
            sel("/nonexistent-mlg/p/work/./sub/../sub")
                .profile
                .as_deref(),
            Some("deep")
        );
        let none = sel("/nonexistent-mlg/p/cor");
        assert_eq!(none, Selection::none());
        // the flag wins over the working directory
        let f = select_profile(
            &cfg,
            Some("other"),
            Some(Path::new("/nonexistent-mlg/p/work")),
        )
        .unwrap();
        assert_eq!(f.profile.as_deref(), Some("other"));
        assert_eq!(f.selected_by, SelectedBy::Flag);
        assert_eq!(f.matched_project, None);
    }

    #[test]
    fn duplicate_project_and_bad_common_are_errors() {
        let t = r#"{"servers":{"a":{"transport":"stdio","command":"c"}},
            "profiles":{"x":{"projects":["/nonexistent-mlg/q"]},"y":{"projects":["/nonexistent-mlg/q/"]}}}"#;
        let e = parse(t, None).unwrap_err().to_string();
        assert!(e.contains("one profile"), "{e}");
        let same = r#"{"servers":{},"profiles":{"x":{"projects":["/nonexistent-mlg/q","/nonexistent-mlg/q"]}}}"#;
        assert!(parse(same, None).is_ok());
        let rel = r#"{"servers":{},"profiles":{"x":{"projects":["rel/path"]}}}"#;
        assert!(parse(rel, None).is_err());
        let common = r#"{"servers":{},"common":["ghost"]}"#;
        assert!(parse(common, None)
            .unwrap_err()
            .to_string()
            .contains("ghost"));
    }

    #[test]
    fn visibility_with_common() {
        let t = r#"{"servers":{"a":{"transport":"stdio","command":"c"},"b":{"transport":"stdio","command":"c"},"c":{"transport":"stdio","command":"c"}},
            "common":["c"],"profiles":{"p":{"servers":["a","c"],"overrides":{"c":{"deny":["x"]}}}}}"#;
        let none = parse(t, None).unwrap();
        assert_eq!(none.visible_server_names(), vec!["c"]);
        assert_eq!(none.selected_by, SelectedBy::None);
        assert!(none.is_allowed("c", "x"), "no profile: no override");
        assert!(!none.is_allowed("a", "y"));
        let p = parse(t, Some("p")).unwrap();
        assert_eq!(p.visible_server_names(), vec!["c", "a"]);
        assert!(
            !p.is_allowed("c", "x"),
            "override of a common server applies"
        );
        // common alone, no profiles: only common
        let c = r#"{"servers":{"a":{"transport":"stdio","command":"c"},"b":{"transport":"stdio","command":"c"}},"common":["b"]}"#;
        assert_eq!(parse(c, None).unwrap().visible_server_names(), vec!["b"]);
    }

    const PROFILED: &str = r#"{"servers":{
        "a":{"transport":"http","url":"https://example.com","allow":["*"]},
        "b":{"transport":"http","url":"https://example.org","allow":["*"]}},
        "profiles":{"p":{"servers":["a"],"overrides":{"a":{"deny":["bad"]}}}}}"#;

    #[test]
    fn profile_rules() {
        // no profile selected and no common: nothing visible
        let none = parse(PROFILED, None).unwrap();
        assert!(none.visible_server_names().is_empty());
        assert!(!none.is_allowed("a", "ok"));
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

    fn oauth_err(entry: &str) -> String {
        let text = format!(r#"{{"servers":{{"s":{entry}}}}}"#);
        parse_config(&text, "t", LoadOptions::default())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn oauth_config_rules() {
        let ok = r#"{"servers":{"miro":{"transport":"http","url":"https://mcp.miro.com","auth":"oauth",
            "oauth":{"scopes":["boards:read","boards:write"],"client_id":"abc",
            "redirect_uri":"http://localhost:47613/callback"}}}}"#;
        let cfg = parse_config(ok, "t", LoadOptions::default()).unwrap();
        assert_eq!(cfg.servers["miro"].auth, Some(AuthKind::Oauth));
        let ok_loop = r#"{"servers":{"s":{"transport":"http","auth":"oauth",
            "url":"http://127.0.0.1:9/mcp"}}}"#;
        let loop_ok = LoadOptions {
            allow_loopback_http: true,
        };
        assert!(parse_config(ok_loop, "t", loop_ok).is_ok());

        let e = oauth_err(r#"{"transport":"stdio","command":"c","auth":"oauth"}"#);
        assert!(e.contains("only valid for transport http"), "{e}");
        let e = oauth_err(r#"{"transport":"http","url":"https://h/m","oauth":{}}"#);
        assert!(e.contains("need"), "{e}");
        let e = oauth_err(
            r#"{"transport":"http","url":"https://h/m","auth":"oauth",
            "headers":{"authorization":"x"}}"#,
        );
        assert!(e.contains("conflicts"), "{e}");
        for url in ["http://example.com/m", "http://localhost/m"] {
            let e = oauth_err(&format!(
                r#"{{"transport":"http","url":"{url}","auth":"oauth"}}"#
            ));
            assert!(e.contains("https://"), "{e}");
        }
        for oauth in [
            r#"{"scopes":[]}"#,
            r#"{"scopes":["a b"]}"#,
            r#"{"scopes":["a\"b"]}"#,
            r#"{"client_id":""}"#,
            r#"{"client_id":"a b"}"#,
            r#"{"redirect_uri":"http://localhost/callback"}"#,
            r#"{"redirect_uri":"https://localhost:1/callback"}"#,
            r#"{"redirect_uri":"http://example.com:1/callback"}"#,
            r#"{"redirect_uri":"http://localhost:1/callback?x=1"}"#,
            r#"{"redirect_uri":"http://[::1]/callback"}"#,
        ] {
            let e = oauth_err(&format!(
                r#"{{"transport":"http","url":"https://h/m","auth":"oauth","oauth":{oauth}}}"#
            ));
            assert!(e.contains("oauth."), "{oauth}: {e}");
        }
        let v6 = r#"{"servers":{"s":{"transport":"http","url":"https://h/m","auth":"oauth",
            "oauth":{"redirect_uri":"http://[::1]:5/cb"}}}}"#;
        assert!(parse_config(v6, "t", LoadOptions::default()).is_ok());
    }

    #[test]
    fn oauth_loopback_http_needs_the_explicit_option() {
        let text = r#"{"servers":{"srv":{"transport":"http","auth":"oauth",
            "url":"http://127.0.0.1:9/mcp"}}}"#;
        let e = parse_config(text, "t", LoadOptions::default())
            .unwrap_err()
            .to_string();
        assert!(e.contains("https is required"), "{e}");
        assert!(e.contains("\"srv\""), "{e}");
        let loop_ok = LoadOptions {
            allow_loopback_http: true,
        };
        assert!(parse_config(text, "t", loop_ok).is_ok());
        // the option does not open anything else
        let remote = r#"{"servers":{"srv":{"transport":"http","auth":"oauth",
            "url":"http://example.com/mcp"}}}"#;
        let e = parse_config(remote, "t", loop_ok).unwrap_err().to_string();
        assert!(e.contains("https is required"), "{e}");
        // and a server without oauth is not affected either way
        let plain = r#"{"servers":{"srv":{"transport":"http","url":"http://127.0.0.1:9/mcp"}}}"#;
        assert!(parse_config(plain, "t", LoadOptions::default()).is_ok());
    }

    #[test]
    fn conn_spec_differs_with_oauth_options() {
        use crate::child::ConnSpec;
        let a = r#"{"servers":{"s":{"transport":"http","url":"https://h/m","auth":"oauth",
            "oauth":{"scopes":["a"]}}}}"#;
        let b = a.replace("\"a\"", "\"b\"");
        let ca = parse_config(a, "t", LoadOptions::default()).unwrap();
        let cb = parse_config(&b, "t", LoadOptions::default()).unwrap();
        assert_ne!(
            ConnSpec::from_config(&ca.servers["s"]),
            ConnSpec::from_config(&cb.servers["s"])
        );
    }
}
