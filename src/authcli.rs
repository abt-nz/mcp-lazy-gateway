//! `mcp-lazy-gateway auth ...` and `server add`: the OAuth login commands and adding an
//! http server. Like the other editing commands, each change writes a hash-linked audit
//! file of its own first (`source: "cli"`); if that file cannot be created nothing is
//! changed. Output carries names, hosts and state only: never tokens, client secrets, the
//! authorization code, or the pasted address.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::audit::{self, FileAudit, NoopAudit};
use crate::config::{self, Config, LoadOptions, ServerConfig};
use crate::hash::sha256_hex;
use crate::import::write_atomic;
use crate::log::ProfileLog;
use crate::oauth::{self, LoginOrigin, OAuthEnv, OAuthServer};
use crate::policycli::{self, Lock};
use crate::scrub::Scrubber;

/// One `auth` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOp {
    Status(Option<String>),
    Login(String),
    /// The pasted address, or `-` to read one line from stdin.
    Complete(String),
    Logout {
        server: String,
        forget_client: bool,
    },
}

/// The arguments of `server add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddArgs {
    pub name: String,
    pub url: String,
    pub oauth: bool,
    pub scopes: Vec<String>,
    pub client_id: Option<String>,
    pub description: Option<String>,
    pub prod: bool,
}

/// A path as one shell word.
fn shell_word(p: &Path) -> String {
    let s = p.display().to_string();
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+=:,@%".contains(&b));
    if plain {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// ` --config <p> --state-dir <d>`, each part only when the flag was given.
pub fn hint_flags(config: Option<&Path>, state_dir: Option<&Path>) -> String {
    let mut out = String::new();
    if let Some(c) = config {
        out.push_str(&format!(" --config {}", shell_word(c)));
    }
    if let Some(d) = state_dir {
        out.push_str(&format!(" --state-dir {}", shell_word(d)));
    }
    out
}

fn cli_audit(
    state_dir: &Path,
    command: &str,
    config_text: &str,
    scrubber: Arc<Scrubber>,
    log: Arc<ProfileLog>,
) -> Result<FileAudit, String> {
    let mut extra = Map::new();
    extra.insert("source".into(), json!("cli"));
    extra.insert("command".into(), json!(command));
    FileAudit::create_with(
        state_dir,
        &audit::file_name(),
        None,
        &sha256_hex(config_text.as_bytes()),
        extra,
        scrubber,
        log,
    )
    .map_err(|e| {
        format!(
            "cannot create the audit file in {}: {}; nothing changed",
            state_dir.display(),
            e.kind()
        )
    })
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

/// The server must exist and have `"auth": "oauth"`.
fn oauth_server<'a>(name: &str, cfg: &'a Config) -> Result<&'a ServerConfig, String> {
    let s = cfg
        .servers
        .get(name)
        .ok_or_else(|| unknown_server(name, cfg))?;
    if s.auth.is_none() {
        return Err(format!("server {name} has no \"auth\": \"oauth\""));
    }
    Ok(s)
}

/// `90s`, `52m`, `3h`.
fn duration_text(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 7200 {
        format!("{}m", s / 60)
    } else {
        format!("{}h", s / 3600)
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn status_line(name: &str, st: &oauth::AuthStatus) -> String {
    let issuer = st.issuer_host.as_deref().unwrap_or("(unknown)");
    match st.state {
        "logged-in" => {
            let exp = match st.expires_in_s {
                Some(n) => format!("expires in {}", duration_text(n)),
                None => "no expiry stated".to_string(),
            };
            format!(
                "{name}  logged in  issuer {issuer}  {exp}  refresh token: {}\n",
                yes_no(st.refresh)
            )
        }
        "expired" => format!(
            "{name}  expired  issuer {issuer}  refresh token: yes (refreshed on the next call)\n"
        ),
        "login-pending" => format!(
            "{name}  login pending  auth host {}  expires in {}\n",
            st.auth_host.as_deref().unwrap_or("(unknown)"),
            duration_text(st.pending_expires_in_s.unwrap_or(0))
        ),
        _ => {
            let why = match st.reason.as_deref() {
                Some("no-tokens") | None => "no tokens".to_string(),
                Some(r) => r.to_string(),
            };
            format!("{name}  login required ({why})\n")
        }
    }
}

/// The loader options of an `auth` command: loopback http for OAuth servers exactly when the
/// OAuth client accepts it (the test switch).
fn load_opts(env: &OAuthEnv) -> LoadOptions {
    LoadOptions {
        allow_loopback_http: env.insecure_loopback,
    }
}

/// Run an `auth` command. `Ok` is the text for stdout, `Err` the message for stderr.
pub async fn run(
    config: &Path,
    state_dir: &Path,
    env: OAuthEnv,
    op: &AuthOp,
) -> Result<String, String> {
    let mut env = env;
    env.state_dir = Some(state_dir.to_path_buf());
    match op {
        AuthOp::Status(name) => status(config, state_dir, &env, name.as_deref()),
        AuthOp::Login(name) => login(config, state_dir, env, name).await,
        AuthOp::Complete(arg) => complete(config, state_dir, &env, arg).await,
        AuthOp::Logout {
            server,
            forget_client,
        } => logout(config, state_dir, &env, server, *forget_client).await,
    }
}

fn status(
    config: &Path,
    state_dir: &Path,
    env: &OAuthEnv,
    name: Option<&str>,
) -> Result<String, String> {
    let (_, cfg) = policycli::load(config, load_opts(env))?;
    let sc = policycli::scrubber_for(&cfg);
    let mut out = format!("state dir: {}\n", state_dir.display());
    match name {
        Some(n) => {
            let s = oauth_server(n, &cfg)?;
            out.push_str(&status_line(n, &oauth::status(env, n, s)));
        }
        None => {
            let mut any = false;
            for (n, s) in cfg.servers.iter().filter(|(_, s)| s.auth.is_some()) {
                any = true;
                out.push_str(&status_line(n, &oauth::status(env, n, s)));
            }
            if !any {
                out.push_str("no OAuth servers\n");
            }
        }
    }
    Ok(sc.scrub(&out))
}

async fn login(
    config: &Path,
    state_dir: &Path,
    env: OAuthEnv,
    name: &str,
) -> Result<String, String> {
    let (text, cfg) = policycli::load(config, load_opts(&env))?;
    let srv = oauth_server(name, &cfg)?;
    let sc = Arc::new(policycli::scrubber_for(&cfg));
    let log = Arc::new(ProfileLog::discard(sc.clone()));
    // The audit file exists before the pending login is written.
    let audit = cli_audit(state_dir, "auth", &text, sc.clone(), log.clone())?;
    let hint = env.hint_flags.clone();
    let server = OAuthServer::new(name, srv, env, sc.clone(), log, Arc::new(NoopAudit));
    let info = server
        .start_login(LoginOrigin::Cli)
        .await
        .map_err(|e| sc.scrub(&e.message()))?;

    let mut out = format!("login started for {name} (single use, expires in 10 minutes)\n");
    if info.issuer_changed {
        out.push_str(&format!(
            "WARNING: issuer changed from {} to {}; completing this login moves the pin\n",
            info.old_issuer_host.as_deref().unwrap_or("(unknown)"),
            oauth::urls::host_label_of(&info.issuer)
        ));
    }
    if info.replaced_pending {
        out.push_str(&format!(
            "note: this replaces an earlier pending login of {name}\n"
        ));
    }
    out.push_str(&format!("auth host: {}", info.auth_host));
    if info.auth_host != info.server_host {
        out.push_str(&format!(" (the server is {})", info.server_host));
    }
    out.push('\n');
    for line in info.host_lines() {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("open this URL in a browser and approve:\n");
    out.push_str(&info.auth_url);
    out.push('\n');
    out.push_str(&format!(
        "The browser then goes to {}?... and the page does not load; that is expected.\n",
        info.redirect_uri
    ));
    out.push_str(
        "Copy the full address from the address bar. It is untrusted text: do not put it into \
         a shell word or single quotes. Give it to the command on stdin through a quoted \
         heredoc:\n",
    );
    out.push_str(&format!(
        "mcp-lazy-gateway{hint} auth complete - <<'EOF'\n<that address>\nEOF\n"
    ));
    let out = sc.scrub(&out);
    let data = json!({
        "server": name,
        "origin": "cli",
        "issuer": info.issuer,
        "auth_host": info.auth_host,
        "redirect_uri": info.redirect_uri,
        "registration": info.registration,
        "issuer_changed": info.issuer_changed,
        "expires_in_s": info.expires_in_s,
    });
    match audit.auth_record("login-start", data) {
        Ok(()) => Ok(out),
        Err(e) => Err(format!(
            "{out}the login was started but the login-start record was not written: {e}"
        )),
    }
}

async fn complete(
    config: &Path,
    state_dir: &Path,
    env: &OAuthEnv,
    arg: &str,
) -> Result<String, String> {
    let pasted = if arg == "-" {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("cannot read stdin: {}", e.kind()))?;
        line
    } else {
        arg.to_string()
    };
    // The config is not needed to complete a login; it only feeds the audit genesis and
    // the scrubber when it loads.
    let (text, sc) = match policycli::load(config, load_opts(env)) {
        Ok((t, cfg)) => (t, policycli::scrubber_for(&cfg)),
        Err(_) => (String::new(), Scrubber::new()),
    };
    let sc = Arc::new(sc);
    let log = Arc::new(ProfileLog::discard(sc.clone()));
    let audit = cli_audit(state_dir, "auth", &text, sc.clone(), log)?;
    match oauth::complete_login(env, &pasted).await {
        Ok(r) => {
            let scope = match r.scope.as_deref() {
                Some(s) => format!("the authorization server said: \"{s}\""),
                None => "none stated".to_string(),
            };
            let life = match r.expires_in {
                Some(n) => format!(
                    "access token expires in {}",
                    duration_text(i64::try_from(n).unwrap_or(0))
                ),
                None => "access token has no stated lifetime".to_string(),
            };
            let out = sc.scrub(&format!(
                "logged in to {} (issuer {}, scope: {scope}, {life}, refresh token: {}); \
                 running gateways use it on their next call\n",
                r.server,
                r.issuer_host,
                yes_no(r.has_refresh)
            ));
            let data = json!({
                "server": r.server,
                "ok": true,
                "issuer": r.issuer_host,
                "scope": r.scope,
                "expires_in_s": r.expires_in,
                "refresh_token": r.has_refresh,
            });
            match audit.auth_record("login-complete", data) {
                Ok(()) => Ok(out),
                Err(e) => Err(format!(
                    "{out}the login completed but the login-complete record was not written: {e}"
                )),
            }
        }
        Err(e) => {
            if let (Some(server), Some(reason)) = (&e.server, e.reason) {
                let data = json!({
                    "server": server,
                    "ok": false,
                    "reason": reason,
                    "refresh_token": false,
                });
                if let Err(w) = audit.auth_record("login-complete", data) {
                    return Err(format!(
                        "{}; the login-complete record was not written: {w}",
                        sc.scrub(&e.message)
                    ));
                }
            }
            Err(sc.scrub(&e.message))
        }
    }
}

async fn logout(
    config: &Path,
    state_dir: &Path,
    env: &OAuthEnv,
    name: &str,
    forget_client: bool,
) -> Result<String, String> {
    let (text, cfg) = policycli::load(config, load_opts(env))?;
    match cfg.servers.get(name) {
        Some(s) if s.auth.is_none() => {
            return Err(format!("server {name} has no \"auth\": \"oauth\""));
        }
        Some(_) => {}
        None => {
            // A server that left the config can still have files to clean up.
            let dir = oauth::store::server_dir(state_dir, name);
            if !config::valid_name(name) || !dir.exists() {
                return Err(unknown_server(name, &cfg));
            }
        }
    }
    let sc = Arc::new(policycli::scrubber_for(&cfg));
    let log = Arc::new(ProfileLog::discard(sc.clone()));
    let audit = cli_audit(state_dir, "auth", &text, sc.clone(), log)?;
    oauth::logout(env, name, forget_client)
        .await
        .map_err(|e| sc.scrub(&e))?;
    let more = if forget_client {
        ", client registration and issuer pin deleted"
    } else {
        ""
    };
    let out = format!(
        "logged out of {name} locally (tokens and pending login deleted{more}); the authorization \
         server was not contacted\n"
    );
    let data = json!({"server": name, "forget_client": forget_client});
    match audit.auth_record("logout", data) {
        Ok(()) => Ok(out),
        Err(e) => Err(format!("{out}the logout record was not written: {e}")),
    }
}

/// Run `server add`: add an http server entry to servers.json.
pub fn server_add(
    config: &Path,
    state_dir: &Path,
    a: &ServerAddArgs,
    load: LoadOptions,
) -> Result<String, String> {
    if !config::valid_name(&a.name) {
        return Err("name must match ^[a-z0-9][a-z0-9_-]{0,63}$".into());
    }
    if a.url.contains(['?', '#']) {
        return Err("a url query may carry a credential; add it by editing servers.json".into());
    }
    if let Some(dir) = config.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), e.kind()))?;
    }
    let _lock = Lock::take(config)?;
    let (text, mut root) = match std::fs::symlink_metadata(config) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (String::new(), json!({"servers": {}}))
        }
        Err(e) => return Err(format!("cannot read {}: {}", config.display(), e.kind())),
        Ok(_) => {
            let t = config::read_text_checked(config).map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&t).map_err(|e| {
                format!(
                    "{} is not valid JSON (line {}, column {}); fix it first",
                    config.display(),
                    e.line(),
                    e.column()
                )
            })?;
            (t, v)
        }
    };
    let servers = root
        .as_object_mut()
        .ok_or_else(|| format!("{} is not a JSON object", config.display()))?
        .entry("servers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("servers is not an object")?;
    if servers.contains_key(&a.name) {
        return Err(format!(
            "server {} exists; edit servers.json to change it",
            a.name
        ));
    }
    let mut entry = Map::new();
    entry.insert("transport".into(), json!("http"));
    entry.insert("url".into(), json!(a.url));
    if let Some(d) = &a.description {
        entry.insert("description".into(), json!(d));
    }
    if a.prod {
        entry.insert("prod".into(), json!(true));
    }
    if a.oauth {
        entry.insert("auth".into(), json!("oauth"));
        let mut opts = Map::new();
        if !a.scopes.is_empty() {
            opts.insert("scopes".into(), json!(a.scopes));
        }
        if let Some(id) = &a.client_id {
            opts.insert("client_id".into(), json!(id));
        }
        if !opts.is_empty() {
            entry.insert("oauth".into(), Value::Object(opts));
        }
    }
    // No `allow` key: every tool is allowed.
    servers.insert(a.name.clone(), Value::Object(entry));
    let mut new_text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    new_text.push('\n');
    let sc = Arc::new(Scrubber::new());
    let cfg = config::parse_config(&new_text, &config.display().to_string(), load)
        .map_err(|e| sc.scrub(&format!("the result would not load: {e}")))?;
    let host = cfg.servers[&a.name]
        .url
        .as_deref()
        .and_then(config::url_host)
        .unwrap_or("(unknown)")
        .to_string();

    let log = Arc::new(ProfileLog::discard(sc.clone()));
    let audit = cli_audit(state_dir, "server", &text, sc.clone(), log)?;
    write_atomic(config, &new_text)?;
    let auth = if a.oauth { "oauth" } else { "none" };
    let audited = audit.auth_record(
        "server-add",
        json!({"server": a.name, "host": host, "auth": auth}),
    );
    let name = &a.name;
    let out = if a.oauth {
        format!(
            "added server {name} (http, host {host}, auth oauth); next: mcp-lazy-gateway auth \
             login {name}, then common add {name} or profile add-server <profile> {name}\n"
        )
    } else {
        format!(
            "added server {name} (http, host {host}); next: common add {name} or profile \
             add-server <profile> {name}\n"
        )
    };
    match audited {
        Ok(()) => Ok(out),
        Err(e) => Err(format!(
            "{out}the config was changed but the server-add record was not written: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint_quotes_only_when_needed() {
        assert_eq!(hint_flags(None, None), "");
        assert_eq!(
            hint_flags(Some(Path::new("/x/y.json")), Some(Path::new("/a b/it's"))),
            " --config /x/y.json --state-dir '/a b/it'\\''s'"
        );
    }

    #[test]
    fn durations() {
        assert_eq!(duration_text(30), "30s");
        assert_eq!(duration_text(3600), "60m");
        assert_eq!(duration_text(52 * 60 + 10), "52m");
        assert_eq!(duration_text(3 * 3600), "3h");
        assert_eq!(duration_text(-5), "0s");
    }
}
