//! `import-claude`: copy HTTP server registrations of Claude Code into `servers.json`.
//!
//! Locations read (later ones win for the same name, as in Claude Code):
//! 1. `mcpServers` at the top level of the Claude config file (user scope),
//! 2. `<project>/.mcp.json`, key `mcpServers` (project scope), if the file exists,
//! 3. `projects.<project dir>.mcpServers` of the Claude config file (local scope).
//!
//! Only `type: http` / `streamable-http` entries are copied: the url and the static headers.
//! A new server gets `allow: ["*"]` (every tool), or with `prod` the flag `prod: true` and an
//! empty `allow` (nothing until the operator lists exact tool names). `--force` on an existing
//! server replaces url and headers only and keeps its policy.
//! Only the `servers` section of the target is edited; everything else is kept (the file is
//! rewritten as pretty JSON with sorted keys). The result must pass the gateway's own config
//! validation before it replaces the file, which is written through a 0600 temp file in the
//! same directory, fsynced and renamed. Output names servers and hosts only.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::{self, Config};
use crate::scrub::Scrubber;

/// Largest Claude config file that is read.
const MAX_CLAUDE_CONFIG: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ImportOpts {
    pub claude_config: PathBuf,
    pub project: PathBuf,
    pub servers: Vec<String>,
    /// The gateway config to edit (created if missing).
    pub config: PathBuf,
    pub force: bool,
    /// Mark new servers `prod: true` with an empty `allow`.
    pub prod: bool,
}

#[derive(Debug)]
struct Imported {
    name: String,
    url: String,
    headers: BTreeMap<String, String>,
}

fn read_json(path: &Path) -> Result<Value, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    if !meta.is_file() || meta.len() > MAX_CLAUDE_CONFIG {
        return Err(format!(
            "{} is not a regular file of a sensible size",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    serde_json::from_str::<Value>(&text).map_err(|e| {
        // The message of a syntax error carries a position, never file content.
        format!(
            "{} is not valid JSON (line {}, column {})",
            path.display(),
            e.line(),
            e.column()
        )
    })
}

fn mcp_servers_of(v: &Value) -> Option<&Map<String, Value>> {
    v.get("mcpServers").and_then(Value::as_object)
}

/// All registrations visible for `project`, by name, with the scope they came from.
fn collect(
    claude: &Value,
    project: &Path,
) -> Result<BTreeMap<String, (&'static str, Value)>, String> {
    let mut out: BTreeMap<String, (&'static str, Value)> = BTreeMap::new();
    if let Some(m) = mcp_servers_of(claude) {
        for (k, v) in m {
            out.insert(k.clone(), ("user", v.clone()));
        }
    }
    let dotmcp = project.join(".mcp.json");
    if dotmcp.is_file() {
        let v = read_json(&dotmcp)?;
        if let Some(m) = mcp_servers_of(&v) {
            for (k, v) in m {
                out.insert(k.clone(), (".mcp.json", v.clone()));
            }
        }
    }
    if let Some(projects) = claude.get("projects").and_then(Value::as_object) {
        let shown = project.display().to_string();
        let mut keys = vec![shown.clone(), shown.trim_end_matches('/').to_string()];
        if let Ok(c) = std::fs::canonicalize(project) {
            keys.push(c.display().to_string());
        }
        for key in keys {
            if let Some(m) = projects.get(&key).and_then(mcp_servers_of) {
                for (k, v) in m {
                    out.insert(k.clone(), ("local", v.clone()));
                }
                break;
            }
        }
    }
    Ok(out)
}

const VAR_HINT: &str = "contains an unexpanded ${VAR} reference; Claude Code fills it from its environment and the gateway does not, so move this server into servers.json by hand";

fn convert(name: &str, scope: &str, v: &Value) -> Result<Imported, String> {
    let kind = v.get("type").and_then(Value::as_str);
    match kind {
        Some("http") | Some("streamable-http") => {}
        Some("stdio") => {
            return Err(format!(
                "server {name:?} ({scope}) is a stdio registration; import-claude copies HTTP registrations only, add it to servers.json by hand"
            ))
        }
        Some("sse") => {
            return Err(format!(
                "server {name:?} ({scope}) uses legacy SSE, which the gateway does not support; import-claude copies HTTP (streamable) registrations only"
            ))
        }
        Some(other) => {
            return Err(format!(
                "server {name:?} ({scope}) has type {other:?}; import-claude copies type http / streamable-http only"
            ))
        }
        None => {
            return Err(if v.get("command").is_some() {
                format!("server {name:?} ({scope}) is a stdio registration (it has a command); import-claude copies HTTP registrations only, add it to servers.json by hand")
            } else {
                format!("server {name:?} ({scope}) has no type; import-claude copies type http / streamable-http only")
            })
        }
    }
    if !config::valid_name(name) {
        return Err(format!(
            "server name {name:?} is not valid in servers.json (lower-case letters, digits, '_' and '-', at most 64, starting with a letter or digit)"
        ));
    }
    let url = v
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("server {name:?} ({scope}) has no url"))?;
    if url.contains("${") {
        return Err(format!("server {name:?} ({scope}): the url {VAR_HINT}"));
    }
    let mut headers = BTreeMap::new();
    match v.get("headers") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (h, val) in m {
                let Some(s) = val.as_str() else {
                    return Err(format!(
                        "server {name:?} ({scope}): header {h:?} is not a string value"
                    ));
                };
                if s.contains("${") {
                    return Err(format!(
                        "server {name:?} ({scope}): the value of header {h:?} {VAR_HINT}"
                    ));
                }
                headers.insert(h.clone(), s.to_string());
            }
        }
        Some(_) => {
            return Err(format!(
                "server {name:?} ({scope}): headers is not an object"
            ))
        }
    }
    Ok(Imported {
        name: name.to_string(),
        url: url.to_string(),
        headers,
    })
}

fn load_target(path: &Path) -> Result<Value, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({"servers": {}})),
        Err(e) => Err(format!("cannot read {}: {}", path.display(), e.kind())),
        Ok(_) => {
            let text = config::read_text_checked(path).map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| {
                format!(
                    "{} is not valid JSON (line {}, column {}); fix it first",
                    path.display(),
                    e.line(),
                    e.column()
                )
            })?;
            if !v.is_object() {
                return Err(format!("{} is not a JSON object", path.display()));
            }
            Ok(v)
        }
    }
}

/// Write `text` to `path` through a 0600 O_EXCL temp file in the same directory, fsync, rename.
fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create {}: {}", dir.display(), e.kind()))?;
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "servers.json".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{stem}.tmp-{}-{nanos}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        // Persist the rename itself.
        File::open(&dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {}", path.display(), e.kind()));
    }
    Ok(())
}

/// Run the import. `Ok` is the text for stdout (names and hosts only); `Err` the message for
/// stderr. Nothing is written unless every requested server converts and the result validates.
pub fn run(opts: &ImportOpts) -> Result<String, String> {
    if opts.servers.is_empty() {
        return Err("name at least one server with --server".into());
    }
    let claude = read_json(&opts.claude_config)?;
    let available = collect(&claude, &opts.project)?;

    let mut wanted: Vec<&String> = Vec::new();
    for s in &opts.servers {
        if !wanted.contains(&s) {
            wanted.push(s);
        }
    }
    let mut imported: Vec<Imported> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for name in wanted {
        match available.get(name.as_str()) {
            None => errors.push(format!(
                "no server {name:?} in the Claude config for this project; available: {}",
                if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.keys().cloned().collect::<Vec<_>>().join(", ")
                }
            )),
            Some((scope, v)) => match convert(name, scope, v) {
                Ok(i) => imported.push(i),
                Err(e) => errors.push(e),
            },
        }
    }

    // Nothing printed or written may carry a secret: scrub what we know of.
    let scrubber = Scrubber::new();
    for i in &imported {
        for v in i.headers.values() {
            scrubber.add_secret(v);
        }
        // A url with userinfo is later refused by the loader; never quote it meanwhile.
        if let Some(rest) = i.url.split_once("://").map(|(_, r)| r) {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            if let Some((userinfo, _)) = auth.rsplit_once('@') {
                scrubber.add_secret(userinfo);
                if let Some((_, pw)) = userinfo.split_once(':') {
                    scrubber.add_secret(pw);
                }
            }
        }
        if let Some((_, q)) = i.url.split_once('?') {
            scrubber.add_secret(q.split('#').next().unwrap_or(q));
        }
    }
    if !errors.is_empty() {
        return Err(scrubber.scrub(&errors.join("\n")));
    }

    let mut root = load_target(&opts.config).map_err(|e| scrubber.scrub(&e))?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "the config is not a JSON object".to_string())?;
    let servers = obj
        .entry("servers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "\"servers\" in the config is not an object".to_string())?;

    let mut report = String::new();
    for i in &imported {
        let host = config::url_host(&i.url).unwrap_or("(unknown host)");
        let headers: Map<String, Value> = i
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        let verb = match servers.get_mut(&i.name) {
            Some(existing) => {
                if !opts.force {
                    return Err(format!(
                        "server {:?} already exists in {}; use --force to replace its url and headers (its policy and other settings are kept)",
                        i.name,
                        opts.config.display()
                    ));
                }
                let Some(e) = existing.as_object_mut() else {
                    return Err(format!("existing server {:?} is not an object", i.name));
                };
                for k in ["command", "args", "env"] {
                    e.remove(k);
                }
                e.insert("transport".into(), json!("http"));
                e.insert("url".into(), Value::String(i.url.clone()));
                if headers.is_empty() {
                    e.remove("headers");
                } else {
                    e.insert("headers".into(), Value::Object(headers));
                }
                "replaced"
            }
            None => {
                let mut e = Map::new();
                e.insert("transport".into(), json!("http"));
                e.insert("url".into(), Value::String(i.url.clone()));
                if !headers.is_empty() {
                    e.insert("headers".into(), Value::Object(headers));
                }
                if opts.prod {
                    e.insert("prod".into(), json!(true));
                    e.insert("allow".into(), json!([]));
                } else {
                    e.insert("allow".into(), json!(["*"]));
                }
                servers.insert(i.name.clone(), Value::Object(e));
                "imported"
            }
        };
        report.push_str(&format!(
            "{verb} {} (host {host}, {} header(s))\n",
            i.name,
            i.headers.len()
        ));
    }

    let mut text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    text.push('\n');
    // The result must load with the gateway's own loader before it replaces the file.
    let cfg: Config = serde_json::from_str(&text)
        .map_err(|e| scrubber.scrub(&config::redact_serde_message(&e.to_string())))?;
    cfg.validate()
        .map_err(|e| scrubber.scrub(&format!("the result would not load: {e}")))?;

    write_atomic(&opts.config, &text).map_err(|e| scrubber.scrub(&e))?;
    report.push_str(&format!("wrote {}\n", opts.config.display()));
    report.push_str(if opts.prod {
        "new servers are prod with an empty allow list: every tool is denied until you list exact tool names in `allow`\n"
    } else {
        "new servers allow every tool (`allow: [\"*\"]`); narrow it with `allow` / `deny` if needed\n"
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mlg-import-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn claude_file(dir: &Path, v: Value) -> PathBuf {
        let p = dir.join("claude.json");
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }

    fn opts(dir: &Path, claude: PathBuf, servers: &[&str]) -> ImportOpts {
        ImportOpts {
            claude_config: claude,
            project: dir.join("proj"),
            servers: servers.iter().map(|s| s.to_string()).collect(),
            config: dir.join("cfg").join("servers.json"),
            force: false,
            prod: false,
        }
    }

    fn sample(dir: &Path) -> PathBuf {
        let proj = dir.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        claude_file(
            dir,
            json!({
                "mcpServers": {
                    "docs": {"type": "http", "url": "https://mcp.example.com/mcp?key=canary-query-1",
                             "headers": {"Authorization": "Bearer canary-hdr-1"}},
                    "legacy": {"type": "sse", "url": "https://sse.example.com/sse"},
                    "tools": {"type": "stdio", "command": "example-cmd"},
                    "envy": {"type": "http", "url": "https://mcp.example.com/${HOST}"},
                    "hdr": {"type": "http", "url": "https://mcp.example.com/x",
                            "headers": {"Authorization": "Bearer ${TOKEN}"}}
                },
                "projects": {
                    (proj.display().to_string()): {"mcpServers": {
                        "local-one": {"type": "streamable-http", "url": "https://local.example.com/mcp"}
                    }}
                }
            }),
        )
    }

    #[test]
    fn prod_flag_marks_new_servers_prod_with_empty_allow() {
        let dir = tmp("prod");
        let claude = sample(&dir);
        let mut o = opts(&dir, claude, &["docs"]);
        o.prod = true;
        let out = run(&o).unwrap();
        assert!(out.contains("prod with an empty allow list"), "{out}");
        let cfg: Config =
            serde_json::from_str(&std::fs::read_to_string(&o.config).unwrap()).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.servers["docs"].prod);
        assert_eq!(cfg.servers["docs"].allow, Some(Vec::new()));
    }

    #[test]
    fn imports_creates_config_0600_and_hides_values() {
        let dir = tmp("ok");
        let claude = sample(&dir);
        let o = opts(&dir, claude, &["docs", "local-one"]);
        let out = run(&o).unwrap();
        assert!(
            out.contains("docs") && out.contains("mcp.example.com"),
            "{out}"
        );
        assert!(!out.contains("canary"), "{out}");
        let text = std::fs::read_to_string(&o.config).unwrap();
        let mode = std::fs::metadata(&o.config).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let cmode = std::fs::metadata(o.config.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cmode, 0o700);
        let cfg: Config = serde_json::from_str(&text).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.servers["docs"].allow, Some(vec!["*".to_string()]));
        assert!(!cfg.servers["docs"].prod);
        assert!(
            text.contains("canary-hdr-1"),
            "header is copied to the file"
        );
        // no temp files left
        let names: Vec<_> = std::fs::read_dir(o.config.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["servers.json".to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refusals_are_clear_and_leak_nothing() {
        let dir = tmp("refuse");
        let claude = sample(&dir);
        for (name, needle) in [
            ("legacy", "SSE"),
            ("tools", "stdio"),
            ("envy", "${VAR}"),
            ("hdr", "${VAR}"),
            ("missing", "no server"),
        ] {
            let o = opts(&dir, claude.clone(), &[name]);
            let e = run(&o).unwrap_err();
            assert!(e.contains(needle), "{name}: {e}");
            assert!(!e.contains("canary") && !e.contains("TOKEN"), "{e}");
            assert!(!o.config.exists(), "nothing written for {name}");
        }
        // one bad server stops the whole import
        let o = opts(&dir, claude, &["docs", "tools"]);
        assert!(run(&o).is_err());
        assert!(!o.config.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn existing_name_needs_force_and_other_content_is_kept() {
        let dir = tmp("force");
        let claude = sample(&dir);
        let o = opts(&dir, claude, &["docs"]);
        std::fs::create_dir_all(o.config.parent().unwrap()).unwrap();
        let existing = json!({
            "servers": {
                "docs": {"transport": "http", "url": "https://old.example.com/mcp",
                         "allow": ["get_page"], "description": "Old docs", "prod": true},
                "other": {"transport": "http", "url": "https://other.example.com/mcp"}
            },
            "profiles": {"p": {"servers": ["docs", "other"]}}
        });
        std::fs::write(&o.config, existing.to_string()).unwrap();
        std::fs::set_permissions(&o.config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let e = run(&o).unwrap_err();
        assert!(e.contains("--force"), "{e}");
        assert_eq!(
            serde_json::from_str::<Value>(&std::fs::read_to_string(&o.config).unwrap()).unwrap(),
            existing,
            "file untouched without --force"
        );
        let mut o2 = o.clone();
        o2.force = true;
        let out = run(&o2).unwrap();
        assert!(out.contains("replaced docs"), "{out}");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&o.config).unwrap()).unwrap();
        assert_eq!(v["profiles"], existing["profiles"]);
        assert_eq!(v["servers"]["other"], existing["servers"]["other"]);
        assert_eq!(v["servers"]["docs"]["allow"], json!(["get_page"]));
        assert_eq!(v["servers"]["docs"]["prod"], json!(true));
        assert_eq!(
            v["servers"]["docs"]["url"],
            json!("https://mcp.example.com/mcp?key=canary-query-1")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_dot_mcp_json_and_local_scope_wins() {
        let dir = tmp("scopes");
        let proj = dir.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join(".mcp.json"),
            json!({"mcpServers": {
                "shared": {"type": "http", "url": "https://project.example.com/mcp"},
                "both": {"type": "http", "url": "https://project.example.com/both"}
            }})
            .to_string(),
        )
        .unwrap();
        let claude = claude_file(
            &dir,
            json!({
                "mcpServers": {"both": {"type": "http", "url": "https://user.example.com/both"}},
                "projects": {(proj.display().to_string()): {"mcpServers": {
                    "both": {"type": "http", "url": "https://local.example.com/both"}}}}
            }),
        );
        let o = opts(&dir, claude, &["shared", "both"]);
        run(&o).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&o.config).unwrap()).unwrap();
        assert_eq!(
            v["servers"]["shared"]["url"],
            json!("https://project.example.com/mcp")
        );
        assert_eq!(
            v["servers"]["both"]["url"],
            json!("https://local.example.com/both")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_result_is_not_written() {
        let dir = tmp("invalid");
        let proj = dir.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let claude = claude_file(
            &dir,
            json!({"mcpServers": {"bad": {"type": "http", "url": "https://user:pw@example.com/mcp"}}}),
        );
        let o = opts(&dir, claude, &["bad"]);
        let e = run(&o).unwrap_err();
        assert!(e.contains("would not load") && !e.contains("pw@"), "{e}");
        assert!(!e.contains("user:pw"), "{e}");
        assert!(!o.config.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
