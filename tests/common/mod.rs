#![allow(dead_code)]
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under $TMPDIR (std::env::temp_dir), removed on drop.
pub struct TmpDir(pub PathBuf);

impl TmpDir {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "mlg-test-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&p).unwrap();
        TmpDir(p)
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn write_mode(path: &Path, text: &str, mode: u32) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

pub fn write600(path: &Path, text: &str) {
    write_mode(path, text, 0o600);
}

pub fn http(extra: &str) -> String {
    format!(r#"{{"transport":"http","url":"https://example.com/mcp"{extra}}}"#)
}

pub mod fake_http;
pub mod fake_oauth;
pub mod wire;

use mcp_lazy_gateway::audit::RecordingAudit;
use mcp_lazy_gateway::background::{State, View};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config::{LoadOptions, Reloader};
use mcp_lazy_gateway::gateway::{CallArgs, Gateway};
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::oauth::OAuthEnv;
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct Harness {
    pub gw: Arc<Gateway>,
    pub audit: Arc<RecordingAudit>,
    pub dir: TmpDir,
    pub cfg_path: PathBuf,
    pub state_dir: PathBuf,
}

impl Harness {
    pub fn log_text(&self) -> String {
        fs::read_to_string(self.state_dir.join("default.log")).unwrap_or_default()
    }

    pub fn rewrite_config(&self, text: &str) {
        // make sure the change key (mtime, size, inode) differs
        std::thread::sleep(std::time::Duration::from_millis(20));
        write600(&self.cfg_path, text);
    }

    pub async fn call(&self, server: &str, tool: &str, args: Value) -> Value {
        let args = match args {
            Value::Object(m) => Some(m),
            _ => None,
        };
        self.gw
            .call(
                CallArgs {
                    server: server.into(),
                    tool: tool.into(),
                    args,
                },
                Box::pin(std::future::pending()),
                None,
            )
            .await
    }

    /// Start a background call: the task id of the View, or the refusal.
    pub fn start(&self, server: &str, tool: &str, args: Value) -> Result<String, Value> {
        let args = match args {
            Value::Object(m) => Some(m),
            _ => None,
        };
        self.gw
            .call_background(CallArgs {
                server: server.into(),
                tool: tool.into(),
                args,
            })
            .map(|v| v.id)
    }

    /// The View of a task once it is no longer working (at most 10 s).
    pub async fn ended(&self, id: &str) -> View {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let view = self.gw.background(id).expect("a known background task");
            if !matches!(view.state, State::Working) {
                return view;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "task {id} is still working"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// The reply of a task that completed.
    pub async fn result(&self, id: &str) -> Value {
        match self.ended(id).await.state {
            State::Completed(v) => (*v).clone(),
            other => panic!("task {id} did not complete: {other:?}"),
        }
    }
}

pub fn harness_with(config: &str, knobs: Knobs) -> Harness {
    harness_inner(config, knobs, false)
}

/// A harness whose gateway keeps OAuth state in the harness state dir (`<state>/oauth/`)
/// and accepts http for loopback IP literals (the fakes).
pub fn harness_oauth(config: &str, knobs: Knobs) -> Harness {
    harness_inner(config, knobs, true)
}

fn harness_inner(config: &str, mut knobs: Knobs, oauth: bool) -> Harness {
    let dir = TmpDir::new("gw");
    let cfg_path = dir.path("servers.json");
    write600(&cfg_path, config);
    let state_dir = dir.path("state");
    if oauth {
        knobs.oauth = OAuthEnv {
            state_dir: Some(state_dir.clone()),
            insecure_loopback: true,
            lock_timeout: std::time::Duration::from_secs(5),
            ..OAuthEnv::default()
        };
    }
    let scrubber = Arc::new(Scrubber::new());
    let log = Arc::new(ProfileLog::open(&state_dir, None, scrubber.clone()).unwrap());
    let audit = Arc::new(RecordingAudit::default());
    // With `oauth` the fakes are plain http on loopback: the loader gets the test option.
    let load = LoadOptions {
        allow_loopback_http: oauth,
    };
    let reloader = Reloader::new_with(cfg_path.clone(), None, load).unwrap();
    let gw = Gateway::new(reloader, log, scrubber, knobs, audit.clone());
    Harness {
        gw,
        audit,
        dir,
        cfg_path,
        state_dir,
    }
}

pub fn harness(config: &str) -> Harness {
    harness_with(config, Knobs::default())
}

/// Concatenated text of all text blocks of a tool reply.
pub fn text_of(reply: &Value) -> String {
    reply["content"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

pub fn is_error(reply: &Value) -> bool {
    reply["isError"].as_bool().unwrap_or(false)
}

/// The JSON document returned by mcp_servers / mcp_tools.
pub fn json_of(reply: &Value) -> Value {
    serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// Path of the fake stdio child (an example binary built by `cargo test`).
pub fn fake_stdio_path() -> String {
    // The build layout varies (separate build-dir): look next to every ancestor of the
    // test executable.
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1) {
        let p = dir.join("examples").join("fake_stdio_child");
        if p.is_file() {
            return p.display().to_string();
        }
    }
    panic!("fake_stdio_child example not found near {}", exe.display());
}

fn with_extra(mut v: Value, extra: &Value) -> Value {
    if let Some(m) = extra.as_object() {
        for (k, val) in m {
            v[k] = val.clone();
        }
    }
    v
}

pub fn http_server(url: &str, extra: Value) -> Value {
    with_extra(
        json!({
            "transport": "http",
            "url": url,
            "description": "Example HTTP child",
            "allow": ["echo", "sleep", "progress", "late"],
        }),
        &extra,
    )
}

pub fn stdio_server(extra: Value) -> Value {
    with_extra(
        json!({
            "transport": "stdio",
            "command": fake_stdio_path(),
            "description": "Example stdio child",
            "allow": ["*"],
            "deny": ["danger"],
        }),
        &extra,
    )
}

pub fn config_of(servers: Value) -> String {
    json!({"servers": servers}).to_string()
}

pub async fn wait_until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}
