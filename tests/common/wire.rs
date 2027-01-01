//! The real binary over stdio with raw JSON lines, one request or answer per line.

use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");
const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// The `_meta` of a request of protocol 2026-07-28; `tasks` declares the tasks extension.
pub fn meta(tasks: bool) -> Value {
    let capabilities = if tasks {
        json!({"extensions": {"io.modelcontextprotocol/tasks": {}}})
    } else {
        json!({})
    };
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "wire-test", "version": "0.0.1"},
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    })
}

/// A running gateway. Dropping it kills the child's own handle, nothing else.
pub struct Wire {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Wire {
    pub fn start(config: &Path, state_dir: &Path) -> Wire {
        let mut child = Command::new(BIN)
            .arg("--config")
            .arg(config)
            .arg("--state-dir")
            .arg(state_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Wire {
            child,
            stdin,
            lines,
        }
    }

    /// The process id of the gateway; valid until [`Wire::wait_exit`] returns.
    pub fn pid(&self) -> u32 {
        self.child.id().expect("the gateway is not reaped yet")
    }

    pub async fn send(&mut self, message: Value) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        let line = format!("{message}\n");
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
    }

    /// The answer to the request `id`; other messages are skipped.
    pub async fn recv_id(&mut self, id: u64) -> Value {
        let read = async {
            loop {
                let line = self.lines.next_line().await.unwrap();
                let line = line.expect("the gateway closed its stdout");
                let message: Value = serde_json::from_str(&line).unwrap();
                if message["id"] == id && message.get("method").is_none() {
                    return message;
                }
            }
        };
        tokio::time::timeout(ANSWER_WAIT, read)
            .await
            .unwrap_or_else(|_| panic!("no answer to request {id}"))
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    pub async fn wait_exit(&mut self, max: Duration) -> ExitStatus {
        tokio::time::timeout(max, self.child.wait())
            .await
            .unwrap_or_else(|_| panic!("the gateway did not exit within {max:?}"))
            .unwrap()
    }
}
