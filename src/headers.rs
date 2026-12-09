//! Header resolution for HTTP children: literal values and header commands.
//!
//! A header command is an argv (never a shell) whose stdout is the header value; one
//! trailing newline is stripped. Outputs are cached for `ttl_s`. The command's stderr goes
//! to the profile log (scrubbed), never to the model. The model only sees
//! `header command for <header> failed (exit N), see mcp_log`.

use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::config::{HeaderCommand, HeaderValue};
use crate::error::GwError;
use crate::log::ProfileLog;
use crate::scrub::Scrubber;

const DEFAULT_TTL_S: u64 = 300;
const DEFAULT_TIMEOUT_S: u64 = 10;

#[derive(Debug)]
struct Cached {
    value: String,
    fetched: Instant,
}

#[derive(Debug)]
pub struct HeaderResolver {
    server: String,
    headers: BTreeMap<String, HeaderValue>,
    cache: tokio::sync::Mutex<HashMap<String, Cached>>,
    scrubber: Arc<Scrubber>,
    log: Arc<ProfileLog>,
}

impl HeaderResolver {
    pub fn new(
        server: &str,
        headers: BTreeMap<String, HeaderValue>,
        scrubber: Arc<Scrubber>,
        log: Arc<ProfileLog>,
    ) -> Self {
        for v in headers.values() {
            if let HeaderValue::Literal(s) = v {
                scrubber.add_secret(s);
            }
        }
        Self {
            server: server.to_string(),
            headers,
            cache: tokio::sync::Mutex::new(HashMap::new()),
            scrubber,
            log,
        }
    }

    pub fn has_commands(&self) -> bool {
        self.headers
            .values()
            .any(|v| matches!(v, HeaderValue::Command(_)))
    }

    /// Drop every cached command output (after a 401).
    pub async fn invalidate(&self) {
        self.cache.lock().await.clear();
    }

    /// All header (name, value) pairs. Command outputs come from the cache while fresh.
    pub async fn resolve(&self) -> Result<Vec<(String, String)>, GwError> {
        let mut out = Vec::with_capacity(self.headers.len());
        for (name, v) in &self.headers {
            match v {
                HeaderValue::Literal(s) => out.push((name.clone(), s.clone())),
                HeaderValue::Command(c) => {
                    let ttl = Duration::from_secs(c.ttl_s.unwrap_or(DEFAULT_TTL_S));
                    let mut cache = self.cache.lock().await;
                    if let Some(hit) = cache.get(name) {
                        if hit.fetched.elapsed() < ttl {
                            out.push((name.clone(), hit.value.clone()));
                            continue;
                        }
                    }
                    let value = self.run(name, c).await?;
                    cache.insert(
                        name.clone(),
                        Cached {
                            value: value.clone(),
                            fetched: Instant::now(),
                        },
                    );
                    out.push((name.clone(), value));
                }
            }
        }
        Ok(out)
    }

    fn fail(&self, header: &str, exit: &str, detail: &str) -> GwError {
        self.log.write(
            "error",
            Some(&self.server),
            &format!("header command for {header} failed ({exit}): {detail}"),
        );
        GwError::gateway(format!(
            "header command for {header} failed (exit {exit}), see mcp_log(server=\"{}\")",
            self.server
        ))
    }

    async fn run(&self, header: &str, c: &HeaderCommand) -> Result<String, GwError> {
        let Some((program, args)) = c.command.split_first() else {
            return Err(self.fail(header, "none", "empty argv"));
        };
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Err(self.fail(header, "spawn", &e.kind().to_string())),
        };
        let limit = Duration::from_secs(c.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S));
        let output = match tokio::time::timeout(limit, child.wait_with_output()).await {
            Err(_) => return Err(self.fail(header, "timeout", "no result in time")),
            Ok(Err(e)) => return Err(self.fail(header, "wait", &e.kind().to_string())),
            Ok(Ok(o)) => o,
        };
        let stdout = String::from_utf8(output.stdout);
        // Learn the value before logging stderr so that an echoed secret is scrubbed.
        if let Ok(s) = &stdout {
            self.scrubber.add_secret(strip_one_newline(s));
        }
        for line in String::from_utf8_lossy(&output.stderr).lines() {
            self.log.write(
                "stderr",
                Some(&self.server),
                &format!("header command for {header}: {line}"),
            );
        }
        if !output.status.success() {
            let exit = output
                .status
                .code()
                .map_or_else(|| "signal".to_string(), |c| c.to_string());
            return Err(self.fail(header, &exit, "non-zero exit"));
        }
        match stdout {
            Ok(s) => Ok(strip_one_newline(&s).to_string()),
            Err(_) => Err(self.fail(header, "utf8", "output is not valid UTF-8")),
        }
    }
}

/// Strip one trailing `\n` (and a `\r` before it).
pub fn strip_one_newline(s: &str) -> &str {
    match s.strip_suffix('\n') {
        Some(rest) => rest.strip_suffix('\r').unwrap_or(rest),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_stripping() {
        assert_eq!(strip_one_newline("abc\n"), "abc");
        assert_eq!(strip_one_newline("abc\r\n"), "abc");
        assert_eq!(strip_one_newline("abc\n\n"), "abc\n");
        assert_eq!(strip_one_newline("abc"), "abc");
        assert_eq!(strip_one_newline(""), "");
    }

    fn resolver(cmd: &[&str], ttl: Option<u64>) -> (HeaderResolver, Arc<Scrubber>) {
        let scrubber = Arc::new(Scrubber::new());
        let log = Arc::new(ProfileLog::discard(scrubber.clone()));
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            HeaderValue::Command(HeaderCommand {
                command: cmd.iter().map(|s| s.to_string()).collect(),
                ttl_s: ttl,
                timeout_s: Some(5),
            }),
        );
        headers.insert(
            "X-Static".to_string(),
            HeaderValue::Literal("static-value-1".into()),
        );
        (
            HeaderResolver::new("srv", headers, scrubber.clone(), log),
            scrubber,
        )
    }

    #[tokio::test]
    async fn command_output_and_static() {
        let (r, scrubber) = resolver(&["printf", "Bearer tok-cmd-9\\n"], Some(60));
        let h = r.resolve().await.unwrap();
        let want = ("Authorization".to_string(), "Bearer tok-cmd-9".to_string());
        assert!(h.contains(&want));
        assert!(h.contains(&("X-Static".to_string(), "static-value-1".to_string())));
        let out = scrubber.scrub("x tok-cmd-9 x static-value-1");
        assert!(!out.contains("tok-cmd-9") && !out.contains("static-value-1"));
    }

    #[tokio::test]
    async fn failure_message_has_no_output() {
        let (r, _s) = resolver(&["sh", "-c", "echo leaked-secret-77 >&2; exit 3"], None);
        let e = r.resolve().await.unwrap_err();
        assert_eq!(
            e.message,
            "header command for Authorization failed (exit 3), see mcp_log(server=\"srv\")"
        );
        assert!(!e.message.contains("leaked"));
    }

    #[tokio::test]
    async fn missing_program_fails_cleanly() {
        let (r, _s) = resolver(&["/nonexistent/example-helper"], None);
        let e = r.resolve().await.unwrap_err();
        assert!(e
            .message
            .contains("failed (exit spawn), see mcp_log(server=\"srv\")"));
    }

    #[tokio::test]
    async fn ttl_cache_and_invalidate() {
        // The command prints a fresh value each time: a counter in a temp file.
        let dir = std::env::temp_dir().join(format!("mlg-hdr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let counter = dir.join("n");
        std::fs::write(&counter, "0").unwrap();
        let script = format!(
            "n=$(cat {c}); n=$((n+1)); echo $n > {c}; echo tok-$n-xxxx",
            c = counter.display()
        );
        let (r, _s) = resolver(&["sh", "-c", &script], Some(3600));
        let a = r.resolve().await.unwrap();
        let b = r.resolve().await.unwrap();
        assert_eq!(a, b, "second call must come from the cache");
        r.invalidate().await;
        let c = r.resolve().await.unwrap();
        assert_ne!(a, c);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
