//! The profile log: one append-only file per profile, mode 0600, scrubbed of known secrets.
//! Child stderr, child log notifications, connect failures and header-command stderr go
//! here and never to the model.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::scrub::Scrubber;

/// One log line is cut at this many bytes.
const MAX_LINE: usize = 8 * 1024;

/// `$XDG_STATE_HOME/mcp-lazy-gateway` or `~/.local/state/mcp-lazy-gateway`.
pub fn default_state_dir() -> Result<PathBuf, String> {
    if let Some(x) = std::env::var_os("XDG_STATE_HOME") {
        if !x.is_empty() {
            return Ok(PathBuf::from(x).join("mcp-lazy-gateway"));
        }
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set; pass --state-dir")?;
    Ok(PathBuf::from(home).join(".local/state/mcp-lazy-gateway"))
}

#[derive(Debug)]
pub struct ProfileLog {
    path: Option<PathBuf>,
    file: Mutex<Option<File>>,
    scrubber: Arc<Scrubber>,
}

impl ProfileLog {
    /// Open (create) `<dir>/<profile>.log` with mode 0600, append only, no symlinks.
    pub fn open(
        dir: &Path,
        profile: Option<&str>,
        scrubber: Arc<Scrubber>,
    ) -> std::io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let path = dir.join(format!("{}.log", profile.unwrap_or("default")));
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(Self {
            path: Some(path),
            file: Mutex::new(Some(file)),
            scrubber,
        })
    }

    /// A log that discards everything (tests, or when the state dir is unusable).
    pub fn discard(scrubber: Arc<Scrubber>) -> Self {
        Self {
            path: None,
            file: Mutex::new(None),
            scrubber,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Append one scrubbed line. Never fails the caller.
    pub fn write(&self, level: &str, server: Option<&str>, msg: &str) {
        let mut text = self.scrubber.scrub(msg);
        text = text.replace('\r', "\\r").replace('\n', "\\n");
        if text.len() > MAX_LINE {
            let mut end = MAX_LINE;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push_str("...[cut]");
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = format!("{ts} {level} {} {text}\n", server.unwrap_or("-"));
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = guard.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}
