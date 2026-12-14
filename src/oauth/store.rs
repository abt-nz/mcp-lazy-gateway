//! The OAuth files of one server under `<state_dir>/oauth/<server>/`: `client.json` (the
//! registration and the issuer pin), `pending.json` (one login in progress), `tokens.json`
//! and the `lock` file. Directories are 0700 and files 0600, written atomically.

use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

use crate::import::write_atomic;
use crate::log::ProfileLog;

pub const VERSION: u32 = 1;
const MAX_FILE: u64 = 1024 * 1024;

pub const CLIENT_FILE: &str = "client.json";
pub const PENDING_FILE: &str = "pending.json";
pub const TOKENS_FILE: &str = "tokens.json";

/// Current Unix time in seconds.
pub fn now_s() -> i64 {
    crate::hash::now_ms().div_euclid(1000)
}

/// `<state_dir>/oauth`.
pub fn root_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("oauth")
}

/// `<state_dir>/oauth/<server>`.
pub fn server_dir(state_dir: &Path, server: &str) -> PathBuf {
    root_dir(state_dir).join(server)
}

/// Create a directory (and its parents) with mode 0700.
pub fn ensure_dir(dir: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {}", dir.display(), e.kind()))
}

/// The registration of the client at an authorization server (`client.json`). It also
/// holds the issuer pin: only a completed login sets or moves it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRecord {
    pub version: u32,
    /// The `resource` string of the protected resource metadata, verbatim.
    pub resource: String,
    pub resource_canon: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub iss_supported: bool,
    pub metadata_source: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Unix seconds; 0 means it does not expire.
    pub client_secret_expires_at: i64,
    pub token_endpoint_auth_method: String,
    pub redirect_uri: String,
    /// `dynamic` or `static`.
    pub registration: String,
    pub registered_at: i64,
    pub needs_reregistration: bool,
}

impl fmt::Debug for ClientRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRecord")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// A login that was started and not completed (`pending.json`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLogin {
    pub version: u32,
    pub state: String,
    pub verifier: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// `cli` or `mcp_call`.
    pub origin: String,
    pub issuer: String,
    pub issuer_changed: bool,
    pub resource: String,
    pub resource_canon: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub token_endpoint: String,
    pub iss_supported: bool,
    pub scopes: Vec<String>,
    pub auth_url: String,
    /// A registration made for this login; `complete_login` writes it to `client.json`.
    pub pending_client: Option<ClientRecord>,
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("origin", &self.origin)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// The tokens of a server (`tokens.json`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tokens {
    pub version: u32,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: String,
    /// Unix seconds; `None` when the server gave no lifetime.
    pub expires_at: Option<i64>,
    pub scope: Option<String>,
    pub issuer: String,
    pub resource: String,
    pub resource_canon: String,
    pub client_id: String,
    pub obtained_at: i64,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("issuer", &self.issuer)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Read a JSON file of this module. A missing file is `Ok(None)`; a file with group or
/// other permissions is fixed to 0600 (and a warning is logged); an unknown `version` is
/// an error. Symlinks are not followed.
pub fn read_json<T: DeserializeOwned>(path: &Path, log: &ProfileLog) -> Result<Option<T>, String> {
    let shown = path.display();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {shown}: {}", e.kind())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {}", e.kind()))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot fix the permissions of {shown}: {}", e.kind()))?;
        log.write(
            "warn",
            None,
            &format!("oauth: permissions of {shown} fixed to 0600"),
        );
    }
    let mut text = String::new();
    file.take(MAX_FILE)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {shown}: {}", e.kind()))?;
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("{shown} is not valid JSON"))?;
    if v.get("version").and_then(Value::as_u64) != Some(u64::from(VERSION)) {
        return Err(format!("{shown} has an unknown version"));
    }
    serde_json::from_value(v)
        .map(Some)
        .map_err(|_| format!("{shown} has an unexpected shape"))
}

/// Write a JSON file atomically with mode 0600 (the directory is created 0700).
pub fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        ensure_dir(dir)?;
    }
    let mut text = serde_json::to_string_pretty(v).map_err(|_| "cannot encode JSON".to_string())?;
    text.push('\n');
    write_atomic(path, &text)
}

/// Delete a file; a missing file is not an error.
pub fn remove(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot delete {}: {}", path.display(), e.kind())),
    }
}

/// An exclusive `flock` on `<dir>/lock`, released on drop.
pub struct Lock(File);

impl Lock {
    /// Wait up to `timeout` for the lock (polling every 50 ms, so the runtime is never
    /// blocked). The directory is created if needed.
    pub async fn acquire(dir: &Path, timeout: Duration, server: &str) -> Result<Self, String> {
        ensure_dir(dir)?;
        let path = dir.join("lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| format!("cannot open the lock file {}: {}", path.display(), e.kind()))?;
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: the descriptor is valid for the life of `file`.
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                return Ok(Self(file));
            }
            let e = std::io::Error::last_os_error();
            match e.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {}
                k => return Err(format!("cannot lock {}: {k}", path.display())),
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "another process holds the OAuth lock of {server}; try again"
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl fmt::Debug for Lock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lock")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrub::Scrubber;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "mlg-oauth-store-{tag}-{}-{}",
            std::process::id(),
            crate::hash::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn sample_tokens() -> Tokens {
        Tokens {
            version: VERSION,
            access_token: "fake-access-1".into(),
            refresh_token: None,
            token_type: "Bearer".into(),
            expires_at: Some(10),
            scope: None,
            issuer: "https://as/".into(),
            resource: "https://h/".into(),
            resource_canon: "https://h:443".into(),
            client_id: "c".into(),
            obtained_at: 1,
        }
    }

    #[test]
    fn modes_and_permission_fix() {
        let root = temp_dir("modes");
        let dir = server_dir(&root, "srv");
        let path = dir.join(TOKENS_FILE);
        write_json(&path, &sample_tokens()).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&root_dir(&root)), 0o700);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let log = ProfileLog::discard(Arc::new(Scrubber::new()));
        let t: Tokens = read_json(&path, &log).unwrap().unwrap();
        assert_eq!(t, sample_tokens());
        assert_eq!(mode(&path), 0o600);

        let none: Option<Tokens> = read_json(&dir.join("absent.json"), &log).unwrap();
        assert!(none.is_none());
        std::fs::write(&path, r#"{"version":9}"#).unwrap();
        assert!(read_json::<Tokens>(&path, &log).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn lock_times_out_and_is_released_on_drop() {
        let root = temp_dir("lock");
        let dir = server_dir(&root, "srv");
        let first = Lock::acquire(&dir, Duration::from_millis(200), "srv")
            .await
            .unwrap();
        let err = Lock::acquire(&dir, Duration::from_millis(120), "srv")
            .await
            .unwrap_err();
        assert!(err.contains("another process"), "{err}");
        drop(first);
        assert!(Lock::acquire(&dir, Duration::from_millis(200), "srv")
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn debug_hides_secrets() {
        let t = format!("{:?}", sample_tokens());
        assert!(!t.contains("fake-access-1"));
    }
}
