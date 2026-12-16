//! Config hardening added with the child servers.

mod common;

use common::*;
use mcp_lazy_gateway::config::{self, parse_snapshot, ChangeKey, ConfigError};
use std::os::unix::ffi::OsStrExt;

const KEY: ChangeKey = ChangeKey {
    mtime_ns: 0,
    size: 0,
    inode: 0,
};

fn parse(text: &str) -> Result<config::Snapshot, ConfigError> {
    parse_snapshot(text, None, KEY, "test", config::LoadOptions::default())
}

#[test]
fn empty_url_host_is_rejected() {
    for url in [
        "https://:443/x",
        "https:///x",
        "http://",
        "http://?q=1",
        "https://[]/x",
    ] {
        let t = format!(r#"{{"servers":{{"a":{{"transport":"http","url":"{url}"}}}}}}"#);
        let e = parse(&t).unwrap_err().to_string();
        assert!(e.contains("empty host"), "{url}: {e}");
    }
    let ok = r#"{"servers":{"a":{"transport":"http","url":"https://example.com:8443/x"}}}"#;
    assert!(parse(ok).is_ok());
}

#[test]
fn url_host_extraction() {
    assert_eq!(
        config::url_host("https://example.com/x?y=1"),
        Some("example.com")
    );
    assert_eq!(
        config::url_host("http://example.com:8080"),
        Some("example.com")
    );
    assert_eq!(config::url_host("http://[::1]:80/x"), Some("[::1]"));
    assert_eq!(config::url_host("ftp://example.com"), None);
    assert_eq!(config::url_host("https://:1/"), None);
}

#[test]
fn misspelled_header_command_key_gets_a_clear_error() {
    let t = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","headers":{"Authorization":{"comand":["x"],"ttl_s":5}}}}}"#;
    let e = parse(t).unwrap_err().to_string();
    assert!(e.contains("needs a `command` key"), "{e}");
    assert!(e.contains("comand"), "{e}");
    assert!(!e.contains("untagged"), "{e}");
    // other mistakes inside a header command are still reported
    let t = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","headers":{"Authorization":{"command":["x"],"tll_s":5}}}}}"#;
    let e = parse(t).unwrap_err().to_string();
    assert!(e.contains("tll_s"), "{e}");
    let t = r#"{"servers":{"a":{"transport":"http","url":"https://example.com","headers":{"Authorization":5}}}}"#;
    assert!(parse(t).is_err());
}

#[test]
fn parse_errors_never_echo_values_from_the_file() {
    let secret = "SECRET-VALUE-DO-NOT-ECHO";
    let cases = [
        format!(
            r#"{{"servers":{{"a":{{"transport":"http","url":"https://example.com","allow":"{secret}"}}}}}}"#
        ),
        format!(
            r#"{{"servers":{{"a":{{"transport":"http","url":"https://example.com","timeout_s":"{secret}"}}}}}}"#
        ),
        format!(r#"{{"servers":{{"a":{{"transport":"{secret}"}}}}}}"#),
        format!(
            r#"{{"servers":{{"a":{{"transport":"http","url":"https://example.com","headers":{{"X":{{"command":"{secret}"}}}}}}}}}}"#
        ),
        format!(
            r#"{{"servers":{{"a":{{"transport":"http","url":"https://example.com","prod":"{secret}"}}}}}}"#
        ),
    ];
    for c in cases {
        let e = parse(&c).unwrap_err().to_string();
        assert!(!e.contains(secret), "echoed: {e}");
    }
}

#[test]
fn redaction_helper() {
    assert_eq!(
        config::redact_serde_message(r#"invalid type: string "abc", expected a sequence"#),
        r#"invalid type: string "<redacted>", expected a sequence"#
    );
    assert_eq!(
        config::redact_serde_message("unknown field `x`"),
        "unknown field `x`"
    );
    assert_eq!(
        config::redact_serde_message(r#"a "b\"c" d"#),
        r#"a "<redacted>" d"#
    );
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let d = TmpDir::new("fifo");
    let p = d.path("servers.json");
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: c is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = p.clone();
    std::thread::spawn(move || {
        let _ = tx.send(config::load(&p2, None).map(|_| ()));
    });
    let res = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("opening a FIFO must not block");
    assert!(matches!(res, Err(ConfigError::Insecure { .. })), "{res:?}");
}
