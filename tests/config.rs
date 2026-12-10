mod common;
use common::*;
use mcp_lazy_gateway::config::{load, ConfigError, Snapshot};
use std::os::unix::fs::symlink;

fn load_text(text: &str, profile: Option<&str>) -> Result<Snapshot, ConfigError> {
    let d = TmpDir::new("cfg");
    let p = d.path("servers.json");
    write600(&p, text);
    load(&p, profile)
}

#[test]
fn valid_minimal_loads() {
    let t = format!(r#"{{"servers":{{"docs":{}}}}}"#, http(r#","allow":["a"]"#));
    assert!(load_text(&t, None).is_ok());
}

#[test]
fn unknown_top_level_key_is_error() {
    assert!(load_text(r#"{"servers":{},"bogus":1}"#, None).is_err());
}

#[test]
fn unknown_key_in_server_is_error() {
    let t = format!(r#"{{"servers":{{"a":{}}}}}"#, http(r#","bogus":1"#));
    assert!(load_text(&t, None).is_err());
}

#[test]
fn unknown_key_in_profile_is_error() {
    let t = format!(
        r#"{{"servers":{{"a":{}}},"profiles":{{"p":{{"servers":["a"],"bogus":1}}}}}}"#,
        http("")
    );
    assert!(load_text(&t, Some("p")).is_err());
}

#[test]
fn unknown_key_in_override_is_error() {
    let t = format!(
        r#"{{"servers":{{"a":{}}},"profiles":{{"p":{{"servers":["a"],"overrides":{{"a":{{"bogus":[]}}}}}}}}}}"#,
        http("")
    );
    assert!(load_text(&t, Some("p")).is_err());
}

#[test]
fn unknown_key_in_header_command_is_error() {
    let t = format!(
        r#"{{"servers":{{"a":{}}}}}"#,
        http(r#","headers":{"Authorization":{"command":["tok"],"bogus":1}}"#)
    );
    assert!(load_text(&t, None).is_err());
}

#[test]
fn invalid_server_names_are_errors() {
    for name in ["Bad", "-a", "a b", "a.b", "", "ü"] {
        let t = format!(r#"{{"servers":{{"{name}":{}}}}}"#, http(""));
        assert!(
            load_text(&t, None).is_err(),
            "name {name:?} must be rejected"
        );
    }
    let long = "a".repeat(65);
    let t = format!(r#"{{"servers":{{"{long}":{}}}}}"#, http(""));
    assert!(load_text(&t, None).is_err());
}

#[test]
fn valid_server_names_accepted() {
    for name in ["a", "0a", "a_b-c", &"a".repeat(64)] {
        let t = format!(r#"{{"servers":{{"{name}":{}}}}}"#, http(""));
        assert!(
            load_text(&t, None).is_ok(),
            "name {name:?} must be accepted"
        );
    }
}

#[test]
fn url_with_userinfo_is_error() {
    for url in [
        "https://user:pw@example.com/mcp",
        "https://user@example.com/mcp",
    ] {
        let t = format!(r#"{{"servers":{{"a":{{"transport":"http","url":"{url}"}}}}}}"#);
        assert!(load_text(&t, None).is_err(), "{url}");
    }
}

#[test]
fn group_or_world_readable_file_is_refused() {
    for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o602] {
        let d = TmpDir::new("mode");
        let p = d.path("servers.json");
        write_mode(&p, r#"{"servers":{}}"#, mode);
        let r = load(&p, None);
        assert!(
            matches!(r, Err(ConfigError::Insecure { .. })),
            "mode {mode:o} must be refused, got {r:?}"
        );
    }
}

#[test]
fn owner_only_modes_accepted() {
    for mode in [0o600, 0o400] {
        let d = TmpDir::new("mode_ok");
        let p = d.path("servers.json");
        write_mode(&p, r#"{"servers":{}}"#, mode);
        assert!(load(&p, None).is_ok(), "mode {mode:o}");
    }
}

#[test]
fn missing_file_is_error() {
    let d = TmpDir::new("missing");
    assert!(load(&d.path("nope.json"), None).is_err());
}

#[test]
fn directory_is_refused() {
    let d = TmpDir::new("dir");
    assert!(load(&d.0, None).is_err());
}

#[test]
fn symlink_to_directory_and_to_device_are_refused() {
    let d = TmpDir::new("sym");
    let sub = d.path("sub");
    std::fs::create_dir(&sub).unwrap();
    let l1 = d.path("l1");
    symlink(&sub, &l1).unwrap();
    assert!(load(&l1, None).is_err());
    let l2 = d.path("l2");
    symlink("/dev/null", &l2).unwrap();
    assert!(load(&l2, None).is_err());
}

#[test]
fn symlink_to_regular_file_is_judged_by_target() {
    // DECISIONS: fstat on the opened fd (regular file, owner, mode), so the target decides.
    let d = TmpDir::new("sym_ok");
    let real = d.path("real.json");
    write600(&real, r#"{"servers":{}}"#);
    let l = d.path("link.json");
    symlink(&real, &l).unwrap();
    assert!(load(&l, None).is_ok());
    let bad = d.path("bad.json");
    write_mode(&bad, r#"{"servers":{}}"#, 0o644);
    let lb = d.path("linkbad.json");
    symlink(&bad, &lb).unwrap();
    assert!(matches!(load(&lb, None), Err(ConfigError::Insecure { .. })));
}

fn with_profiles() -> String {
    format!(
        r#"{{"servers":{{"a":{},"b":{},"c":{}}},
            "profiles":{{"p1":{{"servers":["a","b"]}},"p2":{{"servers":["c"]}}}}}}"#,
        http(""),
        http(""),
        http("")
    )
}

#[test]
fn no_profile_selected_means_only_common() {
    // profiles but no common: nothing is visible without a profile
    let s = load_text(&with_profiles(), None).unwrap();
    assert!(s.visible_server_names().is_empty());
    let t = with_profiles().replacen(r#""profiles""#, r#""common":["c"],"profiles""#, 1);
    let s = load_text(&t, None).unwrap();
    assert_eq!(s.visible_server_names(), vec!["c"]);
    let s = load_text(&t, Some("p1")).unwrap();
    assert_eq!(s.visible_server_names(), vec!["c", "a", "b"]);
}

#[test]
fn unknown_profile_is_error() {
    let r = load_text(&with_profiles(), Some("nope"));
    assert!(matches!(r, Err(ConfigError::Profile(_))), "{r:?}");
}

#[test]
fn known_profile_limits_visible_servers() {
    let s = load_text(&with_profiles(), Some("p1")).unwrap();
    assert_eq!(s.visible_server_names(), vec!["a", "b"]);
    assert!(s.server("c").is_none());
    assert!(s.server("a").is_some());
}

#[test]
fn no_profiles_means_all_servers_visible() {
    let t = format!(r#"{{"servers":{{"a":{},"b":{}}}}}"#, http(""), http(""));
    let s = load_text(&t, None).unwrap();
    assert_eq!(s.visible_server_names(), vec!["a", "b"]);
}

#[test]
fn profile_referring_to_unknown_server_is_error() {
    let t = format!(
        r#"{{"servers":{{"a":{}}},"profiles":{{"p":{{"servers":["zzz"]}}}}}}"#,
        http("")
    );
    assert!(load_text(&t, Some("p")).is_err());
}

#[test]
fn malformed_json_is_error() {
    assert!(load_text("{not json", None).is_err());
}
