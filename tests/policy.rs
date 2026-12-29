mod common;
use common::*;
use mcp_lazy_gateway::config::{load, ConfigError, Snapshot};
use mcp_lazy_gateway::policy::glob_match;

fn snap(servers: &str, profiles: &str, profile: Option<&str>) -> Result<Snapshot, ConfigError> {
    let d = TmpDir::new("pol");
    let p = d.path("servers.json");
    let t = if profiles.is_empty() {
        format!(r#"{{"servers":{servers}}}"#)
    } else {
        format!(r#"{{"servers":{servers},"profiles":{profiles}}}"#)
    };
    write600(&p, &t);
    load(&p, profile)
}

fn one(extra: &str) -> Snapshot {
    snap(&format!(r#"{{"s":{}}}"#, http(extra)), "", None).unwrap()
}

#[test]
fn missing_allow_allows_all_on_non_prod_empty_allow_denies_all() {
    assert!(one("").is_allowed("s", "anything"));
    assert!(!one(r#","allow":[]"#).is_allowed("s", "anything"));
    let d = one(r#","deny":["x"]"#);
    assert!(d.is_allowed("s", "y"));
    assert!(!d.is_allowed("s", "x"));
}

#[test]
fn missing_allow_on_prod_allows_all_prod_is_a_label() {
    let s = one(r#","prod":true"#);
    assert!(s.is_allowed("s", "anything"));
    let d = one(r#","prod":true,"deny":["delete_*"]"#);
    assert!(d.is_allowed("s", "get_x"));
    assert!(!d.is_allowed("s", "delete_x"));
}

#[test]
fn allow_exact_name() {
    let s = one(r#","allow":["get_status"]"#);
    assert!(s.is_allowed("s", "get_status"));
    assert!(!s.is_allowed("s", "get_status2"));
    assert!(!s.is_allowed("s", "get_stat"));
}

#[test]
fn deny_beats_allow() {
    let s = one(r#","allow":["*"],"deny":["delete_*","drop"]"#);
    assert!(s.is_allowed("s", "get"));
    assert!(!s.is_allowed("s", "delete_all"));
    assert!(!s.is_allowed("s", "drop"));
    let s = one(r#","allow":["get_x"],"deny":["get_x"]"#);
    assert!(!s.is_allowed("s", "get_x"));
}

#[test]
fn unknown_server_denied() {
    assert!(!one(r#","allow":["*"]"#).is_allowed("other", "x"));
}

#[test]
fn glob_star_and_question_full_match() {
    assert!(glob_match("*", ""));
    assert!(glob_match("*", "anything"));
    assert!(glob_match("get_*", "get_"));
    assert!(glob_match("get_*", "get_page"));
    assert!(!glob_match("get_*", "xget_page"));
    assert!(glob_match("*_page", "get_page"));
    assert!(!glob_match("*_page", "get_page2"));
    assert!(glob_match("a*b*c", "aXXbYYc"));
    assert!(!glob_match("a*b*c", "aXXbYY"));
    assert!(glob_match("?", "a"));
    assert!(!glob_match("?", ""));
    assert!(!glob_match("?", "ab"));
    assert!(glob_match("get_?", "get_a"));
    assert!(!glob_match("get_?", "get_ab"));
    assert!(glob_match("a?c", "abc"));
    assert!(!glob_match("get", "get_page"));
    assert!(!glob_match("page", "get_page"));
}

#[test]
fn glob_is_case_sensitive() {
    assert!(!glob_match("get_*", "GET_page"));
    assert!(!glob_match("Get", "get"));
    assert!(glob_match("Get", "Get"));
}

#[test]
fn other_glob_metacharacters_are_literal() {
    assert!(!glob_match("[ab]", "a"));
    assert!(glob_match("[ab]", "[ab]"));
    assert!(!glob_match("a.c", "abc"));
    assert!(glob_match("a.c", "a.c"));
    assert!(!glob_match("{a,b}", "a"));
}

const SERVER_ALLOW: &str =
    r#"{"s":{"transport":"http","url":"https://example.com/mcp","allow":["get_status"]}}"#;

#[test]
fn override_and_semantics() {
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["get_*"]}}}}"#;
    let s = snap(SERVER_ALLOW, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("s", "get_status"));
    // override allows get_*, but the server allow does not include get_other
    assert!(!s.is_allowed("s", "get_other"));
}

#[test]
fn override_allow_outside_server_allow_does_not_widen() {
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["*"]}}}}"#;
    let s = snap(SERVER_ALLOW, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("s", "get_status"));
    assert!(!s.is_allowed("s", "delete_all"));
}

#[test]
fn override_narrows_server_allow() {
    let servers = r#"{"s":{"transport":"http","url":"https://example.com/mcp","allow":["*"]}}"#;
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["get_*"]}}}}"#;
    let s = snap(servers, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("s", "get_x"));
    assert!(!s.is_allowed("s", "put_x"));
}

#[test]
fn override_deny_applies_and_server_deny_stays() {
    let servers = r#"{"s":{"transport":"http","url":"https://example.com/mcp","allow":["*"],"deny":["danger"]}}"#;
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["*"],"deny":["other"]}}}}"#;
    let s = snap(servers, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("s", "ok"));
    assert!(!s.is_allowed("s", "danger"));
    assert!(!s.is_allowed("s", "other"));
}

#[test]
fn override_on_empty_server_allow_does_not_widen() {
    let servers = r#"{"s":{"transport":"http","url":"https://example.com/mcp","allow":[]}}"#;
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["*"]}}}}"#;
    let s = snap(servers, profiles, Some("p")).unwrap();
    assert!(!s.is_allowed("s", "anything"));
}

#[test]
fn prod_override_never_widens() {
    let servers = r#"{"s":{"transport":"http","url":"https://example.com/mcp","prod":true,"allow":["get_invoice"]}}"#;
    let profiles = r#"{"p":{"servers":["s"],"overrides":{"s":{"allow":["*"]}}}}"#;
    let s = snap(servers, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("s", "get_invoice"));
    assert!(!s.is_allowed("s", "delete_invoice"));
}

#[test]
fn server_outside_profile_is_denied() {
    let servers = r#"{"a":{"transport":"http","url":"https://example.com/a","allow":["*"]},
                      "b":{"transport":"http","url":"https://example.com/b","allow":["*"]}}"#;
    let profiles = r#"{"p":{"servers":["a"]}}"#;
    let s = snap(servers, profiles, Some("p")).unwrap();
    assert!(s.is_allowed("a", "x"));
    assert!(!s.is_allowed("b", "x"));
}

#[test]
fn prod_glob_in_allow_is_fine() {
    for g in ["get_*", "*", "get_?"] {
        let extra = format!(r#","prod":true,"allow":["{g}"]"#);
        let s = snap(&format!(r#"{{"s":{}}}"#, http(&extra)), "", None).unwrap();
        assert!(s.is_allowed("s", "get_a"), "prod allow glob {g:?}");
    }
}

#[test]
fn prod_glob_in_deny_ok_and_exact_allow_ok() {
    let s = one(r#","prod":true,"allow":["get_invoice","list_invoices"],"deny":["delete_*"]"#);
    assert!(s.is_allowed("s", "get_invoice"));
    assert!(!s.is_allowed("s", "delete_x"));
}

#[test]
fn non_prod_glob_in_allow_is_fine() {
    assert!(one(r#","allow":["get_*"]"#).is_allowed("s", "get_a"));
}

#[test]
fn resources_read_follows_the_same_globs() {
    for open in [
        "",
        r#","allow":["*"]"#,
        r#","allow":["resources/*"]"#,
        r#","allow":["resources/read"]"#,
        r#","prod":true,"allow":["get_x","resources/read"]"#,
    ] {
        assert!(one(open).is_allowed("s", "resources/read"), "{open}");
    }
    for closed in [
        r#","allow":[]"#,
        r#","allow":["get_x"]"#,
        r#","allow":["read"]"#,
        r#","deny":["resources/read"]"#,
        r#","allow":["*"],"deny":["resources/*"]"#,
        r#","allow":["*"],"deny":["*/read"]"#,
        r#","allow":["resources/read"],"deny":["*"]"#,
    ] {
        assert!(!one(closed).is_allowed("s", "resources/read"), "{closed}");
    }
}

#[test]
fn a_profile_override_narrows_resources_read_and_never_widens_it() {
    let allowed = |server: &str, ov: &str| {
        let servers = format!(r#"{{"s":{}}}"#, http(server));
        let profiles = format!(r#"{{"p":{{"servers":["s"],"overrides":{{"s":{ov}}}}}}}"#);
        snap(&servers, &profiles, Some("p"))
            .unwrap()
            .is_allowed("s", "resources/read")
    };
    let star = r#","allow":["*"]"#;
    assert!(allowed(star, "{}"));
    assert!(allowed(star, r#"{"allow":["resources/read"]}"#));
    assert!(!allowed(star, r#"{"allow":["get_x"]}"#));
    assert!(!allowed(star, r#"{"deny":["resources/read"]}"#));
    assert!(!allowed(
        r#","allow":["get_x"]"#,
        r#"{"allow":["resources/read"]}"#
    ));
}
