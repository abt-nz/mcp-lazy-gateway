mod common;
use common::*;
use mcp_lazy_gateway::config::{Reload, Reloader};
use std::fs;
use std::sync::Arc;

fn cfg(allow: &str) -> String {
    format!(
        r#"{{"servers":{{"a":{}}}}}"#,
        http(&format!(r#","allow":["{allow}"]"#))
    )
}

fn set_mtime(path: &std::path::Path, t: std::time::SystemTime) {
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(t).unwrap();
}

#[test]
fn unchanged_file_means_no_swap() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p, None).unwrap();
    let before = r.snapshot();
    assert!(matches!(r.reload_if_changed().unwrap(), Reload::Unchanged));
    assert!(Arc::ptr_eq(&before, &r.snapshot()));
}

#[test]
fn changed_content_swaps_and_old_snapshot_stays_immutable() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p.clone(), None).unwrap();
    let old = r.snapshot();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write600(&p, &cfg("yy"));
    match r.reload_if_changed().unwrap() {
        Reload::Reloaded(s) => assert!(s.is_allowed("a", "yy")),
        Reload::Unchanged => panic!("expected reload"),
    }
    assert!(!Arc::ptr_eq(&old, &r.snapshot()));
    assert!(old.is_allowed("a", "x"));
    assert!(!old.is_allowed("a", "yy"));
    assert!(r.snapshot().is_allowed("a", "yy"));
}

#[test]
fn same_mtime_different_size_swaps() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let mt = fs::metadata(&p).unwrap().modified().unwrap();
    let r = Reloader::new(p.clone(), None).unwrap();
    write600(&p, &cfg("longer_name"));
    set_mtime(&p, mt);
    assert!(matches!(
        r.reload_if_changed().unwrap(),
        Reload::Reloaded(_)
    ));
    assert!(r.snapshot().is_allowed("a", "longer_name"));
}

#[test]
fn same_mtime_same_size_new_inode_swaps() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let mt = fs::metadata(&p).unwrap().modified().unwrap();
    let r = Reloader::new(p.clone(), None).unwrap();
    // atomic replace: same size, same mtime, different inode
    let tmp = d.path("new.json");
    write600(&tmp, &cfg("y"));
    set_mtime(&tmp, mt);
    fs::rename(&tmp, &p).unwrap();
    assert!(matches!(
        r.reload_if_changed().unwrap(),
        Reload::Reloaded(_)
    ));
    assert!(r.snapshot().is_allowed("a", "y"));
    assert!(!r.snapshot().is_allowed("a", "x"));
}

#[test]
fn invalid_new_file_keeps_old_snapshot_and_errors() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p.clone(), None).unwrap();
    let old = r.snapshot();
    write600(&p, "{ this is not valid json at all");
    assert!(r.reload_if_changed().is_err());
    assert!(Arc::ptr_eq(&old, &r.snapshot()));
    assert!(r.snapshot().is_allowed("a", "x"));
    write600(&p, r#"{"servers":{},"bogus":true,"padding":"xxxxxxxx"}"#);
    assert!(r.reload_if_changed().is_err());
    assert!(Arc::ptr_eq(&old, &r.snapshot()));
}

#[test]
fn recovers_after_invalid_file_is_fixed() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p.clone(), None).unwrap();
    write600(&p, "garbage");
    assert!(r.reload_if_changed().is_err());
    write600(&p, &cfg("fixed_value"));
    assert!(matches!(
        r.reload_if_changed().unwrap(),
        Reload::Reloaded(_)
    ));
    assert!(r.snapshot().is_allowed("a", "fixed_value"));
}

#[test]
fn insecure_mode_on_reload_keeps_old_snapshot() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p.clone(), None).unwrap();
    let old = r.snapshot();
    write_mode(&p, &cfg("yy"), 0o644);
    assert!(r.reload_if_changed().is_err());
    assert!(Arc::ptr_eq(&old, &r.snapshot()));
}

#[test]
fn vanished_file_keeps_old_snapshot() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &cfg("x"));
    let r = Reloader::new(p.clone(), None).unwrap();
    fs::remove_file(&p).unwrap();
    assert!(r.reload_if_changed().is_err());
    assert!(r.snapshot().is_allowed("a", "x"));
}

fn with_profiles(names: &[&str]) -> String {
    let profs: Vec<String> = names
        .iter()
        .map(|n| format!(r#""{n}":{{"servers":["a"]}}"#))
        .collect();
    format!(
        r#"{{"servers":{{"a":{}}},"profiles":{{{}}}}}"#,
        http(r#","allow":["x"]"#),
        profs.join(",")
    )
}

#[test]
fn vanished_active_profile_keeps_old_snapshot() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &with_profiles(&["work", "other"]));
    let r = Reloader::new(p.clone(), Some("work".into())).unwrap();
    let old = r.snapshot();
    write600(&p, &with_profiles(&["other"]));
    assert!(r.reload_if_changed().is_err());
    assert!(Arc::ptr_eq(&old, &r.snapshot()));
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
}

#[test]
fn profiles_removed_entirely_keeps_old_snapshot() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, &with_profiles(&["work"]));
    let r = Reloader::new(p.clone(), Some("work".into())).unwrap();
    write600(&p, &cfg("x"));
    assert!(r.reload_if_changed().is_err());
    assert_eq!(r.snapshot().profile.as_deref(), Some("work"));
}

#[test]
fn new_fails_on_invalid_initial_config() {
    let d = TmpDir::new("rl");
    let p = d.path("servers.json");
    write600(&p, "nope");
    assert!(Reloader::new(p, None).is_err());
}
