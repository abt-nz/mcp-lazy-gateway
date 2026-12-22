//! Independent PR4 tests written from the DECISIONS document: review nits (a)-(h) of PR3,
//! README claims, release workflow rules, publish metadata. Public API and the real binary
//! only. example.com only.

mod common;

use common::*;
use mcp_lazy_gateway::audit::Event;
use mcp_lazy_gateway::child::{Deps, Knobs};
use mcp_lazy_gateway::config::{self, parse_snapshot, ChangeKey, Reloader};
use mcp_lazy_gateway::gateway::{LogArgs, DEFAULT_TIMEOUT_S};
use mcp_lazy_gateway::hash::sha256_hex;
use mcp_lazy_gateway::log::ProfileLog;
use mcp_lazy_gateway::registry::Registry;
use mcp_lazy_gateway::scrub::Scrubber;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-lazy-gateway");

fn root_file(rel: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
}

// ------------------------------------------------------------------------ nit (a), (b)

fn registry() -> Registry {
    let scrubber = Arc::new(Scrubber::new());
    Registry::new(Arc::new(Deps {
        log: Arc::new(ProfileLog::discard(scrubber.clone())),
        scrubber,
        knobs: Knobs::default(),
        audit: Arc::new(mcp_lazy_gateway::audit::NoopAudit),
    }))
}

fn snap(url: &str, allow: &str, inode: u64) -> Arc<config::Snapshot> {
    let text = format!(
        r#"{{"servers":{{"a":{{"transport":"http","url":"{url}","allow":["{allow}"]}}}}}}"#
    );
    Arc::new(
        parse_snapshot(
            &text,
            None,
            ChangeKey {
                mtime_ns: 0,
                size: 0,
                inode,
            },
            "t",
            config::LoadOptions::default(),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn nit_a_sync_with_a_stale_snapshot_is_ignored() {
    let reg = registry();
    let old = snap("https://one.example.com/mcp", "x", 1);
    let new = snap("https://two.example.com/mcp", "x", 2);
    reg.sync(&old, || true);
    let (s_old, _g1) = reg.acquire(&old, "a").unwrap();
    reg.sync(&new, || true);
    let (s_new, _g2) = reg.acquire(&new, "a").unwrap();
    assert!(s_old.is_retired() && !s_new.is_retired());
    // a slow caller syncs with the old snapshot after the reloader moved on
    reg.sync(&old, || false);
    assert!(
        !s_new.is_retired(),
        "stale sync must not retire the current generation"
    );
    assert_eq!(reg.peek("a").unwrap().generation(), s_new.generation());
    // and the registry still follows a newer snapshot afterwards
    let newer = snap("https://three.example.com/mcp", "x", 3);
    reg.sync(&newer, || true);
    assert!(s_new.is_retired());
}

#[tokio::test]
async fn nit_a_a_false_still_current_changes_nothing() {
    let reg = registry();
    let a = snap("https://one.example.com/mcp", "x", 1);
    reg.sync(&a, || true);
    let (s, _g) = reg.acquire(&a, "a").unwrap();
    let empty = Arc::new(
        parse_snapshot(
            r#"{"servers":{}}"#,
            None,
            ChangeKey {
                mtime_ns: 0,
                size: 0,
                inode: 9,
            },
            "t",
            config::LoadOptions::default(),
        )
        .unwrap(),
    );
    reg.sync(&empty, || false);
    assert!(!s.is_retired());
    reg.sync(&empty, || true);
    assert!(s.is_retired());
}

#[tokio::test]
async fn nit_b_older_snapshot_with_equal_spec_shares_the_current_slot() {
    // same connection spec, different policy
    let old = snap("https://one.example.com/mcp", "x", 1);
    let new = snap("https://one.example.com/mcp", "y", 2);
    let reg = registry();
    reg.sync(&old, || true);
    reg.sync(&new, || true);
    let (s_new, _g) = reg.acquire(&new, "a").unwrap();
    let (s_old, _g2) = reg.acquire(&old, "a").unwrap();
    assert_eq!(s_old.generation(), s_new.generation());
    assert!(!s_new.is_retired());
    // also when the older call is the first to create the slot
    let reg = registry();
    reg.sync(&new, || true);
    let (s_first, _g3) = reg.acquire(&old, "a").unwrap();
    let (s_next, _g4) = reg.acquire(&new, "a").unwrap();
    assert_eq!(s_first.generation(), s_next.generation());
}

// ------------------------------------------------------------------------ nit (c)

const GOOD: &str = r#"{"servers":{"web":{"transport":"http","url":"https://web.example.com/mcp","description":"d","allow":["nothere_ok"]}}}"#;

#[test]
fn nit_c_reload_detailed_returns_the_hash_of_what_this_call_rejected() {
    let root = TmpDir::new("p4-rd");
    let p = root.path("servers.json");
    write600(&p, GOOD);
    let r = Reloader::new(p.clone(), None).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write600(&p, "{ bad one");
    let (res, h) = r.reload_detailed();
    assert!(res.is_err());
    assert_eq!(h.as_deref(), Some(sha256_hex(b"{ bad one").as_str()));
    std::thread::sleep(std::time::Duration::from_millis(20));
    write600(&p, "{ bad two!");
    let (res, h) = r.reload_detailed();
    assert!(res.is_err());
    assert_eq!(h.as_deref(), Some(sha256_hex(b"{ bad two!").as_str()));
    // a good file: Ok and no rejected hash
    std::thread::sleep(std::time::Duration::from_millis(20));
    write600(&p, &GOOD.replace("nothere_ok", "other_ok"));
    let (res, h) = r.reload_detailed();
    assert!(res.is_ok());
    assert!(h.is_none());
}

/// Three rejected files whose error messages differ.
const BADS: [&str; 3] = [
    "{ broken round 0",
    r#"{"servers": 1}"#,
    r#"{"servers":{"web":{"transport":"http","url":"https://web.example.com/mcp","bogus":1}}}"#,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nit_c_concurrent_calls_audit_reload_with_correct_hashes() {
    let h = Arc::new(harness(GOOD));
    let orig = sha256_hex(GOOD.as_bytes());
    for (round, bad) in BADS.iter().enumerate() {
        let bad = bad.to_string();
        h.rewrite_config(&bad);
        let mut tasks = vec![];
        for _ in 0..8 {
            let h = h.clone();
            tasks.push(tokio::spawn(async move {
                h.call("web", "nothere", json!({})).await
            }));
        }
        for t in tasks {
            let r = t.await.unwrap();
            assert!(is_error(&r), "policy denies, old config stays");
        }
        let want = sha256_hex(bad.as_bytes());
        let rejected: Vec<_> = h
            .audit
            .events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Reload(r) if !r.applied && r.new_hash.as_deref() == Some(&want) => Some(r),
                _ => None,
            })
            .collect();
        assert!(
            !rejected.is_empty(),
            "round {round}: rejected reload with the right hash"
        );
        assert!(rejected.iter().all(|r| r.old_hash == orig));
    }
    // every rejected record carries the hash of one of the rejected texts, never a foreign one
    let valid: Vec<String> = BADS.iter().map(|b| sha256_hex(b.as_bytes())).collect();
    for e in h.audit.events() {
        if let Event::Reload(r) = e {
            assert!(!r.applied);
            assert!(valid.contains(r.new_hash.as_ref().unwrap()), "{r:?}");
        }
    }
}

// ------------------------------------------------------------------------ audit feed helpers

fn genesis_line(profile: Option<&str>) -> String {
    json!({"seq":0,"ts":"2026-01-01T00:00:00.000Z","kind":"genesis","prev":"0".repeat(64),
        "data":{"profile":profile,"config_hash":"h","version":"0.1.0","pid":1},"hash":"x"})
    .to_string()
}

fn rec_line(seq: u64, ts: &str, tool: &str) -> String {
    json!({"seq":seq,"ts":ts,"kind":"call-finished","prev":"p",
        "data":{"server":"web","tool":tool,"outcome":"ok"},"hash":"x"})
    .to_string()
}

async fn mcp_log(h: &Harness, kind: &str, lines: usize) -> Value {
    h.gw.log(LogArgs {
        kind: kind.into(),
        server: None,
        lines,
        query: None,
        since: None,
    })
    .await
}

#[tokio::test]
async fn nit_d_many_files_of_another_profile_do_not_hide_this_profiles_records() {
    let h = harness(GOOD);
    fs::create_dir_all(&h.state_dir).unwrap();
    // mine: oldest by name
    fs::write(
        h.state_dir.join("audit-20260101T000000Z-1.jsonl"),
        format!(
            "{}\n{}\n",
            genesis_line(None),
            rec_line(1, "2026-01-01T00:00:01.000Z", "mine_marker")
        ),
    )
    .unwrap();
    for i in 0..230 {
        fs::write(
            h.state_dir
                .join(format!("audit-20260201T{:06}Z-{}.jsonl", i, 100 + i)),
            format!(
                "{}\n{}\n",
                genesis_line(Some("other")),
                rec_line(1, "2026-02-01T00:00:01.000Z", "foreign_marker")
            ),
        )
        .unwrap();
    }
    let t = text_of(&mcp_log(&h, "audit", 1000).await);
    assert!(t.contains("mine_marker"), "{}", &t[..t.len().min(500)]);
    assert!(!t.contains("foreign_marker"));
}

#[tokio::test]
async fn nit_d_huge_files_do_not_stall_or_hide_the_newest_records() {
    let h = harness(GOOD);
    fs::create_dir_all(&h.state_dir).unwrap();
    // four sparse 24 MiB files of my profile: more than any sane per-call byte budget
    for i in 0..4 {
        let p = h
            .state_dir
            .join(format!("audit-2026010{}T000000Z-{}.jsonl", i, i + 1));
        fs::write(&p, format!("{}\n", genesis_line(None))).unwrap();
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(24 * 1024 * 1024).unwrap();
    }
    fs::write(
        h.state_dir.join("audit-20260301T000000Z-9.jsonl"),
        format!(
            "{}\n{}\n",
            genesis_line(None),
            rec_line(1, "2026-03-01T00:00:01.000Z", "newest_marker")
        ),
    )
    .unwrap();
    let start = std::time::Instant::now();
    let t = text_of(&mcp_log(&h, "audit", 50).await);
    assert!(t.contains("newest_marker"));
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

#[tokio::test]
async fn nit_g_one_file_keeps_seq_order_when_the_clock_goes_back() {
    let h = harness(GOOD);
    fs::create_dir_all(&h.state_dir).unwrap();
    fs::write(
        h.state_dir.join("audit-20260101T000000Z-1.jsonl"),
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            genesis_line(None),
            rec_line(1, "2026-01-01T00:10:00.000Z", "tool_seq1"),
            rec_line(2, "2026-01-01T00:05:00.000Z", "tool_seq2_clock_back"),
            rec_line(3, "2026-01-01T00:20:00.000Z", "tool_seq3"),
            rec_line(4, "2026-01-01T00:01:00.000Z", "tool_seq4_clock_back"),
        ),
    )
    .unwrap();
    let t = text_of(&mcp_log(&h, "audit", 100).await);
    let marks = [
        "tool_seq1",
        "tool_seq2_clock_back",
        "tool_seq3",
        "tool_seq4_clock_back",
    ];
    let pos: Vec<usize> = marks
        .iter()
        .map(|m| t.find(m).unwrap_or_else(|| panic!("{m} missing: {t}")))
        .collect();
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "seq order kept: {pos:?}"
    );
    // the last entry of the feed is seq 4
    let t1 = text_of(&mcp_log(&h, "audit", 1).await);
    assert!(t1.contains("tool_seq4_clock_back"), "{t1}");
}

#[tokio::test]
async fn nit_f_audit_note_says_detail_and_error_may_quote_child_text() {
    let h = harness(GOOD);
    let r = mcp_log(&h, "audit", 5).await;
    let note = json_of(&r)["note"].as_str().unwrap().to_lowercase();
    assert!(note.contains("untrusted"), "{note}");
    assert!(note.contains("detail") && note.contains("error"), "{note}");
    assert!(note.contains("child"), "{note}");
}

#[tokio::test]
async fn nit_e_log_text_is_scrubbed_before_the_length_cap() {
    let secret = "CANARY-P4LOGSECRET-77aa31bd"; // gitleaks:allow (test canary)
    let cfg = json!({"servers": {"web": http_server("https://web.example.com/mcp",
        json!({"headers": {"X-Key": secret}}))}})
    .to_string();
    let h = harness(&cfg);
    // lines written by hand: the secret straddles the entry cap at some padding
    let mut body = String::new();
    for pad in 1900..2010 {
        body.push_str(&format!(
            "1700000000 error web {}{}\n",
            "p".repeat(pad),
            secret
        ));
    }
    fs::write(h.state_dir.join("default.log"), body).unwrap();
    let t = text_of(&mcp_log(&h, "log", 1000).await);
    assert!(t.contains("pppp"), "entries are returned");
    assert!(
        !t.contains(&secret[..10]),
        "no fragment of the secret after the cap"
    );
}

// ------------------------------------------------------------------------ nit (h)

#[test]
fn nit_h_import_never_quotes_userinfo_of_a_url() {
    for (url, bits) in [
        (
            "https://usr4:PWCANARYh77@example.com/mcp",
            vec!["PWCANARYh77", "usr4"],
        ),
        ("https://TOKCANARYh88@example.com/mcp", vec!["TOKCANARYh88"]),
    ] {
        let root = TmpDir::new("p4-imp");
        let claude = root.path("claude.json");
        fs::write(
            &claude,
            json!({"mcpServers": {"bad": {"type": "http", "url": url}}}).to_string(),
        )
        .unwrap();
        let project = root.path("proj");
        fs::create_dir_all(&project).unwrap();
        let cfg = root.path("c/servers.json");
        let o: Output = Command::new(BIN)
            .args([
                "--config",
                &cfg.display().to_string(),
                "import-claude",
                "--claude-config",
                &claude.display().to_string(),
                "--project",
                &project.display().to_string(),
                "--server",
                "bad",
            ])
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!o.status.success(), "a url with userinfo is refused: {all}");
        for b in bits {
            assert!(!all.contains(b), "{b} leaked: {all}");
        }
        if cfg.exists() {
            let c = fs::read_to_string(&cfg).unwrap();
            assert!(!c.contains("CANARY"), "userinfo written to config");
        }
    }
}

// ------------------------------------------------------------------------ README

fn readme_json_blocks() -> Vec<String> {
    let text = root_file("README.md");
    let mut out = vec![];
    let mut cur: Option<String> = None;
    for l in text.lines() {
        match (&mut cur, l.trim()) {
            (None, "```json") => cur = Some(String::new()),
            (Some(b), "```") => {
                out.push(std::mem::take(b));
                cur = None;
            }
            (Some(b), _) => {
                b.push_str(l);
                b.push('\n');
            }
            _ => {}
        }
    }
    out
}

fn load_text(text: &str, profile: Option<&str>) -> Result<config::Snapshot, String> {
    let root = TmpDir::new("p4-load");
    let p = root.path("servers.json");
    write600(&p, text);
    config::load(&p, profile).map_err(|e| e.to_string())
}

fn annotated_example() -> String {
    root_file("examples/servers.example.json")
}

#[test]
fn annotated_example_loads_with_the_real_loader_for_every_profile() {
    let ex = annotated_example();
    for profile in ["project-a", "project-b"] {
        let s = load_text(&ex, Some(profile)).unwrap_or_else(|e| panic!("{profile}: {e}"));
        assert!(!s.visible_server_names().is_empty());
    }
    // policy semantics of the example
    let s = load_text(&ex, Some("project-a")).unwrap();
    assert!(s.is_allowed("docs", "search_pages"));
    assert!(!s.is_allowed("docs", "get_page"), "override narrows");
    assert!(
        !s.is_allowed("docs", "search_internal_x"),
        "deny beats allow"
    );
    assert!(s.is_allowed("billing", "get_invoice"));
    assert!(!s.is_allowed("billing", "delete_invoice"));
    let s = load_text(&ex, Some("project-b")).unwrap();
    assert!(s.is_allowed("local-tools", "anything"));
    assert!(!s.is_allowed("local-tools", "delete_all"));
    // no profile selected: only the common servers
    let s = load_text(&ex, None).unwrap();
    assert_eq!(s.visible_server_names(), vec!["local-tools"]);
}

#[test]
fn annotated_example_unknown_keys_are_errors() {
    let mut v: Value = serde_json::from_str(&annotated_example()).unwrap();
    v["servers"]["docs"]["bogus_key"] = json!(1);
    assert!(load_text(&v.to_string(), Some("project-a")).is_err());
}

#[test]
fn readme_json_blocks_parse_and_urls_use_example_hosts() {
    for b in readme_json_blocks() {
        let _: Value = serde_json::from_str(&b).unwrap_or_else(|e| panic!("{e}: {b}"));
    }
    for rel in ["examples/servers.example.json", "scripts/ci.sh"] {
        let t = root_file(rel);
        for line in t.lines() {
            let mut rest = line;
            while let Some(i) = rest.find("https://") {
                let host: String = rest[i + 8..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                    .collect();
                assert!(
                    host.ends_with("example.com") || host.is_empty(),
                    "{rel}: host {host:?}"
                );
                rest = &rest[i + 8..];
            }
        }
    }
    // README: every json block url is example.com
    for b in readme_json_blocks() {
        for l in b.lines().filter(|l| l.contains("https://")) {
            assert!(l.contains("example.com"), "{l}");
        }
    }
}

#[test]
fn readme_defaults_match_the_code() {
    let r = root_file("README.md");
    assert_eq!(DEFAULT_TIMEOUT_S, 600);
    assert!(r.contains("600 s"));
    let tools = serde_json::to_value(mcp_lazy_gateway::server::tool_list().unwrap()).unwrap();
    let arr = tools.as_array().unwrap();
    assert_eq!(arr.len(), 4);
    for t in arr {
        let n = t["name"].as_str().unwrap();
        assert!(r.contains(n), "README names tool {n}");
    }
}

#[test]
fn readme_quick_start_config_loads() {
    let b = readme_json_blocks()
        .into_iter()
        .find(|b| b.contains("\"servers\""))
        .expect("quick start config in README");
    let s = load_text(&b, None).unwrap();
    assert!(s.is_allowed("local-tools", "anything"));
    assert!(!s.is_allowed("local-tools", "delete_all"));
    assert!(s.is_allowed("docs", "search_pages"));
    assert!(!s.is_allowed("docs", "other"));
}

#[test]
fn readme_covers_the_required_topics() {
    let r = root_file("README.md");
    for needle in [
        "~/.config/mcp-lazy-gateway/servers.json",
        "0600",
        "cargo install --git",
        "cargo install mcp-lazy-gateway",
        "claude mcp add",
        "--scope user",
        "--profile",
        "MCP_TOOL_TIMEOUT",
        "Read(~/.config/mcp-lazy-gateway/servers.json)",
        "Edit(~/.config/mcp-lazy-gateway/servers.json)",
        "0.4.0 or newer",
        "import-claude",
        "nonce",
        "crates-io",
        "Trusted Publishing",
        "Windows",
        "linux-aarch64",
        "macos-aarch64",
        "https://abt.nz/mcp-lazy-gateway/en/docs/",
    ] {
        assert!(r.contains(needle), "README lacks {needle:?}");
    }
}

#[test]
fn no_internal_addresses_in_public_files() {
    for rel in [
        "README.md",
        "Cargo.toml",
        "examples/servers.example.json",
        "scripts/ci.sh",
        ".github/workflows/release.yml",
    ] {
        let t = root_file(rel);
        // a dotted-quad that is not a version-like string in a lock/pin context
        for w in t.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            let p: Vec<&str> = w.split('.').collect();
            if p.len() == 4 && p.iter().all(|x| x.parse::<u16>().is_ok_and(|n| n < 256)) {
                panic!("{rel}: looks like an IPv4 address: {w}");
            }
        }
    }
}

// ------------------------------------------------------------------------ publish metadata

#[test]
fn publish_metadata_and_version() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.4.1");
    assert_eq!(env!("CARGO_PKG_LICENSE"), "MIT");
    assert!(!env!("CARGO_PKG_DESCRIPTION").is_empty());
    assert!(env!("CARGO_PKG_REPOSITORY").starts_with("https://github.com/"));
    let t = root_file("Cargo.toml");
    for k in ["readme", "keywords", "categories"] {
        assert!(t.contains(&format!("{k} =")), "Cargo.toml lacks {k}");
    }
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("README.md")
        .is_file());
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("LICENSE")
        .is_file());
}

#[test]
fn no_openssl_or_native_tls_in_the_lockfile() {
    let lock = root_file("Cargo.lock");
    let names: Vec<String> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|n| n.trim_end_matches('"').to_string())
        .collect();
    assert!(names.len() > 20);
    for bad in ["openssl", "openssl-sys", "native-tls", "hyper-tls"] {
        assert!(!names.iter().any(|n| n == bad), "{bad} is in Cargo.lock");
    }
    assert!(names.iter().any(|n| n == "rustls"), "rustls expected");
}

#[test]
fn ci_gate_runs_publish_dry_run_and_the_tls_tree_check() {
    let s = root_file("scripts/ci.sh");
    let gate = s
        .split("\"$mode\" = \"gate\"")
        .nth(1)
        .expect("gate section");
    assert!(gate.contains("cargo publish --dry-run --locked"));
    assert!(gate.contains("cargo tree"));
    assert!(gate.contains("openssl") && gate.contains("native-tls"));
}

// ------------------------------------------------------------------------ release workflow

fn release() -> String {
    root_file(".github/workflows/release.yml")
}

fn job_block(wf: &str, job: &str) -> String {
    let mut in_jobs = false;
    let mut out = String::new();
    let mut on = false;
    for l in wf.lines() {
        if l == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':') {
            on = l.trim() == format!("{job}:");
            continue;
        }
        if on {
            out.push_str(l);
            out.push('\n');
        }
    }
    assert!(!out.is_empty(), "job {job} missing");
    out
}

#[test]
fn release_triggers_on_tags_and_uses_only_github_hosted_runners() {
    let w = release();
    assert!(w.contains("tags:") && w.contains("\"v*\""));
    for l in w.lines().filter(|l| l.trim_start().starts_with("runs-on:")) {
        let v = l.split(':').nth(1).unwrap().trim();
        assert!(
            v.starts_with("ubuntu-") || v.starts_with("macos-") || v.contains("matrix.os"),
            "{l}"
        );
    }
    for l in w.lines().filter(|l| l.trim_start().starts_with("os:")) {
        let v = l.split(':').nth(1).unwrap().trim();
        assert!(v.starts_with("ubuntu-") || v.starts_with("macos-"), "{l}");
    }
}

#[test]
fn release_actions_are_pinned_to_commit_shas_with_version_comments() {
    let w = release();
    let mut n = 0;
    for l in w.lines().filter(|l| l.contains("uses:")) {
        n += 1;
        let after = l.split("uses:").nth(1).unwrap().trim();
        let (spec, comment) = after
            .split_once('#')
            .unwrap_or_else(|| panic!("no version comment: {l}"));
        let sha = spec
            .trim()
            .split('@')
            .nth(1)
            .unwrap_or_else(|| panic!("no pin: {l}"));
        assert!(
            sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
            "{l}"
        );
        assert!(comment.trim().starts_with('v'), "{l}");
    }
    assert!(n >= 3);
}

#[test]
fn ci_workflow_uses_only_github_hosted_runners_and_pinned_actions() {
    let w = root_file(".github/workflows/ci.yml");
    assert!(
        !w.contains("self-hosted"),
        "ci.yml must not use self-hosted runners"
    );
    assert!(
        job_block(&w, "ci").contains("runs-on:"),
        "job ci must declare runs-on"
    );
    let mut runners = 0;
    for l in w.lines().filter(|l| l.trim_start().starts_with("runs-on:")) {
        runners += 1;
        let v = l.split(':').nth(1).unwrap().trim();
        assert!(v.starts_with("ubuntu-"), "{l}");
    }
    assert!(runners >= 1);
    let mut uses = 0;
    for l in w.lines().filter(|l| l.contains("uses:")) {
        uses += 1;
        let after = l.split("uses:").nth(1).unwrap().trim();
        let spec = after.split('#').next().unwrap().trim();
        let sha = spec
            .split('@')
            .nth(1)
            .unwrap_or_else(|| panic!("no pin: {l}"));
        assert!(
            sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
            "{l}"
        );
    }
    assert!(uses >= 1);
}

#[test]
fn release_permissions_are_minimal() {
    let w = release();
    let top = w.split("\njobs:").next().unwrap();
    assert!(top.contains("permissions:\n  contents: read"));
    assert_eq!(w.matches("contents: write").count(), 1);
    assert!(job_block(&w, "release").contains("contents: write"));
    for j in ["verify", "build"] {
        assert!(
            !job_block(&w, j).contains("write"),
            "job {j} must not write"
        );
    }
    // publish authenticates by OIDC (Trusted Publishing): `id-token: write` only.
    let p = job_block(&w, "publish");
    assert!(p.contains("id-token: write"));
    assert!(!p.contains("contents: write"));
    assert_eq!(
        p.matches("write").count(),
        1,
        "publish may only write id-token"
    );
    assert!(!w.contains("secrets.CARGO_REGISTRY_TOKEN"));
}

#[test]
fn release_publish_job_is_final_tags_only_behind_the_environment() {
    let w = release();
    let p = job_block(&w, "publish");
    assert!(p.contains("environment: crates-io"));
    assert!(p.contains("cargo publish --locked"));
    assert!(p.contains("needs:") && p.contains("build"));
    let cond = p
        .lines()
        .find(|l| l.trim_start().starts_with("if:"))
        .expect("publish has an if");
    assert!(cond.contains("final"), "{cond}");
    assert!(!job_block(&w, "release").contains("cargo publish"));
    assert!(!job_block(&w, "build").contains("cargo publish"));
}

#[test]
fn release_builds_three_static_targets_and_a_release_with_checksums() {
    let w = release();
    let b = job_block(&w, "build");
    for t in [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "aarch64-apple-darwin",
    ] {
        assert!(b.contains(t), "{t}");
    }
    assert!(!b.contains("windows"));
    assert!(b.contains("--locked"));
    assert!(b.contains("file ") && (b.contains("ldd") || b.contains("readelf")));
    assert!(b.contains("cargo tree") && b.contains("openssl") && b.contains("native-tls"));
    assert!(b.contains("sha256"));
    assert!(b.contains(".tar.gz"));
    let r = job_block(&w, "release");
    assert!(r.contains("SHA256SUMS"));
    assert!(r.contains("--prerelease"));
    assert!(r.contains("gh release create"));
    assert!(w.contains("ziglang==") && w.contains("cargo-zigbuild"));
}

/// Extract the `verify` step script and run it for a tag against a Cargo.toml version.
fn run_verify(ref_type: &str, ref_name: &str, cargo_version: &str) -> (bool, String, String) {
    let changelog = format!("# Changelog\n\n## [{cargo_version}]\n\n- entry\n");
    run_verify_with(ref_type, ref_name, cargo_version, &changelog)
}

/// Same, with explicit CHANGELOG.md contents (final tags need a `## [X.Y.Z]` section).
fn run_verify_with(
    ref_type: &str,
    ref_name: &str,
    cargo_version: &str,
    changelog: &str,
) -> (bool, String, String) {
    let w = release();
    let lines: Vec<&str> = w.lines().collect();
    let id = lines
        .iter()
        .position(|l| l.trim() == "- id: v")
        .expect("step id v");
    let run = lines[id..]
        .iter()
        .position(|l| l.trim() == "run: |")
        .map(|i| i + id)
        .unwrap();
    let indent = lines[run].len() - lines[run].trim_start().len() + 2;
    let mut script = String::new();
    for l in &lines[run + 1..] {
        if l.trim().is_empty() {
            script.push('\n');
            continue;
        }
        if l.len() - l.trim_start().len() < indent {
            break;
        }
        script.push_str(&l[indent..]);
        script.push('\n');
    }
    let dir = TmpDir::new("p4-verify");
    fs::write(
        dir.path("Cargo.toml"),
        format!("[package]\nname = \"x\"\nversion = \"{cargo_version}\"\n"),
    )
    .unwrap();
    fs::write(dir.path("CHANGELOG.md"), changelog).unwrap();
    fs::write(dir.path("s.sh"), script).unwrap();
    let out = dir.path("out");
    fs::write(&out, "").unwrap();
    let o = Command::new("bash")
        .arg(dir.path("s.sh"))
        .current_dir(&dir.0)
        .env("REF_TYPE", ref_type)
        .env("REF_NAME", ref_name)
        .env("GITHUB_OUTPUT", &out)
        .output()
        .unwrap();
    (
        o.status.success(),
        fs::read_to_string(&out).unwrap(),
        String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn release_tag_versus_cargo_version_rule_is_enforced() {
    let (ok, out, log) = run_verify("tag", "v0.1.0", "0.1.0");
    assert!(ok, "{log}");
    assert!(
        out.contains("final=true") && out.contains("prerelease=false"),
        "{out}"
    );
    let (ok, out, log) = run_verify("tag", "v0.1.0-rc1", "0.1.0");
    assert!(ok, "{log}");
    assert!(
        out.contains("final=false") && out.contains("prerelease=true"),
        "{out}"
    );
    for (tag, ver) in [
        ("v0.1.1", "0.1.0"),
        ("v0.2.0-rc1", "0.1.0"),
        ("v0.1.0-rc1", "0.1.0-rc.1"),
        ("v0.1.0", "0.1.0-rc.1"),
        ("v0.1.0-rc.1", "0.1.0"),
        ("v0.1.0-rc", "0.1.0"),
        ("v0.1", "0.1.0"),
        ("v0.1.0-beta1", "0.1.0"),
        ("v0.1.0-rc1-x", "0.1.0"),
        ("0.1.0", "0.1.0"),
    ] {
        let (ok, out, _l) = run_verify("tag", tag, ver);
        assert!(!ok, "{tag} vs {ver} must fail (out {out})");
        assert!(!out.contains("final=true"), "{tag}");
    }
    // a final tag without its CHANGELOG section must not release; an rc tag need not have one
    let (ok, out, _l) = run_verify_with("tag", "v0.1.0", "0.1.0", "# Changelog\n\n## [0.0.9]\n");
    assert!(!ok && !out.contains("final=true"), "{out}");
    let (ok, out, _l) = run_verify_with("tag", "v0.1.0-rc1", "0.1.0", "# Changelog\n");
    assert!(ok && out.contains("prerelease=true"), "{out}");
    // a non-tag run never releases
    let (ok, out, _l) = run_verify("branch", "main", "0.1.0");
    assert!(ok);
    assert!(out.contains("is_tag=false") && out.contains("final=false"));
    // the repository itself is consistent with the rule
    let cur = env!("CARGO_PKG_VERSION");
    let (ok, _o, l) = run_verify("tag", &format!("v{cur}-rc1"), cur);
    assert!(ok, "{l}");
}

#[test]
fn release_workflow_looks_like_valid_yaml() {
    let w = release();
    assert!(!w.contains('\t'), "tabs are not valid YAML indentation");
    for k in ["name:", "on:", "permissions:", "jobs:"] {
        assert!(w.lines().any(|l| l.starts_with(k)), "{k}");
    }
    for j in ["verify", "build", "release", "publish"] {
        let _ = job_block(&w, j);
    }
}

/// DECISIONS: every reload (applied or rejected) is audited with old/new config hashes.
/// Two different rejected files that happen to give the same error message are two reloads.
#[tokio::test]
async fn every_rejected_reload_is_audited_even_with_an_identical_error_message() {
    let h = harness(GOOD);
    for text in ["{ broken round 0", "{ broken round 1"] {
        h.rewrite_config(text);
        let r = h.call("web", "nothere", json!({})).await;
        assert!(is_error(&r));
    }
    let hashes: Vec<String> = h
        .audit
        .events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Reload(r) if !r.applied => r.new_hash,
            _ => None,
        })
        .collect();
    assert!(
        hashes.contains(&sha256_hex(b"{ broken round 0")),
        "{hashes:?}"
    );
    assert!(
        hashes.contains(&sha256_hex(b"{ broken round 1")),
        "{hashes:?}"
    );
}

// ------------------------------------------------------------------------ MCP Registry

const REGISTRY_NAME: &str = "io.github.abt-nz/mcp-lazy-gateway";

fn json_file(rel: &str) -> Value {
    serde_json::from_str(&root_file(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn server_json_matches_cargo_toml_and_declares_one_stdio_cargo_package() {
    let s = json_file("server.json");
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        s["$schema"],
        "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    );
    assert_eq!(s["name"], REGISTRY_NAME);
    assert_eq!(s["title"], "MCP Lazy Gateway");
    assert_eq!(s["websiteUrl"], "https://abt.nz/mcp-lazy-gateway/en/docs/");
    assert_eq!(
        s["repository"],
        json!({"url": env!("CARGO_PKG_REPOSITORY"), "source": "github"})
    );
    assert_eq!(s["version"], version);
    let packages = s["packages"].as_array().expect("packages is an array");
    assert_eq!(packages.len(), 1, "{packages:?}");
    assert_eq!(packages[0]["registryType"], "cargo");
    assert_eq!(packages[0]["identifier"], env!("CARGO_PKG_NAME"));
    assert_eq!(packages[0]["version"], version);
    assert_eq!(packages[0]["transport"], json!({"type": "stdio"}));
}

#[test]
fn server_json_description_fits_the_registry_limit() {
    let s = json_file("server.json");
    let d = s["description"].as_str().expect("description");
    assert_eq!(
        d,
        "One stdio server, four tools, any number of child MCP servers on demand; \
         policy and audit log."
    );
    assert!(d.chars().count() <= 100, "{}", d.chars().count());
}

#[test]
fn glama_json_names_the_maintainer() {
    assert_eq!(
        json_file("glama.json"),
        json!({
            "$schema": "https://glama.ai/mcp/schemas/server.json",
            "maintainers": ["abt-hub"]
        })
    );
}

/// Markdown without its HTML comments (crates.io strips them).
fn without_html_comments(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("<!--") {
        out.push_str(before);
        rest = after.split_once("-->").map_or("", |(_, tail)| tail);
    }
    out.push_str(rest);
    out
}

/// The lines of one `## ` section of the README, without the heading.
fn readme_section(readme: &str, title: &str) -> String {
    let heading = format!("## {title}");
    let body: Vec<&str> = readme
        .lines()
        .skip_while(|l| l.trim_end() != heading)
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .collect();
    assert!(!body.is_empty(), "README lacks the section {title}");
    body.join("\n")
}

#[test]
fn readme_install_section_shows_the_mcp_name_token() {
    let visible = without_html_comments(&root_file("README.md"));
    let name = json_file("server.json")["name"]
        .as_str()
        .expect("name")
        .to_string();
    let token = format!("mcp-name: {name}");
    let install = readme_section(&visible, "Install");
    let (_, after) = install
        .split_once(&token)
        .unwrap_or_else(|| panic!("Install section lacks a visible {token:?}"));
    // A closing backtick or the end of the line, never anything glued to the name.
    assert!(
        after.is_empty() || after.starts_with('`') || after.starts_with('\n'),
        "bad boundary after the token: {:?}",
        after.chars().take(10).collect::<String>()
    );
    assert_eq!(visible.matches("mcp-name:").count(), 1);
}

#[test]
fn readme_and_changelog_describe_the_registry_release() {
    let releasing = readme_section(&root_file("README.md"), "Releasing");
    for needle in ["MCP Registry", "OIDC", "server.json"] {
        assert!(releasing.contains(needle), "Releasing lacks {needle:?}");
    }
    let changelog = root_file("CHANGELOG.md");
    let unreleased = changelog
        .split_once("## [Unreleased]")
        .map(|(_, t)| t.split("\n## [").next().unwrap_or(t))
        .expect("CHANGELOG has [Unreleased]");
    assert!(unreleased.contains("MCP Registry"), "{unreleased}");
}

#[test]
fn registry_manifests_are_not_part_of_the_crate() {
    let t = root_file("Cargo.toml");
    let exclude = t
        .lines()
        .find(|l| l.starts_with("exclude ="))
        .expect("exclude");
    for f in ["\"server.json\"", "\"glama.json\""] {
        assert!(exclude.contains(f), "{exclude}");
    }
}

/// Names of all jobs of a workflow, in file order.
fn job_names(wf: &str) -> Vec<String> {
    wf.lines()
        .skip_while(|l| *l != "jobs:")
        .skip(1)
        .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && !l.starts_with("  #"))
        .filter_map(|l| l.trim().strip_suffix(':').map(str::to_string))
        .collect()
}

/// The entries of a job's own `permissions:` block, sorted.
fn job_permissions(wf: &str, job: &str) -> Vec<String> {
    let block = job_block(wf, job);
    let mut entries: Vec<String> = block
        .lines()
        .skip_while(|l| l.trim_end() != "    permissions:")
        .skip(1)
        .take_while(|l| l.starts_with("      "))
        .map(|l| l.split('#').next().unwrap_or(l).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    entries.sort();
    entries
}

/// A job block without its comment lines.
fn job_code(wf: &str, job: &str) -> String {
    job_block(wf, job)
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn publish_registry_job_runs_last_and_for_final_tags_only() {
    let w = release();
    let p = job_code(&w, "publish-registry");
    let lines: Vec<&str> = p.lines().collect();
    for l in [
        "    name: Publish to the MCP Registry",
        "    needs: [verify, verify-install]",
        "    if: needs.verify.outputs.final == 'true'",
        "    runs-on: ubuntu-24.04",
    ] {
        assert!(lines.contains(&l), "publish-registry lacks {l:?}");
    }
    assert!(
        lines.iter().any(|l| l.starts_with("    timeout-minutes:")),
        "publish-registry needs a timeout"
    );
    // nothing waits for it: its failure blocks neither the release nor crates.io
    for job in job_names(&w) {
        for l in job_code(&w, &job).lines() {
            if l.trim_start().starts_with("needs:") {
                assert!(!l.contains("publish-registry"), "{job}: {l}");
            }
        }
    }
}

#[test]
fn id_token_write_belongs_to_the_two_publishing_jobs_only() {
    let w = release();
    assert_eq!(
        job_permissions(&w, "publish-registry"),
        ["contents: read", "id-token: write"]
    );
    let names = job_names(&w);
    for j in ["verify", "build", "release", "publish", "verify-install"] {
        assert!(names.iter().any(|n| n == j), "{j} not in {names:?}");
    }
    for job in &names {
        let writes: Vec<String> = job_permissions(&w, job)
            .into_iter()
            .filter(|p| p.ends_with("write"))
            .collect();
        let expected: &[&str] = match job.as_str() {
            "release" => &["contents: write"],
            "publish" | "publish-registry" => &["id-token: write"],
            _ => &[],
        };
        assert_eq!(writes, expected, "job {job}");
    }
    assert!(!w.contains("write-all"));
}

#[test]
fn publish_registry_pins_and_verifies_the_publisher_before_running_it() {
    let w = release();
    let pinned = |kind: &str| -> (String, String) {
        w.lines()
            .filter_map(|l| l.trim().split_once(':'))
            .find(|(k, _)| k.contains("PUBLISHER") && k.ends_with(kind))
            .map(|(k, v)| {
                let v = v.split('#').next().unwrap_or(v);
                (k.to_string(), v.trim().trim_matches('"').to_string())
            })
            .unwrap_or_else(|| panic!("no pinned publisher {kind} in env"))
    };
    let (version_key, version) = pinned("VERSION");
    let parts: Vec<&str> = version.trim_start_matches('v').split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "{version}"
    );
    let (sha_key, sha) = pinned("SHA256");
    assert!(
        sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit()),
        "{sha}"
    );

    // shell quotes around the binary's path do not matter here
    let p = job_code(&w, "publish-registry").replace('"', "");
    assert!(p.contains("github.com/modelcontextprotocol/registry/releases/download/"));
    assert!(p.contains("linux_amd64"));
    assert!(!p.contains("/latest"));
    assert!(p.contains(&version_key) && p.contains(&sha_key), "{p}");
    let at = |needle: &str| {
        p.find(needle)
            .unwrap_or_else(|| panic!("publish-registry lacks {needle:?}"))
    };
    let download = at("curl ");
    let check = at("sha256sum ");
    let extract = at("tar ");
    let login = at("mcp-publisher login github-oidc");
    let publish = at("mcp-publisher publish");
    assert!(download < check, "checksum before the download");
    assert!(check < extract, "extracted before the checksum");
    assert!(extract < login && login < publish);
    let line = p[check..].lines().next().unwrap_or("");
    assert!(line.contains("-c") || line.contains("--check"), "{line}");
    assert!(
        !line.contains("||"),
        "the check must not be ignored: {line}"
    );
}

#[test]
fn publish_registry_uses_no_secret_and_no_new_action() {
    let w = release();
    let p = job_code(&w, "publish-registry");
    assert!(!p.contains("secrets"), "{p}");
    assert!(!p.contains("continue-on-error"));
    let uses: Vec<&str> = p
        .lines()
        .filter_map(|l| l.split_once("uses:").map(|(_, u)| u.trim()))
        .collect();
    assert_eq!(uses.len(), 1, "{uses:?}");
    assert!(uses[0].starts_with("actions/checkout@"), "{uses:?}");
    assert!(
        job_code(&w, "verify").contains(uses[0]),
        "checkout pin differs from the other jobs"
    );
    assert!(p.contains("persist-credentials: false"));
}

/// The scripts of every `run:` step of a job, in order.
fn run_scripts(wf: &str, job: &str) -> Vec<String> {
    let block = job_block(wf, job);
    let mut lines = block.lines().peekable();
    let mut scripts = Vec::new();
    while let Some(l) = lines.next() {
        let key = l.trim_start().trim_start_matches("- ");
        let Some(value) = key.strip_prefix("run:") else {
            continue;
        };
        if value.trim() != "|" {
            scripts.push(value.trim().to_string());
            continue;
        }
        let column = l.len() - key.len();
        let mut script = String::new();
        while let Some(next) = lines.peek() {
            let indent = next.len() - next.trim_start().len();
            if !next.trim().is_empty() && indent <= column {
                break;
            }
            script.push_str(next.get(column + 2..).unwrap_or(""));
            script.push('\n');
            lines.next();
        }
        scripts.push(script);
    }
    scripts
}

/// Run the whole `verify` job for a tag against a given `server.json`.
fn verify_with_server_json(tag: &str, server: &Value) -> (bool, String) {
    let version = env!("CARGO_PKG_VERSION");
    let dir = TmpDir::new("p4-registry");
    fs::write(dir.path("Cargo.toml"), root_file("Cargo.toml")).unwrap();
    let changelog = format!("# Changelog\n\n## [{version}]\n\n- entry\n");
    fs::write(dir.path("CHANGELOG.md"), changelog).unwrap();
    fs::write(dir.path("server.json"), server.to_string()).unwrap();
    let out = dir.path("out");
    fs::write(&out, "").unwrap();
    let scripts = run_scripts(&release(), "verify");
    assert!(!scripts.is_empty());
    let mut log = String::new();
    for script in scripts {
        fs::write(dir.path("s.sh"), script).unwrap();
        let o = Command::new("bash")
            .arg("-e")
            .arg(dir.path("s.sh"))
            .current_dir(&dir.0)
            .env("REF_TYPE", "tag")
            .env("REF_NAME", tag)
            .env("GITHUB_REF_TYPE", "tag")
            .env("GITHUB_REF_NAME", tag)
            .env("VERSION", version)
            .env("GITHUB_OUTPUT", &out)
            .output()
            .unwrap();
        log.push_str(&String::from_utf8_lossy(&o.stdout));
        log.push_str(&String::from_utf8_lossy(&o.stderr));
        if !o.status.success() {
            return (false, log);
        }
    }
    (true, log)
}

#[test]
fn verify_fails_a_tag_whose_version_server_json_does_not_carry() {
    let version = env!("CARGO_PKG_VERSION");
    let good = json_file("server.json");
    for tag in [format!("v{version}"), format!("v{version}-rc1")] {
        let (ok, log) = verify_with_server_json(&tag, &good);
        assert!(ok, "{tag}: {log}");

        let mut top = good.clone();
        top["version"] = json!("9.9.9");
        let mut package = good.clone();
        package["packages"][0]["version"] = json!("9.9.9");
        let mut missing = good.clone();
        missing["packages"] = json!([]);
        for bad in [top, package, missing] {
            let (ok, log) = verify_with_server_json(&tag, &bad);
            assert!(!ok, "{tag} must fail for {bad}: {log}");
            assert!(log.contains("::error::"), "{log}");
        }
    }
}
