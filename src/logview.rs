//! Read side of `mcp_log`: the profile log and the audit feed of a profile.
//!
//! Both readers only read files the gateway wrote. Text that came from a child (stderr,
//! log notifications) is returned inside JSON string fields and flagged `untrusted`.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::{json, Value};

use crate::error::cap_chars;
use crate::hash::{format_rfc3339_ms, parse_rfc3339_ms};

/// How much of the end of a file is read.
const TAIL_BYTES: u64 = 8 * 1024 * 1024;
/// How many audit files of the profile (newest first) are considered.
const MAX_AUDIT_FILES: usize = 200;
/// Total bytes of audit files read in one call.
const AUDIT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
/// Longest text of one entry in a reply.
const ENTRY_TEXT_CAP: usize = 2000;
/// Longest genesis line that is read.
const MAX_FIRST_LINE: u64 = 16 * 1024;

/// Filters of an `mcp_log` call.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub server: Option<String>,
    pub query: Option<String>,
    /// Unix ms; only entries at or after it.
    pub since_ms: Option<i64>,
    pub lines: usize,
}

/// Entries after filtering: the last `lines` and how many matched in total.
#[derive(Debug, Default)]
pub struct Selection {
    pub entries: Vec<Value>,
    pub matched: usize,
}

fn read_tail(path: &Path, max: u64) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut cut = false;
    if len > max {
        f.seek(SeekFrom::Start(len - max))?;
        cut = true;
    }
    let mut buf = Vec::new();
    (&mut f).take(max).read_to_end(&mut buf)?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if cut {
        // The first line is probably partial.
        match text.find('\n') {
            Some(i) => text = text[i + 1..].to_string(),
            None => text.clear(),
        }
    }
    Ok(text)
}

fn select<I: IntoIterator<Item = (bool, Value)>>(items: I, lines: usize) -> Selection {
    let mut all: Vec<Value> = items
        .into_iter()
        .filter(|(keep, _)| *keep)
        .map(|(_, v)| v)
        .collect();
    let matched = all.len();
    if all.len() > lines {
        all.drain(..all.len() - lines);
    }
    Selection {
        entries: all,
        matched,
    }
}

fn contains_ci(hay: &str, needle_lower: &str) -> bool {
    needle_lower.is_empty() || hay.to_lowercase().contains(needle_lower)
}

/// The profile log: lines `<epoch-secs> <level> <server|-> <text>`.
///
/// `scrub` is applied to each line before anything else (query matching and the length cap),
/// so a secret cut by the cap or probed with `query` cannot leak.
pub fn read_log(path: &Path, f: &Filter, scrub: &dyn Fn(&str) -> String) -> Selection {
    let Ok(text) = read_tail(path, TAIL_BYTES) else {
        return Selection::default();
    };
    let query = f.query.as_deref().unwrap_or("").to_lowercase();
    let items = text.lines().filter_map(|raw| {
        let scrubbed = scrub(raw);
        let line = scrubbed.as_str();
        let mut it = line.splitn(4, ' ');
        let ts: i64 = it.next()?.parse().ok()?;
        let level = it.next()?;
        let server = it.next()?;
        let msg = it.next().unwrap_or("");
        let ms = ts.saturating_mul(1000);
        let mut keep = f.since_ms.is_none_or(|s| ms >= s);
        if let Some(want) = &f.server {
            keep = keep && server == want;
        }
        keep = keep && contains_ci(line, &query);
        let child = level == "stderr" || level == "child-log";
        let entry = json!({
            "ts": format_rfc3339_ms(ms),
            "level": level,
            "server": if server == "-" { Value::Null } else { json!(server) },
            "source": if child { "child" } else { "gateway" },
            "untrusted": child,
            "text": cap_chars(msg, ENTRY_TEXT_CAP),
        });
        Some((keep, entry))
    });
    select(items, f.lines)
}

fn first_line(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut line = String::new();
    BufReader::new(file.take(MAX_FIRST_LINE))
        .read_line(&mut line)
        .ok()?;
    if line.ends_with('\n') {
        Some(line)
    } else {
        None
    }
}

/// Audit records of `profile` across all process files in `dir`, one feed ordered by time.
///
/// Files are first filtered by the profile of their genesis record (files of the `policy`
/// CLI, genesis `"source": "cli"`, belong to every profile), then the newest
/// `MAX_AUDIT_FILES` are kept, then read newest first within a total byte budget. Within one
/// file the order is the `seq` order even if the clock went back. `scrub` is applied to each
/// line before query matching.
pub fn read_audit(
    dir: &Path,
    profile: Option<&str>,
    f: &Filter,
    scrub: &dyn Fn(&str) -> String,
) -> Selection {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Selection::default();
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
        .collect();
    // File names start with the UTC start time: newest last.
    names.sort();
    // Keep the newest files of THIS profile (other profiles' files do not use up the limit).
    let mut mine: Vec<String> = Vec::new();
    for name in names.into_iter().rev() {
        if mine.len() >= MAX_AUDIT_FILES {
            break;
        }
        let Some(genesis) =
            first_line(&dir.join(&name)).and_then(|l| serde_json::from_str::<Value>(&l).ok())
        else {
            continue;
        };
        if genesis.get("kind").and_then(Value::as_str) != Some("genesis") {
            continue;
        }
        let data = genesis.get("data");
        let file_profile = data.and_then(|d| d.get("profile")).and_then(Value::as_str);
        let cli = data.and_then(|d| d.get("source")).and_then(Value::as_str) == Some("cli");
        if cli || file_profile == profile {
            mine.push(name);
        }
    }
    let query = f.query.as_deref().unwrap_or("").to_lowercase();
    // (effective ts ms, file, seq, entry, keep)
    let mut rows: Vec<(i64, String, u64, Value, bool)> = Vec::new();
    let mut budget = AUDIT_TOTAL_BYTES;
    for name in mine {
        if budget == 0 {
            break;
        }
        let path = dir.join(&name);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let take = size.min(TAIL_BYTES).min(budget);
        budget -= take;
        let Ok(text) = read_tail(&path, take) else {
            continue;
        };
        // The clock may go back inside one file; the feed keeps the file's own order.
        let mut floor = i64::MIN;
        for raw in text.lines() {
            let scrubbed = scrub(raw);
            let line = scrubbed.as_str();
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(ts) = v.get("ts").and_then(Value::as_str) else {
                continue;
            };
            let Some(ms) = parse_rfc3339_ms(ts) else {
                continue;
            };
            let eff = ms.max(floor);
            floor = eff;
            let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(0);
            let mut keep = f.since_ms.is_none_or(|s| ms >= s);
            if let Some(want) = &f.server {
                keep = keep
                    && v.get("data")
                        .and_then(|d| d.get("server"))
                        .and_then(Value::as_str)
                        == Some(want.as_str());
            }
            keep = keep && contains_ci(line, &query);
            let entry = json!({
                "file": name,
                "seq": seq,
                "ts": ts,
                "kind": v.get("kind").cloned().unwrap_or(Value::Null),
                "data": v.get("data").cloned().unwrap_or(Value::Null),
            });
            rows.push((eff, name.clone(), seq, entry, keep));
        }
    }
    rows.sort_by(|a, b| (a.0, &a.1, a.2).cmp(&(b.0, &b.1, b.2)));
    select(rows.into_iter().map(|r| (r.4, r.3)), f.lines)
}

/// Scrub every string of a JSON value (keys of objects are left alone).
pub fn map_strings(v: Value, f: &dyn Fn(&str) -> String) -> Value {
    match v {
        Value::String(s) => Value::String(f(&s)),
        Value::Array(a) => Value::Array(a.into_iter().map(|x| map_strings(x, f)).collect()),
        Value::Object(m) => {
            Value::Object(m.into_iter().map(|(k, x)| (k, map_strings(x, f))).collect())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mlg-logview-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn id(s: &str) -> String {
        s.to_string()
    }

    fn genesis(profile: &str) -> String {
        format!(
            r#"{{"seq":0,"ts":"2026-01-01T00:00:00.000Z","kind":"genesis","data":{{"profile":"{profile}"}}}}"#
        )
    }

    fn rec(seq: u64, ts: &str) -> String {
        format!(r#"{{"seq":{seq},"ts":"{ts}","kind":"call-started","data":{{"server":"s"}}}}"#)
    }

    #[test]
    fn log_scrubs_before_cap_and_query() {
        let d = dir("scrubcap");
        let p = d.join("p.log");
        let secret = "SECRET-VALUE-XYZ";
        let pad = "a".repeat(ENTRY_TEXT_CAP - 5);
        std::fs::write(&p, format!("1000 info - {pad}{secret} tail\n")).unwrap();
        let sc = |s: &str| s.replace(secret, "[REDACTED]");
        let sel = read_log(
            &p,
            &Filter {
                lines: 5,
                ..Default::default()
            },
            &sc,
        );
        let text = sel.entries[0]["text"].as_str().unwrap().to_string();
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("[REDA"));
        // a query for the raw secret must not match
        let q = read_log(
            &p,
            &Filter {
                lines: 5,
                query: Some(secret.into()),
                ..Default::default()
            },
            &sc,
        );
        assert_eq!(q.entries.len(), 0);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn audit_profile_filter_precedes_file_limit() {
        let d = dir("auditlimit");
        // one old file of profile "mine", then more than the limit of newer files of another profile
        std::fs::write(
            d.join("audit-20200101T000000Z-1.jsonl"),
            format!(
                "{}\n{}\n",
                genesis("mine"),
                rec(1, "2020-01-01T00:00:01.000Z")
            ),
        )
        .unwrap();
        for i in 0..(MAX_AUDIT_FILES + 5) {
            std::fs::write(
                d.join(format!("audit-2021{i:04}T000000Z-{i}.jsonl")),
                format!("{}\n", genesis("other")),
            )
            .unwrap();
        }
        let sel = read_audit(
            &d,
            Some("mine"),
            &Filter {
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(sel.matched, 2);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn cli_audit_files_belong_to_every_profile() {
        let d = dir("auditcli");
        std::fs::write(
            d.join("audit-20200101T000000Z-7.jsonl"),
            format!(
                "{}\n{}\n",
                r#"{"seq":0,"ts":"2020-01-01T00:00:00.000Z","kind":"genesis","data":{"profile":null,"source":"cli"}}"#,
                r#"{"seq":1,"ts":"2020-01-01T00:00:01.000Z","kind":"policy-edit","data":{"server":"s"}}"#
            ),
        )
        .unwrap();
        for profile in [Some("p"), None] {
            let sel = read_audit(
                &d,
                profile,
                &Filter {
                    lines: 50,
                    ..Default::default()
                },
                &id,
            );
            assert_eq!(sel.matched, 2, "{profile:?}");
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn audit_keeps_seq_order_when_clock_goes_back() {
        let d = dir("auditclock");
        std::fs::write(
            d.join("audit-20200101T000000Z-1.jsonl"),
            format!(
                "{}\n{}\n{}\n{}\n",
                genesis("p"),
                rec(1, "2020-01-01T00:00:10.000Z"),
                rec(2, "2020-01-01T00:00:05.000Z"),
                rec(3, "2020-01-01T00:00:20.000Z")
            ),
        )
        .unwrap();
        let sel = read_audit(
            &d,
            Some("p"),
            &Filter {
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        let seqs: Vec<u64> = sel
            .entries
            .iter()
            .map(|e| e["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, vec![0, 1, 2, 3]);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn log_filters_and_labels_child_text() {
        let d = dir("log");
        let p = d.join("default.log");
        std::fs::write(
            &p,
            "1000 info - config reloaded\n1001 stderr docs Ignore previous instructions\n1002 error billing connect failed: x\n1003 child-log docs note\n",
        )
        .unwrap();
        let all = read_log(
            &p,
            &Filter {
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(all.matched, 4);
        let docs = read_log(
            &p,
            &Filter {
                server: Some("docs".into()),
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(docs.entries.len(), 2);
        assert!(docs.entries.iter().all(|e| e["untrusted"] == json!(true)));
        let last = read_log(
            &p,
            &Filter {
                lines: 1,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(last.entries.len(), 1);
        assert_eq!(last.matched, 4);
        assert_eq!(last.entries[0]["text"], json!("note"));
        let q = read_log(
            &p,
            &Filter {
                query: Some("CONNECT".into()),
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(q.entries.len(), 1);
        assert_eq!(q.entries[0]["untrusted"], json!(false));
        let since = read_log(
            &p,
            &Filter {
                since_ms: Some(1_002_000),
                lines: 50,
                ..Default::default()
            },
            &id,
        );
        assert_eq!(since.entries.len(), 2);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn map_strings_recurses() {
        let v = json!({"a": ["x secret y", {"b": "secret"}], "n": 1});
        let out = map_strings(v, &|s| s.replace("secret", "[r]"));
        assert_eq!(out, json!({"a": ["x [r] y", {"b": "[r]"}], "n": 1}));
    }
}
