//! Tool policy: glob matching and the effective permission of a call.
//!
//! Effective permission = the server policy allows AND the profile override allows.
//! Deny beats allow. A missing server `allow` allows every tool of a non-prod server and
//! nothing of a prod server; a present one (even empty) allows exactly what it lists.
//! A profile override can only narrow, never widen, so a prod server cannot be widened.

use crate::config::{Override, ServerConfig};

/// Full-match, case-sensitive glob. Only `*` (any run, possibly empty) and `?` (one char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// True if the pattern contains a glob metacharacter.
pub fn has_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?'])
}

/// True if any pattern in the list matches the tool name.
pub fn matches_any(patterns: &[String], tool: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, tool))
}

/// Effective permission of `tool` on `server`, given the active profile's override (if any).
///
/// Override semantics: a missing override `allow` adds no restriction; a present one
/// (even empty) must match; override `deny` always applies.
pub fn is_allowed(server: &ServerConfig, ov: Option<&Override>, tool: &str) -> bool {
    let allowed = match &server.allow {
        Some(list) => matches_any(list, tool),
        None => !server.prod,
    };
    if !allowed || matches_any(&server.deny, tool) {
        return false;
    }
    if let Some(ov) = ov {
        if let Some(allow) = &ov.allow {
            if !matches_any(allow, tool) {
                return false;
            }
        }
        if let Some(deny) = &ov.deny {
            if matches_any(deny, tool) {
                return false;
            }
        }
    }
    true
}

/// For a prod server: allow entries that are not present in the given tool list
/// (for a later warning). Empty for non-prod servers.
pub fn prod_allow_missing<'a>(server: &'a ServerConfig, tools: &[String]) -> Vec<&'a str> {
    if !server.prod {
        return Vec::new();
    }
    server
        .allow
        .iter()
        .flatten()
        .filter(|a| !tools.iter().any(|t| t == *a))
        .map(String::as_str)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Transport;
    use std::collections::BTreeMap;

    fn server(allow: &[&str], deny: &[&str], prod: bool) -> ServerConfig {
        ServerConfig {
            transport: Transport::Http,
            url: Some("https://example.com/mcp".into()),
            headers: BTreeMap::new(),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            description: None,
            timeout_s: None,
            tool_timeouts: BTreeMap::new(),
            prod,
            allow: Some(allow.iter().map(|s| s.to_string()).collect()),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            pin: None,
        }
    }

    fn strs(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", ""));
        assert!(glob_match("get_*", "get_"));
        assert!(glob_match("get_*", "get_user"));
        assert!(!glob_match("get_*", "Get_user"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*_x_*", "a_x_b"));
        assert!(glob_match("a*b*c", "aXbYbZc"));
        assert!(!glob_match("a*b", "abc"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exact2"));
    }

    #[test]
    fn empty_allow_denies_all() {
        let s = server(&[], &[], false);
        assert!(!is_allowed(&s, None, "anything"));
    }

    #[test]
    fn deny_beats_allow() {
        let s = server(&["*"], &["delete_*"], false);
        assert!(is_allowed(&s, None, "get_x"));
        assert!(!is_allowed(&s, None, "delete_x"));
    }

    #[test]
    fn override_only_narrows() {
        let s = server(&["get_*"], &[], true);
        let wide = Override {
            allow: strs(&["*"]),
            deny: None,
        };
        assert!(!is_allowed(&s, Some(&wide), "delete_x"));
        let narrow = Override {
            allow: strs(&["get_a"]),
            deny: None,
        };
        assert!(is_allowed(&s, Some(&narrow), "get_a"));
        assert!(!is_allowed(&s, Some(&narrow), "get_b"));
        let deny_only = Override {
            allow: None,
            deny: strs(&["get_b"]),
        };
        assert!(is_allowed(&s, Some(&deny_only), "get_a"));
        assert!(!is_allowed(&s, Some(&deny_only), "get_b"));
        let empty = Override {
            allow: strs(&[]),
            deny: None,
        };
        assert!(!is_allowed(&s, Some(&empty), "get_a"));
    }

    #[test]
    fn prod_missing_entries() {
        let s = server(&["a", "b"], &[], true);
        let tools = vec!["a".to_string(), "c".to_string()];
        assert_eq!(prod_allow_missing(&s, &tools), vec!["b"]);
        let np = server(&["a", "b"], &[], false);
        assert!(prod_allow_missing(&np, &tools).is_empty());
    }
}
