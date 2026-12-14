//! Scrubbing of known secret values from gateway-authored text.
//!
//! Only values the gateway itself resolved from its config are known: static header
//! values and header-command outputs (the current and every previous one), each also in
//! base64, base64url and percent-encoded form. Child results and `mcp_call` arguments
//! are never passed through here. There is no pattern-based scrubbing.

use std::collections::VecDeque;
use std::sync::RwLock;

pub const REDACTED: &str = "[redacted]";

/// Shorter secrets are not scrubbed: they would shred unrelated text.
const MIN_SECRET_LEN: usize = 4;
/// Upper bound on remembered forms (the oldest by insertion are dropped first).
const MAX_FORMS: usize = 2048;

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 without any dependency.
pub fn base64_encode(data: &[u8], url_safe: bool, pad: bool) -> String {
    let table = if url_safe { B64_URL } else { B64_STD };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((n >> 18) & 63) as usize] as char);
        out.push(table[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((n >> 6) & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(n & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

/// Percent-encode every byte except RFC 3986 unreserved characters.
pub fn percent_encode(data: &str) -> String {
    let mut out = String::new();
    for b in data.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Default)]
struct Forms {
    /// Forms to replace, longest first.
    by_len: Vec<String>,
    /// The same forms in insertion order (oldest first), for eviction.
    by_age: VecDeque<String>,
}

#[derive(Debug, Default)]
pub struct Scrubber {
    forms: RwLock<Forms>,
}

/// Hide the full URL that `reqwest` appends to its errors (`... for url (<url>)`): the URL
/// query may carry a credential.
fn strip_url_suffix(text: &str) -> String {
    const MARK: &str = "for url (";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(MARK) {
        out.push_str(&rest[..i]);
        out.push_str("for url (hidden)");
        let after = &rest[i + MARK.len()..];
        // The URL has no whitespace; it ends at the first whitespace or at the end.
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

impl Scrubber {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember a secret value (and its encoded forms and, for `Scheme credential`
    /// values such as `Bearer abc`, the bare credential).
    pub fn add_secret(&self, value: &str) {
        let mut raw: Vec<&str> = vec![value];
        if let Some((scheme, rest)) = value.split_once(' ') {
            if !scheme.is_empty()
                && !rest.trim().is_empty()
                && scheme.bytes().all(|b| b.is_ascii_alphabetic())
            {
                raw.push(rest.trim());
            }
        }
        let mut new: Vec<String> = Vec::new();
        for r in raw {
            if r.len() < MIN_SECRET_LEN {
                continue;
            }
            new.push(r.to_string());
            new.push(base64_encode(r.as_bytes(), false, true));
            new.push(base64_encode(r.as_bytes(), false, false));
            new.push(base64_encode(r.as_bytes(), true, true));
            new.push(base64_encode(r.as_bytes(), true, false));
            new.push(percent_encode(r));
        }
        let mut guard = self.forms.write().unwrap_or_else(|e| e.into_inner());
        for f in new {
            if f.len() < MIN_SECRET_LEN {
                continue;
            }
            // A value that is registered again becomes the newest entry, so a secret that is
            // still in use is the last one to be evicted.
            if let Some(i) = guard.by_age.iter().position(|x| *x == f) {
                if let Some(same) = guard.by_age.remove(i) {
                    guard.by_age.push_back(same);
                }
            } else {
                guard.by_age.push_back(f.clone());
                guard.by_len.push(f);
            }
        }
        while guard.by_age.len() > MAX_FORMS {
            if let Some(old) = guard.by_age.pop_front() {
                guard.by_len.retain(|f| *f != old);
            }
        }
        guard.by_len.sort_by_key(|f| std::cmp::Reverse(f.len()));
    }

    /// Replace every known secret form in `text`.
    pub fn scrub(&self, text: &str) -> String {
        let guard = self.forms.read().unwrap_or_else(|e| e.into_inner());
        let mut out = strip_url_suffix(text);
        for f in guard.by_len.iter() {
            if out.contains(f.as_str()) {
                out = out.replace(f.as_str(), REDACTED);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64_encode(b"", false, true), "");
        assert_eq!(base64_encode(b"f", false, true), "Zg==");
        assert_eq!(base64_encode(b"fo", false, true), "Zm8=");
        assert_eq!(base64_encode(b"foo", false, true), "Zm9v");
        assert_eq!(base64_encode(b"foob", false, false), "Zm9vYg");
        assert_eq!(base64_encode(&[0xfb, 0xff], false, true), "+/8=");
        assert_eq!(base64_encode(&[0xfb, 0xff], true, false), "-_8");
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode("a b/c~"), "a%20b%2Fc~");
    }

    #[test]
    fn scrubs_all_forms() {
        let s = Scrubber::new();
        s.add_secret("Bearer canary-secret-123");
        let raw = "canary-secret-123";
        let b64 = base64_encode(b"Bearer canary-secret-123", false, true);
        let b64u = base64_encode(raw.as_bytes(), true, false);
        let pct = percent_encode("Bearer canary-secret-123");
        for text in [
            format!("x {raw} y"),
            format!("x Bearer {raw} y"),
            format!("x {b64} y"),
            format!("x {b64u} y"),
            format!("x {pct} y"),
        ] {
            let out = s.scrub(&text);
            assert!(!out.contains("canary"), "{out}");
            assert!(!out.contains(&b64) && !out.contains(&b64u) && !out.contains(&pct));
            assert!(out.contains(REDACTED));
        }
    }

    #[test]
    fn short_values_and_unrelated_text_untouched() {
        let s = Scrubber::new();
        s.add_secret("ab");
        assert_eq!(s.scrub("abab"), "abab");
        s.add_secret("longer-secret");
        assert_eq!(s.scrub("nothing here"), "nothing here");
    }

    #[test]
    fn eviction_is_by_age_not_length() {
        let s = Scrubber::new();
        s.add_secret("a-very-long-static-literal-secret-value-0123456789");
        for i in 0..(MAX_FORMS + 10) {
            s.add_secret(&format!("rot-{i:06}"));
        }
        // The oldest (the long static literal) goes first; the newest stay known.
        let last = format!("rot-{:06}", MAX_FORMS + 9);
        assert!(!s.scrub(&last).contains("rot-"));
        let g = s.forms.read().unwrap();
        assert!(g.by_age.len() <= MAX_FORMS && g.by_len.len() == g.by_age.len());
    }

    #[test]
    fn a_registered_again_secret_is_not_evicted() {
        let s = Scrubber::new();
        s.add_secret("live-oauth-token-0123456789");
        for i in 0..(MAX_FORMS + 10) {
            s.add_secret(&format!("rot-{i:06}"));
            if i % 100 == 0 {
                s.add_secret("live-oauth-token-0123456789");
            }
        }
        s.add_secret("live-oauth-token-0123456789");
        let out = s.scrub("x live-oauth-token-0123456789 y");
        assert!(!out.contains("live-oauth"));
        let g = s.forms.read().unwrap();
        assert!(g.by_age.len() <= MAX_FORMS && g.by_len.len() == g.by_age.len());
    }

    #[test]
    fn reqwest_url_suffix_hidden() {
        let s = Scrubber::new();
        let out = s.scrub("error sending request for url (https://example.com/mcp?key=SECRET1)");
        assert!(
            !out.contains("SECRET1") && !out.contains("example.com"),
            "{out}"
        );
    }

    #[test]
    fn previous_values_stay_known() {
        let s = Scrubber::new();
        s.add_secret("token-one-1");
        s.add_secret("token-two-2");
        assert!(!s.scrub("token-one-1 token-two-2").contains("token-"));
    }
}
