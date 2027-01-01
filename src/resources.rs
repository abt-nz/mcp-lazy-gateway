//! `mcp_call` with the reserved tool names `resources/read` and `resources/wait`: their
//! argument, the blocks made of the child's contents, and the hint that tells the model how
//! to read a resource and to wait for its change.

use serde_json::{json, Map, Value};

/// The reserved tool name. It wins over a child tool of the same name, and it is the name the
/// policy, the timeouts and the audit records use for a read.
pub const RESOURCES_READ: &str = "resources/read";
/// The reserved tool name of a wait for the next update of a resource. It wins over a child
/// tool of the same name, and names a wait in the timeouts and the audit records.
pub const RESOURCES_WAIT: &str = "resources/wait";
/// Default limit of a `resources/wait` that runs in the background, in seconds.
pub const WAIT_TIMEOUT_S: u64 = 7200;
/// Blob data (decoded bytes) one read may return in total.
pub const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;
/// The image types Claude accepts as an image block.
const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// The name the policy knows a tool by: a wait needs what a read needs.
pub fn policy_name(tool: &str) -> &str {
    if tool == RESOURCES_WAIT {
        RESOURCES_READ
    } else {
        tool
    }
}

/// The `uri` argument of `tool`, verbatim. The error text never holds a value.
pub fn uri_arg(tool: &str, args: Option<&Map<String, Value>>) -> Result<String, String> {
    let bad = || {
        format!(
            "{tool} takes exactly one argument, \"uri\" (a non-empty string, exactly as the \
             server gives it); not sent"
        )
    };
    match args {
        Some(m) if m.len() == 1 => match m.get("uri") {
            Some(Value::String(u)) if !u.is_empty() => Ok(u.clone()),
            _ => Err(bad()),
        },
        _ => Err(bad()),
    }
}

/// The gateway-authored hint for a server that has resources; `can_wait`: it offers
/// resource subscriptions.
pub fn hint(server: &str, can_wait: bool) -> String {
    let updates = if can_wait {
        "Wait for a change with tool=\"resources/wait\" and the same args (as a background call \
         up to 2 hours); it answers at the next update, without the content."
    } else {
        "This server does not push resource updates: use its own waiting or polling tools."
    };
    format!(
        "This server has resources. Read one with mcp_call(server=\"{server}\", \
         tool=\"{RESOURCES_READ}\", args={{\"uri\": \"<URI exactly as the server gives it>\"}}). \
         {updates}"
    )
}

/// Decoded size of a base64 string (padding and whitespace do not count).
fn blob_bytes(b64: &str) -> usize {
    let digits = b64
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .count();
    digits * 3 / 4
}

/// The image type, if a blob of this media type can be an image block.
fn image_mime(mime: &str) -> Option<&'static str> {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    IMAGE_TYPES
        .into_iter()
        .find(|t| base.eq_ignore_ascii_case(t))
}

/// The gateway line in front of one item. The URI is the child's own, printed as a JSON
/// string: quoted, with control characters escaped.
fn head(uri: &Value, nonce: &str, rest: &str) -> Value {
    let text = format!("[mcp-lazy-gateway] resource {uri} (response nonce {nonce}):{rest}");
    json!({"type": "text", "text": text})
}

/// The result blocks for the `contents` of a read. Every item starts with a gateway line that
/// carries the response nonce, which the child cannot know; the data itself is not modified.
pub fn content_blocks(contents: Vec<Value>, nonce: &str) -> Vec<Value> {
    let mut left = MAX_BLOB_BYTES;
    let mut out = Vec::new();
    for mut c in contents {
        let uri = c["uri"].clone();
        if let Some(text) = c.get("text").and_then(Value::as_str) {
            out.push(head(&uri, nonce, ""));
            out.push(json!({"type": "text", "text": text}));
            continue;
        }
        let Some(blob) = c.get("blob").and_then(Value::as_str) else {
            continue;
        };
        let size = blob_bytes(blob);
        if size > left {
            let rest = format!(
                " blob of {size} bytes left out; one read returns at most {MAX_BLOB_BYTES} bytes \
                 of blob data"
            );
            out.push(head(&uri, nonce, &rest));
            continue;
        }
        left -= size;
        out.push(head(&uri, nonce, ""));
        let image = c
            .get("mimeType")
            .and_then(Value::as_str)
            .and_then(image_mime);
        out.push(match image {
            Some(mime) => json!({"type": "image", "data": c["blob"].take(), "mimeType": mime}),
            None => json!({"type": "resource", "resource": c}),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob item of `bytes` zero bytes (`bytes` divisible by 3).
    fn zeros(uri: &str, bytes: usize) -> Value {
        json!({"uri": uri, "blob": "A".repeat(bytes / 3 * 4)})
    }

    /// `args` are refused, and the text names the tool.
    fn refused(args: Option<&Map<String, Value>>) {
        let text = uri_arg(RESOURCES_WAIT, args).unwrap_err();
        let expected = "resources/wait takes exactly one argument";
        assert!(text.starts_with(expected), "{text}");
    }

    #[test]
    fn uri_arg_accepts_one_non_empty_string_only() {
        let good = json!({"uri": "x://a%2Fb?q=1"});
        assert_eq!(
            uri_arg(RESOURCES_WAIT, good.as_object()),
            Ok("x://a%2Fb?q=1".to_string())
        );
        refused(None);
        for bad in [
            json!({}),
            json!({"uri": ""}),
            json!({"uri": 5}),
            json!({"uri": null}),
            json!({"url": "x://a"}),
            json!({"uri": "x://a", "extra": 1}),
        ] {
            refused(bad.as_object());
        }
    }

    #[test]
    fn blob_size_is_the_decoded_size() {
        assert_eq!(blob_bytes(""), 0);
        assert_eq!(blob_bytes("AAEC"), 3);
        assert_eq!(blob_bytes("iVBORw0KGgo="), 8);
        assert_eq!(blob_bytes("AA==\n"), 1);
    }

    #[test]
    fn only_claude_image_types_become_image_blocks() {
        assert_eq!(image_mime("image/png"), Some("image/png"));
        assert_eq!(image_mime(" IMAGE/JPEG ; q=1"), Some("image/jpeg"));
        assert_eq!(image_mime("image/svg+xml"), None);
        assert_eq!(image_mime("application/octet-stream"), None);
        let out = content_blocks(
            vec![
                json!({"uri": "x://i", "mimeType": "image/webp", "blob": "AAEC"}),
                json!({"uri": "x://s", "mimeType": "image/svg+xml", "blob": "AAEC"}),
            ],
            "n1",
        );
        assert_eq!(
            out[1],
            json!({"type": "image", "data": "AAEC", "mimeType": "image/webp"})
        );
        assert_eq!(out[3]["type"], "resource");
        assert_eq!(out[3]["resource"]["blob"], "AAEC");
    }

    #[test]
    fn the_blob_limit_is_a_total_and_smaller_ones_still_pass() {
        const MIB: usize = 1024 * 1024;
        let out = content_blocks(
            vec![
                zeros("x://0", 3 * MIB),
                zeros("x://1", 2 * MIB + 1),
                zeros("x://2", MIB - MIB % 3),
            ],
            "n1",
        );
        // head + blob, the note alone, head + blob
        assert_eq!(out.len(), 5);
        assert_eq!(out[1]["resource"]["uri"], "x://0");
        let note = out[2]["text"].as_str().unwrap();
        assert!(note.contains("\"x://1\"") && note.contains("n1"), "{note}");
        assert!(note.contains("2097153 bytes left out"), "{note}");
        assert_eq!(out[4]["resource"]["uri"], "x://2");

        // exactly 4 MiB
        let blob = format!("{}AA==", "A".repeat(5_592_404));
        let exact = content_blocks(vec![json!({"uri": "x://e", "blob": blob})], "n1");
        assert_eq!(exact[1]["type"], "resource");
    }

    #[test]
    fn head_line_escapes_control_characters_of_the_uri() {
        let out = content_blocks(vec![json!({"uri": "x://a\nb\"c", "text": "t\n"})], "n1");
        assert_eq!(
            out[0]["text"],
            "[mcp-lazy-gateway] resource \"x://a\\nb\\\"c\" (response nonce n1):"
        );
        assert_eq!(out[1], json!({"type": "text", "text": "t\n"}));
    }
}
