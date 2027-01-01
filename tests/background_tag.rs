//! The label of a background result: `task_suffix` and `tag_first_line`.

use mcp_lazy_gateway::background::{tag_first_line, task_suffix, FOREGROUND_SUFFIX};
use serde_json::{json, Value};

const ID: &str = "bg-0123456789ab";
const LABEL: &str = "[mcp-lazy-gateway] web: untrusted output below, nonce abc";

fn tagged(mut reply: Value, suffix: &str) -> Value {
    tag_first_line(&mut reply, suffix);
    reply
}

#[test]
fn the_suffix_names_the_task_and_the_tool() {
    assert_eq!(
        task_suffix(ID, "open"),
        "; background task bg-0123456789ab, tool \"open\""
    );
    assert_eq!(
        FOREGROUND_SUFFIX,
        "; not run in the background: the client declared no task support"
    );
}

#[test]
fn the_tool_name_is_quoted_on_one_line_and_cut() {
    let quoted = task_suffix(ID, "say \"hi\"");
    assert!(quoted.ends_with(", tool \"say \\\"hi\\\"\""), "{quoted}");

    let lines = task_suffix(ID, "a\nb\r\nc");
    assert!(!lines.contains('\n') && !lines.contains('\r'), "{lines:?}");

    let long = task_suffix(ID, &"q".repeat(200));
    let shown = long.matches('q').count();
    assert!((90..=100).contains(&shown), "{shown} characters: {long}");
    assert!(long.starts_with("; background task bg-0123456789ab, tool \""));
    assert!(long.ends_with('"'), "{long}");
}

#[test]
fn a_one_line_label_gets_the_suffix_and_the_child_text_stays() {
    let suffix = task_suffix(ID, "open");
    let reply = json!({"content": [
        {"type": "text", "text": LABEL},
        {"type": "text", "text": "child line 1\nchild line 2"},
    ]});
    let got = tagged(reply, &suffix);
    assert_eq!(
        got,
        json!({"content": [
            {"type": "text", "text": format!("{LABEL}{suffix}")},
            {"type": "text", "text": "child line 1\nchild line 2"},
        ]})
    );
    assert!(got.get("structuredContent").is_none(), "none is invented");
}

#[test]
fn only_the_first_line_of_an_error_text_changes() {
    let suffix = task_suffix(ID, "open");
    let head = "[mcp-lazy-gateway] transport error | server: web";
    let reply = json!({
        "content": [{"type": "text", "text": format!("{head}\ntimed out\nsecond line")}],
        "isError": true,
    });
    let got = tagged(reply, &suffix);
    assert_eq!(
        got["content"][0]["text"],
        format!("{head}{suffix}\ntimed out\nsecond line")
    );
    assert_eq!(got["isError"], true);
}

#[test]
fn both_copies_of_the_label_are_equal_and_the_child_value_is_not_touched() {
    let child = json!({"label": LABEL, "gateway": {"label": "child's own"}, "n": 1});
    let reply = json!({
        "content": [{"type": "text", "text": LABEL}, {"type": "text", "text": "x"}],
        "structuredContent": {"gateway": {"label": LABEL}, "result": child},
        "_meta": {"mcp-lazy-gateway": {"nonce": "abc"}},
    });
    let got = tagged(reply, FOREGROUND_SUFFIX);
    let want = format!("{LABEL}{FOREGROUND_SUFFIX}");
    assert_eq!(got["content"][0]["text"], want);
    assert_eq!(got["structuredContent"]["gateway"]["label"], want);
    assert_eq!(got["structuredContent"]["result"], child);
    assert_eq!(got["content"][1]["text"], "x");
    assert_eq!(got["_meta"]["mcp-lazy-gateway"]["nonce"], "abc");
}

#[test]
fn tagging_twice_is_tagging_once() {
    let suffix = task_suffix(ID, "open");
    for reply in [
        json!({"content": [{"type": "text", "text": LABEL}]}),
        json!({"content": [{"type": "text", "text": format!("{LABEL}\nmore")}]}),
        json!({"content": [{"type": "text", "text": LABEL}],
               "structuredContent": {"gateway": {"label": LABEL}, "result": [1]}}),
    ] {
        let once = tagged(reply, &suffix);
        assert_eq!(tagged(once.clone(), &suffix), once);
    }
}
