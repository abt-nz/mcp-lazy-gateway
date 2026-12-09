//! A small JSON Schema subset validator for `mcp_call` arguments.
//!
//! Child schemas are untrusted input: `$ref` (and every other reference keyword) is never
//! resolved, so nothing is fetched and nothing recurses through references; a schema above
//! the size cap or nested too deeply, or one that is structurally malformed, is not
//! validated at all and the caller says so in the result label. Error messages carry paths
//! and key names only, never argument values.

use serde_json::Value;

/// Serialized schema size above which validation is skipped.
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
    Valid,
    /// The arguments do not satisfy the schema (first problem, no values echoed).
    Invalid(String),
    /// The schema could not be used; arguments were not checked.
    Skipped(String),
}

pub fn validate(schema: &Value, args: &Value) -> Validation {
    let size = serde_json::to_string(schema)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    if size > MAX_SCHEMA_BYTES {
        return Validation::Skipped(format!("input schema larger than {MAX_SCHEMA_BYTES} bytes"));
    }
    if let Err(reason) = check_schema(schema, 0) {
        return Validation::Skipped(format!("input schema not usable: {reason}"));
    }
    match node(schema, args, "args", 0) {
        Ok(()) => Validation::Valid,
        Err(e) => Validation::Invalid(e),
    }
}

const TYPES: [&str; 7] = [
    "string", "number", "integer", "boolean", "array", "object", "null",
];

fn check_schema(s: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply".into());
    }
    let obj = match s {
        Value::Bool(_) => return Ok(()),
        Value::Object(o) => o,
        _ => return Err("a schema must be an object or a boolean".into()),
    };
    if let Some(t) = obj.get("type") {
        let ok = match t {
            Value::String(x) => TYPES.contains(&x.as_str()),
            Value::Array(a) => a
                .iter()
                .all(|x| x.as_str().is_some_and(|x| TYPES.contains(&x))),
            _ => false,
        };
        if !ok {
            return Err("bad \"type\"".into());
        }
    }
    if let Some(r) = obj.get("required") {
        if !r.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
            return Err("bad \"required\"".into());
        }
    }
    if let Some(p) = obj.get("properties") {
        let Some(m) = p.as_object() else {
            return Err("bad \"properties\"".into());
        };
        for v in m.values() {
            check_schema(v, depth + 1)?;
        }
    }
    if let Some(a) = obj.get("additionalProperties") {
        check_schema(a, depth + 1)?;
    }
    if let Some(i) = obj.get("items") {
        if i.is_array() {
            return Err("tuple-form \"items\" is not supported".into());
        }
        check_schema(i, depth + 1)?;
    }
    if let Some(e) = obj.get("enum") {
        if !e.is_array() {
            return Err("bad \"enum\"".into());
        }
    }
    for k in ["allOf", "anyOf", "oneOf"] {
        if let Some(a) = obj.get(k) {
            let Some(list) = a.as_array() else {
                return Err(format!("bad \"{k}\""));
            };
            if list.is_empty() {
                return Err(format!("empty \"{k}\""));
            }
            for v in list {
                check_schema(v, depth + 1)?;
            }
        }
    }
    if let Some(n) = obj.get("not") {
        check_schema(n, depth + 1)?;
    }
    for k in [
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
    ] {
        if let Some(v) = obj.get(k) {
            if !v.is_number() {
                return Err(format!("bad \"{k}\""));
            }
        }
    }
    Ok(())
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        _ => false,
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn node(schema: &Value, v: &Value, path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let obj = match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => return Err(format!("{path}: no value is allowed here")),
        Value::Object(o) => o,
        _ => return Ok(()),
    };
    // "$ref", "$dynamicRef" and friends are ignored on purpose.
    if let Some(t) = obj.get("type") {
        let ok = match t {
            Value::String(x) => type_matches(x, v),
            Value::Array(a) => a
                .iter()
                .any(|x| x.as_str().is_some_and(|x| type_matches(x, v))),
            _ => true,
        };
        if !ok {
            return Err(format!(
                "{path}: expected {}, got {}",
                type_desc(t),
                type_name(v)
            ));
        }
    }
    if let Some(Value::Array(e)) = obj.get("enum") {
        if !e.contains(v) {
            return Err(format!("{path}: not one of the allowed values"));
        }
    }
    if let Some(c) = obj.get("const") {
        if c != v {
            return Err(format!("{path}: does not equal the required constant"));
        }
    }
    match v {
        Value::Object(m) => {
            if let Some(Value::Array(req)) = obj.get("required") {
                for r in req.iter().filter_map(Value::as_str) {
                    if !m.contains_key(r) {
                        return Err(format!("{path}: missing required property {r:?}"));
                    }
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            for (k, val) in m {
                let child = format!("{path}.{k}");
                match props.and_then(|p| p.get(k)) {
                    Some(s) => node(s, val, &child, depth + 1)?,
                    None => match obj.get("additionalProperties") {
                        Some(Value::Bool(false)) => {
                            return Err(format!("{path}: unexpected property {k:?}"));
                        }
                        Some(s @ Value::Object(_)) => node(s, val, &child, depth + 1)?,
                        _ => {}
                    },
                }
            }
        }
        Value::Array(a) => {
            if let Some(n) = obj.get("minItems").and_then(Value::as_u64) {
                if (a.len() as u64) < n {
                    return Err(format!("{path}: fewer than {n} items"));
                }
            }
            if let Some(n) = obj.get("maxItems").and_then(Value::as_u64) {
                if (a.len() as u64) > n {
                    return Err(format!("{path}: more than {n} items"));
                }
            }
            if let Some(s) = obj.get("items") {
                for (i, val) in a.iter().enumerate() {
                    node(s, val, &format!("{path}[{i}]"), depth + 1)?;
                }
            }
        }
        Value::String(s) => {
            let len = s.chars().count() as u64;
            if let Some(n) = obj.get("minLength").and_then(Value::as_u64) {
                if len < n {
                    return Err(format!("{path}: shorter than {n} characters"));
                }
            }
            if let Some(n) = obj.get("maxLength").and_then(Value::as_u64) {
                if len > n {
                    return Err(format!("{path}: longer than {n} characters"));
                }
            }
        }
        Value::Number(n) => {
            if let Some(x) = n.as_f64() {
                let bound = |k: &str| obj.get(k).and_then(Value::as_f64);
                if bound("minimum").is_some_and(|m| x < m) {
                    return Err(format!("{path}: below the minimum"));
                }
                if bound("maximum").is_some_and(|m| x > m) {
                    return Err(format!("{path}: above the maximum"));
                }
                if bound("exclusiveMinimum").is_some_and(|m| x <= m) {
                    return Err(format!("{path}: not above the exclusive minimum"));
                }
                if bound("exclusiveMaximum").is_some_and(|m| x >= m) {
                    return Err(format!("{path}: not below the exclusive maximum"));
                }
            }
        }
        _ => {}
    }
    if let Some(Value::Array(list)) = obj.get("allOf") {
        for s in list {
            node(s, v, path, depth + 1)?;
        }
    }
    if let Some(Value::Array(list)) = obj.get("anyOf") {
        if !list.iter().any(|s| node(s, v, path, depth + 1).is_ok()) {
            return Err(format!("{path}: matches none of the allowed alternatives"));
        }
    }
    if let Some(Value::Array(list)) = obj.get("oneOf") {
        let n = list
            .iter()
            .filter(|s| node(s, v, path, depth + 1).is_ok())
            .count();
        if n != 1 {
            return Err(format!(
                "{path}: must match exactly one alternative, matches {n}"
            ));
        }
    }
    if let Some(s) = obj.get("not") {
        if node(s, v, path, depth + 1).is_ok() {
            return Err(format!("{path}: matches a forbidden schema"));
        }
    }
    Ok(())
}

fn type_desc(t: &Value) -> String {
    match t {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "?".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type": "object",
            "required": ["q"],
            "properties": {
                "q": {"type": "string", "minLength": 1},
                "n": {"type": "integer", "minimum": 1, "maximum": 5},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                "mode": {"enum": ["a", "b"]}
            },
            "additionalProperties": false
        })
    }

    #[test]
    fn accepts_valid() {
        assert_eq!(
            validate(
                &schema(),
                &json!({"q": "x", "n": 3, "tags": ["a"], "mode": "a"})
            ),
            Validation::Valid
        );
    }

    #[test]
    fn rejects_without_echoing_values() {
        let cases = [
            json!({}),
            json!({"q": 5}),
            json!({"q": "x", "n": 9}),
            json!({"q": "x", "n": 1.5}),
            json!({"q": "x", "tags": ["a", "b", "c"]}),
            json!({"q": "x", "tags": [1]}),
            json!({"q": "x", "mode": "SECRET-VALUE"}),
            json!({"q": "x", "extra": 1}),
        ];
        for c in cases {
            match validate(&schema(), &c) {
                Validation::Invalid(m) => assert!(!m.contains("SECRET-VALUE"), "{m}"),
                other => panic!("expected invalid for {c}: {other:?}"),
            }
        }
    }

    #[test]
    fn refs_are_ignored() {
        let s = json!({"type": "object", "properties": {"a": {"$ref": "#/$defs/x"}}, "$defs": {"x": {"type": "string"}}});
        assert_eq!(validate(&s, &json!({"a": 5})), Validation::Valid);
    }

    #[test]
    fn unusable_schemas_are_skipped() {
        assert!(matches!(
            validate(&json!(5), &json!({})),
            Validation::Skipped(_)
        ));
        assert!(matches!(
            validate(&json!({"type": "wat"}), &json!({})),
            Validation::Skipped(_)
        ));
        assert!(matches!(
            validate(
                &json!({"properties": {"a": {"required": "no"}}}),
                &json!({})
            ),
            Validation::Skipped(_)
        ));
        let big = json!({"description": "x".repeat(MAX_SCHEMA_BYTES + 1)});
        assert!(matches!(validate(&big, &json!({})), Validation::Skipped(_)));
        let mut deep = json!({"type": "string"});
        for _ in 0..(MAX_DEPTH + 5) {
            deep = json!({"properties": {"a": deep}});
        }
        assert!(matches!(
            validate(&deep, &json!({})),
            Validation::Skipped(_)
        ));
    }

    #[test]
    fn combinators() {
        let s = json!({"anyOf": [{"type": "string"}, {"type": "integer"}]});
        assert_eq!(validate(&s, &json!("a")), Validation::Valid);
        assert!(matches!(validate(&s, &json!(true)), Validation::Invalid(_)));
        let o = json!({"oneOf": [{"type": "number"}, {"type": "integer"}]});
        assert!(matches!(validate(&o, &json!(1)), Validation::Invalid(_)));
        assert_eq!(validate(&o, &json!(1.5)), Validation::Valid);
    }
}
