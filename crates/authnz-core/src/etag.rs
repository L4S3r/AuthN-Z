use serde_json::Value;
use sha2::{Digest, Sha256};

/// Format a `serde_json::Value` identically to Python's `json.dumps(data, sort_keys=True)`
/// (sorted keys with `": "` and `", "` separators) so ETag hashes match Python byte-for-byte.
pub fn canonical_python_json(value: &Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            // serde_json string escaping matches JSON RFC 8259 (same as json.dumps for ASCII)
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()));
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()));
                out.push_str(": ");
                if let Some(val) = map.get(*key) {
                    write_python_json(val, out);
                }
            }
            out.push('}');
        }
    }
}

/// Generate a weak deterministic ETag `W/"<sha256_hex[:16]>"` matching Python `generate_etag`.
pub fn generate_etag(payload: &Value) -> String {
    let serialized = canonical_python_json(payload);
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("W/\"{}\"", &digest[..16])
}

/// Return true if the `If-None-Match` HTTP header matches `etag` or contains `*`.
pub fn if_none_match_matches(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(header) = if_none_match else {
        return false;
    };
    header
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate == etag || candidate == "*")
}
