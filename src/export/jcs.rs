//! RFC 8785 JSON Canonicalization Scheme (JCS) serializer for integer-only JSON ASTs.

use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use super::sha256::sha256_hex_prefixed;

/// Maximum nesting depth permitted when converting or serializing JCS values.
pub const MAX_JCS_DEPTH: usize = 256;

const HEX_LOWER: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Errors returned by RFC 8785 JCS conversion, serialization, or ruleset hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// Floating-point numbers are disallowed by the SeedArc rules contract.
    FloatNotAllowed,
    /// An object contained duplicate keys.
    DuplicateKey(String),
    /// A JSON object was expected at the top level.
    ExpectedObject,
    /// Nesting depth exceeded `MAX_JCS_DEPTH`.
    MaxDepthExceeded { max_depth: usize },
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloatNotAllowed => write!(f, "floating-point numbers are disallowed in JCS"),
            Self::DuplicateKey(key) => write!(f, "duplicate object key in JCS: {key:?}"),
            Self::ExpectedObject => write!(f, "expected top-level JSON object"),
            Self::MaxDepthExceeded { max_depth } => {
                write!(f, "JCS nesting depth exceeded maximum ({max_depth})")
            }
        }
    }
}

impl std::error::Error for JcsError {}

/// Integer-only JSON AST suitable for deterministic RFC 8785 serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    String(String),
    Array(Vec<JcsValue>),
    Object(Vec<(String, JcsValue)>),
}

impl JcsValue {
    /// Converts a `serde_json::Value` into a `JcsValue`, rejecting any floating-point numbers.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, JcsError> {
        from_json_with_depth(value, 0)
    }
}

impl TryFrom<&serde_json::Value> for JcsValue {
    type Error = JcsError;

    fn try_from(value: &serde_json::Value) -> Result<Self, Self::Error> {
        Self::from_json(value)
    }
}

impl TryFrom<serde_json::Value> for JcsValue {
    type Error = JcsError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        Self::from_json(&value)
    }
}

fn from_json_with_depth(value: &serde_json::Value, depth: usize) -> Result<JcsValue, JcsError> {
    if depth > MAX_JCS_DEPTH {
        return Err(JcsError::MaxDepthExceeded {
            max_depth: MAX_JCS_DEPTH,
        });
    }

    match value {
        serde_json::Value::Null => Ok(JcsValue::Null),
        serde_json::Value::Bool(b) => Ok(JcsValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(JcsValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                Ok(JcsValue::UInt(u))
            } else {
                Err(JcsError::FloatNotAllowed)
            }
        }
        serde_json::Value::String(s) => Ok(JcsValue::String(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(from_json_with_depth(item, depth + 1)?);
            }
            Ok(JcsValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                out.push((k.clone(), from_json_with_depth(v, depth + 1)?));
            }
            Ok(JcsValue::Object(out))
        }
    }
}

/// Compares two strings strictly by UTF-16 code unit order as required by RFC 8785 §3.2.3.
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Serializes a `JcsValue` into a canonical RFC 8785 UTF-8 string without a trailing newline.
pub fn to_jcs_string(value: &JcsValue) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs_value(&mut out, value, 0)?;
    Ok(out)
}

/// Serializes a `JcsValue` into canonical RFC 8785 UTF-8 bytes without a trailing newline.
pub fn to_jcs_bytes(value: &JcsValue) -> Result<Vec<u8>, JcsError> {
    Ok(to_jcs_string(value)?.into_bytes())
}

/// Serializes a `serde_json::Value` into canonical RFC 8785 UTF-8 bytes, rejecting floats.
pub fn json_to_jcs_bytes(value: &serde_json::Value) -> Result<Vec<u8>, JcsError> {
    let ast = JcsValue::from_json(value)?;
    to_jcs_bytes(&ast)
}

/// Computes `ruleset_id` (`"sha256:<64 lowercase hex>"`) by omitting top-level
/// `"ruleset_id"` and `"source"` fields, canonicalizing with RFC 8785, and hashing with SHA-256.
pub fn compute_ruleset_id(rules_object: &JcsValue) -> Result<String, JcsError> {
    let JcsValue::Object(entries) = rules_object else {
        return Err(JcsError::ExpectedObject);
    };

    // Validate all top-level keys first (including omitted ones) so duplicate keys never slip past.
    let mut all_keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    all_keys.sort_unstable_by(|a, b| cmp_utf16(a, b));
    for pair in all_keys.windows(2) {
        if pair[0] == pair[1] {
            return Err(JcsError::DuplicateKey(pair[0].to_string()));
        }
    }

    let mut filtered: Vec<(&str, &JcsValue)> = entries
        .iter()
        .filter(|(k, _)| k != "ruleset_id" && k != "source")
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    filtered.sort_unstable_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));

    let mut canonical = String::new();
    write_sorted_object_entries(&mut canonical, &filtered, 0)?;
    Ok(sha256_hex_prefixed(canonical.as_bytes()))
}

/// Computes `ruleset_id` from a `serde_json::Value`, rejecting floats or non-object roots.
pub fn compute_ruleset_id_json(rules_object: &serde_json::Value) -> Result<String, JcsError> {
    let ast = JcsValue::from_json(rules_object)?;
    compute_ruleset_id(&ast)
}

/// Computes `classes_id` (`"sha256:<64 lowercase hex>"`) by omitting top-level
/// `"classes_id"` and `"source"` fields, canonicalizing with RFC 8785, and hashing with SHA-256.
pub fn compute_classes_id(classes_object: &JcsValue) -> Result<String, JcsError> {
    let JcsValue::Object(entries) = classes_object else {
        return Err(JcsError::ExpectedObject);
    };

    let mut all_keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    all_keys.sort_unstable_by(|a, b| cmp_utf16(a, b));
    for pair in all_keys.windows(2) {
        if pair[0] == pair[1] {
            return Err(JcsError::DuplicateKey(pair[0].to_string()));
        }
    }

    let mut filtered: Vec<(&str, &JcsValue)> = entries
        .iter()
        .filter(|(k, _)| k != "classes_id" && k != "source")
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    filtered.sort_unstable_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));

    let mut canonical = String::new();
    write_sorted_object_entries(&mut canonical, &filtered, 0)?;
    Ok(sha256_hex_prefixed(canonical.as_bytes()))
}

/// Computes `classes_id` from a `serde_json::Value`, rejecting floats or non-object roots.
pub fn compute_classes_id_json(classes_object: &serde_json::Value) -> Result<String, JcsError> {
    let ast = JcsValue::from_json(classes_object)?;
    compute_classes_id(&ast)
}

fn write_jcs_value(out: &mut String, value: &JcsValue, depth: usize) -> Result<(), JcsError> {
    if depth > MAX_JCS_DEPTH {
        return Err(JcsError::MaxDepthExceeded {
            max_depth: MAX_JCS_DEPTH,
        });
    }

    match value {
        JcsValue::Null => out.push_str("null"),
        JcsValue::Bool(true) => out.push_str("true"),
        JcsValue::Bool(false) => out.push_str("false"),
        JcsValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JcsValue::UInt(n) => {
            let _ = write!(out, "{n}");
        }
        JcsValue::String(s) => write_jcs_string(out, s),
        JcsValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(out, item, depth + 1)?;
            }
            out.push(']');
        }
        JcsValue::Object(entries) => {
            let mut sorted: Vec<(&str, &JcsValue)> =
                entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_unstable_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));
            for pair in sorted.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(JcsError::DuplicateKey(pair[0].0.to_string()));
                }
            }
            write_sorted_object_entries(out, &sorted, depth)?;
        }
    }

    Ok(())
}

fn write_sorted_object_entries(
    out: &mut String,
    sorted: &[(&str, &JcsValue)],
    depth: usize,
) -> Result<(), JcsError> {
    out.push('{');
    for (idx, (key, val)) in sorted.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_jcs_string(out, key);
        out.push(':');
        write_jcs_value(out, val, depth + 1)?;
    }
    out.push('}');
    Ok(())
}

fn write_jcs_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u8;
                out.push_str("\\u00");
                out.push(HEX_LOWER[(code >> 4) as usize]);
                out.push(HEX_LOWER[(code & 0x0f) as usize]);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_key_sorting_differs_from_utf8() {
        // U+10000 (UTF-16: 0xD800, 0xDC00; UTF-8: F0 90 80 80)
        // U+E000  (UTF-16: 0xE000;         UTF-8: EE 80 80)
        // U+FFFF  (UTF-16: 0xFFFF;         UTF-8: EF BF BF)
        // UTF-8 order: E000 < FFFF < 10000
        // UTF-16 order: 10000 < E000 < FFFF
        let k_10000 = "\u{10000}";
        let k_e000 = "\u{E000}";
        let k_ffff = "\u{FFFF}";

        assert!(
            k_e000 < k_10000,
            "sanity check: UTF-8 puts E000 before 10000"
        );
        assert_eq!(cmp_utf16(k_10000, k_e000), Ordering::Less);
        assert_eq!(cmp_utf16(k_e000, k_ffff), Ordering::Less);

        let obj = JcsValue::Object(vec![
            (k_ffff.to_string(), JcsValue::Int(3)),
            (k_e000.to_string(), JcsValue::Int(2)),
            (k_10000.to_string(), JcsValue::Int(1)),
        ]);
        let serialized = to_jcs_string(&obj).unwrap();
        assert_eq!(
            serialized,
            "{\"\u{10000}\":1,\"\u{E000}\":2,\"\u{FFFF}\":3}"
        );
    }

    #[test]
    fn string_escaping_matches_rfc8785() {
        let mut s = String::new();
        for code in 0x00u8..=0x1F {
            s.push(code as char);
        }
        s.push_str("\"\\/\x7f€\u{1F600}");

        let serialized = to_jcs_string(&JcsValue::String(s)).unwrap();
        let expected = "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f\\\"\\\\/\x7f€\u{1F600}\"";
        assert_eq!(serialized, expected);
    }

    #[test]
    fn rejects_floats_and_duplicate_keys() {
        let with_float = serde_json::json!({"a": 1.5});
        assert_eq!(
            JcsValue::from_json(&with_float),
            Err(JcsError::FloatNotAllowed)
        );

        let with_whole_float: serde_json::Value = serde_json::from_str("{\"a\": 1.0}").unwrap();
        assert_eq!(
            JcsValue::from_json(&with_whole_float),
            Err(JcsError::FloatNotAllowed)
        );

        let dup = JcsValue::Object(vec![
            ("a".to_string(), JcsValue::Int(1)),
            ("a".to_string(), JcsValue::Int(2)),
        ]);
        assert_eq!(to_jcs_bytes(&dup), Err(JcsError::DuplicateKey("a".into())));
    }
}
