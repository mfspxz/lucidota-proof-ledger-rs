//! PL Canonical JSON v1.
//! - UTF-8
//! - object keys sorted (serde_json::Map is BTreeMap-backed: sorted by default)
//! - no insignificant whitespace (compact separators)
//! - integers only for numbers in our schema (no float formatting ambiguity)
//! - no duplicate keys (parser rejects)
//! - schema version always present
//!
//! canonical(v) := serde_json::to_string over BTreeMap-ordered values.
//! Any record hashed by PL is hashed over this exact byte string.
use serde_json::{Map, Value};

pub fn canonical(v: &Value) -> Result<String, String> {
    // Ensure top-level is an object with sorted keys by rebuilding through Map.
    match v {
        Value::Object(m) => {
            let mut sorted: Map<String, Value> = Map::new();
            for (k, val) in m {
                sorted.insert(k.clone(), canonical_value(val)?);
            }
            serde_json::to_string(&Value::Object(sorted)).map_err(|e| e.to_string())
        }
        _ => Err("canonical: top-level must be an object".into()),
    }
}

/// Canonical bytes for ANY JSON value (objects key-sorted, compact).
/// Used for hashing arrays (proof bundles). Same byte construction as
/// `canonical` for objects.
pub fn canonical_any(v: &Value) -> Result<String, String> {
    serde_json::to_string(&canonical_value(v)?).map_err(|e| e.to_string())
}

fn canonical_value(v: &Value) -> Result<Value, String> {
    match v {
        Value::Object(m) => {
            let mut sorted = Map::new();
            for (k, val) in m {
                sorted.insert(k.clone(), canonical_value(val)?);
            }
            Ok(Value::Object(sorted))
        }
        Value::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            for x in a {
                out.push(canonical_value(x)?);
            }
            Ok(Value::Array(out))
        }
        Value::Number(n) => {
            if n.is_f64() {
                Err("canonical: floats are not permitted in PL records".into())
            } else if n.as_i64().is_none() {
                // u64 beyond i64::MAX: outside the i64 interop contract
                // (PL-REQ-019, XIMPL-2). The Python port rejects these at
                // canonicalization time; the reference must agree.
                Err("canonical: integer outside i64 interop range".into())
            } else {
                Ok(v.clone())
            }
        }
        _ => Ok(v.clone()),
    }
}

/// sha256 hex of the canonical bytes.
pub fn hash_record(v: &Value) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let c = canonical(v)?;
    let digest = Sha256::digest(c.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for &byte in digest.iter() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn keys_sorted_no_whitespace() {
        let v = json!({"z":1,"a":{"y":2,"b":3}});
        assert_eq!(canonical(&v).unwrap(), r#"{"a":{"b":3,"y":2},"z":1}"#);
    }
    #[test]
    fn floats_rejected() {
        assert!(canonical(&json!({"x":1.5})).is_err());
    }
    #[test]
    fn i64_boundaries_accepted() {
        assert!(canonical(&json!({"x":9223372036854775807i64})).is_ok());
        assert!(canonical(&json!({"x":-9223372036854775808i64})).is_ok());
    }
    #[test]
    fn u64_beyond_i64_rejected() {
        // 2^63: parses as u64, but outside the i64 interop contract (XIMPL-2).
        let v: Value = serde_json::from_str(r#"{"x":9223372036854775808}"#).unwrap();
        assert!(canonical(&v).is_err());
        let v: Value = serde_json::from_str(r#"{"x":18446744073709551615}"#).unwrap();
        assert!(canonical(&v).is_err());
    }
    #[test]
    fn hash_stable() {
        let v = json!({"b":2,"a":1});
        assert_eq!(hash_record(&v).unwrap(), hash_record(&v).unwrap());
    }
}
