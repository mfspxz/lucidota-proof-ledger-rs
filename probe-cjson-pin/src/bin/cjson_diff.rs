//! cjson-diff — ADR-CANON-JSON-CONSOLIDATION option C pin test.
//!
//! Runs the canonical-JSON differential between `canon::cjson` (the canon
//! repo) and `pl::canon` (the proof-ledger repo) over the 21 executed cases
//! plus `hash_record` digests. Exits 0 iff everything agrees, 1 on ANY
//! divergence. Semantics:
//!   - OK vs OK: byte strings must be IDENTICAL.
//!   - ERR vs ERR: AGREE (error strings are cosmetic — "CANON records" vs
//!     "PL records" — never hashed; see ADR §1).
//!   - OK vs ERR or byte mismatch: DIVERGE (exit 1).
use serde_json::{json, Value};

fn show(v: &Value) -> (String, bool) {
    let a = canon::cjson::canonical(v).map(|s| format!("OK {:?}", s));
    let b = pl::canon::canonical(v).map(|s| format!("OK {:?}", s));
    let (a, b) = (
        a.unwrap_or_else(|e| format!("ERR {:?}", e)),
        b.unwrap_or_else(|e| format!("ERR {:?}", e)),
    );
    let agree = a == b || (a.starts_with("ERR") && b.starts_with("ERR"));
    (format!("canon={} | pl={}", a, b), agree)
}

fn show_hash(v: &Value) -> (String, bool) {
    let a = canon::cjson::hash_record(v).map(|s| format!("OK {}", s));
    let b = pl::canon::hash_record(v).map(|s| format!("OK {}", s));
    let (a, b) = (
        a.unwrap_or_else(|e| format!("ERR {}", e)),
        b.unwrap_or_else(|e| format!("ERR {}", e)),
    );
    let agree = a == b || (a.starts_with("ERR") && b.starts_with("ERR"));
    (format!("hash canon={} | pl={}", a, b), agree)
}

fn main() {
    let cases: Vec<(&str, Value)> = vec![
        ("empty object", json!({})),
        ("key ordering nested", json!({"z":1,"a":{"y":2,"b":3}})),
        ("unicode keys/values", json!({"é": "héllo", "中": "文"})),
        ("control chars in string", json!({"k": "a\nb\tc\x01d\"e\\f"})),
        ("compact separators", json!({"a":[1,2,3],"b":{"c":true}})),
        (
            "int extremes",
            json!({"max": 9223372036854775807i64, "min": -9223372036854775808i64}),
        ),
        (
            "u64 beyond i64",
            serde_json::from_str::<Value>(r#"{"big": 18446744073709551615}"#).unwrap(),
        ),
        ("float rejected", json!({"x": 1.5})),
        (
            "float via string parse",
            serde_json::from_str::<Value>(r#"{"x": -0.0}"#).unwrap(),
        ),
        (
            "exp float via string",
            serde_json::from_str::<Value>(r#"{"x": 1e3}"#).unwrap(),
        ),
        ("float in nested array", json!({"a": [1, 2.5, 3]})),
        ("null bool", json!({"n": null, "t": true, "f": false})),
        ("empty array", json!({"a": []})),
        ("deep nesting", json!({"a":{"b":{"c":{"d":[1,{"e":2}]}}}})),
        ("non-object top-level array", json!([1, 2])),
        ("non-object top-level number", json!(5)),
        ("non-object top-level string", json!("s")),
        ("non-object top-level null", json!(null)),
        ("empty-string key", json!({"": 1})),
        ("keys needing sort check", json!({"b":1,"a":2,"aa":3,"B":4})),
        ("string escapes only", json!({"s": "\"\\\u{8}\u{c}\n\r\t"})),
    ];
    let mut agrees = 0;
    let mut diverges = 0;
    for (name, v) in &cases {
        let (r, ok) = show(v);
        if ok {
            agrees += 1;
        } else {
            diverges += 1;
        }
        println!("[{}] {}\n    {}", if ok { "AGREE" } else { "DIVERGE" }, name, r);
    }
    // hash_record differential on the object subset that canonicalizes OK
    for (name, v) in cases
        .iter()
        .filter(|(_, v)| v.is_object() && canon::cjson::canonical(v).is_ok())
    {
        let (r, ok) = show_hash(v);
        if ok {
            agrees += 1;
        } else {
            diverges += 1;
        }
        println!("[hash][{}] {}: {}", if ok { "AGREE" } else { "DIVERGE" }, name, r);
    }
    println!("=== TOTAL: {} agree, {} diverge ===", agrees, diverges);
    if diverges > 0 {
        std::process::exit(1);
    }
}
