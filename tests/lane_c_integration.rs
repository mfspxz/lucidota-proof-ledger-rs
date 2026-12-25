//! Lane C integration tests (NIM 296 rows 43,45,46,47,48,284; C1 reverify + C2 adversarial).
use pl::{audit, bundle, canon, checkpoint, envelope, ledger, model, organelle, projection, wsign};
use serde_json::{json, Map, Value};

fn payload() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("n".into(), json!(1));
    m
}

// Row 43 envelope HS256 wrap/verify
#[test]
fn c1_r043_envelope_roundtrip_and_chain() {
    let key = b"lane-c-test-key";
    let e1 = envelope::wrap_with(key, "lane-c", "c43", "claimed", payload(),
                                 envelope::GENESIS, "2026-12-24T00:00:00Z").unwrap();
    envelope::verify_with(key, &e1).unwrap();
    let seal = e1["seal"].as_str().unwrap().to_string();
    let e2 = envelope::wrap_with(key, "lane-c", "c43", "established", payload(),
                                 &seal, "2026-12-24T00:01:00Z").unwrap();
    envelope::verify_chain_with(key, &[e1, e2]).unwrap();
}

#[test]
fn c2_r043_envelope_missing_sig_and_tamper_rejected() {
    let key = b"lane-c-test-key";
    let mut e = envelope::wrap_with(key, "lane-c", "c43", "claimed", payload(),
                                    envelope::GENESIS, "2026-12-24T00:00:00Z").unwrap();
    let mut nosig = e.clone();
    nosig.remove("sig");
    assert!(envelope::verify_with(key, &nosig).is_err(), "missing sig must reject");
    e.insert("payload".into(), json!({"n": 2}));
    assert!(envelope::verify_with(key, &e).is_err(), "tampered payload must reject");
    assert!(envelope::wrap_with(key, "\u{200b}", "c43", "claimed", payload(),
                                envelope::GENESIS, "t").is_err(),
            "Cf-only actor identity must reject");
    assert!(envelope::wrap_with(key, "a", "c43", "bogus", payload(),
                                envelope::GENESIS, "t").is_err(),
            "status outside vocabulary must reject");
}

fn rec(kind: &str, id: &str, extra: Value) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("kind".into(), json!(kind));
    m.insert("id".into(), json!(id));
    if let Some(o) = extra.as_object() {
        for (k, v) in o { m.insert(k.clone(), v.clone()); }
    }
    m
}

fn chained(mut entries: Vec<Map<String, Value>>) -> Vec<Map<String, Value>> {
    let mut prev = ledger::GENESIS.to_string();
    for e in entries.iter_mut() {
        e.insert("schema".into(), json!(1));
        e.insert("actor".into(), json!("lane-c"));
        e.insert("recorded_at".into(), json!("2026-12-24T00:00:00Z"));
        e.insert("prev_hash".into(), json!(prev));
        let h = canon::hash_record(&Value::Object(e.clone())).unwrap();
        e.insert("hash".into(), json!(h.clone()));
        prev = h;
    }
    entries
}

fn claim_entries() -> Vec<Map<String, Value>> {
    chained(vec![
        rec("claim", "c45", json!({"text": "t", "subject": "s"})),
        rec("assertion", "x", json!({"claim_id": "c45", "state": "implemented", "evidence": "e"})),
        rec("verification", "y", json!({"claim_id": "c45", "state": "implemented",
            "result": "pass", "exit_code": 0, "duration_ms": 1,
            "stdout_digest": "a", "observed_at": "t"})),
    ])
}

// Row 45 model fold + audit gates + bundle
#[test]
fn c1_r045_fold_audit_bundle() {
    let entries = claim_entries();
    let claims = model::fold(&entries).unwrap();
    assert_eq!(claims["c45"].dims["implemented"], model::DimState::Verified);
    assert_eq!(claims["c45"].dims["deployed"], model::DimState::Unknown);
    let mut rep = audit::Report::default();
    audit::integrity(&entries, &mut rep);
    audit::semantics(&entries, &mut rep);
    assert!(rep.ok(), "audit integrity+semantics: {:?}", rep.failures);
    let b = bundle::create(&entries, "c45").unwrap();
    let v = bundle::verify_bundle(&b).unwrap();
    assert_eq!(v.claim_id, "c45");
    assert_eq!(v.record_count, 3);
}

#[test]
fn c2_r045_orphan_and_duplicate_claim_rejected() {
    let orphan = vec![rec("assertion", "x",
        json!({"claim_id": "ghost", "state": "implemented", "evidence": "e"}))];
    assert!(model::fold(&orphan).is_err(), "orphan assertion (I4) must reject");
    let dup = vec![
        rec("claim", "c45", json!({"text": "t", "subject": "s"})),
        rec("claim", "c45", json!({"text": "t", "subject": "s"})),
    ];
    assert!(model::fold(&dup).is_err(), "duplicate claim identity must reject");
    let mut b = bundle::create(&claim_entries(), "c45").unwrap();
    b.as_object_mut().unwrap().insert("record_count".into(), json!(99));
    assert!(bundle::verify_bundle(&b).is_err(), "lied record_count must reject");
}

// Row 46 projection derive/apply + pointer escaping
#[test]
fn c1_r046_projection_derive_apply() {
    let mut doc = json!({"claims": {}});
    let claim = rec("claim", "c46", json!({"text": "t", "subject": "s"}));
    let ops = projection::derive_ops(&claim, &doc, 0).unwrap();
    assert!(!ops.is_empty());
    projection::apply_patch(&mut doc, &ops).unwrap();
    assert!(doc["claims"]["c46"].is_object(), "claim projected: {doc}");
    assert_eq!(projection::escape_pointer("a/b~c"), "a~1b~0c");
    assert_eq!(projection::unescape_pointer("a~1b~0c"), "a/b~c");
}

#[test]
fn c2_r046_projection_bad_record_rejected() {
    let doc = json!({"claims": {}});
    let bad = rec("claim", "", json!({"text": "t"}));
    assert!(projection::derive_ops(&bad, &doc, 0).is_err(),
            "empty claim id must reject, not project claims.\"\"");
    let blank_assertion = rec("assertion", "x",
        json!({"claim_id": "  ", "state": "implemented", "evidence": "e"}));
    assert!(projection::derive_ops(&blank_assertion, &doc, 0).unwrap().is_empty(),
            "blank claim_id assertion produces no stub");
    let noid = {
        let mut m = Map::new();
        m.insert("kind".into(), json!("claim"));
        m
    };
    assert!(projection::derive_ops(&noid, &doc, 0).is_err(),
            "claim without id must reject");
}

// Row 47 wsign guarded_append
#[test]
fn c1_r047_guarded_append_repairs_missing_newline() {
    let dir = std::env::temp_dir().join(format!("lane-c-wsign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("manifest.jsonl");
    std::fs::write(&manifest, "{\"a\":1}").unwrap(); // no trailing newline (gluing hazard)
    wsign::guarded_append(&manifest, "{\"b\":2}").unwrap();
    let text = std::fs::read_to_string(&manifest).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines, vec!["{\"a\":1}", "{\"b\":2}"]);
    for l in lines { serde_json::from_str::<Value>(l).unwrap(); }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn c2_r047_guarded_append_rejects_garbage_before_touching() {
    let dir = std::env::temp_dir().join(format!("lane-c-wsign2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("manifest.jsonl");
    std::fs::write(&manifest, "{\"a\":1}\n").unwrap();
    assert!(wsign::guarded_append(&manifest, "not json").is_err());
    assert!(wsign::guarded_append(&manifest, "{\"b\":2}\n").is_err(),
            "trailing newline in record must reject");
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), "{\"a\":1}\n",
               "rejected appends leave file untouched");
    std::fs::remove_dir_all(&dir).ok();
}

// Row 48 organelle manifest
#[test]
fn c1_r048_organelle_manifest_ops() {
    let m = organelle::manifest();
    assert_eq!(m.codon, "pl");
    let ops: Vec<&str> = m.contracts.iter().map(|c| c.op.as_str()).collect();
    assert!(ops.contains(&"audit_reprobe"), "ops: {ops:?}");
    assert!(ops.len() >= 14, "13 subcommands + audit_reprobe: {ops:?}");
}

#[test]
fn c2_r048_organelle_write_ops_require_capability() {
    let m = organelle::manifest();
    for c in &m.contracts {
        if format!("{:?}", c.mutation_class).contains("Write") {
            assert!(c.required_capability.is_some(),
                    "write op {} without required capability", c.op);
        }
    }
    let names: Vec<&str> = m.contracts.iter().map(|c| c.op.as_str()).collect();
    let mut dedup = names.clone();
    dedup.sort(); dedup.dedup();
    assert_eq!(names.len(), dedup.len(), "duplicate op names: {names:?}");
}

// Row 284 checkpoint HS256 authentication
#[test]
fn c1_r284_checkpoint_sign_verify() {
    let key = [7u8; 32];
    let mut entries = claim_entries();
    let ck = checkpoint::build_signed_record(&key, &entries);
    entries.push(ck);
    assert_eq!(checkpoint::verify_checkpoints(&entries, &key).unwrap(), 1);
}

#[test]
fn c2_r284_checkpoint_forgery_and_splice_rejected() {
    let key = [7u8; 32];
    let mut entries = claim_entries();
    entries.push(checkpoint::build_signed_record(&key, &entries));
    assert!(checkpoint::verify_checkpoints(&entries, &[9u8; 32]).is_err(),
            "wrong key must reject");
    let mut spliced = entries.clone();
    spliced[3].insert("records".into(), json!(0));
    assert!(checkpoint::verify_checkpoints(&spliced, &key).is_err(),
            "spliced records count must reject");
    let mut unsigned = entries.clone();
    unsigned[3].insert("signed".into(), json!(false));
    assert!(checkpoint::verify_checkpoints(&unsigned, &key).is_err(),
            "unsigned checkpoint must reject");
}
