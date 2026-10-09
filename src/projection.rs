//! RFC 6902 operational state projection of the proof ledger.
//!
//! Rust port of `projection.py` (the Python reference is the spec — this
//! module ports it faithfully, it does not redesign it). The ledger stays
//! append-only and authoritative; the projection is the live-query layer.
//!
//! `derive_ops` is pure: it reads the doc, never mutates it.

use serde_json::{Map, Value, json};
use std::path::Path;

pub const SCHEMA: u64 = 1;
pub const BUILDER: &str = concat!("pl project v", env!("CARGO_PKG_VERSION"));

/// Honest-fail message for wasm32: `pl project` is a host-side read layer
/// (filesystem + flock(2)); it cannot run where neither exists. This
/// function compiles on every target so the wasm32 dispatch arm in main.rs
/// can reference it.
pub fn unavailable_message() -> &'static str {
    "pl project is unavailable on wasm32: the projection is a host-side read \
     layer requiring the local filesystem and flock(2), neither of which \
     exists on wasm32"
}

/// Process id for the `<out>.tmp.<pid>` name. wasm32 has no processes;
/// the value is unreachable there (`pl project` fails before this point).
#[cfg(not(target_arch = "wasm32"))]
fn pid() -> u32 {
    std::process::id()
}
#[cfg(target_arch = "wasm32")]
fn pid() -> u32 {
    0
}

// ---------------------------------------------------------------------------
// Error type. Every error names the file and the problem (AC-5).
#[derive(Debug)]
pub enum Error {
    /// Filesystem failure (missing file, write error, lock error).
    Io { path: String, msg: String },
    /// Bad ledger/projection content, with 1-based line where applicable.
    Read {
        path: String,
        line: usize,
        msg: String,
    },
    /// Patch application failure (integrity of the derived fold).
    Patch { msg: String },
    /// Schema refusal: a projection doc we do not understand.
    Schema { msg: String },
}

impl Error {
    /// Exit code, consistent with `ledger::read_strict`'s choice in the
    /// `pl` CLI: content/integrity failures -> 3, schema refusal -> 4.
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Io { .. } | Error::Read { .. } | Error::Patch { .. } => 3,
            Error::Schema { .. } => 4,
        }
    }

    fn io(path: &Path, e: std::io::Error) -> Error {
        Error::Io {
            path: path.display().to_string(),
            msg: e.to_string(),
        }
    }

    fn read(path: &Path, line: usize, msg: impl Into<String>) -> Error {
        Error::Read {
            path: path.display().to_string(),
            line,
            msg: msg.into(),
        }
    }

    fn patch(msg: impl Into<String>) -> Error {
        Error::Patch { msg: msg.into() }
    }

    fn schema(msg: impl Into<String>) -> Error {
        Error::Schema { msg: msg.into() }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io { path, msg } => write!(f, "projection: {}: {}", path, msg),
            Error::Read { path, line, msg } => {
                if *line > 0 {
                    write!(f, "projection: {} line {}: {}", path, line, msg)
                } else {
                    write!(f, "projection: {}: {}", path, msg)
                }
            }
            Error::Patch { msg } => write!(f, "projection: patch failed: {}", msg),
            Error::Schema { msg } => write!(f, "projection: schema refused: {}", msg),
        }
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------
// JSON Pointer (RFC 6901)

/// `~` -> `~0`, then `/` -> `~1` (order matters).
pub fn escape_pointer(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

pub fn unescape_pointer(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

fn resolve<'a>(doc: &'a Value, pointer: &str) -> Result<&'a Value, Error> {
    if pointer.is_empty() {
        return Ok(doc);
    }
    if !pointer.starts_with('/') {
        return Err(Error::patch(format!("invalid JSON pointer: {:?}", pointer)));
    }
    let mut cur = doc;
    for raw in pointer[1..].split('/') {
        let tok = unescape_pointer(raw);
        cur = match cur {
            Value::Object(m) => m
                .get(&tok)
                .ok_or_else(|| Error::patch(format!("no such key: {}", tok)))?,
            Value::Array(a) => {
                let i: usize = tok
                    .parse()
                    .map_err(|_| Error::patch(format!("bad array index: {}", tok)))?;
                a.get(i)
                    .ok_or_else(|| Error::patch(format!("index out of range: {}", i)))?
            }
            _ => return Err(Error::patch(format!("not a container at {:?}", tok))),
        };
    }
    Ok(cur)
}

fn resolve_mut<'a>(doc: &'a mut Value, pointer: &str) -> Result<&'a mut Value, Error> {
    if pointer.is_empty() {
        return Ok(doc);
    }
    if !pointer.starts_with('/') {
        return Err(Error::patch(format!("invalid JSON pointer: {:?}", pointer)));
    }
    let mut cur = doc;
    for raw in pointer[1..].split('/') {
        let tok = unescape_pointer(raw);
        cur = match cur {
            Value::Object(m) => m
                .get_mut(&tok)
                .ok_or_else(|| Error::patch(format!("no such key: {}", tok)))?,
            Value::Array(a) => {
                let i: usize = tok
                    .parse()
                    .map_err(|_| Error::patch(format!("bad array index: {}", tok)))?;
                a.get_mut(i)
                    .ok_or_else(|| Error::patch(format!("index out of range: {}", i)))?
            }
            _ => return Err(Error::patch(format!("not a container at {:?}", tok))),
        };
    }
    Ok(cur)
}

/// Split a pointer into (parent pointer, unescaped final token).
fn parent_of(pointer: &str) -> Result<(&str, String), Error> {
    if pointer.is_empty() || !pointer.starts_with('/') {
        return Err(Error::patch(format!(
            "cannot address parent of {:?}",
            pointer
        )));
    }
    let stripped = &pointer[1..];
    let (head, raw) = match stripped.rfind('/') {
        Some(i) => (&stripped[..i], &stripped[i + 1..]),
        None => ("", stripped),
    };
    // rpartition semantics: head empty <=> raw is the whole stripped tail,
    // in which case the parent is the document root.
    let parent_ptr = if head.is_empty() {
        ""
    } else {
        &pointer[..pointer.len() - raw.len() - 1]
    };
    Ok((parent_ptr, unescape_pointer(raw)))
}

// ---------------------------------------------------------------------------
// Patch ops. RFC 6902 `move`/`copy`/`test` are unrepresentable here — the
// enum is the hard error the work order requires.

#[derive(Debug, Clone, PartialEq)]
pub enum PatchOp {
    Add { path: String, value: Value },
    Remove { path: String },
    Replace { path: String, value: Value },
}

impl PatchOp {
    /// JSON form for the patch log / `--dump-patches` output.
    pub fn to_json(&self) -> Value {
        match self {
            PatchOp::Add { path, value } => json!({"op": "add", "path": path, "value": value}),
            PatchOp::Remove { path } => json!({"op": "remove", "path": path}),
            PatchOp::Replace { path, value } => {
                json!({"op": "replace", "path": path, "value": value})
            }
        }
    }
}

/// Apply RFC 6902 ops to `doc` in place. Raises on invalid op.
pub fn apply_patch(doc: &mut Value, ops: &[PatchOp]) -> Result<(), Error> {
    for op in ops {
        match op {
            PatchOp::Add { path, value } => {
                let (parent_ptr, key) = parent_of(path)?;
                let parent = resolve_mut(doc, parent_ptr)?;
                match parent {
                    Value::Object(m) => {
                        m.insert(key, value.clone());
                    }
                    Value::Array(a) => {
                        if key == "-" {
                            a.push(value.clone());
                        } else {
                            let i: usize = key.parse().map_err(|_| {
                                Error::patch(format!("bad array index in add: {}", path))
                            })?;
                            // Python list.insert clamps to the end; match it.
                            a.insert(i.min(a.len()), value.clone());
                        }
                    }
                    _ => {
                        return Err(Error::patch(format!(
                            "add target not a container: {}",
                            path
                        )));
                    }
                }
            }
            PatchOp::Replace { path, value } => {
                let (parent_ptr, key) = parent_of(path)?;
                let parent = resolve_mut(doc, parent_ptr)?;
                match parent {
                    Value::Object(m) => {
                        if !m.contains_key(&key) {
                            return Err(Error::patch(format!("replace target missing: {}", path)));
                        }
                        m.insert(key, value.clone());
                    }
                    Value::Array(a) => {
                        let i: usize = key.parse().map_err(|_| {
                            Error::patch(format!("bad array index in replace: {}", path))
                        })?;
                        *a.get_mut(i).ok_or_else(|| {
                            Error::patch(format!("replace index out of range: {}", path))
                        })? = value.clone();
                    }
                    _ => {
                        return Err(Error::patch(format!(
                            "replace target not a container: {}",
                            path
                        )));
                    }
                }
            }
            PatchOp::Remove { path } => {
                let (parent_ptr, key) = parent_of(path)?;
                let parent = resolve_mut(doc, parent_ptr)?;
                match parent {
                    Value::Object(m) => {
                        m.remove(&key).ok_or_else(|| {
                            Error::patch(format!("remove target missing: {}", path))
                        })?;
                    }
                    Value::Array(a) => {
                        let i: usize = key.parse().map_err(|_| {
                            Error::patch(format!("bad array index in remove: {}", path))
                        })?;
                        if i >= a.len() {
                            return Err(Error::patch(format!(
                                "remove index out of range: {}",
                                path
                            )));
                        }
                        a.remove(i);
                    }
                    _ => {
                        return Err(Error::patch(format!(
                            "remove target not a container: {}",
                            path
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Record -> patch derivation. Pure: reads `doc`, never mutates it.

fn str_field<'a>(rec: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    rec.get(k).and_then(|v| v.as_str())
}

/// Python truthiness for the `rec.get(..)` guards: None/"" /0/false/[]/{}
/// are falsy, everything else truthy.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn claim_view(rec: &Map<String, Value>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), rec.get("id").cloned().unwrap_or(Value::Null));
    m.insert(
        "subject".into(),
        rec.get("subject").cloned().unwrap_or(Value::Null),
    );
    m.insert(
        "text".into(),
        rec.get("text").cloned().unwrap_or(Value::Null),
    );
    m.insert(
        "actor".into(),
        rec.get("actor").cloned().unwrap_or(Value::Null),
    );
    let observed = rec.get("observed_at").cloned().unwrap_or(Value::Null);
    m.insert("first_observed_at".into(), observed.clone());
    m.insert("last_observed_at".into(), observed);
    m.insert("state".into(), json!("claimed"));
    m.insert("last_evidence".into(), Value::Null);
    m.insert("assertions".into(), json!(0));
    m.insert("verifications".into(), json!(0));
    m.insert("last_verification".into(), Value::Null);
    m.insert("probe_targets".into(), json!([]));
    m.insert("stub".into(), json!(false));
    m
}

fn stub_view(claim_id: &str, observed_at: Option<&str>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), json!(claim_id));
    m.insert("subject".into(), Value::Null);
    m.insert("text".into(), Value::Null);
    m.insert("actor".into(), Value::Null);
    let observed = observed_at.map(|s| json!(s)).unwrap_or(Value::Null);
    m.insert("first_observed_at".into(), observed.clone());
    m.insert("last_observed_at".into(), observed);
    m.insert("state".into(), json!("claimed"));
    m.insert("last_evidence".into(), Value::Null);
    m.insert("assertions".into(), json!(0));
    m.insert("verifications".into(), json!(0));
    m.insert("last_verification".into(), Value::Null);
    m.insert("probe_targets".into(), json!([]));
    m.insert("stub".into(), json!(true));
    m
}

fn counter(view: &Map<String, Value>, key: &str, idx: usize) -> Result<u64, Error> {
    view.get(key).and_then(|v| v.as_u64()).ok_or_else(|| {
        Error::schema(format!(
            "record {}: claim view missing counter {:?}",
            idx, key
        ))
    })
}

/// Derive RFC 6902 ops for one ledger record against the current doc.
/// Pure: reads `doc`, never mutates it. `idx` is the 0-based record index,
/// used only for error context.
pub fn derive_ops(
    rec: &Map<String, Value>,
    doc: &Value,
    idx: usize,
) -> Result<Vec<PatchOp>, Error> {
    let mut ops = Vec::new();
    let kind = str_field(rec, "kind").unwrap_or("");
    if kind == "claim" {
        let cid = str_field(rec, "id")
            .ok_or_else(|| Error::schema(format!("record {}: claim missing id", idx)))?;
        ops.push(PatchOp::Add {
            path: format!("/claims/{}", escape_pointer(cid)),
            value: Value::Object(claim_view(rec)),
        });
        return Ok(ops);
    }
    if kind == "assertion" || kind == "verification" {
        let cid = match str_field(rec, "claim_id") {
            Some(c) => c,
            None => return Ok(ops),
        };
        let base = format!("/claims/{}", escape_pointer(cid));
        // A missing claim view becomes a stub so the projection is total
        // over the ledger (mirrors Python's KeyError catch).
        let stub_holder: Map<String, Value>;
        let view: &Map<String, Value> = match resolve(doc, &base) {
            Ok(Value::Object(m)) => m,
            _ => {
                stub_holder = stub_view(cid, str_field(rec, "observed_at"));
                ops.push(PatchOp::Add {
                    path: base.clone(),
                    value: Value::Object(stub_holder.clone()),
                });
                &stub_holder
            }
        };
        if truthy(rec.get("observed_at")) {
            ops.push(PatchOp::Replace {
                path: format!("{}/last_observed_at", base),
                value: rec.get("observed_at").cloned().unwrap_or(Value::Null),
            });
        }
        if kind == "assertion" {
            if truthy(rec.get("state")) {
                ops.push(PatchOp::Replace {
                    path: format!("{}/state", base),
                    value: rec.get("state").cloned().unwrap_or(Value::Null),
                });
            }
            ops.push(PatchOp::Replace {
                path: format!("{}/last_evidence", base),
                value: rec.get("evidence").cloned().unwrap_or(Value::Null),
            });
            ops.push(PatchOp::Replace {
                path: format!("{}/assertions", base),
                value: json!(counter(view, "assertions", idx)? + 1),
            });
        } else {
            // verification
            let mut lv = Map::new();
            lv.insert(
                "result".into(),
                rec.get("result").cloned().unwrap_or(Value::Null),
            );
            lv.insert(
                "exit_code".into(),
                rec.get("exit_code").cloned().unwrap_or(Value::Null),
            );
            lv.insert(
                "duration_ms".into(),
                rec.get("duration_ms").cloned().unwrap_or(Value::Null),
            );
            lv.insert(
                "observed_at".into(),
                rec.get("observed_at").cloned().unwrap_or(Value::Null),
            );
            ops.push(PatchOp::Replace {
                path: format!("{}/last_verification", base),
                value: Value::Object(lv),
            });
            ops.push(PatchOp::Replace {
                path: format!("{}/verifications", base),
                value: json!(counter(view, "verifications", idx)? + 1),
            });
        }
        if truthy(rec.get("target")) {
            let t = rec.get("target").cloned().unwrap_or(Value::Null);
            let targets: Vec<Value> = view
                .get("probe_targets")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if !targets.contains(&t) {
                let mut nt = targets;
                nt.push(t);
                ops.push(PatchOp::Replace {
                    path: format!("{}/probe_targets", base),
                    value: Value::Array(nt),
                });
            }
        }
        return Ok(ops);
    }
    // Unknown kinds derive nothing; the ledger stays authoritative.
    Ok(ops)
}

// ---------------------------------------------------------------------------
// Builder

fn fresh_doc() -> Value {
    json!({"schema": SCHEMA, "claims": {}, "_meta": {}})
}

/// Read a JSONL ledger: strip, skip blanks, hard error naming file+line.
pub fn read_ledger(path: &Path) -> Result<Vec<Map<String, Value>>, Error> {
    let raw = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    let text =
        String::from_utf8(raw).map_err(|e| Error::read(path, 0, format!("not UTF-8: {}", e)))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(t)
            .map_err(|e| Error::read(path, i + 1, format!("bad JSON: {}", e)))?;
        match v {
            Value::Object(m) => out.push(m),
            _ => {
                return Err(Error::read(path, i + 1, "top-level must be an object"));
            }
        }
    }
    Ok(out)
}

/// Fold records into a state doc via derived RFC 6902 ops.
/// Returns (doc, patch_log) where patch_log[i] is the op list derived
/// from records[i].
pub fn replay(
    records: &[Map<String, Value>],
    built_at: &str,
) -> Result<(Value, Vec<Vec<PatchOp>>), Error> {
    let mut doc = fresh_doc();
    let mut patch_log: Vec<Vec<PatchOp>> = Vec::new();
    for (i, rec) in records.iter().enumerate() {
        let ops = derive_ops(rec, &doc, i)?;
        apply_patch(&mut doc, &ops)?;
        patch_log.push(ops);
    }
    let tip = records
        .last()
        .and_then(|r| r.get("hash"))
        .cloned()
        .unwrap_or(Value::Null);
    let meta = json!({
        "ledger_hash": tip,
        "ledger_records": records.len(),
        "built_at": built_at,
        "builder": BUILDER,
    });
    doc.as_object_mut()
        .expect("fresh_doc is an object")
        .insert("_meta".into(), meta);
    Ok((doc, patch_log))
}

/// File locking: real on host, no-op on wasm32 (projection never runs there —
/// `pl project` fails honestly before reaching this code).
#[cfg(not(target_arch = "wasm32"))]
fn lock_exclusive(f: &std::fs::File) -> std::io::Result<()> {
    fs2::FileExt::lock_exclusive(f)
}
#[cfg(target_arch = "wasm32")]
fn lock_exclusive(_f: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}
#[cfg(not(target_arch = "wasm32"))]
fn unlock(f: &std::fs::File) -> std::io::Result<()> {
    fs2::FileExt::unlock(f)
}
#[cfg(target_arch = "wasm32")]
fn unlock(_f: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

/// Write the doc atomically under an exclusive flock on `<out>.lock`:
/// `<out>.tmp.<pid>` + fsync + rename. Readers never lock and can never
/// observe a torn document.
pub fn atomic_write_json(path: &Path, doc: &Value) -> Result<(), Error> {
    let lock_path = format!("{}.lock", path.display());
    let lock_path = Path::new(&lock_path);
    let tmp_path = format!("{}.tmp.{}", path.display(), pid());
    let tmp_path = Path::new(&tmp_path);
    let lockf = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(lock_path)
        .map_err(|e| Error::io(lock_path, e))?;
    lock_exclusive(&lockf).map_err(|e| Error::Io {
        path: lock_path.display().to_string(),
        msg: format!("lock: {}", e),
    })?;
    let result = (|| -> Result<(), Error> {
        let mut s = serde_json::to_string_pretty(doc)
            .map_err(|e| Error::patch(format!("serialize: {}", e)))?;
        s.push('\n');
        {
            use std::io::Write;
            let mut f = std::fs::File::create(tmp_path).map_err(|e| Error::io(tmp_path, e))?;
            f.write_all(s.as_bytes())
                .map_err(|e| Error::io(tmp_path, e))?;
            f.flush().map_err(|e| Error::io(tmp_path, e))?;
            f.sync_all().map_err(|e| Error::io(tmp_path, e))?;
        }
        std::fs::rename(tmp_path, path).map_err(|e| Error::io(path, e))?;
        Ok(())
    })();
    let _ = std::fs::remove_file(tmp_path);
    let _ = unlock(&lockf);
    result
}

/// Lock-free read. Atomic rename means we only ever see complete docs.
pub fn read_projection(path: &Path) -> Result<Value, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
    serde_json::from_str(&text).map_err(|e| Error::read(path, 0, format!("bad JSON: {}", e)))
}

pub fn ledger_tip(path: &Path) -> Result<(Option<String>, usize), Error> {
    let records = read_ledger(path)?;
    match records.last() {
        Some(r) => Ok((
            r.get("hash")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            records.len(),
        )),
        None => Ok((None, 0)),
    }
}

/// Replay the ledger into the projection file. Returns the built doc.
pub fn build(
    ledger: &Path,
    out: &Path,
    built_at: &str,
    dump_patches: Option<&Path>,
) -> Result<Value, Error> {
    let records = read_ledger(ledger)?;
    let (doc, patch_log) = replay(&records, built_at)?;
    if let Some(dp) = dump_patches {
        let mut s = String::new();
        for (i, ops) in patch_log.iter().enumerate() {
            let entry =
                json!({"record": i, "ops": ops.iter().map(|o| o.to_json()).collect::<Vec<_>>()});
            s.push_str(
                &serde_json::to_string(&entry)
                    .map_err(|e| Error::patch(format!("serialize patch log: {}", e)))?,
            );
            s.push('\n');
        }
        std::fs::write(dp, s).map_err(|e| Error::io(dp, e))?;
    }
    atomic_write_json(out, &doc)?;
    Ok(doc)
}

// ---------------------------------------------------------------------------
// Staleness check

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Current,
    Stale,
    Missing,
    Corrupt,
    SchemaMismatch,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Current => "current",
            CheckStatus::Stale => "stale",
            CheckStatus::Missing => "missing",
            CheckStatus::Corrupt => "corrupt",
            CheckStatus::SchemaMismatch => "schema_mismatch",
        }
    }

    /// Pinned per the pl-009 work order + lane decision: check failure
    /// states (stale/missing/corrupt) all exit 3 — Python's stale=2
    /// collided with `pl`'s "usage". The JSON body distinguishes them.
    /// Schema refusal is 4 (schema/evidence failure).
    pub fn exit_code(&self) -> u8 {
        match self {
            CheckStatus::Current => 0,
            CheckStatus::Stale | CheckStatus::Missing | CheckStatus::Corrupt => 3,
            CheckStatus::SchemaMismatch => 4,
        }
    }
}

pub struct CheckOutcome {
    pub status: CheckStatus,
    pub report: Value,
}

/// Currency check. Never errors on projection state — missing, corrupt,
/// and schema-mismatched projections are reported in the JSON body with
/// their exit code. Ledger read failures are hard errors (exit 3).
pub fn check(ledger: &Path, out: &Path) -> Result<CheckOutcome, Error> {
    let out_s = out.display().to_string();
    let text = match std::fs::read_to_string(out) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CheckOutcome {
                status: CheckStatus::Missing,
                report: json!({"status": "missing", "projection": out_s}),
            });
        }
        Err(e) => return Err(Error::io(out, e)),
    };
    let doc: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return Ok(CheckOutcome {
                status: CheckStatus::Corrupt,
                report: json!({
                    "status": "corrupt",
                    "projection": out_s,
                    "error": e.to_string(),
                }),
            });
        }
    };
    // §1.8: refuse a projection doc whose schema we do not understand.
    match doc.get("schema").and_then(|v| v.as_u64()) {
        Some(s) if s == SCHEMA => {}
        _ => {
            return Ok(CheckOutcome {
                status: CheckStatus::SchemaMismatch,
                report: json!({
                    "status": "schema_mismatch",
                    "projection": out_s,
                    "error": format!("projection schema not understood (expected {})", SCHEMA),
                }),
            });
        }
    }
    let (tip_hash, tip_n) = ledger_tip(ledger)?;
    let meta = doc.get("_meta").and_then(|v| v.as_object());
    let proj_hash = meta
        .and_then(|m| m.get("ledger_hash"))
        .cloned()
        .unwrap_or(Value::Null);
    let proj_n = meta
        .and_then(|m| m.get("ledger_records"))
        .and_then(|v| v.as_u64());
    let tip_json = tip_hash.clone().map(Value::String).unwrap_or(Value::Null);
    if proj_hash == tip_json {
        Ok(CheckOutcome {
            status: CheckStatus::Current,
            report: json!({
                "status": "current",
                "ledger_hash": tip_hash,
                "ledger_records": tip_n,
                "projection_records": proj_n,
            }),
        })
    } else {
        Ok(CheckOutcome {
            status: CheckStatus::Stale,
            report: json!({
                "status": "stale",
                "ledger_hash": tip_hash,
                "ledger_records": tip_n,
                "projection_hash": proj_hash,
                "projection_records": proj_n,
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// Unit tests (T-009-6/7/8 + pointer/patch edge cases)

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    fn rec(pairs: &[(&str, Value)]) -> Map<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    // T-009-6: pointer escape/unescape incl. ~0/~1 round-trip.
    #[test]
    fn pointer_escape_round_trip() {
        assert_eq!(escape_pointer("a/b~c"), "a~1b~0c");
        assert_eq!(unescape_pointer("a~1b~0c"), "a/b~c");
        // order matters: escape ~ first
        assert_eq!(escape_pointer("~1"), "~01");
        assert_eq!(unescape_pointer("~01"), "~1");
        for s in ["", "a", "/", "~", "~/~", "a/b~c/d"] {
            assert_eq!(unescape_pointer(&escape_pointer(s)), s);
        }
    }

    #[test]
    fn apply_patch_add_replace_remove() {
        let mut doc = json!({"a": {"b": 1}, "arr": [1, 2]});
        apply_patch(
            &mut doc,
            &[PatchOp::Add {
                path: "/a/c".into(),
                value: json!(3),
            }],
        )
        .unwrap();
        assert_eq!(doc["a"]["c"], json!(3));
        apply_patch(
            &mut doc,
            &[PatchOp::Replace {
                path: "/a/b".into(),
                value: json!(9),
            }],
        )
        .unwrap();
        assert_eq!(doc["a"]["b"], json!(9));
        apply_patch(
            &mut doc,
            &[PatchOp::Remove {
                path: "/a/b".into(),
            }],
        )
        .unwrap();
        assert!(doc["a"].get("b").is_none());
        // replace of a missing key is a hard error (mirrors KeyError)
        let r = apply_patch(
            &mut doc,
            &[PatchOp::Replace {
                path: "/a/nope".into(),
                value: json!(1),
            }],
        );
        assert!(r.is_err());
        // list add with "-" appends
        apply_patch(
            &mut doc,
            &[PatchOp::Add {
                path: "/arr/-".into(),
                value: json!(3),
            }],
        )
        .unwrap();
        assert_eq!(doc["arr"], json!([1, 2, 3]));
    }

    // T-009-7: derive_ops purity — same (rec, doc) -> same ops, doc unmutated.
    #[test]
    fn derive_ops_pure() {
        let doc = fresh_doc();
        let before = doc.clone();
        let r = rec(&[
            ("kind", json!("assertion")),
            ("claim_id", json!("ghost")),
            ("state", json!("proven")),
            ("evidence", json!("e")),
            ("observed_at", json!("2026-10-09T00:00:00Z")),
        ]);
        let o1 = derive_ops(&r, &doc, 0).unwrap();
        let o2 = derive_ops(&r, &doc, 0).unwrap();
        assert_eq!(o1, o2);
        assert_eq!(doc, before, "derive_ops must not mutate the doc");
        assert_eq!(o1[0].to_json()["op"], json!("add")); // stub add first
    }

    // T-009-8: stub view for assertion-before-claim.
    #[test]
    fn stub_for_orphan_assertion() {
        let doc = fresh_doc();
        let r = rec(&[
            ("kind", json!("assertion")),
            ("claim_id", json!("ghost")),
            ("state", json!("proven")),
            ("evidence", json!("eg")),
        ]);
        let ops = derive_ops(&r, &doc, 4).unwrap();
        let mut d2 = doc.clone();
        apply_patch(&mut d2, &ops).unwrap();
        let ghost = &d2["claims"]["ghost"];
        assert_eq!(ghost["stub"], json!(true));
        assert_eq!(ghost["state"], json!("proven"));
        assert_eq!(ghost["assertions"], json!(1));
        assert_eq!(ghost["id"], json!("ghost"));
    }

    #[test]
    fn truthiness_matches_python_guards() {
        assert!(!truthy(None));
        assert!(!truthy(Some(&Value::Null)));
        assert!(!truthy(Some(&json!(""))));
        assert!(!truthy(Some(&json!(0))));
        assert!(!truthy(Some(&json!(false))));
        assert!(truthy(Some(&json!("x"))));
        assert!(truthy(Some(&json!(1))));
        assert!(truthy(Some(&json!(0.5))));
    }

    #[test]
    fn replay_sets_meta() {
        let records = vec![rec(&[
            ("kind", json!("claim")),
            ("id", json!("c1")),
            ("hash", json!("h1")),
        ])];
        let (doc, log) = replay(&records, "2026-10-09T00:00:00Z").unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(doc["_meta"]["ledger_hash"], json!("h1"));
        assert_eq!(doc["_meta"]["ledger_records"], json!(1));
        assert_eq!(doc["_meta"]["built_at"], json!("2026-10-09T00:00:00Z"));
        assert!(
            doc["_meta"]["builder"]
                .as_str()
                .unwrap()
                .starts_with("pl project v")
        );
        assert_eq!(doc["schema"], json!(1));
    }

    // AC-6: the wasm32 honest-fail path exists and names the missing
    // capabilities. (The wasm32 dispatch arm itself cannot execute on this
    // host — the target is not installed here; said honestly.)
    #[test]
    fn wasm32_honest_fail_message() {
        let m = unavailable_message();
        assert!(m.contains("wasm32"));
        assert!(m.contains("filesystem"));
        assert!(m.contains("flock"));
    }
}
