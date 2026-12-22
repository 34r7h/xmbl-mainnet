//! The XZK face commitment (`XZK_COMMIT=1`, `_setupZkCommit` and `getZkCommitments` in packages/core/index.js).
//!
//! On each face the ledger seals outside a boot replay (`face:complete`), commit the face's ordered block curve —
//! the block hashes as public points `(i + 1, fe(hash))` — under three per-node hiding points and prove a
//! cube-derived point, at the shipped parameters (`setup({})`). The proof is about a second of CPU, so it runs on
//! its own thread, never on the ledger thread that sealed the face. Strictly additive: xzk is experimental and
//! unaudited, so a commitment never feeds consensus, the ledger or sealing, and a failure is logged and dropped.
//! The `zk` op reads the last 500 records.

use num_bigint::BigInt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{mpsc, Arc, Mutex};
use xmbl_cubic_ledger::ledger::FaceDone;
use xmbl_storage_compute::zk::{fri, xzk};

/// The commitment records, oldest first.
pub type Records = Arc<Mutex<VecDeque<Value>>>;

/// The records kept (`zkCommitments`, shifted past 500).
pub const KEEP: usize = 500;

/// `process.env.XZK_COMMIT === '1'`.
pub fn enabled() -> bool {
    std::env::var("XZK_COMMIT").as_deref() == Ok("1")
}

fn sha_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `fe(s)`: the first 15 hex digits of `sha256(String(s))`, as an integer below 2^60.
fn fe(s: &str) -> u64 {
    u64::from_str_radix(&sha_hex(s)[..15], 16).unwrap_or(0)
}

/// The statement, unreduced: the public ys `fe(hash)`, the hiding ys `fe(nodeSecret:cubeId:i)` for x = 100..102,
/// and `derivedX = (fe('dx:' + cubeId) | 1) + 1000`, clear of the public (1..n) and secret x's.
fn statement(face: &FaceDone, node_secret: &str) -> (Vec<u64>, Vec<u64>, u64) {
    let public = face.points.iter().map(|s| fe(s)).collect();
    let secret = (0..3)
        .map(|i| fe(&format!("{node_secret}:{}:{i}", face.cube_id)))
        .collect();
    let dx = (fe(&format!("dx:{}", face.cube_id)) | 1) + 1000;
    (public, secret, dx)
}

/// `nodeSecret`: `sha256hex((address || 'node') + ':xzk')`.
fn node_secret(address: Option<&str>) -> String {
    sha_hex(&format!(
        "{}:xzk",
        address.filter(|a| !a.is_empty()).unwrap_or("node")
    ))
}

/// The commitment for one sealed face, or `None` for a face of fewer than two blocks.
pub fn commit(face: &FaceDone, node_secret: &str, at: String) -> Result<Option<Value>, String> {
    if face.points.len() < 2 {
        return Ok(None);
    }
    let p = fri::P;
    let (raw, secret_raw, dx_raw) = statement(face, node_secret);
    let public: Vec<xzk::Pt> = raw
        .iter()
        .enumerate()
        .map(|(i, &y)| (i as u64 + 1, y % p))
        .collect();
    let secret: Vec<xzk::Pt> = secret_raw
        .iter()
        .enumerate()
        .map(|(i, &y)| (100 + i as u64, y % p))
        .collect();
    let dx = dx_raw % p;
    let ctx = xzk::Ctx::default();
    let (pt, dy) = xzk::blinded_curve(&public, &secret, dx, 18, None)?;
    let proof = xzk::prove(&ctx, &pt, &public, dx, dy);
    let staged = Value::Array(
        raw.iter()
            .enumerate()
            .map(|(i, y)| json!({ "x": { "__bigint__": (i + 1).to_string() }, "y": { "__bigint__": y.to_string() } }))
            .collect(),
    );
    let verified = xzk::verify(
        &ctx,
        &proof,
        &staged,
        &BigInt::from(dx_raw),
        &BigInt::from(dy),
    );
    let text = |k: &str| match &proof[k] {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    };
    Ok(Some(json!({
        "faceIndex": face.face_index,
        "cubeId": face.cube_id,
        "rootP": text("rootP"),
        "rootC": text("rootC"),
        "verified": verified,
        "blocks": face.points.len(),
        "at": at,
    })))
}

/// `new Date().toISOString()`.
fn now_iso() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    xmbl_storage_compute::shard_index::iso8601_ms(ms)
}

/// JS truthiness for a control-socket value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// The commitment thread: each face sent on the returned channel is proved and its record kept.
pub fn spawn(address: Option<&str>) -> Result<(mpsc::Sender<FaceDone>, Records), String> {
    let node_secret = node_secret(address);
    let recs = Arc::new(Mutex::new(VecDeque::new()));
    let keep = recs.clone();
    let (tx, rx) = mpsc::channel::<FaceDone>();
    std::thread::Builder::new()
        .name("xmbl-xzk".into())
        .spawn(move || {
            while let Ok(face) = rx.recv() {
                let out = std::panic::catch_unwind(|| commit(&face, &node_secret, now_iso()));
                match out {
                    Ok(Ok(Some(rec))) => {
                        let root = rec["rootP"].as_str().unwrap_or_default();
                        eprintln!(
                            "[xzk] committed face {} (cube {}) rootP={}… verified={}",
                            face.face_index,
                            face.cube_id,
                            root.chars().take(16).collect::<String>(),
                            rec["verified"]
                        );
                        let mut r = keep.lock().unwrap_or_else(|e| e.into_inner());
                        r.push_back(rec);
                        while r.len() > KEEP {
                            r.pop_front();
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => eprintln!("[xzk] commit failed (non-blocking): {e}"),
                    Err(_) => eprintln!("[xzk] commit failed (non-blocking): the prover panicked"),
                }
            }
        })
        .map_err(|e| e.to_string())?;
    eprintln!("[xzk] ZK cube-commitment ON (experimental/unaudited, additive — NOT consensus-load-bearing)");
    Ok((tx, recs))
}

/// `getZkCommitments(req.limit || 20)`: `{ enabled, count, verified, recent }`, the newest first.
pub fn answer(enabled: bool, recs: Option<&Mutex<VecDeque<Value>>>, req: &Value) -> Value {
    let all: Vec<Value> = recs
        .map(|m| {
            m.lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let limit = match req.get("limit") {
        Some(v) if truthy(v) => xmbl_networking::dial::js_number(Some(v)),
        _ => 20.0,
    };
    // `all.slice(-limit)`
    let len = all.len() as f64;
    let start = -limit;
    let start = if start.is_nan() {
        0.0
    } else if start < 0.0 {
        (len + start.trunc()).max(0.0)
    } else {
        start.trunc().min(len)
    } as usize;
    let verified = all.iter().filter(|c| c["verified"] == json!(true)).count();
    let recent: Vec<Value> = all[start..].iter().rev().cloned().collect();
    json!({ "ok": true, "enabled": enabled, "count": all.len(), "verified": verified, "recent": recent })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn face(n: usize) -> FaceDone {
        FaceDone {
            face_index: 1,
            cube_id: "cube#0".into(),
            points: (0..n).map(|i| format!("{:064x}", i * 7919)).collect(),
        }
    }

    #[test]
    fn the_statement_is_the_js_one() {
        // values from packages/core/index.js `_setupZkCommit`'s fe / nodeSecret / derivedX
        let ns = node_secret(Some("xmbl1abc"));
        assert_eq!(
            ns,
            "79e81a4c948e23b1b6f7eb4ca68ed5807722ac79d32af9d060458ebe8a0c4f22"
        );
        assert_eq!(node_secret(None), sha_hex("node:xzk"));
        assert_eq!(node_secret(Some("")), sha_hex("node:xzk"));
        let f = FaceDone {
            face_index: 0,
            cube_id: "cube#3".into(),
            points: vec!["aa".into(), "bb".into(), "cc".into()],
        };
        let (public, secret, dx) = statement(&f, &ns);
        assert_eq!(
            public,
            [676022480441064632, 267486686394801270, 240293576088908380]
        );
        assert_eq!(
            secret,
            [11687635580986300, 858841563297962946, 62974090890761853]
        );
        assert_eq!(dx, 1012366399232467661);
    }

    #[test]
    fn a_sealed_face_commits_and_verifies() {
        let rec = commit(&face(9), &sha_hex("addr:xzk"), "t".into())
            .unwrap()
            .unwrap();
        assert_eq!(rec["verified"], json!(true));
        assert_eq!(rec["blocks"], json!(9));
        assert_eq!(rec["cubeId"], json!("cube#0"));
        assert_eq!(rec["rootP"].as_str().unwrap().len(), 64);
        assert!(commit(&face(1), "s", "t".into()).unwrap().is_none());
    }

    #[test]
    fn answer_slices_like_js() {
        let m = Mutex::new(
            (0..30)
                .map(|i| json!({ "i": i, "verified": i % 2 == 0 }))
                .collect::<VecDeque<_>>(),
        );
        let ids = |req: Value| -> Vec<i64> {
            answer(true, Some(&m), &req)["recent"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["i"].as_i64().unwrap())
                .collect()
        };
        assert_eq!(ids(json!({})).len(), 20);
        assert_eq!(ids(json!({ "limit": 3 })), vec![29, 28, 27]);
        assert_eq!(ids(json!({ "limit": "2" })), vec![29, 28]);
        assert_eq!(ids(json!({ "limit": -28 })), vec![29, 28]);
        assert_eq!(ids(json!({ "limit": "x" })).len(), 30);
        assert_eq!(ids(json!({ "limit": 0 })).len(), 20);
        let a = answer(false, None, &json!({}));
        assert_eq!(
            a,
            json!({ "ok": true, "enabled": false, "count": 0, "verified": 0, "recent": [] })
        );
        assert_eq!(answer(true, Some(&m), &json!({}))["verified"], json!(15));
    }
}
