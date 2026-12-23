//! Cube sync — port of `packages/cubic-ledger/src/cube-sync.js`: how a node that missed a seal round catches up
//! from its peers, with no coordinator and no feed in the loop.
//!
//! Cubes are self-certifying: `block.hash = sha256(consensus body)`, `face root = merkle(9 hashes, sorted)`,
//! `cube id = sha256(3 roots, sorted)[:16]`. A receiver recomputes the id from the payload and compares it with
//! the id it asked for, so it trusts arithmetic, not the sender — no allowlist, no roster, no signature on the
//! response. Structure, not provenance: these checks prove a block set hashes to the claimed cube, not that its
//! members passed a validation quorum.
//!
//! Checked against `tests/vectors/cube_sync.json`, which the JS emits.
use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::deterministic_placement::{js_slice, merkle_root, verify_faces};
use crate::ledger::consensus_body;
use crate::sha256_hex;
use crate::tx_validator::validate_xid;

pub const TOPIC_DIGEST: &str = "sync:digest";
pub const TOPIC_LIST: &str = "sync:list";
pub const TOPIC_CUBE: &str = "sync:cube";

fn sorted(v: &[String]) -> Vec<String> {
    let mut s = v.to_vec();
    s.sort();
    s
}

fn merkle(hs: &[String]) -> Result<String, String> {
    merkle_root(hs).map_err(|_| "cube-sync: merkle of empty set".to_string())
}

/// `faceRootOf(hashes)`: the merkle root of the hashes, sorted (any count).
pub fn face_root_of(hashes: &[String]) -> Result<String, String> {
    merkle(&sorted(hashes))
}

/// `cubeIdOf(roots)`: the first 16 hex of sha256 of the roots, sorted and joined.
pub fn cube_id_of(roots: &[String]) -> String {
    sha256_hex(sorted(roots).concat().as_bytes())[..16].to_string()
}

/// `cubeRootOf(roots)`: the merkle root of the roots, sorted.
pub fn cube_root_of(roots: &[String]) -> Result<String, String> {
    merkle(&sorted(roots))
}

/// `setDigest(cubes)` over `(id, merkleRoot)` rows: sha256 of the sorted `id:root` rows joined by `|`.
pub fn set_digest(cubes: &[(String, String)]) -> String {
    let mut rows: Vec<String> = cubes.iter().map(|(i, r)| format!("{i}:{r}")).collect();
    rows.sort();
    sha256_hex(rows.join("|").as_bytes())
}

/// A cube that passed [`verify_cube`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub id: String,
    pub merkle_root: String,
    /// Face roots in payload order.
    pub face_roots: Vec<String>,
}

fn is_hash64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `verifyCube(payload, expectedId)` with no options — what the sync manager calls. Every check must pass; the
/// error is the JS reason, word for word. Never panics on a malformed payload.
pub fn verify_cube(payload: &Value, expected_id: Option<&str>) -> Result<Verified, String> {
    let m = match payload {
        Value::Object(m) => Some(m),
        Value::Array(_) => None,
        _ => return Err("empty payload".into()),
    };
    let faces = match m.and_then(|m| m.get("faces")) {
        Some(Value::Array(f)) if f.len() == 3 => f,
        _ => return Err("not 3 faces".into()),
    };
    let mut roots = Vec::with_capacity(3);
    for face in faces {
        let blocks = match face.get("blocks") {
            Some(Value::Array(b)) if b.len() == 9 => b,
            _ => return Err("face is not 9 blocks".into()),
        };
        let mut hashes = Vec::with_capacity(9);
        for b in blocks {
            let hash = match b.get("hash") {
                Some(Value::String(h)) if b.is_object() && is_hash64(h) => h,
                _ => return Err("bad block hash".into()),
            };
            let tx = match b.get("tx") {
                Some(t @ (Value::Object(_) | Value::Array(_))) => t,
                _ => return Err("block has no tx".into()),
            };
            let tx_hash = consensus_body(Some(tx)).map(|body| sha256_hex(body.as_bytes()));
            if tx_hash.as_deref() != Some(hash.as_str()) {
                return Err(format!(
                    "block hash does not match its tx ({})",
                    js_slice(hash, 12)
                ));
            }
            if let Err(e) = validate_xid(tx) {
                return Err(format!(
                    "member tx failed its xid ({}): {}",
                    js_slice(hash, 12),
                    e.message
                ));
            }
            hashes.push(hash.clone());
        }
        let root = face_root_of(&hashes)?;
        if let Some(Value::String(claimed)) = face.get("merkleRoot") {
            if *claimed != root {
                return Err("face merkleRoot mismatch".into());
            }
        }
        roots.push(root);
    }
    let fs: Vec<&Value> = faces.iter().collect();
    if let Err(r) = verify_faces(&fs) {
        return Err(format!("placement: {r}"));
    }
    let id = cube_id_of(&roots);
    if let Some(want) = expected_id.filter(|w| !w.is_empty()) {
        if id != want {
            return Err(format!("cube id mismatch: computed {id}, asked for {want}"));
        }
    }
    let root = cube_root_of(&roots)?;
    if let Some(c) = m.and_then(|m| m.get("merkleRoot")).filter(|c| truthy(c)) {
        if c.as_str() != Some(root.as_str()) {
            return Err("cube merkleRoot mismatch".into());
        }
    }
    Ok(Verified {
        id,
        merkle_root: root,
        face_roots: roots,
    })
}

/// One member as [`plan_adoption`] places it.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedBlock {
    pub hash: String,
    pub tx: Value,
    /// `{faceIndex, position, cubeIndex, cubeSequentialIndex, level: 1}`, in that key order.
    pub location: Value,
    pub never_seen: bool,
}

/// `planAdoption`'s result when the cube is not held yet. `countTowardRecursion` and `admitToMempool` are always
/// false in the JS, so they are not carried.
#[derive(Debug, Clone, PartialEq)]
pub struct AdoptionPlan {
    /// `{id, merkleRoot, faces: [0,1,2], level: 1, adopted: true}`, in that key order.
    pub cube_record: Value,
    pub blocks: Vec<PlannedBlock>,
    pub evict_from_pool: Vec<String>,
}

/// What [`plan_adoption`] reads of the node.
#[derive(Debug, Default, Clone)]
pub struct AdoptCtx {
    pub have_cube_ids: HashSet<String>,
    /// The `hash` of every block in the membership pool.
    pub pool_hashes: HashSet<String>,
    pub known_block_hashes: HashSet<String>,
    /// `nextSeq` (`?? 0`).
    pub next_seq: Option<Value>,
}

/// `planAdoption(verified, payload, ctx)`: `None` when the cube is already held ('already held'). `payload` must
/// be the one [`verify_cube`] passed.
pub fn plan_adoption(v: &Verified, payload: &Value, ctx: &AdoptCtx) -> Option<AdoptionPlan> {
    if ctx.have_cube_ids.contains(&v.id) {
        return None;
    }
    let order = sorted(&v.face_roots);
    let seq = ctx
        .next_seq
        .clone()
        .filter(|s| !s.is_null())
        .unwrap_or(json!(0));
    let mut blocks = Vec::with_capacity(27);
    let mut evict = Vec::new();
    for face in payload["faces"].as_array().into_iter().flatten() {
        let members: Vec<&Value> = face["blocks"].as_array().into_iter().flatten().collect();
        let hashes: Vec<String> = members
            .iter()
            .map(|b| b["hash"].as_str().unwrap_or_default().to_string())
            .collect();
        let root = face_root_of(&hashes).unwrap_or_default();
        let face_index = order.iter().position(|r| *r == root);
        let mut ordered = members.clone();
        ordered.sort_by(|a, b| a["hash"].as_str().cmp(&b["hash"].as_str()));
        for (position, b) in ordered.iter().enumerate() {
            let hash = b["hash"].as_str().unwrap_or_default().to_string();
            let mut loc = Map::new();
            if let Some(fi) = face_index {
                loc.insert("faceIndex".into(), json!(fi));
            }
            loc.insert("position".into(), json!(position));
            loc.insert("cubeIndex".into(), json!(v.id));
            loc.insert("cubeSequentialIndex".into(), seq.clone());
            loc.insert("level".into(), json!(1));
            if ctx.pool_hashes.contains(&hash) {
                evict.push(hash.clone());
            }
            blocks.push(PlannedBlock {
                never_seen: !ctx.known_block_hashes.contains(&hash),
                hash,
                tx: b["tx"].clone(),
                location: Value::Object(loc),
            });
        }
    }
    Some(AdoptionPlan {
        cube_record: json!({ "id": v.id, "merkleRoot": v.merkle_root, "faces": [0, 1, 2], "level": 1, "adopted": true }),
        blocks,
        evict_from_pool: evict,
    })
}

/// `diffWanted(myIds, peerCubes, maxInFlight)`: the ids a peer listed that this node lacks, sorted, at most
/// `max(1, max_in_flight)` of them.
pub fn diff_wanted(
    my_ids: &HashSet<String>,
    peer_cubes: &[Value],
    max_in_flight: usize,
) -> Vec<String> {
    let mut ids: Vec<String> = peer_cubes
        .iter()
        .filter_map(|c| c.get("id").and_then(Value::as_str))
        .filter(|id| !my_ids.contains(*id))
        .map(str::to_string)
        .collect();
    ids.sort();
    ids.truncate(max_in_flight.max(1));
    ids
}
