//! Deterministic parallel placement — port of `packages/cubic-ledger/src/deterministic-placement.js`.
//!
//! Same SET in → byte-identical output, any input order, every level:
//! - blocks → faces: sort placeable blocks by hash, consecutive chunks of 9 (position = rank in the chunk);
//! - faces → cubes: slot = face root's low 8 hex digits mod 3; among faces sharing a slot, ordered by root, the
//!   k-th joins cube k, so cube k seals when all 3 slots hold at least k+1 faces;
//! - level N+1 places level-N cube ids by the same two rules ([`place_level`]).
//!
//! Checked against `tests/vectors/deterministic_placement.json`, which the JS emits.
use crate::sha256_hex;

pub const FACE_SIZE: usize = 9;
pub const CUBE_SLOTS: usize = 3;
pub const CUBE_SIZE: usize = FACE_SIZE * CUBE_SLOTS;
const TS_WIDTH: usize = 32;

/// A level-1 member: its block hash and its quorum-averaged validation timestamp (decimal string).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub hash: String,
    pub validation_timestamp: Option<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PlaceOpts {
    pub start_face_index: usize,
    pub start_cube_index: usize,
    /// The level the members live at (1 = blocks). [`place_level`] places one level above this.
    pub level: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Face {
    pub index: usize,
    pub merkle_root: String,
    /// Member keys by position (0 = lowest hash).
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cube {
    /// First 16 hex of sha256(sorted face roots joined) — what the level above is keyed by.
    pub id: String,
    pub merkle_root: String,
    /// Face roots in slot order (slot 0, 1, 2).
    pub face_roots: Vec<String>,
    pub sequential_index: usize,
    pub level: u32,
    /// (member key, face index = slot, position) for every member, slot by slot.
    pub placements: Vec<(String, usize, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Placement {
    pub faces: Vec<Face>,
    pub cubes: Vec<Cube>,
    /// Sorted members past the last full face.
    pub pending_members: Vec<String>,
    /// Partly filled cubes: (slot, face root) of the faces they hold.
    pub pending_faces: Vec<Vec<(usize, String)>>,
    /// Indices into the input of members that are not placeable.
    pub unplaceable: Vec<usize>,
}

/// 19- and 25-digit timestamps are both seen live; anything non-decimal or wider than 32 digits is refused.
pub fn normalize_timestamp(v: Option<&str>) -> Option<String> {
    let s = v?;
    if s.is_empty() || s.len() > TS_WIDTH || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{s:0>width$}", width = TS_WIDTH))
}

/// A member's content key: 16-64 lowercase hex, else none.
pub fn member_key(k: &str) -> Option<&str> {
    let ok = (16..=64).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then_some(k)
}

/// No averaged validator timestamp = never reached quorum = not placeable.
pub fn is_placeable(b: &Block) -> bool {
    member_key(&b.hash).is_some()
        && normalize_timestamp(b.validation_timestamp.as_deref()).is_some()
}

/// Content slot: the key's low 8 hex digits mod `modulus`.
pub fn slot_of(key: &str, modulus: u32) -> Result<usize, String> {
    if key.len() < 8 {
        return Err("deterministic-placement: bad key".into());
    }
    let low = u32::from_str_radix(&key[key.len() - 8..], 16)
        .map_err(|_| "deterministic-placement: bad key".to_string())?;
    Ok((low % modulus) as usize)
}

/// Pairwise sha256 of hex strings, an odd last one paired with itself.
pub fn merkle_root(hashes: &[String]) -> Result<String, String> {
    if hashes.is_empty() {
        return Err("deterministic-placement: merkle of empty set".into());
    }
    let mut level = hashes.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| sha256_hex(format!("{}{}", p[0], p.get(1).unwrap_or(&p[0])).as_bytes()))
            .collect();
    }
    Ok(level.remove(0))
}

fn sorted(v: &[String]) -> Vec<String> {
    let mut s = v.to_vec();
    s.sort();
    s
}

pub fn face_root_of(keys: &[String]) -> Result<String, String> {
    if keys.len() != FACE_SIZE {
        return Err(format!(
            "deterministic-placement: face needs {FACE_SIZE}, got {}",
            keys.len()
        ));
    }
    merkle_root(&sorted(keys))
}

pub fn cube_id_of(face_roots: &[String]) -> Result<String, String> {
    if face_roots.len() != CUBE_SLOTS {
        return Err(format!(
            "deterministic-placement: cube needs {CUBE_SLOTS}, got {}",
            face_roots.len()
        ));
    }
    Ok(sha256_hex(sorted(face_roots).concat().as_bytes())[..16].to_string())
}

pub fn cube_root_of(face_roots: &[String]) -> Result<String, String> {
    if face_roots.len() != CUBE_SLOTS {
        return Err(format!(
            "deterministic-placement: cube needs {CUBE_SLOTS}, got {}",
            face_roots.len()
        ));
    }
    merkle_root(&sorted(face_roots))
}

fn place_keys(mut keys: Vec<String>, opts: &PlaceOpts, cube_level: u32) -> Placement {
    keys.sort();
    let full = keys.len() / FACE_SIZE * FACE_SIZE;
    let faces: Vec<Face> = keys[..full]
        .chunks(FACE_SIZE)
        .enumerate()
        .map(|(i, c)| Face {
            index: opts.start_face_index + i,
            merkle_root: face_root_of(c).expect("9 keys"),
            keys: c.to_vec(),
        })
        .collect();
    let pending_members = keys[full..].to_vec();

    let mut by_slot: Vec<Vec<&Face>> = vec![Vec::new(); CUBE_SLOTS];
    let mut ordered: Vec<&Face> = faces.iter().collect();
    ordered.sort_by(|a, b| a.merkle_root.cmp(&b.merkle_root));
    for f in ordered {
        by_slot[slot_of(&f.merkle_root, CUBE_SLOTS as u32).expect("64-hex root")].push(f);
    }
    let depth = by_slot.iter().map(Vec::len).max().unwrap_or(0);
    let (mut cubes, mut pending_faces) = (Vec::new(), Vec::new());
    for k in 0..depth {
        let row: Vec<Option<&Face>> = by_slot.iter().map(|s| s.get(k).copied()).collect();
        if row.iter().all(Option::is_some) {
            let row: Vec<&Face> = row.into_iter().flatten().collect();
            let face_roots: Vec<String> = row.iter().map(|f| f.merkle_root.clone()).collect();
            let mut placements = Vec::with_capacity(CUBE_SIZE);
            for (slot, f) in row.iter().enumerate() {
                for (pos, key) in f.keys.iter().enumerate() {
                    placements.push((key.clone(), slot, pos));
                }
            }
            cubes.push(Cube {
                id: cube_id_of(&face_roots).expect("3 roots"),
                merkle_root: cube_root_of(&face_roots).expect("3 roots"),
                face_roots,
                sequential_index: opts.start_cube_index + cubes.len(),
                level: cube_level,
                placements,
            });
        } else {
            pending_faces.push(
                row.iter()
                    .enumerate()
                    .filter_map(|(s, f)| f.map(|f| (s, f.merkle_root.clone())))
                    .collect(),
            );
        }
    }
    Placement {
        faces,
        cubes,
        pending_members,
        pending_faces,
        unplaceable: Vec::new(),
    }
}

/// Blocks all the way to level-1 cubes (`place` in the JS).
pub fn place(blocks: &[Block], opts: &PlaceOpts) -> Placement {
    let (ok, bad): (Vec<_>, Vec<_>) = blocks
        .iter()
        .enumerate()
        .partition(|(_, b)| is_placeable(b));
    let mut p = place_keys(
        ok.into_iter().map(|(_, b)| b.hash.clone()).collect(),
        opts,
        opts.level.max(1),
    );
    p.unplaceable = bad.into_iter().map(|(i, _)| i).collect();
    p
}

/// One level up: level-N cube ids → faces → level N+1 cubes (`placeLevel` in the JS). Higher-level members are
/// placeable whenever their key is valid.
pub fn place_level(cube_ids: &[String], opts: &PlaceOpts) -> Placement {
    let (ok, bad): (Vec<_>, Vec<_>) = cube_ids
        .iter()
        .enumerate()
        .partition(|(_, k)| member_key(k).is_some());
    let mut p = place_keys(
        ok.into_iter().map(|(_, k)| k.clone()).collect(),
        opts,
        opts.level.max(1) + 1,
    );
    p.unplaceable = bad.into_iter().map(|(i, _)| i).collect();
    p
}

// ── stage 3 of consensus validation: the geometric placement (`verifyPlacement`) ──

use serde_json::Value;

/// One face as [`verify_placement`] re-derived it: its root, its index among the cube's three (none for a lone
/// face) and every block's position (its hash rank), in payload order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedFace {
    pub root: String,
    pub face_index: Option<usize>,
    pub positions: Vec<usize>,
}

/// JS `Number(s)` for a string.
fn js_number_str(s: &str) -> f64 {
    let t = s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if t.is_empty() {
        return 0.0;
    }
    for (p, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(d) = t.strip_prefix(p) {
            return u64::from_str_radix(d, radix)
                .map(|n| n as f64)
                .unwrap_or(f64::NAN);
        }
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    if t.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        t.parse::<f64>().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}

/// JS `Number(v)` for a JSON value.
pub(crate) fn js_number(v: &Value) -> f64 {
    match v {
        Value::Null => 0.0,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => js_number_str(s),
        Value::Array(a) => match a.len() {
            0 => 0.0,
            1 => match &a[0] {
                Value::Null => 0.0,
                Value::Object(_) | Value::Bool(_) => f64::NAN,
                e => js_number(e),
            },
            _ => f64::NAN,
        },
        Value::Object(_) => f64::NAN,
    }
}

fn claims(claimed: &Value, rank: usize) -> bool {
    js_number(claimed) != rank as f64
}

/// A JS string's first `n` UTF-16 units (`s.slice(0, n)`), whole characters only.
pub(crate) fn js_slice(s: &str, n: usize) -> String {
    let mut units = 0;
    let mut out = String::new();
    for c in s.chars() {
        units += c.len_utf16();
        if units > n {
            break;
        }
        out.push(c);
    }
    out
}

/// A face or a cube payload's faces as `verifyPlacement` reads them: `payload.faces`, or the payload itself when
/// it carries `blocks` or `members`.
fn faces_of(payload: &Value) -> Option<Vec<&Value>> {
    let m = payload.as_object()?;
    if let Some(Value::Array(f)) = m.get("faces") {
        return Some(f.iter().collect());
    }
    if matches!(m.get("blocks"), Some(Value::Array(_)))
        || matches!(m.get("members"), Some(Value::Array(_)))
    {
        return Some(vec![payload]);
    }
    None
}

/// A face's block as `verifyPlacement` reads it: the block object (when it is one) and its `hash`.
type BlockView<'a> = (
    Option<&'a serde_json::Map<String, Value>>,
    Option<&'a Value>,
);

/// `verifyPlacement(payload)`: a face's positions are the hash ranks of its nine and a cube's face indices the
/// ranks of its three roots — re-derived from content and compared with any claim the payload carries (`position`
/// or `location.position` on a block, `location.faceIndex` on a block, `faceIndex` — or `index` in a cube — on a
/// face). Err is the JS reason, word for word. A face or member that is JSON null, which the JS would throw on,
/// is refused as a malformed face.
pub fn verify_placement(payload: &Value) -> Result<Vec<PlacedFace>, String> {
    if !payload.is_object() {
        return Err("no payload".into());
    }
    let faces = match faces_of(payload) {
        Some(f) if !f.is_empty() => f,
        _ => return Err("no faces".into()),
    };
    verify_faces(&faces)
}

pub(crate) fn verify_faces(faces: &[&Value]) -> Result<Vec<PlacedFace>, String> {
    if faces.len() != 1 && faces.len() != CUBE_SLOTS {
        return Err(format!(
            "a cube has {CUBE_SLOTS} faces, got {}",
            faces.len()
        ));
    }
    struct Derived {
        root: String,
        positions: Vec<usize>,
        claimed_index: Option<Value>,
        block_face_claims: Vec<Value>,
    }
    let mut derived: Vec<Derived> = Vec::with_capacity(faces.len());
    for (fi, face) in faces.iter().enumerate() {
        let not9 = || format!("face {fi} is not {FACE_SIZE} blocks");
        let Some(fm) = face.as_object() else {
            return Err(not9());
        };
        // (block object, claimed position) — a `members` entry is `{...member, position: m.position}`.
        let empty = serde_json::Map::new();
        let blocks: Vec<BlockView> = match (fm.get("blocks"), fm.get("members")) {
            (Some(Value::Array(b)), _) => b
                .iter()
                .map(|b| {
                    let o = b.as_object();
                    let claimed = o.and_then(|o| {
                        o.get("position").or_else(|| {
                            o.get("location")
                                .and_then(Value::as_object)
                                .and_then(|l| l.get("position"))
                        })
                    });
                    (o, claimed)
                })
                .collect(),
            (_, Some(Value::Array(ms))) => {
                let mut out = Vec::with_capacity(ms.len());
                for m in ms {
                    let Some(mo) = m.as_object() else {
                        return Err(not9());
                    };
                    let member = mo
                        .get("member")
                        .and_then(Value::as_object)
                        .unwrap_or(&empty);
                    let claimed = mo.get("position").or_else(|| {
                        member
                            .get("location")
                            .and_then(Value::as_object)
                            .and_then(|l| l.get("position"))
                    });
                    out.push((Some(member), claimed));
                }
                out
            }
            _ => return Err(not9()),
        };
        if blocks.len() != FACE_SIZE {
            return Err(not9());
        }
        let mut keys: Vec<String> = Vec::with_capacity(FACE_SIZE);
        for (o, _) in &blocks {
            let k = o.and_then(|o| match o.get("hash") {
                Some(Value::String(h)) => Some(h.clone()),
                _ => o.get("id").and_then(Value::as_str).map(str::to_string),
            });
            match k {
                Some(k) => keys.push(k),
                None => return Err(format!("face {fi}: a block has no hash")),
            }
        }
        let order = sorted(&keys);
        if order.windows(2).any(|w| w[0] == w[1]) {
            return Err(format!("face {fi}: duplicate block"));
        }
        let mut positions = Vec::with_capacity(FACE_SIZE);
        for (bi, (_, claimed)) in blocks.iter().enumerate() {
            let rank = order.iter().position(|k| *k == keys[bi]).unwrap_or(0);
            if let Some(c) = claimed {
                if claims(c, rank) {
                    return Err(format!(
                        "face {fi}: block {} claims position {}, its hash ranks {rank}",
                        js_slice(&keys[bi], 12),
                        crate::tx_validator::js_string(c)
                    ));
                }
            }
            positions.push(rank);
        }
        let claimed_index = fm.get("faceIndex").cloned().or_else(|| {
            (faces.len() == CUBE_SLOTS)
                .then(|| fm.get("index").cloned())
                .flatten()
        });
        let block_face_claims = blocks
            .iter()
            .filter_map(|(o, _)| {
                o.and_then(|o| o.get("location"))
                    .and_then(Value::as_object)
                    .and_then(|l| l.get("faceIndex"))
                    .cloned()
            })
            .collect();
        derived.push(Derived {
            root: merkle_root(&order)?,
            positions,
            claimed_index,
            block_face_claims,
        });
    }
    let mut out: Vec<PlacedFace> = derived
        .iter()
        .map(|d| PlacedFace {
            root: d.root.clone(),
            face_index: None,
            positions: d.positions.clone(),
        })
        .collect();
    if faces.len() == CUBE_SLOTS {
        let roots: Vec<String> = derived.iter().map(|d| d.root.clone()).collect();
        let order = sorted(&roots);
        if order.windows(2).any(|w| w[0] == w[1]) {
            return Err("duplicate face in cube".into());
        }
        for (fi, d) in derived.iter().enumerate() {
            let r = order.iter().position(|x| *x == d.root).unwrap_or(0);
            out[fi].face_index = Some(r);
            if let Some(c) = &d.claimed_index {
                if claims(c, r) {
                    return Err(format!(
                        "face {fi} claims index {}, its root ranks {r}",
                        crate::tx_validator::js_string(c)
                    ));
                }
            }
            for c in &d.block_face_claims {
                if claims(c, r) {
                    return Err(format!(
                        "face {fi}: a block claims faceIndex {}, the face ranks {r}",
                        crate::tx_validator::js_string(c)
                    ));
                }
            }
        }
    }
    Ok(out)
}
