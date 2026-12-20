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
