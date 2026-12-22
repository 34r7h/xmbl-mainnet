//! The ledger's pure geometry and its in-memory Face / Cube: `geometry.js`, `face.js`, `cube.js`,
//! `face-sealing.js`, `cube-extraction.js` (`packages/cubic-ledger/src`), checked against JS vectors in
//! `tests/cube_geometry.rs`.
//!
//! JS defaults a face's and a cube's timestamp to `process.hrtime.bigint()`; here the caller passes it (nanoseconds).
//! Blocks are their JSON objects (`id`, `hash`, `validationTimestamp`, `tx.validationTimestamp`, `timestamp`).
//!
//! Orders: a face sorts its blocks and a cube its faces with `localeCompare`, sealing with `<`. Both are byte order
//! here, which is what they are on the lowercase-hex hashes and ASCII ids the ledger hands them; on other text
//! (`localeCompare` on mixed case, `<` on astral characters) JS may order differently.

use serde_json::{json, Map, Value};
use xmbl_identity::jsjson::number_to_string;

use crate::sha256_hex;
use crate::tx_validator::js_string;

// ── JS coercions this module needs ──

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `Number(text)` for the forms JS accepts: whitespace-trimmed, empty is 0, `0x`/`0o`/`0b`, `Infinity`, decimals.
pub fn js_str_to_number(text: &str) -> f64 {
    let t = text.trim();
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
            return if !d.is_empty() && d.chars().all(|c| c.is_digit(radix)) {
                d.chars().fold(0.0, |a, c| {
                    a * radix as f64 + c.to_digit(radix).unwrap() as f64
                })
            } else {
                f64::NAN
            };
        }
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
    {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// `Number(v)` (`ToNumber`) for a JSON value; `None` is `undefined`. An array is NaN here (JS reads `[]` as 0 and
/// `[7]` as 7): the ledger's timestamps are numbers, so the gap is never reached from a real block.
pub fn js_to_number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => js_str_to_number(s),
        Some(_) => f64::NAN,
    }
}

/// `String(x)` for a number: `NaN`, `Infinity`, `-Infinity`, otherwise JS's shortest form.
pub fn js_number_text(x: f64) -> String {
    if x.is_nan() {
        "NaN".into()
    } else if x.is_infinite() {
        if x > 0.0 { "Infinity" } else { "-Infinity" }.into()
    } else {
        number_to_string(x)
    }
}

/// `parseInt(text)` (radix 10, or 16 after `0x`).
pub fn js_parse_int(text: &str) -> f64 {
    let t = text.trim_start();
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, t) = match t.get(..2) {
        Some("0x") | Some("0X") => (16, &t[2..]),
        _ => (10, t),
    };
    let digits: Vec<u32> = t.chars().map_while(|c| c.to_digit(radix)).collect();
    if digits.is_empty() {
        return f64::NAN;
    }
    let n = digits.iter().fold(0.0, |a, d| a * radix as f64 + *d as f64);
    if neg {
        -n
    } else {
        n
    }
}

/// `BigInt(x)`: an integral finite number, else JS's RangeError text.
fn big(x: f64) -> Result<i128, String> {
    if !x.is_finite() || x.fract() != 0.0 {
        return Err(format!(
            "The number {} cannot be converted to a BigInt because it is not an integer",
            js_number_text(x)
        ));
    }
    Ok(x as i128)
}

// ── geometry.js ──

/// `{x, y}` or `{x, y, z}` coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coords {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Coords {
    pub fn to_json(&self) -> Value {
        json!({ "x": self.x, "y": self.y, "z": self.z })
    }
}

/// `positionToLocalCoords`: `(x, y)` of a 0-8 face position; outside 0-8 is the centre.
pub fn position_to_local_coords(position: f64) -> (f64, f64) {
    if position < 0.0 || position > 8.0 {
        return (0.0, 0.0);
    }
    let row = (position / 3.0).floor();
    let col = position % 3.0;
    (col - 1.0, 1.0 - row)
}

/// `faceIndexToZ`.
pub fn face_index_to_z(face_index: f64) -> f64 {
    face_index - 1.0
}

/// `calculateBlockCoords`.
pub fn calculate_block_coords(face_index: f64, position: f64) -> Coords {
    let (x, y) = position_to_local_coords(position);
    Coords {
        x,
        y,
        z: face_index_to_z(face_index),
    }
}

/// A cube index as JS takes it: a number, or (at level 1, with no sequential index) a timestamp string.
#[derive(Debug, Clone, PartialEq)]
pub enum CubeIndex {
    Num(f64),
    Str(String),
}

impl CubeIndex {
    fn number(&self) -> f64 {
        match self {
            CubeIndex::Num(n) => *n,
            CubeIndex::Str(s) => js_str_to_number(s),
        }
    }
    pub fn to_json(&self) -> Value {
        match self {
            CubeIndex::Num(n) => json!(n),
            CubeIndex::Str(s) => json!(s),
        }
    }
}

/// `calculateCubeCoords(cubeIndex, level, cubeSequentialIndex)`. `level` is JS's argument after its default
/// (`undefined` → 1); a `null` level is 0. `seq` `None` is `null` / `undefined`.
pub fn calculate_cube_coords(cube_index: &CubeIndex, level: f64, seq: Option<f64>) -> Coords {
    if level == 1.0 {
        let cube_num = match seq {
            Some(s) => s,
            None => match cube_index {
                CubeIndex::Str(s) => {
                    let tail: String = {
                        let cs: Vec<char> = s.chars().collect();
                        cs[cs.len().saturating_sub(6)..].iter().collect()
                    };
                    js_parse_int(&tail) % 1000.0
                }
                CubeIndex::Num(n) => {
                    if *n == 0.0 || n.is_nan() {
                        0.0
                    } else {
                        *n
                    }
                }
            },
        };
        let face_num = (cube_num / 9.0).floor();
        let pos_in_face = cube_num % 9.0;
        let row = (pos_in_face / 3.0).floor();
        let col = pos_in_face % 3.0;
        return Coords {
            x: col * 3.0,
            y: if row == 0.0 { 0.0 } else { -row * 3.0 },
            z: face_num * 3.0,
        };
    }
    let ci = cube_index.number();
    let per_dim = 3f64.powf(level - 1.0);
    let per_face = per_dim * per_dim;
    let face_index = (ci / per_face).floor();
    let pos = ci % per_face;
    let row = (pos / per_dim).floor();
    let col = pos % per_dim;
    let scale = 3f64.powf(level - 1.0);
    Coords {
        x: (col - (per_dim - 1.0) / 2.0) * scale,
        y: ((per_dim - 1.0) / 2.0 - row) * scale,
        z: (face_index - 1.0) * scale,
    }
}

/// A block's place, as `calculateAbsoluteCoords` / `calculateFractalAddress` destructure it.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockLocation {
    pub face_index: f64,
    pub position: f64,
    /// Default 0; `null` reads as 0.
    pub cube_index: CubeIndex,
    pub cube_sequential_index: Option<f64>,
    /// Default 1; `null` reads as 0.
    pub level: f64,
}

/// `calculateAbsoluteCoords`.
pub fn calculate_absolute_coords(loc: &BlockLocation) -> Coords {
    let b = calculate_block_coords(loc.face_index, loc.position);
    let c = calculate_cube_coords(&loc.cube_index, loc.level, loc.cube_sequential_index);
    Coords {
        x: c.x + b.x,
        y: c.y + b.y,
        z: c.z + b.z,
    }
}

/// `calculateVector`: `(magnitude, direction)`.
pub fn calculate_vector(c: Coords) -> (f64, Coords) {
    let m = (c.x * c.x + c.y * c.y + c.z * c.z).sqrt();
    let d = if m > 0.0 {
        Coords {
            x: c.x / m,
            y: c.y / m,
            z: c.z / m,
        }
    } else {
        Coords {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        }
    };
    (m, d)
}

/// `calculateFractalAddress`, as the JSON JS returns. `cube_index_json` is the location's `cubeIndex` as given
/// (`null` stays `null` here, where arithmetic reads it as 0).
pub fn calculate_fractal_address(loc: &BlockLocation, cube_index_json: &Value) -> Value {
    let mut out = Vec::new();
    let mut l = loc.level;
    while l >= 1.0 {
        if l == loc.level {
            out.push(json!({ "level": l, "cubeIndex": cube_index_json, "faceIndex": loc.face_index, "position": loc.position }));
        } else {
            out.push(json!({ "level": l, "cubeIndex": 0 }));
        }
        l -= 1.0;
    }
    Value::Array(out)
}

// ── face.js ──

/// `block.hash || sha256(block.id)`: the key a face dedupes and sorts by.
fn face_key(b: &Value) -> String {
    match b.get("hash") {
        Some(h) if truthy(h) => js_string(h),
        _ => sha256_hex(b.get("id").map(js_string).unwrap_or_default().as_bytes()),
    }
}

/// JS `left + right` for two leaves (`None` = `undefined`): text if either side is a string (or an object),
/// otherwise a number, which `createHash().update` refuses with Node's message.
fn js_plus_text(l: &Option<Value>, r: &Option<Value>) -> Result<String, String> {
    let textual = |v: &Option<Value>| {
        matches!(
            v,
            Some(Value::String(_) | Value::Array(_) | Value::Object(_))
        )
    };
    let text = |v: &Option<Value>| {
        v.as_ref()
            .map(js_string)
            .unwrap_or_else(|| "undefined".into())
    };
    if textual(l) || textual(r) {
        return Ok(format!("{}{}", text(l), text(r)));
    }
    let n = js_to_number(l.as_ref()) + js_to_number(r.as_ref());
    Err(format!(
        "The \"data\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received type number ({})",
        js_number_text(n)
    ))
}

/// The face and cube merkle fold: pairs `left + (right || left)`, sha256 hex, until one is left. A leaf is the
/// raw JSON value (`None` = `undefined`), so `||` and `+` follow JS for a `null`, `0` or missing hash.
pub(crate) fn merkle(hashes: Vec<Option<Value>>) -> Result<String, String> {
    if hashes.len() == 1 {
        return Ok(hashes[0]
            .as_ref()
            .map(js_string)
            .unwrap_or_else(|| "undefined".into()));
    }
    let mut next = Vec::new();
    for i in (0..hashes.len()).step_by(2) {
        let left = &hashes[i];
        let right = match hashes.get(i + 1) {
            Some(Some(r)) if truthy(r) => Some(r.clone()),
            _ => left.clone(),
        };
        let text = js_plus_text(left, &right)?;
        next.push(Some(Value::String(sha256_hex(text.as_bytes()))));
    }
    merkle(next)
}

/// The nanosecond timestamp a block counts toward a face's or cube's average (`validationTimestamp`, else
/// `tx.validationTimestamp`, else `timestamp`, `null` and missing skipped, then × 1e6 as a BigInt).
fn block_ns(b: &Value) -> Result<i128, String> {
    let nullish = |v: Option<&Value>| matches!(v, None | Some(Value::Null));
    let a = b.get("validationTimestamp");
    let t = b.get("tx").and_then(|t| t.get("validationTimestamp"));
    let ts = if !nullish(a) {
        a
    } else if !nullish(t) {
        t
    } else {
        b.get("timestamp")
    };
    big(js_to_number(ts) * 1e6)
}

fn average(blocks: &[Value]) -> Result<Option<i128>, String> {
    if blocks.is_empty() {
        return Ok(None);
    }
    let mut sum: i128 = 0;
    for b in blocks {
        sum += block_ns(b)?;
    }
    Ok(Some(sum / blocks.len() as i128))
}

/// `Face`: nine blocks, hash-sorted into positions 0-8 once the ninth arrives.
#[derive(Debug, Clone, PartialEq)]
pub struct Face {
    pub index: f64,
    pub timestamp: i128,
    /// Position order (index = position) once sorted; empty before.
    pub blocks: Vec<Value>,
    pub pending: Vec<Value>,
    sorted: bool,
}

/// What `Face.addBlock` returned: JS `undefined` (added, or already present) or `false` (the face is full).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddBlock {
    Undefined,
    Full,
}

impl Face {
    pub fn new(index: f64, timestamp: i128) -> Self {
        Face {
            index,
            timestamp,
            blocks: Vec::new(),
            pending: Vec::new(),
            sorted: false,
        }
    }

    pub fn add_block(&mut self, block: Value) -> AddBlock {
        let key = face_key(&block);
        if self.pending.iter().any(|b| face_key(b) == key) {
            return AddBlock::Undefined;
        }
        if self.blocks.len() >= 9 || self.pending.len() >= 9 {
            return AddBlock::Full;
        }
        self.pending.push(block);
        if self.pending.len() == 9 {
            self.sort_and_assign();
        }
        AddBlock::Undefined
    }

    fn sort_and_assign(&mut self) {
        if self.sorted && self.blocks.len() == 9 {
            return;
        }
        let mut sorted = std::mem::take(&mut self.pending);
        sorted.sort_by_cached_key(face_key);
        self.blocks = sorted;
        self.sorted = true;
    }

    pub fn is_complete(&self) -> bool {
        self.blocks.len() == 9 && self.sorted
    }

    pub fn get_block(&self, position: usize) -> Option<&Value> {
        self.blocks.get(position)
    }

    /// `getAverageTimestamp` (ns): the pending blocks, else the placed ones, else the face's own timestamp.
    pub fn average_timestamp(&self) -> Result<i128, String> {
        let use_ = if self.pending.is_empty() {
            &self.blocks
        } else {
            &self.pending
        };
        Ok(average(use_)?.unwrap_or(self.timestamp))
    }

    /// `getMerkleRoot` (= `getHash`): over the nine positions, an empty one as 64 zeros.
    pub fn merkle_root(&self) -> Result<String, String> {
        let hashes = (0..9)
            .map(|i| match self.blocks.get(i) {
                Some(b) => b.get("hash").cloned(),
                None => Some(Value::String("0".repeat(64))),
            })
            .collect();
        merkle(hashes)
    }
}

// ── face-sealing.js ──

/// `sealBlocksIntoFaces`: sort the pool by `hash || id` and cut it into faces of nine; the rest is left over.
/// Each face comes from `face_factory` (JS: `opts.faceFactory`, default `new Face(0)` stamped with `hrtime`). Give
/// each face its own timestamp: a [`Cube`] keys its faces by timestamp, so three faces sharing one make a 1-face cube.
pub fn seal_blocks_into_faces(
    blocks: &[Value],
    mut face_factory: impl FnMut() -> Face,
) -> (Vec<Face>, Vec<Value>) {
    let key = |b: &Value| match b.get("hash") {
        Some(h) if truthy(h) => js_string(h),
        _ => b
            .get("id")
            .map(js_string)
            .unwrap_or_else(|| "undefined".into()),
    };
    let mut sorted = blocks.to_vec();
    sorted.sort_by_cached_key(key);
    let mut faces = Vec::new();
    let mut i = 0;
    while i + 9 <= sorted.len() {
        let mut f = face_factory();
        for b in &sorted[i..i + 9] {
            f.add_block(b.clone());
        }
        faces.push(f);
        i += 9;
    }
    (faces, sorted[i..].to_vec())
}

// ── cube.js ──

/// `Cube`: three faces, keyed by their timestamps (a face with a timestamp already held replaces it in place).
#[derive(Debug, Clone, PartialEq)]
pub struct Cube {
    pub faces: Vec<(String, Face)>,
    pub id: Option<String>,
    pub timestamp: i128,
    vat: Option<Vat>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Vat {
    Ns(i128),
    Ms(f64),
}

impl Cube {
    pub fn new(timestamp: i128) -> Self {
        Cube {
            faces: Vec::new(),
            id: None,
            timestamp,
            vat: None,
        }
    }

    /// Set `validatorAverageTimestamp` to a number of milliseconds, as the ledger does from a sealed cube.
    pub fn set_validator_average_ms(&mut self, ms: f64) {
        self.vat = Some(Vat::Ms(ms));
    }

    pub fn add_face(&mut self, face: Face) -> Result<(), String> {
        let key = face.timestamp.to_string();
        match self.faces.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = face,
            None => self.faces.push((key, face)),
        }
        if self.faces.len() == 3 {
            self.id = Some(self.cube_id()?);
        }
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.faces.len() == 3
    }

    fn cube_id(&self) -> Result<String, String> {
        let mut roots = self
            .faces
            .iter()
            .map(|(_, f)| f.merkle_root())
            .collect::<Result<Vec<_>, _>>()?;
        roots.sort();
        Ok(sha256_hex(roots.concat().as_bytes())[..16].to_string())
    }

    /// `getMerkleRoot`: `None` until complete; faces by `index || 0`.
    pub fn merkle_root(&self) -> Result<Option<String>, String> {
        if !self.is_complete() {
            return Ok(None);
        }
        let mut faces: Vec<&Face> = self.faces.iter().map(|(_, f)| f).collect();
        let idx = |f: &Face| if f.index.is_nan() { 0.0 } else { f.index };
        faces.sort_by(|a, b| {
            idx(a)
                .partial_cmp(&idx(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let roots = faces
            .iter()
            .map(|f| f.merkle_root().map(|r| Some(Value::String(r))))
            .collect::<Result<Vec<_>, _>>()?;
        merkle(roots).map(Some)
    }

    /// `getAverageTimestamp` (ns), cached the way JS caches it.
    pub fn average_timestamp(&mut self) -> Result<i128, String> {
        match self.vat {
            Some(Vat::Ns(n)) => return Ok(n),
            Some(Vat::Ms(ms)) => return big((ms * 1e6).floor()),
            None => {}
        }
        let all: Vec<Value> = self
            .faces
            .iter()
            .flat_map(|(_, f)| f.blocks.iter().cloned())
            .collect();
        match average(&all)? {
            None => Ok(self.timestamp),
            Some(n) => {
                self.vat = Some(Vat::Ns(n));
                Ok(n)
            }
        }
    }
}

// ── cube-extraction.js ──

/// A cube as extraction reads it: faces carrying `index`, `getHash()` and either blocks (level 1) or child
/// cubes (level 2+), each by position.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtractCube {
    pub id: Value,
    /// `cube.level || 1`.
    pub level: Option<f64>,
    pub faces: Vec<ExtractFace>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExtractFace {
    pub index: f64,
    pub hash: String,
    /// Positions holding a block.
    pub blocks: Option<Vec<u32>>,
    pub cubes: Option<Vec<(u32, ExtractCube)>>,
}

impl ExtractCube {
    /// A level-1 cube from a complete [`Cube`].
    pub fn from_cube(cube: &Cube) -> Result<Self, String> {
        let faces = cube
            .faces
            .iter()
            .map(|(_, f)| {
                Ok(ExtractFace {
                    index: f.index,
                    hash: f.merkle_root()?,
                    blocks: Some((0..f.blocks.len() as u32).collect()),
                    cubes: None,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(ExtractCube {
            id: cube.id.clone().map(Value::String).unwrap_or(Value::Null),
            level: None,
            faces,
        })
    }
}

/// The ordered leaf coordinates of a cube: `[x, y, z, magnitude]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Extraction {
    pub cube_address: Value,
    pub coordinates: Vec<[f64; 4]>,
}

fn faces_in_order(cube: &ExtractCube) -> Result<Vec<&ExtractFace>, String> {
    if cube.faces.len() != 3 {
        return Err(format!(
            "cube-extraction: expected 3 faces, got {} (incomplete cube)",
            cube.faces.len()
        ));
    }
    let mut idx: Vec<f64> = cube.faces.iter().map(|f| f.index).collect();
    idx.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut faces: Vec<&ExtractFace> = cube.faces.iter().collect();
    if idx == [0.0, 1.0, 2.0] {
        faces.sort_by(|a, b| {
            a.index
                .partial_cmp(&b.index)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    } else {
        faces.sort_by(|a, b| a.hash.cmp(&b.hash));
    }
    Ok(faces)
}

fn extract_into(
    cube: &ExtractCube,
    level: f64,
    origin: Coords,
    scale: f64,
    out: &mut Vec<[f64; 4]>,
) -> Result<(), String> {
    let faces = faces_in_order(cube)?;
    for (fi, face) in faces.iter().enumerate() {
        if level == 1.0 {
            let blocks = face
                .blocks
                .as_ref()
                .ok_or("cube-extraction: level-1 face has no blocks (structure mismatch)")?;
            for p in 0..9u32 {
                if !blocks.contains(&p) {
                    return Err(format!(
                        "cube-extraction: missing leaf block at face {fi} position {p} (incomplete cube)"
                    ));
                }
                let l = calculate_block_coords(fi as f64, p as f64);
                let c = Coords {
                    x: origin.x + l.x,
                    y: origin.y + l.y,
                    z: origin.z + l.z,
                };
                out.push([c.x, c.y, c.z, calculate_vector(c).0]);
            }
        } else {
            let cubes = face
                .cubes
                .as_ref()
                .ok_or("cube-extraction: internal face has no child cubes (structure mismatch)")?;
            for p in 0..9u32 {
                let child = cubes.iter().find(|(q, _)| *q == p).map(|(_, c)| c).ok_or_else(|| {
                    format!("cube-extraction: missing child cube at face {fi} position {p} (incomplete cube)")
                })?;
                let slot =
                    calculate_cube_coords(&CubeIndex::Num((fi * 9 + p as usize) as f64), 1.0, None);
                let o = Coords {
                    x: origin.x + slot.x * scale,
                    y: origin.y + slot.y * scale,
                    z: origin.z + slot.z * scale,
                };
                extract_into(child, level - 1.0, o, scale / 3.0, out)?;
            }
        }
    }
    Ok(())
}

/// `extractCube`: every leaf block's coordinates, faces in hash-sorted index order, positions 0-8 within each.
pub fn extract_cube(cube: &ExtractCube) -> Result<Extraction, String> {
    if cube.faces.len() != 3 {
        return Err("cube-extraction: cube is not complete (needs 3 faces)".into());
    }
    let level = match cube.level {
        Some(l) if l != 0.0 && !l.is_nan() => l,
        _ => 1.0,
    };
    let mut out = Vec::new();
    extract_into(
        cube,
        level,
        Coords {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        },
        3f64.powf(level - 1.0),
        &mut out,
    )?;
    Ok(Extraction {
        cube_address: cube.id.clone(),
        coordinates: out,
    })
}

fn coord_num(v: Option<&Value>) -> Result<String, String> {
    match v {
        Some(Value::Number(n)) => Ok(number_to_string(n.as_f64().unwrap_or(f64::NAN))),
        other => Err(format!(
            "cube-extraction: non-finite coordinate value {}",
            other.map(js_string).unwrap_or_else(|| "undefined".into())
        )),
    }
}

/// `serializeExtraction` over an extraction as JSON (`{cubeAddress, coordinates: [{x, y, z, magnitude?}]}`).
pub fn serialize_extraction_json(e: &Value) -> Result<String, String> {
    let e = match e {
        Value::Object(_) | Value::Array(_) => e,
        _ => {
            return Err("cube-extraction: serializeExtraction requires an extraction object".into())
        }
    };
    let addr = match e.get("cubeAddress") {
        None | Some(Value::Null) => {
            return Err("cube-extraction: extraction.cubeAddress is required".into())
        }
        Some(a) => js_string(a),
    };
    let coords = match e.get("coordinates") {
        Some(Value::Array(a)) => a,
        _ => return Err("cube-extraction: extraction.coordinates must be an array".into()),
    };
    let mut parts = vec![format!("addr={addr}"), format!("n={}", coords.len())];
    for (i, c) in coords.iter().enumerate() {
        if !matches!(c, Value::Object(_) | Value::Array(_)) {
            return Err(format!(
                "cube-extraction: coordinate[{i}] must be an object"
            ));
        }
        let mut seg = format!(
            "{i}:{},{},{}",
            coord_num(c.get("x"))?,
            coord_num(c.get("y"))?,
            coord_num(c.get("z"))?
        );
        if let Some(m) = c.get("magnitude") {
            seg += &format!(",m={}", coord_num(Some(m))?);
        }
        parts.push(seg);
    }
    Ok(parts.join("|"))
}

/// `serializeExtraction` of an [`Extraction`]: the byte-stable text a cube curve hashes.
pub fn serialize_extraction(e: &Extraction) -> Result<String, String> {
    let coords: Vec<Value> = e
        .coordinates
        .iter()
        .map(|[x, y, z, m]| json!({ "x": x, "y": y, "z": z, "magnitude": m }))
        .collect();
    let mut o = Map::new();
    o.insert("cubeAddress".into(), e.cube_address.clone());
    o.insert("coordinates".into(), Value::Array(coords));
    serialize_extraction_json(&Value::Object(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_reads_the_leading_digits() {
        assert_eq!(js_parse_int("12x"), 12.0);
        assert_eq!(js_parse_int("0x1f"), 31.0);
        assert!(js_parse_int("abc").is_nan());
        assert_eq!(js_parse_int(" -5"), -5.0);
    }

    #[test]
    fn sealed_faces_with_their_own_timestamps_make_one_complete_cube() {
        let pool: Vec<Value> = (0..27)
            .map(|i| json!({ "id": format!("b{i}"), "hash": sha256_hex(&[i]) }))
            .collect();
        let mut t = 100;
        let (faces, leftover) = seal_blocks_into_faces(&pool, || {
            t += 1;
            Face::new(0.0, t)
        });
        assert_eq!((faces.len(), leftover.len()), (3, 0));
        let mut cube = Cube::new(1);
        for f in faces {
            cube.add_face(f).unwrap();
        }
        assert!(cube.is_complete());
        assert!(cube.merkle_root().unwrap().is_some());
    }

    #[test]
    fn a_full_face_refuses_the_tenth_block() {
        let mut f = Face::new(0.0, 1);
        for i in 0..9 {
            assert_eq!(
                f.add_block(json!({ "id": format!("b{i}") })),
                AddBlock::Undefined
            );
        }
        assert!(f.is_complete());
        assert_eq!(f.add_block(json!({ "id": "b9" })), AddBlock::Full);
    }
}
