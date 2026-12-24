//! The ledger: block rows, the canonical rebuild and append, the boot seal-log replay, eviction and the canon
//! digest. Ported from `ledger.js`, `block.js`, `timestamps.js` (`packages/cubic-ledger/src`) and `canon-digest.js`
//! (`packages/core`), and checked row for row against a JS ledger in `tests/ledger.rs`: every step's reply, its
//! in-memory state and the whole keyspace.
//!
//! The store is a [`Kv`]: byte-ordered string keys, like LevelDB. [`MemKv`] is the in-memory one; the node gives
//! it a LevelDB handle.
//!
//! BigInts: JS revives `{"__bigint__": "<text>"}` into a BigInt when it reads a block row and writes a BigInt back
//! as `{"__bigint__": "<decimal>"}`. Here a revived BigInt is that object with the canonical decimal, so a block
//! held in memory serializes to the bytes JS writes.
//!
//! Deliberately NOT ported, each one leaving the store as JS would or failing closed:
//! - `compactToContentIds` (rows keyed by an envelope hash at boot): the boot reports the replay as not done, as JS
//!   does, and leaves the rows; the next canonical rebuild re-keys them.
//! - supercubes (JS keeps them in memory only and writes no row for them).
//! - `localeCompare` is UTF-16 code-unit order, which is what it is on the lowercase hex hashes the ledger sorts.
//! - `Date.parse` reads the ISO forms; a date-time with no offset is read as UTC (JS reads local time), and the
//!   legacy non-ISO forms are NaN, so such an anchor's time is 0.
//! - a face or cube timestamp average past `i128` is an error here, where JS has unbounded BigInts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde_json::{json, Map, Value};
use xmbl_identity::jsjson;

use crate::cube_geometry::{
    calculate_absolute_coords, calculate_fractal_address, calculate_vector, js_str_to_number,
    js_to_number, merkle, BlockLocation, CubeIndex,
};
use crate::sha256_hex;
use crate::tx_validator::{
    is_xid, js_string, micromine_body, validate_transaction, Refusal, RefusalCode,
};

const POOL_BATCH: usize = 1000;
pub const CANON_CURSOR_KEY: &str = "canon:cursor";
/// Default maximum number of synced (adopted) cubes kept resident in memory (`XCS_SYNC_CACHE_CUBES`).
/// Every adopted cube is written to `kv` on disk; older entries are evicted from RAM and served from disk.
pub const DEFAULT_ADOPTED_CACHE_CUBES: usize = 16;
const BLOCKS_PER_CUBE: usize = 27;

// ── the store ──

/// One write in a [`Kv::batch`].
#[derive(Debug, Clone, PartialEq)]
pub enum KvOp {
    Put(String, String),
    Del(String),
}

/// A byte-ordered key-value store, as the ledger uses LevelDB.
pub trait Kv {
    fn get(&self, key: &str) -> Result<Option<String>, String>;
    /// Every row with `lo <= key < hi`, in key order.
    fn scan(&self, lo: &str, hi: &str) -> Result<Vec<(String, String)>, String>;
    /// Visit every row with `lo <= key < hi`, in key order, without materializing the range in memory.
    /// Returning `false` stops iteration early.
    fn for_each(
        &self,
        lo: &str,
        hi: &str,
        f: &mut dyn FnMut(&str, &str) -> bool,
    ) -> Result<(), String> {
        for (k, v) in self.scan(lo, hi)? {
            if !f(&k, &v) {
                break;
            }
        }
        Ok(())
    }
    /// All or nothing.
    fn batch(&mut self, ops: Vec<KvOp>) -> Result<(), String>;
}

/// The in-memory [`Kv`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MemKv(pub BTreeMap<String, String>);

impl Kv for MemKv {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.0.get(key).cloned())
    }
    fn scan(&self, lo: &str, hi: &str) -> Result<Vec<(String, String)>, String> {
        if lo >= hi {
            return Ok(Vec::new());
        }
        Ok(self
            .0
            .range(lo.to_string()..hi.to_string())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
    fn for_each(
        &self,
        lo: &str,
        hi: &str,
        f: &mut dyn FnMut(&str, &str) -> bool,
    ) -> Result<(), String> {
        if lo >= hi {
            return Ok(());
        }
        for (k, v) in self.0.range(lo.to_string()..hi.to_string()) {
            if !f(k, v) {
                break;
            }
        }
        Ok(())
    }
    fn batch(&mut self, ops: Vec<KvOp>) -> Result<(), String> {
        for op in ops {
            match op {
                KvOp::Put(k, v) => {
                    self.0.insert(k, v);
                }
                KvOp::Del(k) => {
                    self.0.remove(&k);
                }
            }
        }
        Ok(())
    }
}

fn clear_range(kv: &mut dyn Kv, lo: &str, hi: &str) -> Result<(), String> {
    let ops = kv
        .scan(lo, hi)?
        .into_iter()
        .map(|(k, _)| KvOp::Del(k))
        .collect::<Vec<_>>();
    if ops.is_empty() {
        return Ok(());
    }
    kv.batch(ops)
}

// ── JS values ──

/// JS truthiness of a value read straight from JSON.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn truthy_opt(v: Option<&Value>) -> bool {
    v.is_some_and(truthy)
}

/// A revived BigInt's decimal text.
fn as_big(v: &Value) -> Option<&str> {
    match v {
        Value::Object(m) if m.len() == 1 => m.get("__bigint__").and_then(Value::as_str),
        _ => None,
    }
}

fn big(text: String) -> Value {
    json!({ "__bigint__": text })
}

/// JS truthiness of a value held in memory, where a BigInt `0n` is false.
fn rtruthy(v: &Value) -> bool {
    match as_big(v) {
        Some(d) => d != "0",
        None => truthy(v),
    }
}

fn rtruthy_opt(v: Option<&Value>) -> bool {
    v.is_some_and(rtruthy)
}

/// `String(v)` (a template literal) for a value held in memory: a BigInt prints its digits.
fn rstr(v: &Value) -> String {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|e| match e {
                Value::Null => String::new(),
                e => rstr(e),
            })
            .collect::<Vec<_>>()
            .join(","),
        _ => match as_big(v) {
            Some(d) => d.to_string(),
            None => js_string(v),
        },
    }
}

fn rstr_opt(v: Option<&Value>) -> String {
    v.map(rstr).unwrap_or_else(|| "undefined".into())
}

fn str_opt(v: Option<&Value>) -> String {
    v.map(js_string).unwrap_or_else(|| "undefined".into())
}

/// `ToNumber` for a value held in memory.
fn rnum(v: Option<&Value>) -> f64 {
    match v.and_then(as_big) {
        Some(d) => d.parse::<f64>().unwrap_or(f64::NAN),
        None => js_to_number(v),
    }
}

fn cmp16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

enum Prim {
    S(String),
    N(f64),
}

fn prim(v: Option<&Value>) -> Prim {
    match v {
        None => Prim::N(f64::NAN),
        Some(Value::String(s)) => Prim::S(s.clone()),
        Some(Value::Array(_)) => Prim::S(rstr(v.unwrap())),
        Some(x @ Value::Object(_)) => match as_big(x) {
            Some(d) => Prim::N(d.parse::<f64>().unwrap_or(f64::NAN)),
            None => Prim::S("[object Object]".into()),
        },
        Some(x) => Prim::N(js_to_number(Some(x))),
    }
}

/// JS `a < b`.
fn js_lt(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (prim(a), prim(b)) {
        (Prim::S(x), Prim::S(y)) => cmp16(&x, &y) == Ordering::Less,
        (x, y) => {
            let n = |p: Prim| match p {
                Prim::S(s) => js_str_to_number(&s),
                Prim::N(n) => n,
            };
            n(x) < n(y)
        }
    }
}

/// `a < b ? -1 : a > b ? 1 : 0`.
fn js_cmp(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    if js_lt(a, b) {
        Ordering::Less
    } else if js_lt(b, a) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// `Array.prototype.sort` with a comparator: stable, and total-order-free (a JS comparator need not be one).
fn stable_sort<T: Clone>(v: Vec<T>, cmp: &dyn Fn(&T, &T) -> Ordering) -> Vec<T> {
    if v.len() <= 1 {
        return v;
    }
    let mid = v.len() / 2;
    let right = stable_sort(v[mid..].to_vec(), cmp);
    let mut left = v;
    left.truncate(mid);
    let left = stable_sort(left, cmp);
    let mut out = Vec::with_capacity(left.len() + right.len());
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if cmp(&left[i], &right[j]) == Ordering::Greater {
            out.push(right[j].clone());
            j += 1;
        } else {
            out.push(left[i].clone());
            i += 1;
        }
    }
    out.extend_from_slice(&left[i..]);
    out.extend_from_slice(&right[j..]);
    out
}

/// A JS Map key for a block id: a string is itself.
fn key_of(id: Option<&Value>) -> String {
    match id {
        Some(Value::String(s)) => s.clone(),
        None => "\u{0}u".into(),
        Some(v) => format!("\u{0}{}", jsjson::stringify(v)),
    }
}

fn is_safe_int(v: Option<&Value>) -> Option<f64> {
    let x = v?.as_f64()?;
    (x.fract() == 0.0 && x.abs() <= 9007199254740991.0).then_some(x)
}

// ── BigInt text ──

/// Decimal text of digits in a radix.
fn radix_to_decimal(digits: &str, radix: u32) -> String {
    const BASE: u64 = 1_000_000_000;
    let mut limbs: Vec<u64> = vec![0];
    for c in digits.chars() {
        let mut carry = u64::from(c.to_digit(radix).unwrap_or(0));
        for l in limbs.iter_mut() {
            let v = *l * u64::from(radix) + carry;
            *l = v % BASE;
            carry = v / BASE;
        }
        while carry > 0 {
            limbs.push(carry % BASE);
            carry /= BASE;
        }
    }
    let mut s = limbs.last().copied().unwrap_or(0).to_string();
    for l in limbs.iter().rev().skip(1) {
        s.push_str(&format!("{l:09}"));
    }
    s
}

/// `BigInt(text).toString()` (StringToBigInt), `None` where JS throws a SyntaxError.
pub fn bigint_text(text: &str) -> Option<String> {
    let t = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if t.is_empty() {
        return Some("0".into());
    }
    let prefixed = [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ]
    .into_iter()
    .find_map(|(p, r)| t.strip_prefix(p).map(|d| (r, d)));
    let (radix, neg, digits) = match prefixed {
        Some((r, d)) => (r, false, d),
        None => match t.as_bytes()[0] {
            b'-' => (10, true, &t[1..]),
            b'+' => (10, false, &t[1..]),
            _ => (10, false, t),
        },
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let dec = radix_to_decimal(digits, radix);
    Some(if neg && dec != "0" {
        format!("-{dec}")
    } else {
        dec
    })
}

/// The exact decimal of an integral, finite double (`BigInt(x).toString()`).
fn f64_int_text(x: f64) -> String {
    let neg = x < 0.0;
    let a = x.abs();
    let digits = if a < 1e18 {
        (a as u64).to_string()
    } else {
        let bits = a.to_bits();
        let exp = ((bits >> 52) & 0x7ff) as i64;
        let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
        let mut d = mant.to_string();
        for _ in 0..(exp - 1075).max(0) {
            d = double_text(&d);
        }
        d
    };
    if neg && digits != "0" {
        format!("-{digits}")
    } else {
        digits
    }
}

fn double_text(d: &str) -> String {
    let mut out = Vec::with_capacity(d.len() + 1);
    let mut carry = 0;
    for c in d.bytes().rev() {
        let v = (c - b'0') * 2 + carry;
        out.push(b'0' + v % 10);
        carry = v / 10;
    }
    if carry > 0 {
        out.push(b'0' + carry);
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn digits_only(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn strip_zeros(s: &str) -> String {
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

/// `BigInt(x)` for a double, as an i128 the averages sum in; JS's RangeError text for a fraction.
fn to_i128(x: f64) -> Result<i128, String> {
    if !x.is_finite() || x.fract() != 0.0 {
        return Err(format!(
            "The number {} cannot be converted to a BigInt because it is not an integer",
            crate::cube_geometry::js_number_text(x)
        ));
    }
    if x.abs() >= 1.7e38 {
        return Err("a block timestamp past the range this node sums".into());
    }
    Ok(x as i128)
}

/// `JSON.parse` with block.js's reviver: an object holding a string `__bigint__` becomes a BigInt, bottom-up.
fn revive(v: Value) -> Result<Value, String> {
    Ok(match v {
        Value::Array(a) => Value::Array(a.into_iter().map(revive).collect::<Result<_, _>>()?),
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                out.insert(k, revive(v)?);
            }
            if let Some(Value::String(s)) = out.get("__bigint__") {
                let t = bigint_text(s).ok_or_else(|| format!("Cannot convert {s} to a BigInt"))?;
                return Ok(big(t));
            }
            Value::Object(out)
        }
        other => other,
    })
}

// ── Date.parse (the ISO forms) ──

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `Date.parse(s)` for `YYYY[-MM[-DD]][THH:mm[:ss[.sss]][Z|±HH:mm]]` (and ±YYYYYY); NaN otherwise.
pub fn date_parse(s: &str) -> f64 {
    let b = s.as_bytes();
    let i = 0usize;
    let num = |i: &mut usize, n: usize| -> Option<i64> {
        if *i + n > b.len() {
            return None;
        }
        let mut v = 0i64;
        for k in 0..n {
            let c = b[*i + k];
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + i64::from(c - b'0');
        }
        *i += n;
        Some(v)
    };
    let parse = || -> Option<f64> {
        let mut i = i;
        let year = match b.first()? {
            b'+' | b'-' => {
                let neg = b[0] == b'-';
                i += 1;
                let y = num(&mut i, 6)?;
                if neg && y == 0 {
                    return None;
                }
                if neg {
                    -y
                } else {
                    y
                }
            }
            _ => num(&mut i, 4)?,
        };
        let (mut month, mut day) = (1, 1);
        if b.get(i) == Some(&b'-') {
            i += 1;
            month = num(&mut i, 2)?;
            if b.get(i) == Some(&b'-') {
                i += 1;
                day = num(&mut i, 2)?;
            }
        }
        let (mut hour, mut min, mut sec, mut ms, mut off) = (0, 0, 0, 0, 0);
        if matches!(b.get(i), Some(b'T' | b't' | b' ')) {
            i += 1;
            hour = num(&mut i, 2)?;
            if b.get(i) != Some(&b':') {
                return None;
            }
            i += 1;
            min = num(&mut i, 2)?;
            if b.get(i) == Some(&b':') {
                i += 1;
                sec = num(&mut i, 2)?;
                if b.get(i) == Some(&b'.') {
                    i += 1;
                    let start = i;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == start {
                        return None;
                    }
                    let frac = &s[start..i];
                    let three: String = frac.chars().chain("000".chars()).take(3).collect();
                    ms = three.parse::<i64>().ok()?;
                }
            }
            match b.get(i) {
                Some(b'Z' | b'z') => i += 1,
                Some(c @ (b'+' | b'-')) => {
                    let sign = if *c == b'-' { -1 } else { 1 };
                    i += 1;
                    let oh = num(&mut i, 2)?;
                    if b.get(i) == Some(&b':') {
                        i += 1;
                    }
                    let om = num(&mut i, 2)?;
                    if oh > 23 || om > 59 {
                        return None;
                    }
                    off = sign * (oh * 60 + om);
                }
                _ => {}
            }
        }
        if i != b.len() {
            return None;
        }
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        if hour > 24 || min > 59 || sec > 59 || (hour == 24 && (min != 0 || sec != 0 || ms != 0)) {
            return None;
        }
        let days = days_from_civil(year, month, 1) + (day - 1);
        let t = days as f64 * 86_400_000.0 + (((hour * 60 + min) * 60 + sec) * 1000 + ms) as f64
            - (off * 60_000) as f64;
        (t.abs() <= 8.64e15).then_some(t)
    };
    parse().unwrap_or(f64::NAN)
}

// ── timestamps.js ──

/// `anchorTimestampNanos(ts)` for a wire value, as decimal text (`None` = `undefined`).
pub fn anchor_ts_nanos(ts: Option<&Value>) -> String {
    let ms = match ts {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) if !s.is_empty() => {
            let t = s.strip_prefix('-').unwrap_or(s);
            Some(if digits_only(t) {
                s.parse::<f64>().unwrap_or(f64::NAN)
            } else {
                date_parse(s)
            })
        }
        _ => None,
    };
    match ms {
        Some(m) if m.is_finite() && m > 0.0 => {
            let whole = f64_int_text(m.floor());
            if whole == "0" {
                whole
            } else {
                format!("{whole}000000")
            }
        }
        _ => "0".into(),
    }
}

/// `blockTimestampNanos(raw)` for a row as JSON read it; `None` where JS returns null.
pub fn block_ts_nanos(raw: &Value) -> Option<String> {
    let nullish = |v: Option<&Value>| matches!(v, None | Some(Value::Null));
    let own = raw.get("validationTimestamp");
    let vt = if nullish(own) {
        raw.get("tx").and_then(|t| t.get("validationTimestamp"))
    } else {
        own
    };
    match vt {
        Some(Value::Number(n)) => {
            let x = n.as_f64().unwrap_or(f64::NAN);
            if x.is_finite() && x > 0.0 {
                return Some(f64_int_text(x.floor()));
            }
        }
        Some(Value::String(s)) if digits_only(s) => return Some(strip_zeros(s)),
        _ => {}
    }
    let t = raw.get("timestamp");
    if let Some(tv @ (Value::Object(_) | Value::Array(_))) = t {
        let s = match tv.get("__bigint__") {
            None | Some(Value::Null) => String::new(),
            Some(v) => js_string(v),
        };
        if digits_only(&s) {
            return Some(strip_zeros(&s));
        }
    }
    if let Some(ts) = raw.get("tx").and_then(|x| x.get("ts")) {
        let ns = anchor_ts_nanos(Some(ts));
        if ns != "0" {
            return Some(ns);
        }
    }
    match t {
        Some(Value::Number(n)) if n.as_f64().is_some_and(|x| x.is_finite() && x > 0.0) => None,
        _ => Some("0".into()),
    }
}

// ── block.js ──

/// `consensusBody(tx)` for a wire or row value: what a block id addresses, `None` for an untyped tx.
pub fn consensus_body(tx: Option<&Value>) -> Option<String> {
    let m = tx?.as_object()?;
    let xid = m.get("xid")?.as_str()?;
    if !is_xid(xid) {
        return None;
    }
    if m.get("type").and_then(Value::as_str) == Some("anchor") {
        let nn = |v: Option<&Value>| v.filter(|x| !x.is_null()).cloned().unwrap_or(Value::Null);
        let body = json!({
            "type": "anchor",
            "event": nn(m.get("event")),
            "hash": nn(m.get("hash")),
            "ts": anchor_ts_nanos(m.get("ts")),
            "xid": xid,
        });
        return Some(jsjson::stringify(&body));
    }
    Some(format!("xid:{xid}"))
}

/// `contentIdOf(body)`.
pub fn content_id_of(body: &str) -> String {
    sha256_hex(body.as_bytes())[..16].to_string()
}

/// `contentKey(tx)` for a value as JSON read it.
pub fn content_key(tx: Option<&Value>) -> Option<String> {
    let tx = tx.filter(|t| truthy(t))?;
    if tx.get("type").and_then(Value::as_str) == Some("anchor")
        && truthy_opt(tx.get("event"))
        && truthy_opt(tx.get("hash"))
    {
        return Some(format!(
            "{}:{}",
            str_opt(tx.get("event")),
            str_opt(tx.get("hash"))
        ));
    }
    match tx.get("xid").and_then(Value::as_str) {
        Some(x) if is_xid(x) => Some(format!("xid:{x}")),
        _ => None,
    }
}

/// `contentKey(tx)` for a tx held in memory.
fn content_key_held(tx: Option<&Value>) -> Option<String> {
    let tx = tx.filter(|t| rtruthy(t))?;
    if tx.get("type").and_then(Value::as_str) == Some("anchor")
        && rtruthy_opt(tx.get("event"))
        && rtruthy_opt(tx.get("hash"))
    {
        return Some(format!(
            "{}:{}",
            rstr_opt(tx.get("event")),
            rstr_opt(tx.get("hash"))
        ));
    }
    match tx.get("xid").and_then(Value::as_str) {
        Some(x) if is_xid(x) => Some(format!("xid:{x}")),
        _ => None,
    }
}

/// A block's place as geometry.js destructures it, and the `cubeIndex` it reports back.
fn location_of(v: &Value) -> (BlockLocation, Value) {
    let g = |k: &str| match v {
        Value::Object(m) if as_big(v).is_none() => m.get(k),
        _ => None,
    };
    let cube_index = match g("cubeIndex") {
        None | Some(Value::Null) => CubeIndex::Num(0.0),
        Some(Value::String(s)) => CubeIndex::Str(s.clone()),
        Some(x) => CubeIndex::Num(rnum(Some(x))),
    };
    let loc = BlockLocation {
        face_index: rnum(g("faceIndex")),
        position: rnum(g("position")),
        cube_index,
        cube_sequential_index: match g("cubeSequentialIndex") {
            None | Some(Value::Null) => None,
            Some(x) => Some(rnum(Some(x))),
        },
        level: match g("level") {
            None => 1.0,
            Some(x) => rnum(Some(x)),
        },
    };
    (loc, g("cubeIndex").cloned().unwrap_or_else(|| json!(0)))
}

/// `Block`: a transaction placed in the ledger. `None` fields are `undefined` (left out of the row).
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub id: Option<Value>,
    pub tx: Option<Value>,
    pub hash: Option<Value>,
    pub digital_root: Option<Value>,
    pub timestamp: Value,
    pub validation_timestamp: Value,
    pub location: Option<Value>,
    pub coordinates: Value,
    pub vector: Value,
    pub fractal_address: Value,
    pub seal: Option<Value>,
}

impl Block {
    /// `new Block(id, tx, hash, digitalRoot, timestamp, location, validationTimestamp)`; `now_ms` is `Date.now()`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Option<Value>,
        tx: Option<Value>,
        hash: Option<Value>,
        digital_root: Option<Value>,
        timestamp: Option<Value>,
        location: Option<Value>,
        validation_timestamp: Option<Value>,
        now_ms: f64,
    ) -> Block {
        let vt = match validation_timestamp {
            Some(v) if !v.is_null() => v,
            _ => match &tx {
                Some(t) if rtruthy(t) => {
                    t.get("validationTimestamp").cloned().unwrap_or(Value::Null)
                }
                _ => Value::Null,
            },
        };
        let timestamp = match timestamp {
            Some(t) if rtruthy(&t) => t,
            _ => json!(now_ms),
        };
        let mut b = Block {
            id,
            tx,
            hash,
            digital_root,
            timestamp,
            validation_timestamp: vt,
            location,
            coordinates: Value::Null,
            vector: Value::Null,
            fractal_address: Value::Null,
            seal: None,
        };
        if rtruthy_opt(b.location.as_ref()) {
            b.update_coordinates();
        }
        b
    }

    /// `updateCoordinates()`.
    pub fn update_coordinates(&mut self) {
        let Some(l) = self.location.as_ref().filter(|l| rtruthy(l)) else {
            return;
        };
        let (loc, cube_index) = location_of(l);
        let c = calculate_absolute_coords(&loc);
        let (m, d) = calculate_vector(c);
        self.coordinates = c.to_json();
        self.vector =
            json!({ "x": c.x, "y": c.y, "z": c.z, "magnitude": m, "direction": d.to_json() });
        self.fractal_address = calculate_fractal_address(&loc, &cube_index);
    }

    /// `setLocation(location)`.
    pub fn set_location(&mut self, location: Value) {
        self.location = Some(location);
        self.update_coordinates();
    }

    /// Set one field of an object location (`block.location.<k> = v`).
    fn set_loc_field(&mut self, k: &str, v: Value) -> bool {
        if self.location.as_ref().and_then(as_big).is_some() {
            return false;
        }
        match self.location.as_mut() {
            Some(Value::Object(m)) => {
                m.insert(k.into(), v);
                true
            }
            _ => false,
        }
    }

    /// `Block.fromTransaction(tx)` for a wire tx; its `timestamp` is the caller's to pin.
    pub fn from_transaction(tx: &Value) -> Result<Block, String> {
        validate_transaction(tx).map_err(|e| e.to_string())?;
        let body = consensus_body(Some(tx)).ok_or("untyped: no consensus body")?;
        let hash = sha256_hex(body.as_bytes());
        let id = hash[..16].to_string();
        let digital_root = match tx.get("digitalRoot") {
            Some(v) if truthy(v) => v.clone(),
            _ => json!(0),
        };
        let vt = tx
            .get("validationTimestamp")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        let ts = if truthy(&vt) {
            vt.clone()
        } else {
            tx.get("timestamp")
                .filter(|v| truthy(v))
                .cloned()
                .unwrap_or(json!(0))
        };
        let mut b = Block::new(
            Some(json!(id)),
            Some(tx.clone()),
            Some(json!(hash)),
            Some(digital_root),
            Some(ts.clone()),
            Some(Value::Null),
            Some(vt),
            0.0,
        );
        b.timestamp = ts;
        Ok(b)
    }

    /// `Block.fromTransaction(tx, { validationTimestamp })` as consensus calls it: the averaged validator clock
    /// beside the tx, else one inside it, else the tx's own time, else `process.hrtime.bigint()` from `now_ms`.
    /// The refusal keeps its code, which decides how the caller evicts.
    pub fn from_transaction_with(
        tx: &Value,
        vt: Option<&Value>,
        now_ms: f64,
    ) -> Result<Block, Refusal> {
        validate_transaction(tx)?;
        let body = consensus_body(Some(tx)).ok_or_else(|| Refusal {
            code: None,
            message: format!(
                "untyped {}: no consensus body",
                js_string(tx.get("type").unwrap_or(&Value::Null))
            ),
        })?;
        let hash = sha256_hex(body.as_bytes());
        let id = hash[..16].to_string();
        let digital_root = match tx.get("digitalRoot") {
            Some(v) if truthy(v) => v.clone(),
            _ => json!(0),
        };
        let vt = match vt.filter(|v| !v.is_null()) {
            Some(v) => v.clone(),
            None => tx
                .get("validationTimestamp")
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or(Value::Null),
        };
        let ts = if rtruthy(&vt) {
            vt.clone()
        } else {
            match tx.get("timestamp").filter(|v| rtruthy(v)) {
                Some(t) => t.clone(),
                None => big(format!("{}000000", now_ms as i64)),
            }
        };
        Ok(Block::new(
            Some(json!(id)),
            Some(tx.clone()),
            Some(json!(hash)),
            Some(digital_root),
            Some(ts),
            Some(Value::Null),
            Some(vt),
            now_ms,
        ))
    }

    /// `serialize()`.
    pub fn serialize(&self) -> String {
        let mut m = Map::new();
        let mut put = |k: &str, v: Option<&Value>| {
            if let Some(v) = v {
                m.insert(k.into(), v.clone());
            }
        };
        put("id", self.id.as_ref());
        put("tx", self.tx.as_ref());
        put("hash", self.hash.as_ref());
        put("digitalRoot", self.digital_root.as_ref());
        put("timestamp", Some(&self.timestamp));
        put("validationTimestamp", Some(&self.validation_timestamp));
        put("location", self.location.as_ref());
        put("coordinates", Some(&self.coordinates));
        put("vector", Some(&self.vector));
        put("fractalAddress", Some(&self.fractal_address));
        if rtruthy_opt(self.seal.as_ref()) {
            put("seal", self.seal.as_ref());
        }
        jsjson::stringify(&Value::Object(m))
    }

    /// `Block.deserialize(text)`; `now_ms` is `Date.now()`, the timestamp of a row that has none.
    pub fn deserialize(text: &str, now_ms: f64) -> Result<Block, String> {
        let obj = revive(jsjson::parse(text)?)?;
        if obj.is_null() {
            return Err("Cannot read properties of null (reading 'id')".into());
        }
        let g = |k: &str| match &obj {
            Value::Object(m) if as_big(&obj).is_none() => m.get(k).cloned(),
            _ => None,
        };
        let ts = g("timestamp");
        let vt = g("validationTimestamp").filter(|v| !v.is_null());
        let mut b = Block::new(
            g("id"),
            g("tx"),
            g("hash"),
            g("digitalRoot"),
            ts.clone(),
            g("location"),
            vt,
            now_ms,
        );
        if let Some(c) = g("coordinates").filter(rtruthy) {
            b.coordinates = c;
        }
        if let Some(c) = g("vector").filter(rtruthy) {
            b.vector = c;
        }
        if let Some(c) = g("fractalAddress").filter(rtruthy) {
            b.fractal_address = c;
        }
        if let Some(s) = g("seal").filter(rtruthy) {
            b.seal = Some(s);
        }
        if let Some(t) = ts.filter(|t| !t.is_null()) {
            b.timestamp = t;
        }
        Ok(b)
    }

    fn key(&self) -> String {
        key_of(self.id.as_ref())
    }

    fn id_text(&self) -> String {
        rstr_opt(self.id.as_ref())
    }
}

// ── the ledger ──

/// A cube-complete event's handler: it may set `evt.cube.stateRoot`, which the cube row then carries.
pub type CubeHook<'a> = &'a mut dyn FnMut(&mut Value);

#[derive(Debug, Clone)]
struct FaceRec {
    index: usize,
    root: String,
    blocks: [usize; 9],
}

#[derive(Debug, Clone, Default)]
struct CubeRec {
    index: usize,
    faces: Vec<FaceRec>,
    id: Option<String>,
    avg: Option<i128>,
    state_root: Option<Value>,
}

/// What the boot replay of the seal log did.
#[derive(Debug, Clone, PartialEq)]
pub struct Replay {
    pub ok: bool,
    pub reason: Option<String>,
    pub seals: Option<u64>,
    pub cubes: Option<usize>,
    pub rows: u64,
}

enum ReplayEvent {
    Face(String, Vec<usize>),
    /// A cube's counter and its three faces' counters.
    Cube(u64, Vec<u64>),
}

/// Disk-backed bounded LRU cache for adopted (synced) blocks.
/// Every adopted block is persisted to `kv` before insertion; eviction drops the in-memory `Block`
/// (freeing its parsed `tx` tree) while disk reads (`kv.get` / `kv.for_each`) remain authoritative.
type EvictedCube = (String, Vec<String>);
type EvictedEntry = (Option<String>, Option<EvictedCube>);

struct AdoptedBlockCache {
    max_cubes: usize,
    max_blocks: usize,
    next_gen: u64,
    entries: HashMap<String, (Block, u64, Option<String>, Option<String>)>,
    order: VecDeque<(String, u64)>,
    by_cube: HashMap<String, Vec<String>>,
}

impl AdoptedBlockCache {
    fn new(max_cubes: usize) -> Self {
        Self {
            max_cubes,
            max_blocks: max_cubes.saturating_mul(BLOCKS_PER_CUBE),
            next_gen: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
            by_cube: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains_key(&self, k: &str) -> bool {
        self.entries.contains_key(k)
    }

    fn max_cubes(&self) -> usize {
        self.max_cubes
    }

    fn max_blocks(&self) -> usize {
        self.max_blocks
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.order.clear();
        self.order.shrink_to_fit();
        self.by_cube.clear();
        self.by_cube.shrink_to_fit();
    }

    fn remove(&mut self, k: &str) -> Option<(Block, Option<String>)> {
        let (blk, _, cid, akey) = self.entries.remove(k)?;
        if let Some(cid) = cid {
            self.by_cube.remove(&cid);
        }
        Some((blk, akey))
    }

    fn evict_one(&mut self) -> Option<EvictedEntry> {
        while let Some((k, g)) = self.order.pop_front() {
            if self.entries.get(&k).is_some_and(|(_, cur, _, _)| *cur == g) {
                let evicted_cube = self
                    .entries
                    .get(&k)
                    .and_then(|(_, _, cid, _)| cid.as_ref())
                    .and_then(|cid| {
                        self.by_cube
                            .get(cid)
                            .filter(|v| v.len() == BLOCKS_PER_CUBE)
                            .map(|v| (cid.clone(), v.clone()))
                    });
                let ak = self.remove(&k).and_then(|(_, ak)| ak);
                return Some((ak, evicted_cube));
            }
        }
        None
    }

    fn insert(
        &mut self,
        k: String,
        blk: Block,
        akey: Option<String>,
    ) -> (Vec<String>, Vec<EvictedCube>) {
        let mut evicted_anchors = Vec::new();
        let mut evicted_cubes = Vec::new();
        if self.max_blocks == 0 {
            return (evicted_anchors, evicted_cubes);
        }
        let cid = blk
            .location
            .as_ref()
            .and_then(|l| l.get("cubeIndex"))
            .and_then(Value::as_str)
            .map(String::from);
        if self.entries.contains_key(&k) {
            if let Some((_, Some(old_ak))) = self.remove(&k) {
                evicted_anchors.push(old_ak);
            }
        }
        while self.entries.len() >= self.max_blocks {
            if let Some((ak, ec)) = self.evict_one() {
                if let Some(ak) = ak {
                    evicted_anchors.push(ak);
                }
                if let Some(ec) = ec {
                    evicted_cubes.push(ec);
                }
            } else {
                break;
            }
        }
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        if let Some(c) = &cid {
            let list = self.by_cube.entry(c.clone()).or_default();
            if !list.iter().any(|x| x == &k) {
                list.push(k.clone());
            }
        }
        self.entries.insert(k.clone(), (blk, g, cid, akey));
        self.order.push_back((k, g));
        if self.order.len() > self.max_blocks.saturating_mul(4).max(64) {
            self.order
                .retain(|(ek, eg)| self.entries.get(ek).is_some_and(|(_, cur, _, _)| cur == eg));
        }
        (evicted_anchors, evicted_cubes)
    }

    fn retain(&mut self, mut keep: impl FnMut(&Block) -> bool) {
        let drop_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (b, _, _, _))| !keep(b))
            .map(|(k, _)| k.clone())
            .collect();
        for k in drop_keys {
            self.remove(&k);
        }
    }

    /// Reconstruct `{faces: [{blocks: [{hash, tx}]}]}` from RAM when all 27 members of `cube_id` are cached,
    /// in the same `block:<id>` key order as a disk scan. Returns `None` on cache miss so the caller falls
    /// back to disk.
    fn cube_payload(&self, cube_id: &str) -> Option<Value> {
        let members = self.by_cube.get(cube_id)?;
        if members.len() != BLOCKS_PER_CUBE {
            return None;
        }
        let mut keys: Vec<&str> = members.iter().map(String::as_str).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() != BLOCKS_PER_CUBE {
            return None;
        }
        let mut by_face: Vec<(Value, Vec<Value>)> = Vec::new();
        for k in keys {
            let (blk, _, _, _) = self.entries.get(k)?;
            let loc = blk.location.as_ref().filter(|l| l.is_object())?;
            if loc.get("cubeIndex").and_then(Value::as_str) != Some(cube_id) {
                return None;
            }
            let fi = loc.get("faceIndex").cloned().unwrap_or(Value::Null);
            let mut m = Map::new();
            if let Some(h) = &blk.hash {
                m.insert("hash".into(), h.clone());
            }
            if let Some(t) = &blk.tx {
                m.insert("tx".into(), t.clone());
            }
            match by_face.iter_mut().find(|(fk, _)| *fk == fi) {
                Some((_, v)) => v.push(Value::Object(m)),
                None => by_face.push((fi, vec![Value::Object(m)])),
            }
        }
        if by_face.len() != 3 {
            return None;
        }
        by_face.sort_by_key(|a| js_string(&a.0));
        let mut faces = Vec::with_capacity(3);
        for (_, blocks) in by_face {
            if blocks.len() != 9 {
                return None;
            }
            faces.push(json!({ "blocks": blocks }));
        }
        Some(json!({ "faces": faces }))
    }
}

/// The ledger over a store: `Ledger` in ledger.js, for the canonical paths (rebuild, append, evict, boot replay).
pub struct Ledger<K: Kv> {
    pub kv: K,
    now: Box<dyn Fn() -> f64 + Send>,
    arena: Vec<Block>,
    blocks: HashMap<String, usize>,
    /// Bounded LRU cache for synced (adopted) blocks; authoritative state lives in `kv`.
    adopted: AdoptedBlockCache,
    /// Compact in-memory index of persisted `cube:` rows (`id -> merkleRoot`, ~80 B/cube), avoiding O(N) disk
    /// scans and JSON parses on every `adopt_cube`, `on_digest`, and `on_list`.
    cube_index: BTreeMap<String, String>,
    /// Cached `set_digest` over `cube_index`, invalidated whenever `cube_index` mutates.
    cube_digest_cache: Option<String>,
    /// Count of persisted adopted blocks not in `self.blocks` (8 bytes; replaces unbounded `adopted_ids` set).
    adopted_block_count: usize,
    pool: Vec<usize>,
    persisted_pool: HashSet<String>,
    legacy_pool_key: bool,
    anchor_keys: HashSet<String>,
    /// Anchor keys belonging to locally sealed / pooled / canonical blocks (never evicted when adopted cache rolls).
    local_anchor_keys: HashSet<String>,
    evicted: HashSet<String>,
    slot_faces: [Vec<String>; 3],
    cubes: Vec<CubeRec>,
    seal_seq: Option<u64>,
    replay: Option<Replay>,
    rebuilding: bool,
    replaying: bool,
    /// The block rows of the faces sealed since the last [`Ledger::take_sealed`] by `add_sealed_batch` or
    /// `add_transaction` (`_emitBlocksAdded`: each is a `block:added` for the state machine).
    sealed: Vec<Value>,
    /// `consensusV2`: `add_transaction` and `add_sealed_batch` only pool; a seal round agrees what seals.
    consensus_v2: bool,
    /// `_pendingCubeFaces`: agreed faces waiting for the L2 round, in seal order.
    pending: Vec<FaceRec>,
    /// The agreed cubes (`sealAgreedCube`), keyed by their content id; `cubes` holds the `cube#k` ones.
    agreed: Vec<CubeRec>,
    /// `_pendingFacesWritten`: the last `pool:pendingfaces` value written.
    pending_written: Option<String>,
    /// The faces sealed since the last [`Ledger::take_faces`] (`face:complete`), while someone listens
    /// ([`Ledger::collect_faces`]); `None` keeps nothing.
    faces_done: Option<Vec<FaceDone>>,
}

/// A `face:complete` event: a face `_finalizeFace` sealed outside a boot replay. `points` is each block's
/// `String(b.hash || b.id || i)`, in the face's position order.
#[derive(Debug, Clone, PartialEq)]
pub struct FaceDone {
    /// `faceIndex`: the slot the face went into.
    pub face_index: usize,
    /// `cubeId`: the `cube#k` key of the cube it joined.
    pub cube_id: String,
    pub points: Vec<String>,
}

fn refused(at: &str, reason: &str) -> String {
    format!("[XCLT] {at}: placement refused — {reason}")
}

fn utf16_prefix(s: &str, n: usize) -> String {
    let u: Vec<u16> = s.encode_utf16().take(n).collect();
    String::from_utf16_lossy(&u)
}

impl<K: Kv> Ledger<K> {
    /// Open the ledger on a store and run the boot (`_rehydratePools`): the pool, the anchor keys, the eviction
    /// list, and the seal-log replay that brings back the cubes this store sealed. Adopted cubes use the default
    /// bounded cache size ([`DEFAULT_ADOPTED_CACHE_CUBES`]).
    pub fn open(kv: K, now: Box<dyn Fn() -> f64 + Send>) -> Ledger<K> {
        Self::open_with_cache(kv, now, DEFAULT_ADOPTED_CACHE_CUBES)
    }

    /// Open the ledger with an explicit cap on the number of synced (adopted) cubes kept resident in memory.
    /// `0` keeps no adopted blocks resident in RAM (pure disk-backed reads).
    pub fn open_with_cache(
        kv: K,
        now: Box<dyn Fn() -> f64 + Send>,
        max_adopted_cubes: usize,
    ) -> Ledger<K> {
        let mut l = Ledger {
            kv,
            now,
            arena: Vec::new(),
            blocks: HashMap::new(),
            adopted: AdoptedBlockCache::new(max_adopted_cubes),
            cube_index: BTreeMap::new(),
            cube_digest_cache: None,
            adopted_block_count: 0,
            pool: Vec::new(),
            persisted_pool: HashSet::new(),
            legacy_pool_key: false,
            anchor_keys: HashSet::new(),
            local_anchor_keys: HashSet::new(),
            evicted: HashSet::new(),
            slot_faces: [Vec::new(), Vec::new(), Vec::new()],
            cubes: Vec::new(),
            seal_seq: None,
            replay: None,
            rebuilding: false,
            replaying: false,
            sealed: Vec::new(),
            consensus_v2: false,
            pending: Vec::new(),
            agreed: Vec::new(),
            pending_written: None,
            faces_done: None,
        };
        l.rehydrate();
        l
    }

    // ── reads ──

    pub fn blocks_len(&self) -> usize {
        self.blocks.len() + self.adopted.len()
    }
    /// Number of adopted (synced) blocks currently resident in the bounded in-memory cache.
    pub fn adopted_cache_len(&self) -> usize {
        self.adopted.len()
    }
    /// Maximum number of adopted cubes configured for the in-memory cache.
    pub fn adopted_cache_cubes(&self) -> usize {
        self.adopted.max_cubes()
    }
    /// Maximum number of adopted blocks configured for the in-memory cache (`adopted_cache_cubes * 27`).
    pub fn adopted_cache_cap(&self) -> usize {
        self.adopted.max_blocks()
    }
    fn has_adopted_block(&self, id: &str) -> bool {
        self.adopted.contains_key(id)
            || self
                .kv
                .get(&format!("block:{id}"))
                .ok()
                .flatten()
                .is_some_and(|v| v.contains("\"adopted\":true"))
    }
    fn has_block(&self, id: &str) -> bool {
        self.blocks.contains_key(id) || self.has_adopted_block(id)
    }
    fn has_anchor_key(&self, akey: &str) -> bool {
        self.anchor_keys.contains(akey)
            || self
                .kv
                .get(&format!("akey:{akey}"))
                .ok()
                .flatten()
                .is_some()
    }
    /// O(1) check whether a cube row is already persisted in this ledger.
    pub fn has_cube(&self, id: &str) -> bool {
        self.cube_index.contains_key(id)
    }
    /// O(1) count of persisted cubes with valid `(id, merkleRoot)`.
    pub fn cube_count(&self) -> usize {
        self.cube_index.len()
    }
    /// Cached `(count, set_digest)` over all persisted cubes — O(1) when unchanged since last call.
    pub fn cube_digest(&mut self) -> (usize, String) {
        let count = self.cube_index.len();
        if let Some(d) = &self.cube_digest_cache {
            return (count, d.clone());
        }
        let list: Vec<(String, String)> = self
            .cube_index
            .iter()
            .map(|(id, r)| (id.clone(), r.clone()))
            .collect();
        let d = crate::cube_sync::set_digest(&list);
        self.cube_digest_cache = Some(d.clone());
        (count, d)
    }
    pub fn pool_len(&self) -> usize {
        self.pool.len()
    }
    /// The cubes held: the `cube#k` ones and the agreed ones (`this.cubes.size`).
    pub fn cubes_len(&self) -> usize {
        self.cubes.len() + self.agreed.len()
    }
    pub fn faces_in_memory(&self) -> usize {
        self.cubes.iter().map(|c| c.faces.len()).sum::<usize>()
            + self.agreed.iter().map(|c| c.faces.len()).sum::<usize>()
    }
    /// `consensusV2` (the JS ledger option, from `XPC_CONSENSUS_V2=1`).
    pub fn set_consensus_v2(&mut self, on: bool) {
        self.consensus_v2 = on;
    }
    pub fn consensus_v2(&self) -> bool {
        self.consensus_v2
    }
    /// `getMembershipPool()` as the L1 round reads it: each pooled block's `(id, hash)`, in pool order.
    pub fn pool_members(&self) -> Vec<(String, String)> {
        self.pool
            .iter()
            .map(|&i| {
                let b = &self.arena[i];
                (b.id_text(), b.hash.as_ref().map(rstr).unwrap_or_default())
            })
            .collect()
    }
    /// `getPendingCubeFaces()` as the L2 round reads it: each pending face's merkle root, in seal order.
    pub fn pending_face_roots(&self) -> Vec<String> {
        self.pending.iter().map(|f| f.root.clone()).collect()
    }
    /// The block ids of the pending face with this root, in position order.
    pub fn pending_face_ids(&self, root: &str) -> Option<Vec<String>> {
        self.pending
            .iter()
            .find(|f| f.root == root)
            .map(|f| f.blocks.iter().map(|&i| self.arena[i].id_text()).collect())
    }
    pub fn seal_seq(&self) -> Option<u64> {
        self.seal_seq
    }
    pub fn replay(&self) -> Option<&Replay> {
        self.replay.as_ref()
    }
    pub fn evicted(&self) -> &HashSet<String> {
        &self.evicted
    }
    pub fn anchor_keys(&self) -> &HashSet<String> {
        &self.anchor_keys
    }

    /// `isEvicted(key)`: `<event>:<hash>`, `anchor:<event>:<hash>` or `xid:<xid>`.
    pub fn is_evicted(&self, key: &str) -> bool {
        if key.is_empty() {
            return false;
        }
        self.evicted.contains(key)
            || key
                .strip_prefix("anchor:")
                .is_some_and(|k| self.evicted.contains(k))
    }

    /// `isEvictedRow(a)`: a canonical row evicted by its content key or by its xid.
    pub fn is_evicted_row(&self, a: &Value) -> bool {
        if !truthy(a) {
            return false;
        }
        if truthy_opt(a.get("event"))
            && truthy_opt(a.get("hash"))
            && self.is_evicted(&format!(
                "{}:{}",
                str_opt(a.get("event")),
                str_opt(a.get("hash"))
            ))
        {
            return true;
        }
        matches!(a.get("xid"), Some(Value::String(x)) if !x.is_empty() && self.evicted.contains(&format!("xid:{x}")))
    }

    /// The in-memory state, in the shape the vectors record it.
    pub fn snapshot(&self) -> Value {
        let mut ids: Vec<Value> = self
            .blocks
            .values()
            .map(|&i| self.arena[i].id.clone().unwrap_or(Value::Null))
            .chain(
                self.adopted
                    .entries
                    .values()
                    .map(|(b, _, _, _)| b.id.clone().unwrap_or(Value::Null)),
            )
            .collect();
        ids.sort_by(|a, b| cmp16(&rstr(a), &rstr(b)));
        let sorted = |s: &HashSet<String>| {
            let mut v: Vec<&String> = s.iter().collect();
            v.sort_by(|a, b| cmp16(a, b));
            json!(v)
        };
        let face = |f: &FaceRec| {
            json!({
                "index": f.index,
                "root": f.root,
                "ids": f.blocks.iter().map(|&i| self.arena[i].id.clone().unwrap_or(Value::Null)).collect::<Vec<_>>(),
            })
        };
        let cube = |c: &CubeRec, key: String| {
            json!({
                "key": key,
                "index": c.index,
                "id": c.id,
                "average": c.avg.map(|a| a.to_string()).unwrap_or_else(|| c.index.to_string()),
                "state_root": c.state_root.clone().unwrap_or(Value::Null),
                "faces": c.faces.iter().map(face).collect::<Vec<_>>(),
            })
        };
        let cubes: Vec<Value> = self
            .cubes
            .iter()
            .map(|c| {
                json!({
                    "key": format!("cube#{}", c.index),
                    "index": c.index,
                    "id": c.id,
                    "average": c.avg.map(|a| a.to_string()).unwrap_or_else(|| c.index.to_string()),
                    "state_root": c.state_root.clone().unwrap_or(Value::Null),
                    "faces": c.faces.iter().map(|f| json!({
                        "index": f.index,
                        "root": f.root,
                        "ids": f.blocks.iter().map(|&i| self.arena[i].id.clone().unwrap_or(Value::Null)).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let mut out = json!({
            "blocks": self.blocks_len(),
            "block_ids": ids,
            "pool": self.pool.iter().map(|&i| self.arena[i].id.clone().unwrap_or(Value::Null)).collect::<Vec<_>>(),
            "persisted_pool": sorted(&self.persisted_pool),
            "anchor_keys": sorted(&self.anchor_keys),
            "evicted": sorted(&self.evicted),
            "slot_faces": self.slot_faces,
            "seal_seq": self.seal_seq,
            "replay": self.replay.as_ref().map(|r| json!({
                "ok": r.ok, "reason": r.reason, "seals": r.seals, "cubes": r.cubes, "rows": r.rows,
            })),
            "cubes": cubes,
            "faces_in_memory": self.faces_in_memory(),
        });
        // consensus v2's agreed cubes and L2 queue, only when there are any: a legacy ledger's reading is unchanged
        if !self.agreed.is_empty() {
            out["agreed_cubes"] = self
                .agreed
                .iter()
                .map(|c| cube(c, c.id.clone().unwrap_or_default()))
                .collect();
        }
        if !self.pending.is_empty() {
            out["pending_faces"] = self.pending.iter().map(face).collect();
        }
        out
    }

    // ── the canonical cursor ──

    /// `readCanonCursor()`: the stored cursor, `None` when there is none or it does not parse.
    pub fn read_cursor(&self) -> Option<Value> {
        let raw = self.kv.get(CANON_CURSOR_KEY).ok()??;
        jsjson::parse(&raw).ok()
    }
    pub fn write_cursor(&mut self, c: &Value) -> Result<(), String> {
        self.kv.batch(vec![KvOp::Put(
            CANON_CURSOR_KEY.into(),
            jsjson::stringify(c),
        )])
    }
    pub fn clear_cursor(&mut self) -> Result<(), String> {
        self.kv.batch(vec![KvOp::Del(CANON_CURSOR_KEY.into())])
    }

    // ── cube sync (cube-sync.js, ledger.adoptCube) ──

    /// The `hash` of every block in the membership pool (`planAdoption`'s `membershipPool`).
    pub fn pool_hashes(&self) -> HashSet<String> {
        self.pool
            .iter()
            .filter_map(|&i| self.arena[i].hash.as_ref().and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    }

    /// The `cube:` rows' `(id, merkleRoot)`, sorted by id (`CubeSyncManager.localCubes`).
    pub fn local_cubes(&self) -> Vec<(String, String)> {
        self.cube_index
            .iter()
            .map(|(id, root)| (id.clone(), root.clone()))
            .collect()
    }

    /// Return at most `limit` `(id, merkleRoot)` entries from `cube_index` strictly after `after`
    /// (in sorted id order), along with `next_cursor` (`Some(last_id)` if more entries follow) and
    /// total persisted cube count. O(log N + limit) with zero full-catalog clone.
    pub fn local_cubes_page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> (Vec<(String, String)>, Option<String>, usize) {
        use std::ops::Bound;
        let total = self.cube_index.len();
        if limit == 0 || total == 0 {
            return (Vec::new(), None, total);
        }
        let start = match after.filter(|s| !s.is_empty()) {
            Some(c) => Bound::Excluded(c.to_string()),
            None => Bound::Unbounded,
        };
        let mut iter = self.cube_index.range((start, Bound::Unbounded));
        let mut page = Vec::with_capacity(limit.min(total));
        for _ in 0..limit {
            let Some((id, root)) = iter.next() else {
                break;
            };
            page.push((id.clone(), root.clone()));
        }
        let has_more = iter.next().is_some();
        let next_cursor = if has_more {
            page.last().map(|(id, _)| id.clone())
        } else {
            None
        };
        (page, next_cursor, total)
    }

    /// Return only the ids from `ids` that are not yet present in `cube_index` (O(K log N) without
    /// cloning the entire catalog).
    pub fn filter_missing_cubes(&self, ids: &[String]) -> Vec<String> {
        ids.iter()
            .filter(|id| !self.cube_index.contains_key(id.as_str()))
            .cloned()
            .collect()
    }

    /// Sizes of every in-memory ledger structure for `debug.mem`.
    pub fn mem_stats(&self) -> Value {
        json!({
            "arena": self.arena.len(),
            "arena_cap": self.arena.capacity(),
            "blocks": self.blocks.len(),
            "adopted_cache_blocks": self.adopted.len(),
            "adopted_cache_cubes": self.adopted.by_cube.len(),
            "adopted_cache_cap_blocks": self.adopted.max_blocks(),
            "adopted_cache_cap_cubes": self.adopted.max_cubes(),
            "adopted_block_count": self.adopted_block_count,
            "pool": self.pool.len(),
            "persisted_pool": self.persisted_pool.len(),
            "pending_faces": self.pending.len(),
            "anchor_keys": self.anchor_keys.len(),
            "local_anchor_keys": self.local_anchor_keys.len(),
            "cube_index": self.cube_index.len(),
            "cubes": self.cubes.len(),
            "agreed": self.agreed.len(),
            "evicted": self.evicted.len(),
            "sealed_buf": self.sealed.len(),
        })
    }

    /// `CubeSyncManager.buildPayload(cubeId)`: the cube's 27 members from their rows, `{faces: [{blocks: [{hash,
    /// tx}]}]}` in face-index order, or `None` when its members cannot all be named. A member belongs by its
    /// row's `location.cubeIndex`: the cube's content id, or — beyond the JS, which serves only those — the
    /// `cube#k` key of a cube this ledger sealed itself whose id it is, since the receiver re-derives the id from
    /// the payload either way.
    pub fn build_payload(&self, cube_id: &str) -> Option<Value> {
        if let Some(hit) = self.adopted.cube_payload(cube_id) {
            return Some(hit);
        }
        let mut keys: HashSet<String> = HashSet::from([cube_id.to_string()]);
        for (k, c) in self.cubes.iter().enumerate() {
            if c.id.as_deref() == Some(cube_id) {
                keys.insert(format!("cube#{k}"));
            }
        }
        // Fast O(1) disk path: if an evicted cube has its 27 member ids indexed under `cmem:<cube_id>`,
        // fetch those 27 blocks by point lookup instead of scanning every `block:` row on disk.
        if let Ok(Some(member_csv)) = self.kv.get(&format!("cmem:{cube_id}")) {
            let mut ids: Vec<&str> = member_csv.split(',').filter(|s| !s.is_empty()).collect();
            ids.sort_unstable();
            ids.dedup();
            if ids.len() == BLOCKS_PER_CUBE {
                let mut by_face: Vec<(Value, Vec<Value>)> = Vec::new();
                let mut ok = true;
                for bid in ids {
                    let Some(raw) = self.kv.get(&format!("block:{bid}")).ok().flatten() else {
                        ok = false;
                        break;
                    };
                    let Ok(b) = jsjson::parse(&raw) else {
                        ok = false;
                        break;
                    };
                    let Some(loc) = b.get("location").filter(|l| l.is_object()) else {
                        ok = false;
                        break;
                    };
                    if !matches!(loc.get("cubeIndex"), Some(Value::String(c)) if keys.contains(c)) {
                        ok = false;
                        break;
                    }
                    let fi = loc.get("faceIndex").cloned().unwrap_or(Value::Null);
                    let mut m = Map::new();
                    if let Some(h) = b.get("hash") {
                        m.insert("hash".into(), h.clone());
                    }
                    if let Some(t) = b.get("tx") {
                        m.insert("tx".into(), t.clone());
                    }
                    match by_face.iter_mut().find(|(k, _)| *k == fi) {
                        Some((_, v)) => v.push(Value::Object(m)),
                        None => by_face.push((fi, vec![Value::Object(m)])),
                    }
                }
                if ok && by_face.len() == 3 && by_face.iter().all(|(_, bs)| bs.len() == 9) {
                    by_face.sort_by_key(|a| js_string(&a.0));
                    let faces: Vec<Value> = by_face
                        .into_iter()
                        .map(|(_, blocks)| json!({ "blocks": blocks }))
                        .collect();
                    return Some(json!({ "faces": faces }));
                }
            }
        }
        // Fallback scan for locally sealed cubes or legacy stores before `cmem:` backfill.
        let mut by_face: Vec<(Value, Vec<Value>)> = Vec::new();
        self.kv
            .for_each("block:", "block;", &mut |_, v| {
                if !keys.iter().any(|k| v.contains(k.as_str())) {
                    return true;
                }
                let Ok(b) = jsjson::parse(v) else {
                    return true;
                };
                let Some(loc) = b.get("location").filter(|l| l.is_object()) else {
                    return true;
                };
                if !matches!(loc.get("cubeIndex"), Some(Value::String(c)) if keys.contains(c)) {
                    return true;
                }
                let fi = loc.get("faceIndex").cloned().unwrap_or(Value::Null);
                let mut m = Map::new();
                if let Some(h) = b.get("hash") {
                    m.insert("hash".into(), h.clone());
                }
                if let Some(t) = b.get("tx") {
                    m.insert("tx".into(), t.clone());
                }
                match by_face.iter_mut().find(|(k, _)| *k == fi) {
                    Some((_, v)) => v.push(Value::Object(m)),
                    None => by_face.push((fi, vec![Value::Object(m)])),
                }
                true
            })
            .ok()?;
        if by_face.len() != 3 {
            return None;
        }
        by_face.sort_by_key(|a| js_string(&a.0));
        let mut faces = Vec::with_capacity(3);
        for (_, blocks) in by_face {
            if blocks.len() != 9 {
                return None;
            }
            faces.push(json!({ "blocks": blocks }));
        }
        Some(json!({ "faces": faces }))
    }

    /// `adoptCube`: write a peer's verified cube — the cube row and its member rows in one batch, a member this
    /// ledger already holds outside the pool keeping its own row — then record anchor keys, cache up to
    /// `adopted_cache_cubes` in the bounded LRU cache (evicting older adopted blocks to disk), and take adopted
    /// members out of the pool, durably. The plan must come from [`crate::cube_sync::plan_adoption`] against
    /// this ledger; run both on the ledger thread. Returns the rows written; nothing is applied when the batch
    /// fails.
    pub fn adopt_cube(&mut self, plan: &crate::cube_sync::AdoptionPlan) -> Result<usize, String> {
        let pool_ids: HashSet<String> =
            self.pool.iter().map(|&i| self.arena[i].id_text()).collect();
        let id = plan.cube_record["id"].as_str().unwrap_or_default();
        let mut ops = vec![KvOp::Put(
            format!("cube:{id}"),
            jsjson::stringify(&plan.cube_record),
        )];
        let mut written: Vec<(String, String, Option<String>)> = Vec::new();
        for b in &plan.blocks {
            let bid = utf16_prefix(&b.hash, 16);
            if !pool_ids.contains(&bid) && self.has_block(&bid) {
                continue;
            }
            let akey = (b.tx.get("type").and_then(Value::as_str) == Some("anchor")
                && truthy_opt(b.tx.get("event"))
                && truthy_opt(b.tx.get("hash")))
            .then(|| {
                format!(
                    "{}:{}",
                    str_opt(b.tx.get("event")),
                    str_opt(b.tx.get("hash"))
                )
            });
            let value = jsjson::stringify(&json!({
                "id": bid, "hash": b.hash, "tx": b.tx, "location": b.location, "level": 1, "adopted": true,
            }));
            ops.push(KvOp::Put(format!("block:{bid}"), value.clone()));
            written.push((bid, value, akey));
        }
        self.kv.batch(ops)?;
        if let (Some(cid), Some(croot)) = (
            plan.cube_record.get("id"),
            plan.cube_record.get("merkleRoot"),
        ) {
            if truthy(cid) && truthy(croot) {
                self.cube_index.insert(js_string(cid), js_string(croot));
                self.cube_digest_cache = None;
            }
        }
        let now = self.now_ms();
        let cache_on = self.adopted.max_blocks() > 0;
        let mut evicted_ops: Vec<KvOp> = Vec::new();
        for (bid, value, akey) in &written {
            self.blocks.remove(bid);
            self.adopted_block_count = self.adopted_block_count.saturating_add(1);
            if cache_on {
                let blk = Block::deserialize(value, now)?;
                let k = blk.key();
                if let Some(ak) = akey {
                    self.anchor_keys.insert(ak.clone());
                }
                let (evicted_aks, evicted_cubes) = self.adopted.insert(k, blk, akey.clone());
                for old_ak in evicted_aks {
                    if !self.local_anchor_keys.contains(&old_ak) {
                        self.anchor_keys.remove(&old_ak);
                        evicted_ops.push(KvOp::Put(format!("akey:{old_ak}"), "1".into()));
                    }
                }
                for (old_cid, members) in evicted_cubes {
                    evicted_ops.push(KvOp::Put(format!("cmem:{old_cid}"), members.join(",")));
                }
            } else {
                if let Some((_, Some(old_ak))) = self.adopted.remove(bid) {
                    if !self.local_anchor_keys.contains(&old_ak) {
                        self.anchor_keys.remove(&old_ak);
                    }
                }
                if let Some(ak) = akey {
                    if !self.local_anchor_keys.contains(ak) {
                        evicted_ops.push(KvOp::Put(format!("akey:{ak}"), "1".into()));
                    }
                }
            }
        }
        if !cache_on && !id.is_empty() && plan.blocks.len() == BLOCKS_PER_CUBE {
            let member_ids: Vec<String> = plan
                .blocks
                .iter()
                .map(|b| utf16_prefix(&b.hash, 16))
                .collect();
            evicted_ops.push(KvOp::Put(format!("cmem:{id}"), member_ids.join(",")));
        }
        if !evicted_ops.is_empty() {
            let _ = self.kv.batch(evicted_ops);
        }
        if !plan.evict_from_pool.is_empty() {
            let drop: HashSet<&str> = plan.evict_from_pool.iter().map(String::as_str).collect();
            let arena = &self.arena;
            self.pool.retain(|&i| {
                !arena[i]
                    .hash
                    .as_ref()
                    .and_then(Value::as_str)
                    .is_some_and(|h| drop.contains(h))
            });
            self.persist_pool(false);
        }
        Ok(written.len())
    }

    // ── internals ──

    fn now_ms(&self) -> f64 {
        (self.now)()
    }

    fn push_block(&mut self, b: Block) -> usize {
        self.arena.push(b);
        self.arena.len() - 1
    }

    fn load_block(&mut self, id: &str) -> Option<usize> {
        if let Some(&i) = self.blocks.get(id) {
            return Some(i);
        }
        if let Some((b, ak)) = self.adopted.remove(id) {
            let k = b.key();
            self.adopted_block_count = self.adopted_block_count.saturating_sub(1);
            if let Some(ak) = ak {
                self.local_anchor_keys.insert(ak.clone());
                self.anchor_keys.insert(ak);
            }
            let i = self.push_block(b);
            self.blocks.insert(k, i);
            return Some(i);
        }
        let raw = self.kv.get(&format!("block:{id}")).ok()??;
        let b = Block::deserialize(&raw, self.now_ms()).ok()?;
        let k = b.key();
        let i = self.push_block(b);
        self.blocks.insert(k, i);
        Some(i)
    }

    fn seal_log_broken(&mut self) {
        self.seal_seq = None;
    }

    /// `_persistMembershipPoolNow`: the pool's member keys, only the change.
    fn persist_pool(&mut self, force: bool) {
        if self.rebuilding && !force {
            return;
        }
        let mut live: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for &i in &self.pool {
            let id = self.arena[i].id_text();
            if seen.insert(id.clone()) {
                live.push(id);
            }
        }
        let mut ops: Vec<KvOp> = Vec::new();
        for id in &live {
            if !self.persisted_pool.contains(id) {
                ops.push(KvOp::Put(format!("pool:m:{id}"), String::new()));
            }
        }
        let mut gone: Vec<&String> = self
            .persisted_pool
            .iter()
            .filter(|id| !seen.contains(*id))
            .collect();
        gone.sort();
        for id in gone {
            ops.push(KvOp::Del(format!("pool:m:{id}")));
        }
        if self.legacy_pool_key {
            ops.push(KvOp::Del("pool:membership".into()));
        }
        while !ops.is_empty() {
            let rest = ops.split_off(ops.len().min(POOL_BATCH));
            let chunk = std::mem::replace(&mut ops, rest);
            if self.kv.batch(chunk.clone()).is_err() {
                return;
            }
            for op in chunk {
                match op {
                    KvOp::Del(k) if k == "pool:membership" => self.legacy_pool_key = false,
                    KvOp::Put(k, _) => {
                        self.persisted_pool.insert(k["pool:m:".len()..].to_string());
                    }
                    KvOp::Del(k) => {
                        self.persisted_pool.remove(&k["pool:m:".len()..]);
                    }
                }
            }
        }
    }

    /// `_writePooledRows`: each block's row, the count written.
    fn write_pooled_rows(&mut self, idxs: &[usize]) -> usize {
        let mut n = 0;
        for chunk in idxs.chunks(POOL_BATCH) {
            let ops = chunk
                .iter()
                .map(|&i| {
                    KvOp::Put(
                        format!("block:{}", self.arena[i].id_text()),
                        self.arena[i].serialize(),
                    )
                })
                .collect();
            if self.kv.batch(ops).is_ok() {
                n += chunk.len();
            }
        }
        n
    }

    /// `hash || id`: the key face sealing sorts by.
    fn seal_key(&self, i: usize) -> Option<&Value> {
        let b = &self.arena[i];
        if rtruthy_opt(b.hash.as_ref()) {
            b.hash.as_ref()
        } else {
            b.id.as_ref()
        }
    }

    /// `hash || sha256(id)`: the key a Face dedupes and positions by.
    fn face_key(&self, i: usize) -> String {
        let b = &self.arena[i];
        match b.hash.as_ref().filter(|h| rtruthy(h)) {
            Some(h) => rstr(h),
            None => sha256_hex(rstr_opt(b.id.as_ref()).as_bytes()),
        }
    }

    /// A Face from nine blocks already in seal order, its positions checked (`_assertPlacement`).
    fn place_face(&self, group: &[usize], at: &str) -> Result<[usize; 9], String> {
        let keys: Vec<String> = group.iter().map(|&i| self.face_key(i)).collect();
        let distinct: HashSet<&String> = keys.iter().collect();
        if group.len() != 9 || distinct.len() != 9 {
            return Err(refused(at, "face 0 is not 9 blocks"));
        }
        let order = stable_sort((0..9).collect::<Vec<usize>>(), &|a, b| {
            cmp16(&keys[*a], &keys[*b])
        });
        let mut blocks = [0usize; 9];
        for (p, j) in order.iter().enumerate() {
            blocks[p] = group[*j];
        }
        let mut vkeys = Vec::with_capacity(9);
        for &i in &blocks {
            let b = &self.arena[i];
            let k = match (&b.hash, &b.id) {
                (Some(Value::String(h)), _) => h.clone(),
                (_, Some(Value::String(id))) => id.clone(),
                _ => return Err(refused(at, "face 0: a block has no hash")),
            };
            vkeys.push(k);
        }
        if vkeys.iter().collect::<HashSet<_>>().len() != 9 {
            return Err(refused(at, "face 0: duplicate block"));
        }
        let mut sorted = vkeys.clone();
        sorted.sort_by(|a, b| cmp16(a, b));
        for (pos, k) in vkeys.iter().enumerate() {
            let rank = sorted.iter().position(|s| s == k).unwrap_or(0);
            if rank != pos {
                return Err(refused(
                    at,
                    &format!(
                        "face 0: block {} claims position {pos}, its hash ranks {rank}",
                        utf16_prefix(k, 12)
                    ),
                ));
            }
        }
        Ok(blocks)
    }

    fn seal_sort(&self, idxs: Vec<usize>) -> Vec<usize> {
        stable_sort(idxs, &|a, b| js_cmp(self.seal_key(*a), self.seal_key(*b)))
    }

    fn set_first_location(&mut self, blocks: &[usize; 9]) {
        for (position, &i) in blocks.iter().enumerate() {
            self.arena[i].set_location(json!({
                "faceIndex": 0, "position": position, "cubeIndex": 0, "cubeSequentialIndex": null, "level": 1,
            }));
        }
    }

    /// `validationTimestamp ?? tx.validationTimestamp ?? timestamp`, in nanoseconds (BigInt, or ms × 1e6).
    fn block_ns(&self, i: usize) -> Result<i128, String> {
        let b = &self.arena[i];
        fn nn(v: Option<&Value>) -> Option<&Value> {
            v.filter(|x| !x.is_null())
        }
        let tx_vt =
            b.tx.as_ref()
                .filter(|t| as_big(t).is_none())
                .and_then(|t| t.get("validationTimestamp"));
        let ts = nn(Some(&b.validation_timestamp))
            .or_else(|| nn(tx_vt))
            .unwrap_or(&b.timestamp);
        match as_big(ts) {
            Some(d) => d
                .parse::<i128>()
                .map_err(|_| "a block timestamp past the range this node sums".to_string()),
            None => to_i128(rnum(Some(ts)) * 1e6),
        }
    }

    fn average(&self, idxs: &[usize]) -> Result<i128, String> {
        let mut sum: i128 = 0;
        for &i in idxs {
            sum = sum
                .checked_add(self.block_ns(i)?)
                .ok_or("a timestamp sum past the range this node sums")?;
        }
        Ok(sum / idxs.len().max(1) as i128)
    }

    fn face_root(&self, blocks: &[usize; 9]) -> Result<String, String> {
        merkle(blocks.iter().map(|&i| self.arena[i].hash.clone()).collect())
    }

    /// `_sealReadyFacesNow`: seal every full face the pool holds; the count sealed.
    fn seal_ready_faces(&mut self, hook: CubeHook, emit: bool) -> Result<usize, String> {
        let pool = std::mem::take(&mut self.pool);
        let sorted = self.seal_sort(pool);
        let whole = sorted.len() / 9 * 9;
        self.pool = sorted[whole..].to_vec();
        let groups: Vec<Vec<usize>> = sorted[..whole].chunks(9).map(|c| c.to_vec()).collect();
        for g in &groups {
            let blocks = self.place_face(g, "_sealReadyFaces")?;
            self.set_first_location(&blocks);
            match self.seal_seq {
                None => {
                    for &i in &blocks {
                        self.arena[i].seal = None;
                    }
                }
                Some(s) => {
                    self.seal_seq = Some(s + 1);
                    for &i in &blocks {
                        self.arena[i].seal = Some(json!({ "s": s, "k": "r" }));
                    }
                }
            }
            let mut ops = Vec::new();
            let mut unpooled = Vec::new();
            for &i in &blocks {
                let id = self.arena[i].id_text();
                ops.push(KvOp::Put(format!("block:{id}"), self.arena[i].serialize()));
                if self.persisted_pool.contains(&id) {
                    ops.push(KvOp::Del(format!("pool:m:{id}")));
                    unpooled.push(id);
                }
            }
            if self.kv.batch(ops).is_ok() {
                for id in unpooled {
                    self.persisted_pool.remove(&id);
                }
            } else {
                self.seal_log_broken();
            }
            self.finalize_face(blocks, hook)?;
            if emit {
                for &i in &blocks {
                    if let Ok(row) = serde_json::from_str::<Value>(&self.arena[i].serialize()) {
                        if row.get("tx").is_some() {
                            self.sealed.push(row);
                        }
                    }
                }
            }
        }
        Ok(groups.len())
    }

    fn seal_until_done(&mut self, hook: CubeHook) -> Result<usize, String> {
        let mut faces = 0;
        loop {
            let n = self.seal_ready_faces(hook, false)?;
            faces += n;
            if n == 0 {
                return Ok(faces);
            }
        }
    }

    /// `_finalizeFace`: the face into its slot's next cube.
    fn finalize_face(&mut self, blocks: [usize; 9], hook: CubeHook) -> Result<(), String> {
        for (p, &i) in blocks.iter().enumerate() {
            if rtruthy_opt(self.arena[i].location.as_ref())
                && self.arena[i].set_loc_field("position", json!(p))
            {
                self.arena[i].update_coordinates();
            }
        }
        self.average(&blocks)?;
        let root = self.face_root(&blocks)?;
        let tail = &root[root.len().saturating_sub(8)..];
        let slot = (u64::from_str_radix(tail, 16).map_err(|_| "a face root that is not hex")? % 3)
            as usize;
        let k = self.slot_faces[slot].len();
        self.slot_faces[slot].push(root.clone());
        let key = format!("cube#{k}");
        if k == self.cubes.len() {
            self.cubes.push(CubeRec {
                index: k,
                faces: Vec::new(),
                id: None,
                avg: None,
                state_root: None,
            });
        }
        let cube = &mut self.cubes[k];
        cube.faces.push(FaceRec {
            index: slot,
            root,
            blocks,
        });
        if cube.faces.len() == 3 {
            let mut roots: Vec<&String> = cube.faces.iter().map(|f| &f.root).collect();
            roots.sort_by(|a, b| cmp16(a, b));
            let joined: String = roots.into_iter().map(String::as_str).collect();
            cube.id = Some(sha256_hex(joined.as_bytes())[..16].to_string());
        }
        if self.cubes[k].avg.is_none() {
            let all: Vec<usize> = self.cubes[k].faces.iter().flat_map(|f| f.blocks).collect();
            self.cubes[k].avg = Some(self.average(&all)?);
        }
        for &i in &blocks {
            if rtruthy_opt(self.arena[i].location.as_ref()) {
                let a = self.arena[i].set_loc_field("cubeIndex", json!(key));
                let b = self.arena[i].set_loc_field("cubeSequentialIndex", json!(k));
                if a || b {
                    self.arena[i].update_coordinates();
                }
            }
        }
        if !self.replaying {
            if let Some(done) = self.faces_done.as_mut() {
                let points = blocks
                    .iter()
                    .enumerate()
                    .map(|(n, &i)| {
                        let b = &self.arena[i];
                        if rtruthy_opt(b.hash.as_ref()) {
                            rstr_opt(b.hash.as_ref())
                        } else if rtruthy_opt(b.id.as_ref()) {
                            rstr_opt(b.id.as_ref())
                        } else {
                            n.to_string()
                        }
                    })
                    .collect();
                done.push(FaceDone {
                    face_index: slot,
                    cube_id: key.clone(),
                    points,
                });
            }
        }
        if self.cubes[k].faces.len() == 3 {
            self.finalize_cube(k, hook)?;
        }
        Ok(())
    }

    /// `_finalizeCube` for the `cube#k` cube `k`.
    fn finalize_cube(&mut self, k: usize, hook: CubeHook) -> Result<(), String> {
        let mut cube = std::mem::take(&mut self.cubes[k]);
        let out = self.finalize_cube_rec(&mut cube, &format!("cube#{k}"), hook);
        self.cubes[k] = cube;
        out
    }

    /// `_finalizeCube`: faces ordered by root, the cube row and its 27 block rows, the cube event. `key` is the
    /// cube's key in `this.cubes` (`cube#k`, or an agreed cube's content id), which its blocks' `cubeIndex` takes.
    fn finalize_cube_rec(
        &mut self,
        cube: &mut CubeRec,
        key: &str,
        hook: CubeHook,
    ) -> Result<(), String> {
        let seq = cube.index;
        let faces = std::mem::take(&mut cube.faces);
        let mut faces = stable_sort(faces, &|a, b| cmp16(&a.root, &b.root));
        for (n, f) in faces.iter_mut().enumerate() {
            f.index = n;
        }
        for f in &faces {
            for (pos, &i) in f.blocks.iter().enumerate() {
                if rtruthy_opt(self.arena[i].location.as_ref()) {
                    let b = &mut self.arena[i];
                    b.set_loc_field("faceIndex", json!(f.index));
                    b.set_loc_field("position", json!(pos));
                    b.set_loc_field("cubeIndex", json!(key));
                    b.set_loc_field("cubeSequentialIndex", json!(seq));
                    b.update_coordinates();
                }
            }
        }
        let roots: Vec<Option<Value>> = faces.iter().map(|f| Some(json!(f.root))).collect();
        let merkle_root = merkle(roots)?;
        cube.faces = faces;
        let avg = cube.avg.unwrap_or(seq as i128);
        let id = cube.id.clone().unwrap_or_default();
        let cube_data = json!({
            "id": id,
            "merkleRoot": merkle_root,
            "faces": cube.faces.iter().map(|f| f.index).collect::<Vec<_>>(),
            "validatorAverageTimestamp": avg.to_string(),
            "level": 1,
        });
        if self.replaying {
            return Ok(());
        }
        let mut ops = vec![KvOp::Put(
            format!("cube:{id}"),
            jsjson::stringify(&cube_data),
        )];
        for f in &cube.faces {
            for &i in &f.blocks {
                ops.push(KvOp::Put(
                    format!("block:{}", self.arena[i].id_text()),
                    self.arena[i].serialize(),
                ));
            }
        }
        if self.kv.batch(ops).is_err() {
            self.seal_log_broken();
        } else if !id.is_empty() && !merkle_root.is_empty() {
            self.cube_index.insert(id.clone(), merkle_root.clone());
            self.cube_digest_cache = None;
        }
        let mut cube_obj = cube_data.clone();
        cube_obj["index"] = json!(seq);
        let mut evt = json!({
            "cube": cube_obj,
            "cubeId": key,
            "validatorAverageTimestamp": big(avg.to_string()),
            "level": 1,
        });
        hook(&mut evt);
        if let Some(sr) = evt.get("cube").and_then(|c| c.get("stateRoot")).cloned() {
            if rtruthy(&sr) {
                let mut with = cube_data;
                with["stateRoot"] = sr.clone();
                let _ = self.kv.batch(vec![KvOp::Put(
                    format!("cube:{id}"),
                    jsjson::stringify(&with),
                )]);
            }
            cube.state_root = Some(sr);
        }
        Ok(())
    }

    /// `_persistPendingFaces`: the L2 candidate pool as `[{root, ids}]`, put only when it changed.
    fn persist_pending(&mut self) {
        let rows: Vec<Value> = self
            .pending
            .iter()
            .map(|f| {
                json!({
                    "root": f.root,
                    "ids": f.blocks.iter().map(|&i| self.arena[i].id_text()).collect::<Vec<_>>(),
                })
            })
            .collect();
        let value = jsjson::stringify(&json!(rows));
        if self.pending_written.as_deref() == Some(value.as_str()) {
            return;
        }
        if self
            .kv
            .batch(vec![KvOp::Put("pool:pendingfaces".into(), value.clone())])
            .is_ok()
        {
            self.pending_written = Some(value);
        }
    }

    /// The block rows of `blocks` that carry a `tx`, queued as `block:added` (`_emitBlocksAdded`).
    fn emit_blocks(&mut self, blocks: &[usize; 9]) {
        for &i in blocks {
            if let Ok(row) = serde_json::from_str::<Value>(&self.arena[i].serialize()) {
                if row.get("tx").is_some() {
                    self.sealed.push(row);
                }
            }
        }
    }

    /// `sealAgreedBlocks(blocks)`: seal exactly the quorum-agreed pool blocks (by id) into one face, stamped `a`,
    /// written with the members' pool keys removed in one batch, and queued for the L2 round; its blocks are queued
    /// for the state machine. `None` when fewer than nine of them are pooled here (already sealed, or incomplete).
    pub fn seal_agreed_blocks(&mut self, ids: &[String]) -> Result<Option<String>, String> {
        let mut present: Vec<usize> = Vec::new();
        let mut took: HashSet<String> = HashSet::new();
        for id in ids {
            let own = self
                .pool
                .iter()
                .copied()
                .find(|&i| &self.arena[i].id_text() == id);
            if let Some(i) = own {
                if took.insert(id.clone()) {
                    present.push(i);
                }
            }
        }
        let sorted = self.seal_sort(present);
        if sorted.len() < 9 {
            return Ok(None);
        }
        let blocks = self.place_face(&sorted[..9], "sealAgreedBlocks")?;
        self.set_first_location(&blocks);
        match self.seal_seq {
            None => {
                for &i in &blocks {
                    self.arena[i].seal = None;
                }
            }
            Some(s) => {
                self.seal_seq = Some(s + 1);
                for &i in &blocks {
                    self.arena[i].seal = Some(json!({ "s": s, "k": "a" }));
                }
            }
        }
        let mut ops = Vec::new();
        let mut unpooled = Vec::new();
        for &i in &blocks {
            let id = self.arena[i].id_text();
            ops.push(KvOp::Put(format!("block:{id}"), self.arena[i].serialize()));
            if self.persisted_pool.contains(&id) {
                ops.push(KvOp::Del(format!("pool:m:{id}")));
                unpooled.push(id);
            }
        }
        if self.kv.batch(ops).is_ok() {
            for id in unpooled {
                self.persisted_pool.remove(&id);
            }
        } else {
            self.seal_log_broken();
        }
        for &i in &blocks {
            let k = self.arena[i].key();
            self.blocks.insert(k, i);
        }
        self.pool.retain(|i| !blocks.contains(i));
        let root = self.face_root(&blocks)?;
        self.pending.push(FaceRec {
            index: 0,
            root: root.clone(),
            blocks,
        });
        self.persist_pool(false);
        self.persist_pending();
        self.emit_blocks(&blocks);
        Ok(Some(root))
    }

    /// An agreed cube from three faces (`new Cube()` + `addFace` × 3): its sequential index is the cubes held, its
    /// id the content id, its average over all 27 blocks.
    fn agreed_cube(&self, faces: Vec<FaceRec>) -> Result<CubeRec, String> {
        let mut roots: Vec<&String> = faces.iter().map(|f| &f.root).collect();
        roots.sort_by(|a, b| cmp16(a, b));
        let joined: String = roots.into_iter().map(String::as_str).collect();
        let all: Vec<usize> = faces.iter().flat_map(|f| f.blocks).collect();
        Ok(CubeRec {
            index: self.cubes_len(),
            id: Some(sha256_hex(joined.as_bytes())[..16].to_string()),
            avg: Some(self.average(&all)?),
            faces,
            state_root: None,
        })
    }

    /// `sealAgreedCube(faces)`: a cube from exactly the quorum-agreed three pending faces (by merkle root), its
    /// place in the seal log stamped `c` on all 27 members, keyed and persisted by its content id. The cube's id,
    /// or `None` when fewer than three of them are pending here.
    pub fn seal_agreed_cube(
        &mut self,
        roots: &[String],
        hook: CubeHook,
    ) -> Result<Option<String>, String> {
        let mut present: Vec<usize> = Vec::new();
        for r in roots {
            if let Some(at) = self.pending.iter().position(|f| &f.root == r) {
                if !present.contains(&at) {
                    present.push(at);
                }
            }
            if present.len() == 3 {
                break;
            }
        }
        if present.len() < 3 {
            return Ok(None);
        }
        let faces: Vec<FaceRec> = present.iter().map(|&at| self.pending[at].clone()).collect();
        if let Some(c) = self.seal_seq {
            let members: Vec<usize> = faces.iter().flat_map(|f| f.blocks).collect();
            let all_agreed = members.iter().all(|&i| {
                self.arena[i].seal.as_ref().is_some_and(|st| {
                    st.get("k").and_then(Value::as_str) == Some("a") && st.get("c").is_none()
                })
            });
            if all_agreed {
                self.seal_seq = Some(c + 1);
                for &i in &members {
                    if let Some(Value::Object(m)) = self.arena[i].seal.as_mut() {
                        m.insert("c".into(), json!(c));
                    }
                }
            } else {
                for &i in &members {
                    self.arena[i].seal = None;
                }
                self.seal_log_broken();
            }
        }
        let mut cube = self.agreed_cube(faces)?;
        let sealed: HashSet<String> = cube.faces.iter().map(|f| f.root.clone()).collect();
        self.pending.retain(|f| !sealed.contains(&f.root));
        self.persist_pending();
        let id = cube.id.clone().unwrap_or_default();
        self.finalize_cube_rec(&mut cube, &id, hook)?;
        self.agreed.push(cube);
        Ok(Some(id))
    }

    /// `_rehydratePools`: the boot.
    fn rehydrate(&mut self) {
        let mut saved: Vec<String> = Vec::new();
        if let Ok(rows) = self.kv.scan("pool:m:", "pool:m;") {
            for (k, _) in rows {
                let id = k["pool:m:".len()..].to_string();
                self.persisted_pool.insert(id.clone());
                saved.push(id);
            }
        }
        if let Ok(Some(raw)) = self.kv.get("pool:membership") {
            self.legacy_pool_key = true;
            match jsjson::parse(&raw) {
                Ok(Value::Array(a)) => {
                    saved.extend(a.into_iter().filter_map(|v| v.as_str().map(String::from)))
                }
                Ok(Value::String(s)) => saved.extend(s.chars().map(String::from)),
                _ => {}
            }
        }
        let pooled_ids: HashSet<String> = saved.iter().cloned().collect();
        let (mut legacy_keyed, mut untyped, mut rows) = (0u64, 0u64, 0u64);
        let mut doomed: Vec<String> = Vec::new();
        let mut stamped: Vec<Block> = Vec::new();
        let mut err: Option<String> = None;
        let now = self.now_ms();
        let cache_on = self.adopted.max_blocks() > 0;
        let mut adopted_cache = AdoptedBlockCache::new(self.adopted.max_cubes());
        let mut adopted_count = 0usize;
        let mut local_anchor_keys = Vec::new();
        let mut evicted_adopted_aks: Vec<String> = Vec::new();
        let mut evicted_cube_members: HashMap<String, Vec<String>> = HashMap::new();
        let mut adopted_by_cube: HashMap<String, Vec<String>> = HashMap::new();
        let _ = self.kv.for_each("block:", "block;", &mut |key, text| {
            rows += 1;
            let Ok(b) = jsjson::parse(text) else {
                err.get_or_insert_with(|| "an unreadable block row".into());
                return true;
            };
            let tx = if b.is_object() { b.get("tx") } else { None };
            let Some(body) = consensus_body(tx) else {
                untyped += 1;
                doomed.push(key.to_string());
                return true;
            };
            let tx = tx.unwrap();
            let akey = (tx.get("type").and_then(Value::as_str) == Some("anchor")
                && truthy_opt(tx.get("event"))
                && truthy_opt(tx.get("hash")))
            .then(|| format!("{}:{}", str_opt(tx.get("event")), str_opt(tx.get("hash"))));
            let is_adopted = b.get("adopted") == Some(&Value::Bool(true));
            if !is_adopted {
                if let Some(ak) = &akey {
                    local_anchor_keys.push(ak.clone());
                }
            }
            let id = &key["block:".len()..];
            if id != content_id_of(&body) {
                legacy_keyed += 1;
            }
            if err.is_some() {
                return true;
            }
            if truthy_opt(b.get("seal")) {
                if pooled_ids.contains(id) {
                    err = Some(format!("row {id} is both stamped and pooled"));
                    return true;
                }
                match Block::deserialize(text, now) {
                    Ok(x) => stamped.push(x),
                    Err(_) => err = Some(format!("stamped row {id} does not deserialize")),
                }
            } else if is_adopted {
                adopted_count += 1;
                if let Some(cid) = b
                    .get("location")
                    .and_then(|l| l.get("cubeIndex"))
                    .and_then(Value::as_str)
                {
                    adopted_by_cube
                        .entry(cid.to_string())
                        .or_default()
                        .push(id.to_string());
                }
                if cache_on {
                    match Block::deserialize(text, now) {
                        Ok(x) => {
                            let k = x.key();
                            let (ev_aks, ev_cubes) = adopted_cache.insert(k, x, akey);
                            evicted_adopted_aks.extend(ev_aks);
                            for (cid, mems) in ev_cubes {
                                evicted_cube_members.insert(cid, mems);
                            }
                        }
                        Err(_) => err = Some(format!("adopted row {id} does not deserialize")),
                    }
                } else if let Some(ak) = akey {
                    evicted_adopted_aks.push(ak);
                }
            } else if !pooled_ids.contains(id) {
                err = Some(format!("row {id} is sealed with no stamp"));
            }
            true
        });
        for ak in local_anchor_keys {
            self.local_anchor_keys.insert(ak.clone());
            self.anchor_keys.insert(ak);
        }
        for (_, _, _, ak) in adopted_cache.entries.values() {
            if let Some(ak) = ak {
                self.anchor_keys.insert(ak.clone());
            }
        }
        // Any adopted cube whose members are not all resident in RAM gets a compact `cmem:<cid>` index on disk
        // (zero extra rows written when all adopted cubes fit in the RAM cache, preserving JS parity).
        if !evicted_adopted_aks.is_empty() || !evicted_cube_members.is_empty() || !cache_on {
            let mut backfill: Vec<KvOp> = Vec::new();
            for ak in evicted_adopted_aks {
                if !self.anchor_keys.contains(&ak)
                    && self.kv.get(&format!("akey:{ak}")).ok().flatten().is_none()
                {
                    backfill.push(KvOp::Put(format!("akey:{ak}"), "1".into()));
                    if backfill.len() >= POOL_BATCH {
                        let _ = self.kv.batch(std::mem::take(&mut backfill));
                    }
                }
            }
            for (cid, mems) in adopted_by_cube {
                if mems.len() == BLOCKS_PER_CUBE
                    && adopted_cache
                        .by_cube
                        .get(&cid)
                        .map_or(true, |v| v.len() < BLOCKS_PER_CUBE)
                    && self.kv.get(&format!("cmem:{cid}")).ok().flatten().is_none()
                {
                    backfill.push(KvOp::Put(format!("cmem:{cid}"), mems.join(",")));
                    if backfill.len() >= POOL_BATCH {
                        let _ = self.kv.batch(std::mem::take(&mut backfill));
                    }
                }
            }
            if !backfill.is_empty() {
                let _ = self.kv.batch(backfill);
            }
        }
        for key in &doomed {
            let _ = self.kv.batch(vec![KvOp::Del(key.clone())]);
            let id = &key["block:".len()..];
            self.blocks.remove(id);
            if let Some((_, Some(ak))) = adopted_cache.remove(id) {
                if !self.local_anchor_keys.contains(&ak) {
                    self.anchor_keys.remove(&ak);
                }
            }
        }
        let _ = self.kv.for_each("cube:", "cube;", &mut |_, v| {
            if let Ok(c) = jsjson::parse(v) {
                if let (Some(id), Some(root)) = (c.get("id"), c.get("merkleRoot")) {
                    if truthy(id) && truthy(root) {
                        self.cube_index.insert(js_string(id), js_string(root));
                    }
                }
            }
            true
        });
        self.cube_digest_cache = None;
        if err.is_none() && untyped > 0 {
            err = Some(format!("{untyped} untyped row(s) deleted"));
        }
        if err.is_none() && legacy_keyed > 0 {
            err = Some(format!("{legacy_keyed} row(s) keyed by an envelope hash"));
        }
        if let Ok(rows) = self.kv.scan("evicted:", "evicted;") {
            for (k, _) in rows {
                self.evicted.insert(k["evicted:".len()..].to_string());
            }
        }
        let mut have: HashSet<String> = HashSet::new();
        for id in &saved {
            if !have.insert(id.clone()) {
                continue;
            }
            if let Some(i) = self.load_block(id) {
                self.pool.push(i);
            }
        }
        let stamped: Vec<usize> = stamped.into_iter().map(|b| self.push_block(b)).collect();
        let mut plan = None;
        if err.is_none() {
            match self.plan_replay(&stamped) {
                Ok(p) => plan = Some(p),
                Err(e) => err = Some(e),
            }
        }
        if let (None, Some(events)) = (&err, plan) {
            let n = events.len() as u64;
            match self.replay_seals(events) {
                Ok(()) => {
                    for k in self.blocks.keys() {
                        if adopted_cache.remove(k).is_some() {
                            adopted_count = adopted_count.saturating_sub(1);
                        }
                    }
                    self.adopted = adopted_cache;
                    self.adopted_block_count = adopted_count;
                    self.seal_seq = Some(n);
                    self.replay = Some(Replay {
                        ok: true,
                        reason: None,
                        seals: Some(n),
                        cubes: Some(self.cubes_len()),
                        rows,
                    });
                }
                Err(e) => err = Some(format!("replay failed: {e}")),
            }
        }
        if let Some(reason) = err {
            self.cubes.clear();
            self.agreed.clear();
            self.pending.clear();
            self.adopted.clear();
            self.adopted_block_count = 0;
            self.slot_faces = [Vec::new(), Vec::new(), Vec::new()];
            let keep: HashSet<String> = self.pool.iter().map(|&i| self.arena[i].key()).collect();
            self.blocks.retain(|k, _| keep.contains(k));
            self.seal_seq = None;
            self.replay = Some(Replay {
                ok: false,
                reason: Some(reason),
                seals: None,
                cubes: None,
                rows,
            });
        }
        self.persist_pool(false);
        self.restore_pending();
    }

    /// The boot's `pool:pendingfaces` read: a replayed log already holds the pending faces, from the stamps, so the
    /// list is only read when the log was not replayed. A face whose nine bodies are not all here is dropped,
    /// never sealed short.
    fn restore_pending(&mut self) {
        let Ok(Some(raw)) = self.kv.get("pool:pendingfaces") else {
            return;
        };
        self.pending_written = Some(raw.clone());
        if self.replay.as_ref().is_some_and(|r| r.ok) {
            return;
        }
        let Ok(Value::Array(rows)) = jsjson::parse(&raw) else {
            return;
        };
        let mut have: HashSet<String> = self.pending.iter().map(|f| f.root.clone()).collect();
        for row in rows {
            let ids: Vec<String> = row
                .get("ids")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let got: Vec<usize> = ids.iter().filter_map(|id| self.load_block(id)).collect();
            if got.len() != 9 {
                continue;
            }
            let sorted = self.seal_sort(got);
            let Ok(blocks) = self.place_face(&sorted, "pending faces") else {
                continue;
            };
            let Ok(root) = self.face_root(&blocks) else {
                continue;
            };
            if have.insert(root.clone()) {
                self.pending.push(FaceRec {
                    index: 0,
                    root,
                    blocks,
                });
            }
        }
    }

    /// `_planReplay`: the stamps in counter order, or why they are not a log.
    fn plan_replay(&self, stamped: &[usize]) -> Result<Vec<ReplayEvent>, String> {
        let mut faces: Vec<(u64, Vec<usize>)> = Vec::new();
        let mut face_at: HashMap<u64, usize> = HashMap::new();
        let mut cubes: Vec<(u64, Vec<usize>)> = Vec::new();
        let mut cube_at: HashMap<u64, usize> = HashMap::new();
        for &i in stamped {
            let b = &self.arena[i];
            let id = b.id_text();
            let st = b
                .seal
                .as_ref()
                .filter(|s| s.is_object() && as_big(s).is_none());
            let s = st
                .and_then(|st| is_safe_int(st.get("s")))
                .filter(|s| *s >= 0.0);
            let k = st.and_then(|st| st.get("k")).and_then(Value::as_str);
            let (Some(st), Some(s), Some(k @ ("r" | "a"))) = (st, s, k) else {
                return Err(format!("block {id}: malformed stamp"));
            };
            if let Some(c) = st.get("c") {
                match is_safe_int(Some(c)).filter(|c| *c >= 0.0) {
                    Some(c) if k == "a" => {
                        let c = c as u64;
                        let at = *cube_at.entry(c).or_insert_with(|| {
                            cubes.push((c, Vec::new()));
                            cubes.len() - 1
                        });
                        cubes[at].1.push(i);
                    }
                    _ => return Err(format!("block {id}: malformed cube stamp")),
                }
            }
            let s = s as u64;
            let at = *face_at.entry(s).or_insert_with(|| {
                faces.push((s, Vec::new()));
                faces.len() - 1
            });
            faces[at].1.push(i);
        }
        let kc = |i: usize| {
            let st = self.arena[i].seal.as_ref().unwrap();
            (
                st.get("k")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                st.get("c").and_then(Value::as_f64),
            )
        };
        for (s, g) in &faces {
            if g.len() != 9 {
                return Err(format!("face {s}: {} of 9 rows", g.len()));
            }
            let first = kc(g[0]);
            if g.iter().any(|&i| kc(i) != first) {
                return Err(format!("face {s}: its rows disagree on kind or cube"));
            }
        }
        let mut cube_faces: HashMap<u64, Vec<u64>> = HashMap::new();
        for (c, g) in &cubes {
            if face_at.contains_key(c) {
                return Err(format!("counter {c} is both a face and a cube"));
            }
            if g.len() != 27 {
                return Err(format!("cube {c}: {} of 27 rows", g.len()));
            }
            let mut ss: Vec<u64> = g
                .iter()
                .map(|&i| {
                    self.arena[i]
                        .seal
                        .as_ref()
                        .and_then(|st| st.get("s"))
                        .and_then(Value::as_f64)
                        .unwrap_or(0.0) as u64
                })
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            ss.sort_unstable();
            if ss.len() != 3 {
                return Err(format!("cube {c}: {} faces", ss.len()));
            }
            if ss[2] >= *c {
                return Err(format!("cube {c} holds face {}, sealed after it", ss[2]));
            }
            cube_faces.insert(*c, ss);
        }
        let n = (faces.len() + cubes.len()) as u64;
        let mut events = Vec::new();
        for i in 0..n {
            if let Some(&at) = face_at.get(&i) {
                let g = faces[at].1.clone();
                events.push(ReplayEvent::Face(kc(g[0]).0, g));
            } else if let Some(ss) = cube_faces.get(&i) {
                events.push(ReplayEvent::Cube(i, ss.clone()));
            } else {
                return Err(format!("counter {i} missing from 0..{}", n - 1));
            }
        }
        Ok(events)
    }

    /// `_replaySeals`: each local face through the same seal code, writing nothing.
    fn replay_seals(&mut self, events: Vec<ReplayEvent>) -> Result<(), String> {
        self.replaying = true;
        let out = (|| {
            let mut quiet = |_: &mut Value| {};
            // s -> the agreed face's root, until the cube that takes it
            let mut agreed: HashMap<u64, String> = HashMap::new();
            for ev in events {
                match ev {
                    ReplayEvent::Face(kind, g) => {
                        let s = g
                            .first()
                            .and_then(|&i| self.arena[i].seal.as_ref())
                            .and_then(|st| st.get("s"))
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0) as u64;
                        for &i in &g {
                            let k = self.arena[i].key();
                            self.blocks.insert(k, i);
                        }
                        let sorted = self.seal_sort(g);
                        let blocks = self.place_face(&sorted, "seal log replay")?;
                        self.set_first_location(&blocks);
                        if kind == "r" {
                            self.finalize_face(blocks, &mut quiet)?;
                        } else {
                            let root = self.face_root(&blocks)?;
                            agreed.insert(s, root.clone());
                            self.pending.push(FaceRec {
                                index: 0,
                                root,
                                blocks,
                            });
                        }
                    }
                    ReplayEvent::Cube(c, ss) => {
                        let mut roots = Vec::new();
                        for s in &ss {
                            match agreed.remove(s) {
                                Some(r) => roots.push(r),
                                None => {
                                    return Err(format!("cube {c}: a face is not an agreed face"))
                                }
                            }
                        }
                        let faces: Vec<FaceRec> = roots
                            .iter()
                            .filter_map(|r| self.pending.iter().find(|f| &f.root == r).cloned())
                            .collect();
                        if faces.len() != 3 {
                            return Err(format!("cube {c}: a face is not an agreed face"));
                        }
                        self.pending.retain(|f| !roots.contains(&f.root));
                        let mut cube = self.agreed_cube(faces)?;
                        let id = cube.id.clone().unwrap_or_default();
                        self.finalize_cube_rec(&mut cube, &id, &mut quiet)?;
                        self.agreed.push(cube);
                    }
                }
            }
            Ok(())
        })();
        self.replaying = false;
        out
    }

    /// The anchor tx a canonical row mints (`{type, event, hash, ts, xid, nonce, prior?}`).
    fn anchor_tx(a: &Value) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!("anchor"));
        m.insert(
            "event".into(),
            a.get("event").cloned().unwrap_or(Value::Null),
        );
        m.insert("hash".into(), a.get("hash").cloned().unwrap_or(Value::Null));
        m.insert(
            "ts".into(),
            a.get("ts")
                .filter(|t| !t.is_null())
                .cloned()
                .unwrap_or(json!(0)),
        );
        m.insert("xid".into(), a.get("xid").cloned().unwrap_or(Value::Null));
        if let Some(n) = a.get("nonce") {
            m.insert("nonce".into(), n.clone());
        }
        if let Some(p @ Value::String(_)) = a.get("prior") {
            m.insert("prior".into(), p.clone());
        }
        Value::Object(m)
    }

    fn row_key(a: &Value) -> Option<String> {
        if !truthy(a) || !truthy_opt(a.get("event")) || !truthy_opt(a.get("hash")) {
            return None;
        }
        Some(format!(
            "{}:{}",
            str_opt(a.get("event")),
            str_opt(a.get("hash"))
        ))
    }

    fn typed(a: &Value) -> bool {
        matches!(a.get("xid"), Some(Value::String(x)) if !x.is_empty())
    }

    fn by_hash_then_event(x: &Value, y: &Value) -> Ordering {
        js_cmp(x.get("hash"), y.get("hash")).then_with(|| js_cmp(x.get("event"), y.get("event")))
    }

    /// `rebuildFromAnchors(anchors)`: wipe the block, cube and pool keyspaces and rebuild them from the canonical
    /// anchor set, carrying over every non-anchor row; refused when it would empty a ledger that holds blocks.
    pub fn rebuild(&mut self, anchors: &Value, hook: CubeHook) -> Result<Value, String> {
        let out = self.rebuild_inner(anchors, hook);
        self.rebuilding = false;
        out
    }

    fn rebuild_inner(&mut self, anchors: &Value, hook: CubeHook) -> Result<Value, String> {
        let empty = Vec::new();
        let list = anchors.as_array().unwrap_or(&empty);
        let held = self.blocks.len() + self.adopted_block_count + self.pool.len();
        if held > 0 {
            let (mut would, mut du, mut dr, mut de) = (0u64, 0u64, 0u64, 0u64);
            let mut keys = HashSet::new();
            for a in list {
                let Some(k) = Self::row_key(a) else { continue };
                if !keys.insert(k) {
                    continue;
                }
                if self.is_evicted_row(a) {
                    de += 1;
                    continue;
                }
                if !Self::typed(a) {
                    du += 1;
                    continue;
                }
                match Block::from_transaction(&Self::anchor_tx(a)) {
                    Ok(_) => would += 1,
                    Err(_) => dr += 1,
                }
            }
            if would == 0 {
                let reason = format!("refusing to rebuild: the {} anchor(s) offered rebuild to 0 blocks ({du} untyped, {dr} rejected) while this ledger holds {held} — that is a wipe, not a rebuild. This node requires anchors typed by their xid; ask the broker for the epoch-scoped feed (?from_epoch=1) or check ledger_capabilities.requires_typed_anchors first.", list.len());
                return Ok(json!({
                    "refused": "would-empty-the-chain", "reason": reason, "requested": list.len(), "would_rebuild": 0,
                    "untyped": du, "rejected": dr, "evicted_skipped": de, "blocks_held": held, "anchors": [],
                    "faces_sealed": 0, "wiped": 0, "cubes": self.cubes_len(),
                }));
            }
        }
        self.clear_cursor()?;
        let mut preserved: Vec<Block> = Vec::new();
        let (mut wiped, mut evicted_skipped) = (0u64, 0u64);
        let now = self.now_ms();
        let evicted = &self.evicted;
        let _ = self.kv.for_each("block:", "block;", &mut |_, text| {
            wiped += 1;
            let Ok(raw) = jsjson::parse(text) else {
                return true;
            };
            let tx = if truthy(&raw) { raw.get("tx") } else { None };
            let Some(tx) = tx.filter(|t| truthy(t)) else {
                return true;
            };
            if tx.get("type").and_then(Value::as_str) == Some("anchor") {
                return true;
            }
            if content_key(Some(tx)).is_some_and(|rk| evicted.contains(&rk)) {
                evicted_skipped += 1;
                return true;
            }
            let Ok(mut b) = Block::deserialize(text, now) else {
                return true;
            };
            if let Some(own) = block_ts_nanos(&raw) {
                b.timestamp = big(own);
            }
            b.seal = None;
            preserved.push(b);
            true
        });
        let preserved = stable_sort(preserved, &|a, b| js_cmp(a.id.as_ref(), b.id.as_ref()));
        self.rebuilding = true;
        self.arena.clear();
        self.blocks.clear();
        self.adopted.clear();
        self.adopted_block_count = 0;
        self.cube_index.clear();
        self.cube_digest_cache = None;
        self.cubes.clear();
        self.agreed.clear();
        self.pending.clear();
        self.pool.clear();
        self.anchor_keys.clear();
        self.local_anchor_keys.clear();
        self.slot_faces = [Vec::new(), Vec::new(), Vec::new()];
        for (lo, hi) in [
            ("block:", "block;"),
            ("cube:", "cube;"),
            ("pool:", "pool;"),
            ("akey:", "akey;"),
            ("cmem:", "cmem;"),
        ] {
            let _ = clear_range(&mut self.kv, lo, hi);
        }
        self.persisted_pool.clear();
        self.legacy_pool_key = false;
        self.pending_written = None;
        self.seal_seq = Some(0);
        let mut seen = HashSet::new();
        let mut uniq: Vec<&Value> = Vec::new();
        for a in list {
            let Some(k) = Self::row_key(a) else { continue };
            if !seen.insert(k) {
                continue;
            }
            if self.is_evicted_row(a) {
                evicted_skipped += 1;
                continue;
            }
            uniq.push(a);
        }
        let uniq = stable_sort(uniq, &|x, y| Self::by_hash_then_event(x, y));
        let (mut untyped, mut rejected, mut rebuilt) = (0u64, 0u64, 0u64);
        let mut rebuilt_ids = HashSet::new();
        for a in uniq {
            if !Self::typed(a) {
                untyped += 1;
                continue;
            }
            let Ok(mut b) = Block::from_transaction(&Self::anchor_tx(a)) else {
                rejected += 1;
                continue;
            };
            let rk = Self::row_key(a).unwrap_or_default();
            self.local_anchor_keys.insert(rk.clone());
            self.anchor_keys.insert(rk);
            rebuilt += 1;
            b.timestamp = big(anchor_ts_nanos(a.get("ts")));
            let k = b.key();
            let i = self.push_block(b);
            self.blocks.insert(k.clone(), i);
            self.pool.push(i);
            rebuilt_ids.insert(k);
        }
        let n_preserved = preserved.len();
        let mut readmit: Vec<KvOp> = Vec::new();
        for b in preserved {
            let k = b.key();
            if self.blocks.contains_key(&k) {
                continue;
            }
            readmit.push(KvOp::Put(format!("block:{}", b.id_text()), b.serialize()));
            let i = self.push_block(b);
            self.blocks.insert(k, i);
            self.pool.push(i);
            if readmit.len() >= POOL_BATCH {
                let _ = self.kv.batch(std::mem::take(&mut readmit));
            }
        }
        if !readmit.is_empty() {
            let _ = self.kv.batch(readmit);
        }
        let faces = self.seal_until_done(hook)?;
        self.rebuilding = false;
        let fresh: Vec<usize> = self
            .pool
            .iter()
            .copied()
            .filter(|&i| rebuilt_ids.contains(&self.arena[i].key()))
            .collect();
        self.write_pooled_rows(&fresh);
        self.persist_pool(false);
        Ok(json!({
            "anchors": rebuilt, "untyped": untyped, "rejected": rejected, "evicted_skipped": evicted_skipped,
            "blocks": self.blocks.len(), "wiped": wiped, "preserved": n_preserved, "faces_sealed": faces,
            "cubes": self.cubes_len(), "pooled": self.pool.len(),
        }))
    }

    /// `appendFromAnchors(anchors)`: mint the anchors this ledger does not hold, seal what fills a face, and
    /// write the new rows.
    pub fn append(&mut self, anchors: &Value, hook: CubeHook) -> Result<Value, String> {
        let empty = Vec::new();
        let list = anchors.as_array().unwrap_or(&empty);
        let (mut held, mut untyped, mut rejected, mut evicted_skipped) = (0u64, 0u64, 0u64, 0u64);
        let mut seen = HashSet::new();
        let mut fresh: Vec<(&Value, Block)> = Vec::new();
        for a in list {
            let Some(k) = Self::row_key(a) else { continue };
            if !seen.insert(k.clone()) {
                continue;
            }
            if self.is_evicted_row(a) {
                evicted_skipped += 1;
                continue;
            }
            if self.has_anchor_key(&k) {
                held += 1;
                continue;
            }
            if !Self::typed(a) {
                untyped += 1;
                continue;
            }
            let Ok(mut b) = Block::from_transaction(&Self::anchor_tx(a)) else {
                rejected += 1;
                continue;
            };
            b.timestamp = big(anchor_ts_nanos(a.get("ts")));
            if self.has_block(&b.key()) {
                held += 1;
                continue;
            }
            fresh.push((a, b));
        }
        let fresh = stable_sort(fresh, &|x, y| Self::by_hash_then_event(x.0, y.0));
        if fresh.is_empty() && self.pool.len() < 9 {
            return Ok(json!({
                "appended": 0, "held": held, "untyped": untyped, "rejected": rejected,
                "evicted_skipped": evicted_skipped, "blocks": self.blocks_len(), "faces_sealed": 0,
                "cubes": self.cubes_len(), "cubes_new": 0, "persisted_new": 0, "pooled": self.pool.len(),
            }));
        }
        let mut kept = Vec::new();
        for (a, b) in fresh {
            if self.has_anchor_key(&Self::row_key(a).unwrap_or_default())
                || self.has_block(&b.key())
            {
                held += 1;
            } else {
                kept.push((a, b));
            }
        }
        let pooled_before: Vec<usize> = self.pool.clone();
        let mut durable: HashSet<String> = HashSet::new();
        for &i in &pooled_before {
            if let Ok(Some(_)) = self.kv.get(&format!("block:{}", self.arena[i].id_text())) {
                durable.insert(self.arena[i].key());
            }
        }
        let appended = kept.len();
        let mut fresh_ids: Vec<String> = Vec::new();
        for (a, b) in kept {
            let rk = Self::row_key(a).unwrap_or_default();
            self.local_anchor_keys.insert(rk.clone());
            self.anchor_keys.insert(rk);
            let k = b.key();
            let i = self.push_block(b);
            self.blocks.insert(k.clone(), i);
            self.pool.push(i);
            fresh_ids.push(k);
        }
        let cubes_before = self.cubes_len();
        let faces = self.seal_until_done(hook)?;
        let left: HashSet<String> = self.pool.iter().map(|&i| self.arena[i].key()).collect();
        let fresh_set: HashSet<&String> = fresh_ids.iter().collect();
        let before: HashSet<String> = pooled_before.iter().map(|&i| self.arena[i].key()).collect();
        let unwritten: Vec<usize> = self
            .pool
            .iter()
            .copied()
            .filter(|&i| {
                let k = self.arena[i].key();
                fresh_set.contains(&k) || (before.contains(&k) && !durable.contains(&k))
            })
            .collect();
        let mut persisted_new = self.write_pooled_rows(&unwritten);
        self.persist_pool(false);
        for &i in &pooled_before {
            let k = self.arena[i].key();
            if !left.contains(&k) && !durable.contains(&k) {
                persisted_new += 1;
            }
        }
        persisted_new += fresh_ids.iter().filter(|k| !left.contains(*k)).count();
        Ok(json!({
            "appended": appended, "held": held, "untyped": untyped, "rejected": rejected,
            "evicted_skipped": evicted_skipped, "blocks": self.blocks_len(), "faces_sealed": faces,
            "cubes": self.cubes_len(), "cubes_new": self.cubes_len() - cubes_before,
            "persisted_new": persisted_new, "pooled": self.pool.len(),
        }))
    }

    /// `evict(key, reason)`: record the content key for good, delete every row carrying it, and drop it from
    /// the pool and the anchor keys. `at` is the ISO time recorded with it.
    pub fn evict(&mut self, key: &str, reason: &str, at: &str) -> Value {
        if key.is_empty() {
            return json!({ "evicted": false, "rows_deleted": 0 });
        }
        self.evicted.insert(key.to_string());
        let _ = self.kv.batch(vec![
            KvOp::Put(
                format!("evicted:{key}"),
                jsjson::stringify(&json!({ "reason": reason, "at": at })),
            ),
            KvOp::Del(format!("akey:{key}")),
        ]);
        self.anchor_keys.remove(key);
        self.local_anchor_keys.remove(key);
        let mut doomed = Vec::new();
        let mut stamped_gone = false;
        let _ = self.kv.for_each("block:", "block;", &mut |k, v| {
            if let Ok(raw) = jsjson::parse(v) {
                let tx = if truthy(&raw) { raw.get("tx") } else { None };
                if content_key(tx).as_deref() == Some(key) {
                    doomed.push(k["block:".len()..].to_string());
                    if truthy_opt(raw.get("seal")) {
                        stamped_gone = true;
                    }
                }
            }
            true
        });
        if stamped_gone {
            self.seal_log_broken();
        }
        let mut rows = 0u64;
        for id in doomed {
            if self
                .kv
                .batch(vec![KvOp::Del(format!("block:{id}"))])
                .is_ok()
            {
                rows += 1;
            }
            self.blocks.remove(&id);
            if self.adopted.remove(&id).is_some() {
                self.adopted_block_count = self.adopted_block_count.saturating_sub(1);
            }
        }
        let arena = &self.arena;
        self.blocks
            .retain(|_, i| content_key_held(arena[*i].tx.as_ref()).as_deref() != Some(key));
        self.adopted
            .retain(|b| content_key_held(b.tx.as_ref()).as_deref() != Some(key));
        let before = self.pool.len();
        self.pool
            .retain(|i| content_key_held(arena[*i].tx.as_ref()).as_deref() != Some(key));
        if before != self.pool.len() {
            self.persist_pool(false);
        }
        json!({ "evicted": true, "rows_deleted": rows, "pooled": self.pool.len() })
    }
}

/// `_forgedKey(tx)`: where a refused forgery is recorded, from its own bytes, never under the xid it claims.
pub fn forged_key(tx: &Value) -> String {
    let field = |k: &str| {
        tx.get(k)
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null)
    };
    let body = micromine_body(tx).unwrap_or(Value::Null);
    let material = jsjson::stringify(&json!({
        "xid": field("xid"), "nonce": field("nonce"), "type": field("type"), "body": body,
    }));
    format!("forged:{}", sha256_hex(material.as_bytes()))
}

/// What `addSealedBatch` returns: the faces it sealed, the pool left, and the first refusal it met. JS throws
/// that refusal after sealing, so a caller that sees one must not count `sealed_faces`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBatch {
    pub sealed_faces: usize,
    pub pooled: usize,
    pub error: Option<String>,
}

/// Signature check for `addSealedBatch`: `Some(false)` when the sender's key resolves and the signature does
/// not verify, `None` when no key resolves.
pub type SigCheck<'a> = &'a dyn Fn(&Value) -> Option<bool>;

impl<K: Kv> Ledger<K> {
    /// The pooled blocks' ids, in pool order.
    pub fn pool_ids(&self) -> Vec<String> {
        self.pool.iter().map(|&i| self.arena[i].id_text()).collect()
    }

    /// `addSealedBatch(txs, { validationTimestamp })` under the legacy local seal: pool each tx's block and
    /// seal every full nine. `verify` is given only when the ledger has an identity (`this.xid`); `at` is the
    /// ISO time an eviction records. `Err` is the batch-wide throw of a bad signature.
    pub fn add_sealed_batch(
        &mut self,
        txs: &[Value],
        vt: Option<&Value>,
        verify: Option<SigCheck>,
        at: &str,
        hook: CubeHook,
    ) -> Result<SealedBatch, String> {
        let mut first_error: Option<String> = None;
        for tx in txs {
            let ckey = content_key(Some(tx));
            let xkey = tx
                .get("xid")
                .and_then(Value::as_str)
                .map(|x| format!("xid:{x}"));
            if ckey.as_ref().is_some_and(|k| self.evicted.contains(k))
                || xkey.as_ref().is_some_and(|k| self.evicted.contains(k))
            {
                continue;
            }
            let mut inserted_akey: Option<String> = None;
            if tx.get("type").and_then(Value::as_str) == Some("anchor")
                && truthy_opt(tx.get("event"))
                && truthy_opt(tx.get("hash"))
            {
                let akey = format!("{}:{}", js_string(&tx["event"]), js_string(&tx["hash"]));
                if self.has_anchor_key(&akey) {
                    continue;
                }
                self.local_anchor_keys.insert(akey.clone());
                self.anchor_keys.insert(akey.clone());
                inserted_akey = Some(akey);
            }
            if let Some(check) = verify {
                if truthy_opt(tx.get("sig"))
                    && truthy_opt(tx.get("from"))
                    && check(tx) == Some(false)
                {
                    return Err(format!(
                        "Invalid signature for transaction from {}",
                        js_string(&tx["from"])
                    ));
                }
            }
            let block = match Block::from_transaction_with(tx, vt, self.now_ms()) {
                Ok(b) => b,
                Err(e) => {
                    if let Some(k) = &ckey {
                        self.anchor_keys.remove(k);
                        self.local_anchor_keys.remove(k);
                    }
                    if e.code != Some(RefusalCode::Untyped) {
                        let ekey = if e.code == Some(RefusalCode::XidMismatch) {
                            Some(forged_key(tx))
                        } else {
                            ckey.clone()
                        };
                        if let Some(k) = ekey {
                            self.evict(&k, &e.message, at);
                        }
                    }
                    first_error.get_or_insert(e.message);
                    continue;
                }
            };
            let id = block.id_text();
            let k = block.key();
            if self.has_adopted_block(&k) || (id != k && self.has_adopted_block(&id)) {
                if let Some(ak) = &inserted_akey {
                    self.anchor_keys.remove(ak);
                    self.local_anchor_keys.remove(ak);
                }
                continue;
            }
            let already = self.pool.iter().any(|&i| self.arena[i].id_text() == id);
            let row = block.serialize();
            let i = self.push_block(block);
            self.blocks.insert(k, i);
            if already {
                continue;
            }
            self.pool.push(i);
            let _ = self.kv.batch(vec![KvOp::Put(format!("block:{id}"), row)]);
            self.persist_pool(false);
        }
        // Consensus v2: the pool is the L1 candidate a seal round agrees; a local count seals nothing.
        let sealed_faces = if self.consensus_v2 {
            0
        } else {
            self.seal_ready_faces(hook, true)?
        };
        Ok(SealedBatch {
            sealed_faces,
            pooled: self.pool.len(),
            error: first_error,
        })
    }

    /// The block rows sealed since the last call (`block:added`, in seal order): the caller applies each to the
    /// state machine (`_handleLedgerBlock`). A canonical rebuild or append seals quietly and adds none.
    pub fn take_sealed(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.sealed)
    }

    /// Keep each `face:complete` from now on, for [`Ledger::take_faces`].
    pub fn collect_faces(&mut self) {
        self.faces_done.get_or_insert_with(Vec::new);
    }

    /// The faces sealed since the last call (none unless [`Ledger::collect_faces`] was called).
    pub fn take_faces(&mut self) -> Vec<FaceDone> {
        self.faces_done
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// `addTransaction(tx)` under the legacy local seal, for a tx this node built itself and did not sign (a
    /// contract deployment or receipt): refused as `evicted` or answered `duplicate` as JS does, else its block is
    /// pooled and every full nine sealed. `Err` is the JS throw, after the same eviction.
    pub fn add_transaction(
        &mut self,
        tx: &Value,
        at: &str,
        hook: CubeHook,
    ) -> Result<Added, String> {
        let ckey = content_key(Some(tx));
        let xkey = tx
            .get("xid")
            .and_then(Value::as_str)
            .map(|x| format!("xid:{x}"));
        if ckey.as_ref().is_some_and(|k| self.evicted.contains(k))
            || xkey.as_ref().is_some_and(|k| self.evicted.contains(k))
        {
            return Ok(Added::Evicted {
                pooled: self.pool.len(),
            });
        }
        let mut inserted_akey: Option<String> = None;
        if tx.get("type").and_then(Value::as_str) == Some("anchor")
            && truthy_opt(tx.get("event"))
            && truthy_opt(tx.get("hash"))
        {
            let akey = format!("{}:{}", js_string(&tx["event"]), js_string(&tx["hash"]));
            if self.has_anchor_key(&akey) {
                return Ok(Added::Duplicate {
                    pooled: self.pool.len(),
                });
            }
            self.local_anchor_keys.insert(akey.clone());
            self.anchor_keys.insert(akey.clone());
            inserted_akey = Some(akey);
        }
        let block = match Block::from_transaction_with(tx, None, self.now_ms()) {
            Ok(b) => b,
            Err(e) => {
                if let Some(k) = &ckey {
                    self.anchor_keys.remove(k);
                    self.local_anchor_keys.remove(k);
                }
                if e.code != Some(RefusalCode::Untyped) {
                    let ekey = if e.code == Some(RefusalCode::XidMismatch) {
                        Some(forged_key(tx))
                    } else {
                        ckey.clone()
                    };
                    if let Some(k) = ekey {
                        self.evict(&k, &e.message, at);
                    }
                }
                return Err(e.message);
            }
        };
        let id = block.id_text();
        let k = block.key();
        if self.has_adopted_block(&k) || (id != k && self.has_adopted_block(&id)) {
            if let Some(ak) = &inserted_akey {
                self.anchor_keys.remove(ak);
                self.local_anchor_keys.remove(ak);
            }
            return Ok(Added::Duplicate {
                pooled: self.pool.len(),
            });
        }
        let hash = block.hash.clone().unwrap_or(Value::Null);
        if !self.pool.iter().any(|&i| self.arena[i].id_text() == id) {
            let row = block.serialize();
            let i = self.push_block(block);
            self.pool.push(i);
            self.blocks.insert(k, i);
            let _ = self.kv.batch(vec![KvOp::Put(format!("block:{id}"), row)]);
            self.persist_pool(false);
        }
        let sealed_faces = if self.consensus_v2 {
            0
        } else {
            self.seal_ready_faces(hook, true)?
        };
        Ok(Added::Pooled {
            id,
            hash,
            pooled: self.pool.len(),
            sealed_faces,
        })
    }
}

/// What [`Ledger::add_transaction`] answered (`addTransaction`'s reply).
#[derive(Debug, Clone, PartialEq)]
pub enum Added {
    /// `{ pooled, sealedFaces: 0, evicted: true }`: the tx's content key or xid is evicted.
    Evicted { pooled: usize },
    /// `{ pooled, sealedFaces: 0, duplicate: true }`: an anchor whose `event:hash` this ledger holds.
    Duplicate { pooled: usize },
    /// `{ id, hash, pooled, sealedFaces }`.
    Pooled {
        id: String,
        hash: Value,
        pooled: usize,
        sealed_faces: usize,
    },
}

// ── canon-digest.js ──

fn canon_sha(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

/// `CANON_D0`: the digest a whole canonical set starts from.
pub fn canon_d0() -> String {
    canon_sha("xmbl-canon-v1")
}

fn join_text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(v) => js_string(v),
    }
}

/// `canonLine(seq, a)`.
pub fn canon_line(seq: f64, a: &Value) -> String {
    [
        jsjson::number_to_string(seq),
        join_text(a.get("event")),
        join_text(a.get("hash")),
        join_text(a.get("ts")),
        join_text(a.get("xid")),
        join_text(a.get("nonce")),
        join_text(a.get("prior")),
    ]
    .join("\u{1f}")
}

/// `canonStep(prev, seq, a)`.
pub fn canon_step(prev: &str, seq: f64, a: &Value) -> String {
    canon_sha(&format!("{prev}\u{1e}{}", canon_line(seq, a)))
}

/// `canonRoot(list, prev, from)`: the digest over a list numbered from `from + 1`.
pub fn canon_root(list: &Value, prev: &str, from: f64) -> String {
    let mut d = prev.to_string();
    for (i, a) in list
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        d = canon_step(&d, from + i as f64 + 1.0, a);
    }
    d
}

/// `verifyCanonRun(rows, prev, from)`: `{ok, root, to_seq}` or `{ok:false, reason}`.
pub fn verify_canon_run(rows: &Value, prev: &str, from: f64) -> Value {
    let list = rows.as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut d = prev.to_string();
    for (i, a) in list.iter().enumerate() {
        let want = from + i as f64 + 1.0;
        let seq_ok = truthy(a) && a.get("seq").and_then(Value::as_f64) == Some(want);
        if !seq_ok {
            let shown = if truthy(a) {
                str_opt(a.get("seq"))
            } else {
                js_string(a)
            };
            return json!({ "ok": false, "reason": format!("row {i} carries seq {shown} where {} was expected", jsjson::number_to_string(want)) });
        }
        if ["event", "hash", "ts"]
            .iter()
            .any(|k| !a.get(*k).is_some_and(Value::is_string))
        {
            return json!({ "ok": false, "reason": format!("row seq {} is missing event, hash or ts", jsjson::number_to_string(want)) });
        }
        d = canon_step(&d, want, a);
    }
    json!({ "ok": true, "root": d, "to_seq": from + list.len() as f64 })
}
