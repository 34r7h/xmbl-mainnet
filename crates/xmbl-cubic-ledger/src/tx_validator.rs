//! The ledger's rule for a transaction — port of `packages/cubic-ledger/src/transaction-validator.js`.
//!
//! Consensus order: 1. [`validate_shape`] (a known type with its required fields, an anchor's hash a real digest,
//! a state_diff writing only what [`state_diff_writes`] admits), 2. [`validate_xid`] (the xid micromines the type's
//! canonical body at the carried nonce). Every input is a transaction as `JSON.parse` reads it off the wire, so read
//! the text with [`xmbl_identity::jsjson::parse`]: the verdict, the message and the code are the JS ones, byte for
//! byte, for every case in `tests/vectors/tx_validator.json`. That includes JS behaviours a port would not reach on
//! its own:
//!
//! - a type is looked up by its JS `String()` (`["utxo"]` is a utxo), and compared to `"tx"`, `"anchor"` and
//!   `"state_diff"` strictly, so `["tx"]` takes the generic body and `["state_diff"]` skips the write check;
//! - an `Object.prototype` name used as a type (`constructor`, `__proto__`, …) is refused as
//!   `txType.required is not iterable`;
//! - a nonce is any JS integer, hashed as `String(nonce)` (`1e21` hashes as `"1e+21"`, `15.0` as `"15"`);
//! - the generic body drops `__proto__` keys at every level, as the JS assignments do;
//! - keys sort by UTF-16 code unit, and are walked index keys first, as `Object.keys` walks them.
//!
//! One message differs: where JS cuts a field list mid surrogate pair (`.slice(0, 120)`), Rust writes U+FFFD.
//! The type tables are `tables/tokens.json` and `tables/app-types.json`, copies of the package's own (a test holds
//! them byte-identical).
use crate::micromine::{micromine, oid_of, type_prefix};
use crate::sha256_hex;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::sync::OnceLock;
use xmbl_identity::jsjson;

const TOKENS_JSON: &str = include_str!("../tables/tokens.json");
const APP_TYPES_JSON: &str = include_str!("../tables/app-types.json");

/// What a signer or a validator adds around a datum: never part of the body its xid commits to.
pub const ENVELOPE: [&str; 7] = [
    "sig",
    "publicKey",
    "xid",
    "nonce",
    "id",
    "validationTimestamp",
    "validationTimestamps",
];
/// `app-types.json` `lexicon`: the name of each xmbl datum type 0-9.
pub const APP_LEXICON: [&str; 10] = [
    "datum",
    "app",
    "component",
    "update",
    "action",
    "event",
    "tx",
    "pointer",
    "trait",
    "type",
];
/// `Object.getOwnPropertyNames(Object.prototype)`: names a JS lookup by property finds on every object.
pub const OBJECT_PROTOTYPE: [&str; 12] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];
const CHAIN_POINTER_HOWS: [&str; 2] = ["spend", "anchor"];
const RECEIPT_SEAL: [&str; 3] = ["chain", "address", "authorization"];
const RECEIPT_CALL: [&str; 2] = ["params", "writes"];

/// Why a refusal is not a forgery: the caller must not evict by the claimed xid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    /// `UNTYPED`: no verifiable xid yet; the same datum may still arrive typed.
    Untyped,
    /// `XID_MISMATCH`: the xid is not this body's, so it names somebody else's datum.
    XidMismatch,
}

impl RefusalCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalCode::Untyped => "UNTYPED",
            RefusalCode::XidMismatch => "XID_MISMATCH",
        }
    }
}

/// A refused transaction: the JS `Error`'s message and its `code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: Option<RefusalCode>,
    pub message: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

fn plain(message: impl Into<String>) -> Refusal {
    Refusal {
        code: None,
        message: message.into(),
    }
}

fn untyped(message: impl Into<String>) -> Refusal {
    Refusal {
        code: Some(RefusalCode::Untyped),
        message: message.into(),
    }
}

fn mismatch(message: impl Into<String>) -> Refusal {
    Refusal {
        code: Some(RefusalCode::XidMismatch),
        message: message.into(),
    }
}

fn tokens() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TOKENS_JSON).expect("tables/tokens.json"))
}

fn token_types() -> &'static Map<String, Value> {
    tokens()["transactionTypes"]
        .as_object()
        .expect("tokens.json transactionTypes")
}

fn app_types() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(APP_TYPES_JSON).expect("tables/app-types.json"))
}

/// `tokens.json`, as the JS loads it.
pub fn tokens_json() -> &'static Value {
    tokens()
}

/// `app-types.json`, as the JS loads it.
pub fn app_types_json() -> &'static Value {
    app_types()
}

enum Lookup {
    Own(&'static Value),
    Prototype,
    Missing,
}

/// `loadTokenTypes()[key]`.
fn lookup_type(key: &str) -> Lookup {
    match token_types().get(key) {
        Some(t) => Lookup::Own(t),
        None if OBJECT_PROTOTYPE.contains(&key) => Lookup::Prototype,
        None => Lookup::Missing,
    }
}

// ── JS semantics ──

/// JS truthiness of a property read (`None` is `undefined`).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// JS `String(v)`.
pub fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => jsjson::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|e| match e {
                Value::Null => String::new(),
                e => js_string(e),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

/// `Object.keys(m)`: canonical array-index keys ascending, then the rest in insertion order.
fn js_keys(m: &Map<String, Value>) -> Vec<&String> {
    let mut index: Vec<(u32, &String)> = m
        .keys()
        .filter_map(|k| jsjson::array_index(k).map(|i| (i, k)))
        .collect();
    index.sort_by_key(|(i, _)| *i);
    let mut out: Vec<&String> = index.into_iter().map(|(_, k)| k).collect();
    out.extend(m.keys().filter(|k| jsjson::array_index(k).is_none()));
    out
}

/// The default `Array.prototype.sort` order of strings: UTF-16 code units.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `Object.keys(m).sort()`.
fn sorted_keys(m: &Map<String, Value>) -> Vec<&String> {
    let mut k: Vec<&String> = m.keys().collect();
    k.sort_by(|a, b| cmp_utf16(a, b));
    k
}

fn join(keys: &[&String]) -> String {
    keys.iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// `s.slice(0, n)` in UTF-16 units: the whole-character prefix, and the high surrogate left dangling if the cut
/// splits a pair.
fn utf16_cut(s: &str, n: usize) -> (String, Option<u16>) {
    let units: Vec<u16> = s.encode_utf16().take(n).collect();
    match units.last() {
        Some(&u) if (0xD800..=0xDBFF).contains(&u) => (
            String::from_utf16(&units[..units.len() - 1]).expect("a prefix of valid UTF-16"),
            Some(u),
        ),
        _ => (
            String::from_utf16(&units).expect("a prefix of valid UTF-16"),
            None,
        ),
    }
}

/// `JSON.stringify(s.slice(0, n))`: a dangling surrogate is written as its `\udxxx` escape.
fn quote_cut(s: &str, n: usize) -> String {
    let (prefix, lone) = utf16_cut(s, n);
    let mut q = jsjson::stringify(&Value::String(prefix));
    if let Some(u) = lone {
        q.insert_str(q.len() - 1, &format!("\\u{u:04x}"));
    }
    q
}

/// `s.slice(0, n)` with a dangling surrogate written as U+FFFD (a Rust string cannot hold it).
fn lossy_cut(s: &str, n: usize) -> String {
    let (mut prefix, lone) = utf16_cut(s, n);
    if lone.is_some() {
        prefix.push('\u{FFFD}');
    }
    prefix
}

/// The app's runtime type of a value (`appTypeOf`): `"array"`, `"object"` (null included), else `typeof`;
/// `None` is `undefined`.
pub fn app_type_of(v: Option<&Value>) -> &'static str {
    match v {
        None => "undefined",
        Some(Value::Null) | Some(Value::Object(_)) => "object",
        Some(Value::Array(_)) => "array",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
    }
}

fn is_lower_hex(b: &[u8]) -> bool {
    b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `XID_RE`: `^0[0-9][0-9a-f]{62}$`.
pub fn is_xid(s: &str) -> bool {
    is_xid_bytes(s.as_bytes())
}

fn is_xid_bytes(b: &[u8]) -> bool {
    b.len() == 64 && b[0] == b'0' && b[1].is_ascii_digit() && is_lower_hex(&b[2..])
}

/// `DATUM_KEY_RE`: `^0([0-9])[0-9a-f]{62}_(0|[1-9][0-9]*)$`, giving the type digit.
fn datum_key_code(k: &str) -> Option<u32> {
    let b = k.as_bytes();
    if b.len() < 66 || !is_xid_bytes(&b[..64]) || b[64] != b'_' {
        return None;
    }
    let n = &b[65..];
    let digits = n.iter().all(u8::is_ascii_digit);
    (digits && (n == b"0" || n[0] != b'0')).then(|| u32::from(b[1] - b'0'))
}

fn as_number(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}

// ── types ──

/// The numeric xmbl type code of a tokens.json transaction type (its xid prefix is `'0' + code`).
pub fn type_code_of(ty: &str) -> Result<u32, String> {
    match lookup_type(ty) {
        Lookup::Own(t) => t["code"]
            .as_u64()
            .and_then(|c| u32::try_from(c).ok())
            .ok_or_else(|| format!("no xmbl type code for transaction type {ty}")),
        _ => Err(format!("no xmbl type code for transaction type {ty}")),
    }
}

/// How a tokens.json type is authorized: `signed` (sig + sender) or `content-addressed` (its xid is its authority).
/// An unknown type is never content-addressed.
pub fn authority_of(ty: &str) -> &'static str {
    match lookup_type(ty) {
        Lookup::Own(t) => match t.get("authority") {
            Some(Value::String(a)) if !a.is_empty() => a.as_str(),
            _ => "signed",
        },
        _ => "signed",
    }
}

/// Every tokens.json type whose authority is its xid rather than a signature, sorted.
pub fn content_addressed_types() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = token_types()
        .iter()
        .filter(|(_, t)| t.get("authority").and_then(Value::as_str) == Some("content-addressed"))
        .map(|(k, _)| k.as_str())
        .collect();
    v.sort_by(|a, b| cmp_utf16(a, b));
    v
}

/// The tokens.json type an xid's prefix signifies, or `None` (not an xid, or a datum kind that is not a chain tx).
pub fn type_of_xid(xid: &str) -> Option<&'static str> {
    if !is_xid(xid) {
        return None;
    }
    let code = u64::from(xid.as_bytes()[1] - b'0');
    token_types()
        .iter()
        .find(|(_, t)| t["code"].as_u64() == Some(code))
        .map(|(k, _)| k.as_str())
}

/// `getTransactionType(tx)`: the tokens.json entry for `tx.type`, or `None`.
pub fn get_transaction_type(tx: &Value) -> Option<&'static Value> {
    let ty = tx.as_object().and_then(|m| m.get("type"));
    if !truthy(ty) {
        return None;
    }
    token_types().get(&js_string(ty?))
}

// ── bodies ──

fn canonical(v: &Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        Value::Object(m) => {
            let mut o = Map::new();
            for k in sorted_keys(m) {
                if k != "__proto__" {
                    o.insert(k.clone(), canonical(&m[k.as_str()]));
                }
            }
            Value::Object(o)
        }
        v => v.clone(),
    }
}

/// `x ?? fallback`.
fn nullish_or(v: Option<&Value>, fallback: Value) -> Value {
    match v {
        None | Some(Value::Null) => fallback,
        Some(v) => v.clone(),
    }
}

/// `type6TxBody`: chain, from, to, asset, amount, seq, prev, unspent — a missing key is left out.
fn type6_body(m: &Map<String, Value>) -> Value {
    let mut b = Map::new();
    let copy = |b: &mut Map<String, Value>, k: &str| {
        if let Some(v) = m.get(k) {
            b.insert(k.into(), v.clone());
        }
    };
    copy(&mut b, "chain");
    b.insert(
        "from".into(),
        nullish_or(m.get("from"), Value::Array(vec![])),
    );
    b.insert("to".into(), nullish_or(m.get("to"), Value::Array(vec![])));
    copy(&mut b, "asset");
    copy(&mut b, "amount");
    copy(&mut b, "seq");
    b.insert("prev".into(), nullish_or(m.get("prev"), "".into()));
    b.insert("unspent".into(), nullish_or(m.get("unspent"), "".into()));
    Value::Object(b)
}

/// The anchor's type-7 pointer: `{from: prior ? [prior] : [], to: [hash], how: 'anchor'}`.
fn anchor_body(m: &Map<String, Value>) -> Value {
    let from = if truthy(m.get("prior")) {
        vec![m["prior"].clone()]
    } else {
        vec![]
    };
    let mut b = Map::new();
    b.insert("from".into(), Value::Array(from));
    b.insert(
        "to".into(),
        Value::Array(vec![m.get("hash").cloned().unwrap_or(Value::Null)]),
    );
    b.insert("how".into(), "anchor".into());
    Value::Object(b)
}

/// `micromineBody(tx)`: the canonical body the xid of `tx` micromines. `tx` keeps the type-6 body, `anchor` the
/// type-7 pointer, every other type is its own fields minus the [`ENVELOPE`], keys sorted at every level.
pub fn micromine_body(tx: &Value) -> Result<Value, String> {
    let owned;
    let m = match tx {
        Value::Object(m) => m,
        Value::Array(a) => {
            owned = a
                .iter()
                .enumerate()
                .map(|(i, v)| (i.to_string(), v.clone()))
                .collect::<Map<_, _>>();
            &owned
        }
        _ => return Err("Transaction must be an object".into()),
    };
    match m.get("type").and_then(Value::as_str) {
        Some("tx") => return Ok(type6_body(m)),
        Some("anchor") => return Ok(anchor_body(m)),
        _ => {}
    }
    let mut body = Map::new();
    for k in js_keys(m) {
        if !ENVELOPE.contains(&k.as_str()) {
            body.insert(k.clone(), m[k.as_str()].clone());
        }
    }
    Ok(canonical(&Value::Object(body)))
}

/// `micromineTx(tx)`: a copy of `tx` carrying `xid` and `nonce` (and, for an anchor with no `prior`, `prior: ""`).
pub fn micromine_tx(tx: &Value) -> Result<Value, String> {
    let mut t = match tx {
        Value::Object(m) if truthy(m.get("type")) => m.clone(),
        _ => return Err("micromineTx: transaction with a type required".into()),
    };
    if t.get("type").and_then(Value::as_str) == Some("anchor") && !t.contains_key("prior") {
        t.insert("prior".into(), "".into());
    }
    let t = Value::Object(t);
    let body = micromine_body(&t)?;
    let code = type_code_of(&js_string(&t["type"]))?;
    let mined = micromine(&jsjson::stringify(&body), code)?;
    let Value::Object(mut t) = t else {
        unreachable!()
    };
    t.insert("xid".into(), mined.xid.into());
    t.insert("nonce".into(), mined.nonce.into());
    Ok(Value::Object(t))
}

// ── stages ──

/// STAGE 1 — can this transaction happen at all: a known type with its required fields, an anchor's hash a
/// sha-256 digest, a state_diff's writes admitted by [`state_diff_writes`].
pub fn validate_shape(tx: &Value) -> Result<(), Refusal> {
    let m = match tx {
        Value::Object(m) => m,
        Value::Array(_) => return Err(plain("Transaction must have a type field")),
        _ => return Err(plain("Transaction must be an object")),
    };
    let ty = match m.get("type") {
        t @ Some(_) if truthy(t) => t.unwrap(),
        _ => return Err(plain("Transaction must have a type field")),
    };
    let name = js_string(ty);
    let t = match lookup_type(&name) {
        Lookup::Own(t) => t,
        Lookup::Prototype => return Err(plain("txType.required is not iterable")),
        Lookup::Missing => return Err(plain(format!("Unknown transaction type: {name}"))),
    };
    for field in t["required"].as_array().into_iter().flatten() {
        let field = field.as_str().unwrap_or_default();
        if !m.contains_key(field) {
            return Err(plain(format!(
                "Missing required field: {field} for transaction type {name}"
            )));
        }
    }
    if ty.as_str() == Some("anchor") {
        let hash = &m["hash"];
        let s = js_string(hash);
        if !(s.len() == 64 && is_lower_hex(s.as_bytes())) {
            return Err(plain(format!(
                "anchor hash is not a sha-256 digest: {}",
                jsjson::stringify(hash)
            )));
        }
    }
    if ty.as_str() == Some("state_diff") {
        state_diff_writes(tx).map_err(plain)?;
    }
    Ok(())
}

/// STAGE 2 — is the xid correct: present, well-formed, carrying this type's prefix, and micromining the type's
/// canonical body at the carried nonce.
pub fn validate_xid(tx: &Value) -> Result<(), Refusal> {
    let m = match tx {
        Value::Object(m) if truthy(m.get("type")) => m,
        _ => return Err(plain("Transaction must be an object with a type")),
    };
    let name = js_string(&m["type"]);
    let xid = match m.get("xid") {
        Some(Value::String(x)) if is_xid(x) => x,
        _ => return Err(untyped(format!("untyped {name}: no micromined xid"))),
    };
    let nonce = match as_number(m.get("nonce")) {
        Some(n) if n.is_finite() && n.fract() == 0.0 && n >= 0.0 => n,
        _ => {
            return Err(untyped(format!(
                "untyped {name}: nonce is not a non-negative integer"
            )))
        }
    };
    let code = type_code_of(&name).map_err(plain)?;
    let prefix = type_prefix(code);
    if !xid.starts_with(&prefix) {
        return Err(mismatch(format!(
            "xid {}… carries type prefix {} ({}) but tx.type is {name} (prefix {prefix})",
            &xid[..10],
            &xid[..2],
            type_of_xid(xid).unwrap_or("not a chain tx type")
        )));
    }
    if m["type"].as_str() == Some("anchor") && !matches!(m.get("prior"), Some(Value::String(_))) {
        return Err(untyped("untyped anchor: no `prior` (the previous anchor xid, or \"\" for the first) — the type-7 pointer body cannot be re-mined without it"));
    }
    let body = micromine_body(tx).map_err(plain)?;
    let n = jsjson::number_to_string(nonce);
    if sha256_hex(format!("{}{n}", oid_of(&jsjson::stringify(&body))).as_bytes()) != *xid {
        return Err(mismatch(format!(
            "{name} failed micromine verification: xid {xid} does not content-address the body at nonce {n}"
        )));
    }
    Ok(())
}

/// Both stages, in consensus order. (Stage 3, placement, is a property of a sealed face or cube.)
pub fn validate_transaction(tx: &Value) -> Result<(), Refusal> {
    validate_shape(tx)?;
    validate_xid(tx)
}

// ── state_diff ──

/// Why `data` is not a datum of xmbl type `code`, or `None`. Type 0 is any datum the app's `set()` takes.
fn datum_shape_error(data: Option<&Value>, code: u32) -> Option<String> {
    if !truthy(data) {
        return Some("a datum carries its data".into());
    }
    if code == 0 {
        return None;
    }
    let lex = APP_LEXICON[code as usize];
    let schema = app_types()["types"][code.to_string()]
        .as_object()
        .expect("app-types.json types 1-9");
    let Some(Value::Object(d)) = data else {
        return Some(format!("a {lex} (type {code}) is an object"));
    };
    let (want, got) = (join(&sorted_keys(schema)), join(&sorted_keys(d)));
    if got != want {
        return Some(format!(
            "a {lex} (type {code}) carries exactly {want}, not {}",
            lossy_cut(&got, 120)
        ));
    }
    sorted_keys(schema)
        .into_iter()
        .find(|f| Some(app_type_of(d.get(f.as_str()))) != schema[f.as_str()].as_str())
        .map(|bad| {
            format!(
                "a {lex} (type {code}) has {bad} as {}, not {}",
                schema[bad.as_str()].as_str().unwrap_or_default(),
                app_type_of(d.get(bad.as_str()))
            )
        })
}

/// `datumWrite(data, code)`: the state_diff write for one datum, `{ "<xid>_<nonce>": {oid, nonce, data} }`.
pub fn datum_write(data: &Value, code: u32) -> Result<Map<String, Value>, String> {
    let m = micromine(&jsjson::stringify(data), code)?;
    let mut w = Map::new();
    w.insert(m.key, datum(m.oid, m.nonce, data.clone()));
    Ok(w)
}

fn datum(oid: String, nonce: u32, data: Value) -> Value {
    let mut d = Map::new();
    d.insert("oid".into(), oid.into());
    d.insert("nonce".into(), nonce.into());
    d.insert("data".into(), data);
    Value::Object(d)
}

/// The writes a state_diff may make, or why not. A state_diff writes xmbl datums, each under the key micromining
/// gives it (`<xid>_<nonce>`, lowest nonce); a contract receipt (`contractAddress`) writes only its receipt args.
pub fn state_diff_writes(tx: &Value) -> Result<Map<String, Value>, String> {
    let m = tx.as_object();
    let args = match m.and_then(|m| m.get("args")) {
        Some(Value::Object(a)) => a,
        _ => return Err("state_diff args must be an object of writes".into()),
    };
    let m = m.expect("args came from it");
    let keys = js_keys(args);
    if keys.is_empty() {
        return Err("state_diff writes nothing".into());
    }
    if truthy(m.get("contractAddress")) {
        let allowed: &[&str] =
            if m.get("function").and_then(Value::as_str) == Some("settlement_seal") {
                &RECEIPT_SEAL
            } else {
                &RECEIPT_CALL
            };
        if let Some(bad) = keys.iter().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!(
                "a contract receipt state_diff may not write {}",
                quote_cut(bad, 80)
            ));
        }
        return Ok(args.clone());
    }
    let mut changes = Map::new();
    for k in keys {
        let Some(code) = datum_key_code(k) else {
            return Err(format!("a state_diff writes only xmbl datums under their micromined key <xid>_<nonce>, not {}", quote_cut(k, 80)));
        };
        if code == 6 {
            return Err(format!(
                "{k}: a value unit enters as chain type tx, not by state_diff"
            ));
        }
        let v = match &args[k.as_str()] {
            Value::Object(v) if join(&sorted_keys(v)) == "data,nonce,oid" => v,
            _ => {
                return Err(format!(
                    "{k}: the value is the datum {{oid, nonce, data}} and nothing else"
                ))
            }
        };
        if let Some(e) = datum_shape_error(v.get("data"), code) {
            return Err(format!("{k}: {e}"));
        }
        let data = v
            .get("data")
            .expect("datum_shape_error admits only present data");
        if code == 7 {
            if let Some(how) = data["how"]
                .as_str()
                .filter(|h| CHAIN_POINTER_HOWS.contains(h))
            {
                return Err(format!(
                    "{k}: a pointer saying how '{how}' is minted by the chain, not by state_diff"
                ));
            }
        }
        let mined = micromine(&jsjson::stringify(data), code).map_err(|e| format!("{k}: {e}"))?;
        if mined.key != *k {
            return Err(format!(
                "{k}: this data mines to {} as a {} (type {code}) — a datum has one key, at its lowest nonce",
                mined.key, APP_LEXICON[code as usize]
            ));
        }
        if v.get("oid").and_then(Value::as_str) != Some(mined.oid.as_str())
            || as_number(v.get("nonce")) != Some(f64::from(mined.nonce))
        {
            return Err(format!(
                "{k}: oid and nonce must be the ones its data mines to ({}…, {})",
                &mined.oid[..12],
                mined.nonce
            ));
        }
        changes.insert(k.clone(), datum(mined.oid, mined.nonce, data.clone()));
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuts_count_utf16_units_and_never_split_a_char() {
        let k = format!("{}\u{1F600}tail", "x".repeat(79));
        assert_eq!(quote_cut(&k, 80), format!("\"{}\\ud83d\"", "x".repeat(79)));
        assert_eq!(
            quote_cut(&k, 81),
            format!("\"{}\u{1F600}\"", "x".repeat(79))
        );
        assert_eq!(lossy_cut(&k, 80), format!("{}\u{FFFD}", "x".repeat(79)));
        assert_eq!(quote_cut("é✓", 80), "\"é✓\"");
        assert_eq!(lossy_cut("ééé", 2), "éé");
    }

    #[test]
    fn datum_keys_follow_the_regex() {
        let x = format!("07{}", "a".repeat(62));
        assert_eq!(datum_key_code(&format!("{x}_0")), Some(7));
        assert_eq!(datum_key_code(&format!("{x}_120")), Some(7));
        assert_eq!(datum_key_code(&format!("{x}_01")), None);
        assert_eq!(datum_key_code(&format!("{x}_")), None);
        assert_eq!(datum_key_code(&format!("{x}_1\n")), None);
        assert_eq!(datum_key_code(&format!("{}_0", x.to_uppercase())), None);
        assert_eq!(datum_key_code(&format!("07{}é_0", "a".repeat(60))), None);
        assert_eq!(datum_key_code("é"), None);
    }

    #[test]
    fn js_string_joins_arrays() {
        let v: Value = serde_json::from_str(r#"["a",["b",null],null,1.0,true,{}]"#).unwrap();
        assert_eq!(js_string(&v), "a,b,,,1,true,[object Object]");
    }
}
