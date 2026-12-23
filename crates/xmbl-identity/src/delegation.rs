//! Delegation — port of `packages/identity/src/delegation.js` and `durable-nonce-registry.js`: XMBL's "true impute"
//! authorization chain.
//!
//! - Tier 1: a root identity signs a **grant** naming a coordinator key, a scope, a validity window and the
//!   coordinator's TEE envelope ([`mint_grant`]).
//! - Tier 2: the coordinator signs a short-lived **ZSP token** for an agent key, its scope a subset of the grant's,
//!   bound to an audience ([`mint_zsp_token`]).
//! - Tier 3: the agent signs one concrete action with a single-use nonce ([`sign_action`]).
//!
//! [`verify_chain`] checks every hop in the JS order and refuses with the same `reason` and `tier`; [`Authorizer`]
//! (`makeAuthorizer`) adds the single-use burn of `(tokenHash, nonce)` in a [`NonceRegistry`] (in memory, as JS) or a
//! [`DurableNonceRegistry`] (on disk, so a burn survives a restart). The contract host's gated calls go through an
//! [`Authorize`] (`xmbl_storage_compute::xcl`).
//!
//! Every value of a presentation is read as JS reads it: `===` on strings, `<` and `>` on whatever a field holds,
//! `Buffer.from(x, 'base64')` for a key, `Array.prototype.every` / `includes` (and `String.prototype.includes`, when a
//! grant's scope is a string) for scopes. Where JS throws (a missing key, a scope that is not an array), these return
//! `Err`; where it answers, these answer the same. Checked against the JS module itself in `tests/js_delegation.rs`.
//!
//! Crypto is the one signer seam ([`Signer`]): MAYO ([`MayoSigner`], feature `mayo`) by default, as `signer.js`.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{mpsc, Arc, Mutex};

// ── JS value semantics ──

/// `JSON.stringify(v)` for a scalar, `canonical` for the rest; `None` is `undefined`, which JS concatenates as the
/// text `undefined` (an object field) or drops to an empty string (an array element, by `join`).
pub fn canonical(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Array(a)) => {
            let parts: Vec<String> = a.iter().map(|x| canonical(Some(x))).collect();
            format!("[{}]", parts.join(","))
        }
        Some(Value::Object(o)) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        crate::jsjson::stringify(&Value::String((*k).clone())),
                        canonical(o.get(*k))
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Some(x) => crate::jsjson::stringify(x),
    }
}

fn sha256hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// `x.k` for a value of any type: only objects have own fields a presentation can carry.
fn get<'a>(x: Option<&'a Value>, k: &str) -> Option<&'a Value> {
    match x {
        Some(Value::Object(o)) => o.get(k),
        _ => None,
    }
}

/// JS truthiness.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `a === b` for values read from JSON: two objects or arrays are never the same object.
fn strict_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(Value::Null), Some(Value::Null)) => true,
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x == y,
        (Some(Value::Number(x)), Some(Value::Number(y))) => x.as_f64() == y.as_f64(),
        (Some(Value::String(x)), Some(Value::String(y))) => x == y,
        _ => false,
    }
}

/// `String(v)`.
fn js_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => crate::jsjson::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_string(Some(x))
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// `Number(s)` for a string (ES StringToNumber).
fn string_to_number(s: &str) -> f64 {
    let t = s.trim_matches(js_space);
    if t.is_empty() {
        return 0.0;
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let radix = match t.get(..2) {
        Some("0x") | Some("0X") => 16,
        Some("0o") | Some("0O") => 8,
        Some("0b") | Some("0B") => 2,
        _ => 10,
    };
    if radix != 10 {
        let d = &t[2..];
        if d.is_empty() || !d.chars().all(|c| c.is_digit(radix)) {
            return f64::NAN;
        }
        return num_bigint::BigUint::parse_bytes(d.as_bytes(), radix)
            .and_then(|n| num_traits::ToPrimitive::to_f64(&n))
            .unwrap_or(f64::NAN);
    }
    // StrDecimalLiteral: [+-] (digits [. digits*] | . digits) [eE [+-] digits]
    let b = t.as_bytes();
    let mut i = usize::from(matches!(b[0], b'+' | b'-'));
    let int = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    i += int;
    let mut frac = 0;
    if b.get(i) == Some(&b'.') {
        i += 1;
        frac = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        i += frac;
    }
    if int + frac == 0 {
        return f64::NAN;
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        let e = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        if e == 0 {
            return f64::NAN;
        }
        i += e;
    }
    if i != b.len() {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// `Number(v)` (ToNumber, through ToPrimitive for arrays and objects).
fn to_number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => string_to_number(s),
        Some(x) => string_to_number(&js_string(Some(x))),
    }
}

/// Bytes of `Buffer.from(v, 'base64')`; `Err` where Node throws (no value, a number, a boolean, a plain object).
pub fn buffer_from(v: Option<&Value>) -> Result<Vec<u8>, String> {
    let bytes = |a: &[Value]| a.iter().map(|x| byte_of(Some(x))).collect::<Vec<u8>>();
    match v {
        Some(Value::String(s)) => crate::keystore::base64_decode(s),
        Some(Value::Array(a)) => Ok(bytes(a)),
        Some(Value::Object(o)) if o.contains_key("length") => match o.get("length") {
            Some(Value::Number(n)) => {
                let n = n.as_f64().unwrap_or(0.0);
                let len = if n.is_nan() || n <= 0.0 { 0 } else { n.min(9_007_199_254_740_991.0) as u64 };
                if len > 1 << 24 {
                    return Err("buffer: array-like length too large".into());
                }
                Ok((0..len).map(|i| byte_of(o.get(&i.to_string()))).collect())
            }
            _ => Ok(Vec::new()),
        },
        Some(Value::Object(o)) => match (o.get("type"), o.get("data")) {
            (Some(Value::String(t)), Some(Value::Array(d))) if t == "Buffer" => Ok(bytes(d)),
            _ => Err("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object".into()),
        },
        _ => Err("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object".into()),
    }
}

/// `x & 255` (ToInt32, then the low byte), as `Buffer.from(array)` stores each element.
fn byte_of(v: Option<&Value>) -> u8 {
    let n = to_number(v);
    if !n.is_finite() {
        return 0;
    }
    n.trunc().rem_euclid(256.0) as u8
}

/// `Identity.deriveAddress(pub)`: `xmb` and 40 hex digits of SHA-256 of the key bytes. Throws as JS does.
pub fn derive_address_js(public_key: Option<&Value>) -> Result<String, String> {
    if !truthy(public_key) {
        return Err("Public key is required to derive address".into());
    }
    Ok(crate::derive_address(&buffer_from(public_key)?).0)
}

/// `a.includes(x)` on an array (SameValueZero) or a string (`String(x)` as a substring); `Err` for anything else.
fn includes(a: Option<&Value>, x: Option<&Value>) -> Result<bool, String> {
    match a {
        Some(Value::Array(a)) => Ok(match x {
            None => false,
            Some(x) => a.iter().any(|y| strict_eq(Some(y), Some(x))),
        }),
        Some(Value::String(s)) => Ok(s.contains(&js_string(x))),
        _ => Err("scope.includes is not a function".into()),
    }
}

/// `a.every((x) => b.includes(x))`.
fn subset(a: Option<&Value>, b: Option<&Value>) -> Result<bool, String> {
    let Some(Value::Array(a)) = a else {
        return Err("token.scope.every is not a function".into());
    };
    for x in a {
        if !includes(b, Some(x))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn now_sec() -> f64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0);
    (ms / 1000.0).floor()
}

fn new_nonce() -> String {
    let mut b = [0u8; 12];
    getrandom::getrandom(&mut b).expect("os randomness");
    hex::encode(b)
}

// ── the signer seam ──

/// `signer.js`: sign a message with a secret key, verify a signature under a public key. `verify` takes the values
/// a presentation carries as they are; `Err` is a JS throw (a key that is not a string, say).
pub trait Signer: Send + Sync {
    fn sign(&self, message: &str, secret_key: &str) -> Result<String, String>;
    fn verify(
        &self,
        message: &str,
        signature: Option<&Value>,
        public_key: Option<&Value>,
    ) -> Result<bool, String>;
}

/// MAYO-1, as `signer.js` (`sign` / `verify` over base64 keys and signatures).
#[cfg(feature = "mayo")]
#[derive(Clone, Copy, Debug, Default)]
pub struct MayoSigner;

#[cfg(feature = "mayo")]
impl Signer for MayoSigner {
    fn sign(&self, message: &str, secret_key: &str) -> Result<String, String> {
        crate::mayo::sign_b64(message.as_bytes(), secret_key)
    }
    fn verify(
        &self,
        message: &str,
        signature: Option<&Value>,
        public_key: Option<&Value>,
    ) -> Result<bool, String> {
        let sig = buffer_from(signature)?;
        let key = buffer_from(public_key)?;
        Ok(crate::mayo::verify(message.as_bytes(), &sig, &key))
    }
}

/// The default signer: MAYO when the crate is built with it.
#[cfg(feature = "mayo")]
pub fn default_signer() -> Arc<dyn Signer> {
    Arc::new(MayoSigner)
}

// ── Tier 1 attestation seam ──

/// A TEE verifier for a grant's `tee` envelope: `(attested, verifier name)`.
pub trait Attest: Send + Sync {
    fn attest(&self, tee: Option<&Value>, grant: &Value) -> Result<(bool, Option<String>), String>;
}

/// `NO_ATTESTATION`: asserts nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAttestation;
impl Attest for NoAttestation {
    fn attest(&self, _: Option<&Value>, _: &Value) -> Result<(bool, Option<String>), String> {
        Ok((false, Some("none".into())))
    }
}

/// `snpVerifier` as `verifyChain`'s `attestationVerifier`: REPORT_DATA must commit to the grant's coordinator key.
impl Attest for crate::snp::SnpVerifier {
    fn attest(&self, tee: Option<&Value>, grant: &Value) -> Result<(bool, Option<String>), String> {
        // `ctx.grant.coordinator_pub`, `String(bind)`; null or absent is `no-binding`
        let bind = match grant.get("coordinator_pub") {
            None | Some(Value::Null) => None,
            b => Some(js_string(b)),
        };
        let v = self.verify(tee.unwrap_or(&Value::Null), bind.as_deref());
        let name = if v.reason.as_deref() == Some("tdx-unsupported") {
            "tdx"
        } else {
            "sev-snp"
        };
        Ok((v.attested, Some(name.into())))
    }
}

// ── grant, token, action ──

/// A party's keys, as `Identity` holds them: the address, the base64 public key and the secret key.
#[derive(Clone, Debug)]
pub struct Party {
    pub address: String,
    pub public_key: String,
    pub private_key: String,
}

const GRANT_FIELDS: [&str; 10] = [
    "v",
    "root_address",
    "root_pub",
    "coordinator_address",
    "coordinator_pub",
    "tee",
    "scope",
    "nbf",
    "exp",
    "nonce",
];
const TOKEN_FIELDS: [&str; 10] = [
    "v",
    "grant_ref",
    "coordinator_pub",
    "agent_address",
    "agent_pub",
    "aud",
    "scope",
    "nbf",
    "exp",
    "nonce",
];

/// `canonical` of an object literal whose fields may be `undefined` (`None`): every key keeps its sorted place.
fn canonical_fields(fields: &[(&str, Option<&Value>)]) -> String {
    let mut f: Vec<&(&str, Option<&Value>)> = fields.iter().collect();
    f.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let parts: Vec<String> = f
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                crate::jsjson::stringify(&Value::String((*k).into())),
                canonical(*v)
            )
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// The signed body of a grant or token: each field as the record holds it, `undefined` where it is absent (a
/// grant's `tee` reads `null` then, as `g.tee ?? null`).
fn body(x: Option<&Value>, fields: &[&str], tee_null: bool) -> String {
    let null = Value::Null;
    let f: Vec<(&str, Option<&Value>)> = fields
        .iter()
        .map(|k| match get(x, k) {
            None | Some(Value::Null) if tee_null && *k == "tee" => (*k, Some(&null)),
            v => (*k, v),
        })
        .collect();
    canonical_fields(&f)
}

fn grant_body(g: Option<&Value>) -> String {
    body(g, &GRANT_FIELDS, true)
}
fn token_body(t: Option<&Value>) -> String {
    body(t, &TOKEN_FIELDS, false)
}

/// The text a root signs for a grant (`canonical(grantBody(g))`): every field but `sig`.
pub fn grant_signing_text(grant: &Value) -> String {
    grant_body(Some(grant))
}

/// The text a coordinator signs for a token (`canonical(tokenBody(t))`): every field but `sig`.
pub fn token_signing_text(token: &Value) -> String {
    token_body(Some(token))
}

/// The text an agent signs for one action (`actionMessage`); `None` is `undefined`.
pub fn action_signing_text(
    token: &Value,
    action: Option<&Value>,
    args: Option<&Value>,
    nonce: &str,
) -> String {
    action_message(Some(token), action, args, nonce)
}

/// `grantHash`: the grant's content id, `grant_` and SHA-256 of its canonical body.
pub fn grant_hash(grant: &Value) -> String {
    format!("grant_{}", sha256hex(&grant_body(Some(grant))))
}
fn grant_hash_of(g: Option<&Value>) -> String {
    format!("grant_{}", sha256hex(&grant_body(g)))
}

/// `tokenHash`: the token's content id (what a burn names), `zsp_` and SHA-256 of its canonical body.
pub fn token_hash(token: &Value) -> String {
    token_hash_of(Some(token))
}
fn token_hash_of(t: Option<&Value>) -> String {
    format!("zsp_{}", sha256hex(&token_body(t)))
}

/// What a root delegates (`mintGrant`'s `p`).
#[derive(Clone, Debug, Default)]
pub struct GrantParams {
    pub coordinator_pub: String,
    pub scope: Vec<String>,
    pub exp: f64,
    pub tee: Option<Value>,
    pub nbf: Option<f64>,
    pub nonce: Option<String>,
}

/// `mintGrant`: the root delegates `scope` to a coordinator key until `exp`.
pub fn mint_grant(root: &Party, p: &GrantParams, signer: &dyn Signer) -> Result<Value, String> {
    let mut body = json!({
        "v": 1,
        "root_address": root.address,
        "root_pub": root.public_key,
        "coordinator_address": crate::address_of(&p.coordinator_pub)?.0,
        "coordinator_pub": p.coordinator_pub,
        "tee": p.tee.clone().unwrap_or(Value::Null),
        "scope": p.scope,
        "nbf": num(p.nbf.unwrap_or_else(now_sec)),
        "exp": num(p.exp),
        "nonce": p.nonce.clone().unwrap_or_else(new_nonce),
    });
    let sig = signer.sign(&canonical(Some(&body)), &root.private_key)?;
    body["sig"] = Value::String(sig);
    Ok(body)
}

fn num(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9_007_199_254_740_992.0 {
        json!(x as i64)
    } else {
        json!(x)
    }
}

/// What a coordinator hands an agent (`mintZspToken`'s `p`).
#[derive(Clone, Debug, Default)]
pub struct TokenParams {
    pub grant: Value,
    pub agent_pub: String,
    pub aud: String,
    pub scope: Vec<String>,
    pub ttl_seconds: f64,
    pub nbf: Option<f64>,
    pub nonce: Option<String>,
}

/// ToInt32, as `x | 0`.
fn to_int32(x: f64) -> i32 {
    if !x.is_finite() {
        return 0;
    }
    (x.trunc().rem_euclid(4_294_967_296.0) as u32) as i32
}

/// `mintZspToken`: a short-lived, attenuated token for an agent key under a grant the coordinator holds.
pub fn mint_zsp_token(
    coordinator: &Party,
    p: &TokenParams,
    signer: &dyn Signer,
) -> Result<Value, String> {
    let nbf = p.nbf.unwrap_or_else(now_sec);
    let mut body = json!({
        "v": 1,
        "grant_ref": grant_hash(&p.grant),
        "coordinator_pub": coordinator.public_key,
        "agent_address": crate::address_of(&p.agent_pub)?.0,
        "agent_pub": p.agent_pub,
        "aud": p.aud,
        "scope": p.scope,
        "nbf": num(nbf),
        "exp": num(nbf + f64::from(to_int32(p.ttl_seconds))),
        "nonce": p.nonce.clone().unwrap_or_else(new_nonce),
    });
    let sig = signer.sign(&canonical(Some(&body)), &coordinator.private_key)?;
    body["sig"] = Value::String(sig);
    Ok(body)
}

fn action_message(
    token: Option<&Value>,
    action: Option<&Value>,
    args: Option<&Value>,
    nonce: &str,
) -> String {
    let empty = Value::Array(Vec::new());
    let args = match args {
        None | Some(Value::Null) => &empty,
        Some(a) => a,
    };
    let token_ref = Value::String(token_hash_of(token));
    let nonce = Value::String(nonce.into());
    canonical_fields(&[
        ("token_ref", Some(&token_ref)),
        ("action", action),
        ("args", Some(args)),
        ("nonce", Some(&nonce)),
    ])
}

/// `signAction`: the agent authorizes one action under its token; the nonce (fresh when `None`) travels with the
/// signature and is burned on use. Returns `(sig, nonce)`.
pub fn sign_action(
    agent: &Party,
    token: &Value,
    action: &str,
    args: &Value,
    nonce: Option<&str>,
    signer: &dyn Signer,
) -> Result<(String, String), String> {
    let n = nonce
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .unwrap_or_else(new_nonce);
    let sig = signer.sign(
        &action_message(
            Some(token),
            Some(&Value::String(action.into())),
            Some(args),
            &n,
        ),
        &agent.private_key,
    )?;
    Ok((sig, n))
}

// ── the enforcement primitive ──

/// A burn check: `true` for a revoked token hash.
pub type RevokedCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a seam trusts (`verifyChain`'s `policy`).
#[derive(Clone)]
pub struct Policy {
    /// The root address at the apex of every chain this seam accepts.
    pub root_address: String,
    /// Unix seconds; the clock when `None`.
    pub now: Option<f64>,
    /// The audience a token must name, when set.
    pub aud: Option<String>,
    /// The coordinator's TEE verifier; [`NoAttestation`] when `None`.
    pub attestation: Option<Arc<dyn Attest>>,
    pub require_attestation: bool,
    /// The burn check: `true` for a revoked token hash.
    pub is_revoked: Option<RevokedCheck>,
    pub signer: Arc<dyn Signer>,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("root_address", &self.root_address)
            .field("now", &self.now)
            .field("aud", &self.aud)
            .field("require_attestation", &self.require_attestation)
            .finish_non_exhaustive()
    }
}

/// `verifyChain`'s answer: a refusal with its reason and tier, or an acceptance with what the seam burns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub ok: bool,
    pub reason: Option<String>,
    pub tier: Option<u8>,
    pub attested: Option<bool>,
    pub verifier: Option<String>,
    pub token_hash: Option<String>,
    pub nonce: Option<String>,
}

impl Decision {
    fn fail(reason: &str, tier: u8) -> Decision {
        Decision {
            ok: false,
            reason: Some(reason.into()),
            tier: Some(tier),
            attested: None,
            verifier: None,
            token_hash: None,
            nonce: None,
        }
    }
    /// The JS object: `{ ok:false, reason, tier }` or `{ ok:true, attested, verifier, tokenHash, nonce }`.
    pub fn to_json(&self) -> Value {
        if !self.ok {
            return json!({ "ok": false, "reason": self.reason, "tier": self.tier });
        }
        let mut o = json!({ "ok": true, "attested": self.attested, "tokenHash": self.token_hash, "nonce": self.nonce });
        if let Some(v) = &self.verifier {
            o["verifier"] = json!(v);
        }
        o
    }
}

/// `verifyChain(pres, policy)`: every hop, the first failure short-circuiting with its reason. `Err` where the JS
/// throws.
pub fn verify_chain(pres: &Value, policy: &Policy) -> Result<Decision, String> {
    let signer = &*policy.signer;
    let now = policy.now.unwrap_or_else(now_sec);
    let p = Some(pres);
    let (grant, token, action, args, action_sig) = (
        get(p, "grant"),
        get(p, "token"),
        get(p, "action"),
        get(p, "args"),
        get(p, "actionSig"),
    );
    if !truthy(grant) || !truthy(token) {
        return Ok(Decision::fail("malformed-presentation", 0));
    }
    let lt = |a: f64, b: Option<&Value>| a < to_number(b);
    let gt = |a: f64, b: Option<&Value>| a > to_number(b);

    // Tier 1 — the grant (root → coordinator)
    if !signer.verify(
        &grant_body(grant),
        get(grant, "sig"),
        get(grant, "root_pub"),
    )? {
        return Ok(Decision::fail("grant-sig", 1));
    }
    let root = derive_address_js(get(grant, "root_pub"))?;
    if !strict_eq(Some(&Value::String(root)), get(grant, "root_address")) {
        return Ok(Decision::fail("grant-root-address", 1));
    }
    if !strict_eq(
        get(grant, "root_address"),
        Some(&Value::String(policy.root_address.clone())),
    ) {
        return Ok(Decision::fail("untrusted-root", 1));
    }
    if lt(now, get(grant, "nbf")) {
        return Ok(Decision::fail("grant-not-yet-valid", 1));
    }
    if gt(now, get(grant, "exp")) {
        return Ok(Decision::fail("grant-expired", 1));
    }

    // Tier 2 — the ZSP token (coordinator → agent)
    if !signer.verify(
        &token_body(token),
        get(token, "sig"),
        get(token, "coordinator_pub"),
    )? {
        return Ok(Decision::fail("token-sig", 2));
    }
    if !strict_eq(get(token, "coordinator_pub"), get(grant, "coordinator_pub")) {
        return Ok(Decision::fail("token-coordinator-mismatch", 2));
    }
    let coord = derive_address_js(get(token, "coordinator_pub"))?;
    if !strict_eq(
        Some(&Value::String(coord)),
        get(grant, "coordinator_address"),
    ) {
        return Ok(Decision::fail("token-coordinator-address", 2));
    }
    if !strict_eq(
        get(token, "grant_ref"),
        Some(&Value::String(grant_hash_of(grant))),
    ) {
        return Ok(Decision::fail("token-grant-ref", 2));
    }
    if lt(now, get(token, "nbf")) {
        return Ok(Decision::fail("token-not-yet-valid", 2));
    }
    if gt(now, get(token, "exp")) {
        return Ok(Decision::fail("token-expired", 2));
    }
    if !subset(get(token, "scope"), get(grant, "scope"))? {
        return Ok(Decision::fail("scope-exceeds-grant", 2));
    }
    if !includes(get(token, "scope"), action)? {
        return Ok(Decision::fail("action-out-of-scope", 2));
    }
    if let Some(aud) = &policy.aud {
        if !strict_eq(get(token, "aud"), Some(&Value::String(aud.clone()))) {
            return Ok(Decision::fail("aud-mismatch", 2));
        }
    }
    let agent = derive_address_js(get(token, "agent_pub"))?;
    if !strict_eq(Some(&Value::String(agent)), get(token, "agent_address")) {
        return Ok(Decision::fail("token-agent-address", 2));
    }
    let th = token_hash_of(token);
    if policy.is_revoked.as_ref().is_some_and(|r| r(&th)) {
        return Ok(Decision::fail("revoked", 2));
    }

    // Tier 1 — TEE attestation of the coordinator
    let (attested, verifier) = match &policy.attestation {
        Some(a) => a.attest(get(grant, "tee"), grant.unwrap_or(&Value::Null))?,
        None => NoAttestation.attest(None, &Value::Null)?,
    };
    if policy.require_attestation && !attested {
        return Ok(Decision::fail("tee-unattested", 1));
    }

    // Tier 3 — the agent's action signature, bound to a single-use nonce
    if !truthy(action_sig) {
        return Ok(Decision::fail("action-unsigned", 3));
    }
    let nonce = match get(p, "nonce") {
        Some(Value::String(n)) if !n.is_empty() => n.clone(),
        _ => return Ok(Decision::fail("action-nonce-missing", 3)),
    };
    if !signer.verify(
        &action_message(token, action, args, &nonce),
        action_sig,
        get(token, "agent_pub"),
    )? {
        return Ok(Decision::fail("action-sig", 3));
    }
    Ok(Decision {
        ok: true,
        reason: None,
        tier: None,
        attested: Some(attested),
        verifier,
        token_hash: Some(th),
        nonce: Some(nonce),
    })
}

// ── revocation and single use ──

/// `RevocationSet`: a token is live until burned.
#[derive(Debug, Default)]
pub struct RevocationSet(Mutex<std::collections::HashSet<String>>);
impl RevocationSet {
    pub fn burn(&self, token: &Value) {
        let h = match token {
            Value::String(s) => s.clone(),
            t => token_hash(t),
        };
        self.0.lock().unwrap().insert(h);
    }
    pub fn is_revoked(&self, h: &str) -> bool {
        self.0.lock().unwrap().contains(h)
    }
    pub fn size(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// A single-use ledger of `(tokenHash, nonce)` pairs: `consume` is `true` the first time a pair is presented and
/// `false` ever after. `exp` (the token's, any JS value) only bounds how long the entry is kept.
pub trait Nonces: Send + Sync {
    fn consume(&self, token_hash: &str, nonce: &str, exp: Option<&Value>) -> bool;
    fn has(&self, token_hash: &str, nonce: &str) -> bool;
    fn size(&self) -> usize;
}

fn nonce_key(token_hash: &str, nonce: &str) -> String {
    format!("{token_hash}:{nonce}")
}

/// `NonceRegistry`: in memory, so single use holds within one process; dead entries swept every 1024 inserts.
#[derive(Debug, Default)]
pub struct NonceRegistry(Mutex<(HashMap<String, f64>, usize)>);
impl Nonces for NonceRegistry {
    fn consume(&self, token_hash: &str, nonce: &str, exp: Option<&Value>) -> bool {
        let mut g = self.0.lock().unwrap();
        let k = nonce_key(token_hash, nonce);
        if g.0.contains_key(&k) {
            return false;
        }
        // `exp || 0`, compared later as `exp && exp < now`
        let e = if truthy(exp) { to_number(exp) } else { 0.0 };
        g.0.insert(k, e);
        if g.0.len() >= g.1 {
            let now = now_sec();
            g.0.retain(|_, e| !(*e != 0.0 && !e.is_nan() && *e < now));
            g.1 = g.0.len() + 1024;
        }
        true
    }
    fn has(&self, token_hash: &str, nonce: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .0
            .contains_key(&nonce_key(token_hash, nonce))
    }
    fn size(&self) -> usize {
        self.0.lock().unwrap().0.len()
    }
}

enum Req {
    Consume(String, i64, mpsc::Sender<Result<bool, String>>),
    Has(String, mpsc::Sender<Result<bool, String>>),
    Size(mpsc::Sender<Result<usize, String>>),
    Sweep(i64, mpsc::Sender<Result<usize, String>>),
}

/// `DurableNonceRegistry`: the same contract on disk (LevelDB, each burn written synchronously), so a pair burned
/// before a restart is still burned after it. One thread owns the store, so a claim is one read and one write with
/// nothing between them; LevelDB's lock keeps a second process off the same directory. Entries of expired tokens are
/// swept every `sweep_every` claims; entries with no known expiry stay, as in JS. A store that fails refuses the
/// claim (`consume` is `false`): it never lets a nonce through twice.
#[derive(Debug)]
pub struct DurableNonceRegistry {
    tx: Mutex<mpsc::Sender<Req>>,
}

impl DurableNonceRegistry {
    /// Open (or create) the store at `path`; `None` is an in-memory store, as JS `':memory:'`.
    pub fn open(path: Option<&std::path::Path>, sweep_every: usize) -> Result<Self, String> {
        let path = path.map(|p| p.to_path_buf());
        let every = if sweep_every == 0 { 1024 } else { sweep_every };
        let (tx, rx) = mpsc::channel::<Req>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        std::thread::Builder::new()
            .name("xmbl-nonces".into())
            .spawn(move || {
                let opened = match &path {
                    Some(p) => std::fs::create_dir_all(p)
                        .map_err(|e| format!("{}: {e}", p.display()))
                        .and_then(|_| {
                            rusty_leveldb::DB::open(p, rusty_leveldb::Options::default())
                                .map_err(|e| format!("nonce registry {}: {e}", p.display()))
                        }),
                    None => rusty_leveldb::DB::open("nonces", rusty_leveldb::in_memory())
                        .map_err(|e| e.to_string()),
                };
                let mut db = match opened {
                    Ok(db) => {
                        let _ = ready_tx.send(Ok(()));
                        db
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let mut since = 0usize;
                for req in rx {
                    match req {
                        Req::Consume(k, exp, reply) => {
                            let r = (|| -> Result<bool, String> {
                                if db.get(k.as_bytes()).is_some() {
                                    return Ok(false);
                                }
                                let mut b = rusty_leveldb::WriteBatch::default();
                                b.put(k.as_bytes(), exp.to_string().as_bytes());
                                db.write(b, true).map_err(|e| e.to_string())?;
                                since += 1;
                                if since >= every {
                                    since = 0;
                                    sweep(&mut db, now_sec() as i64)?;
                                }
                                Ok(true)
                            })();
                            let _ = reply.send(r);
                        }
                        Req::Has(k, reply) => {
                            let _ = reply.send(Ok(db.get(k.as_bytes()).is_some()));
                        }
                        Req::Size(reply) => {
                            let _ = reply.send(rows(&mut db).map(|r| r.len()));
                        }
                        Req::Sweep(now, reply) => {
                            let _ = reply.send(sweep(&mut db, now));
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        ready_rx
            .recv()
            .map_err(|_| "nonce registry thread died".to_string())??;
        Ok(DurableNonceRegistry { tx: Mutex::new(tx) })
    }

    fn ask<T>(
        &self,
        make: impl FnOnce(mpsc::Sender<Result<T, String>>) -> Req,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .lock()
            .unwrap()
            .send(make(tx))
            .map_err(|_| "nonce registry closed".to_string())?;
        rx.recv().map_err(|_| "nonce registry closed".to_string())?
    }

    /// Drop every entry whose token expired before `now` (unix seconds); the number removed.
    pub fn sweep_expired(&self, now: i64) -> Result<usize, String> {
        self.ask(|r| Req::Sweep(now, r))
    }
}

fn rows(db: &mut rusty_leveldb::DB) -> Result<Vec<(Vec<u8>, i64)>, String> {
    use rusty_leveldb::LdbIterator;
    let mut it = db.new_iter().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while it.advance() {
        if let Some((k, v)) = it.current() {
            let e = std::str::from_utf8(v.as_ref())
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            out.push((k.to_vec(), e));
        }
    }
    Ok(out)
}

fn sweep(db: &mut rusty_leveldb::DB, now: i64) -> Result<usize, String> {
    let dead: Vec<Vec<u8>> = rows(db)?
        .into_iter()
        .filter(|(_, e)| *e != 0 && *e < now)
        .map(|(k, _)| k)
        .collect();
    if dead.is_empty() {
        return Ok(0);
    }
    let mut b = rusty_leveldb::WriteBatch::default();
    for k in &dead {
        b.delete(k);
    }
    db.write(b, true).map_err(|e| e.to_string())?;
    Ok(dead.len())
}

impl Nonces for DurableNonceRegistry {
    fn consume(&self, token_hash: &str, nonce: &str, exp: Option<&Value>) -> bool {
        // `Math.floor(exp) || 0`
        let e = to_number(exp).floor();
        let e = if e.is_nan() { 0 } else { e as i64 }; // ±Infinity saturate: kept, or swept at once
        self.ask(|r| Req::Consume(nonce_key(token_hash, nonce), e, r))
            .unwrap_or(false)
    }
    fn has(&self, token_hash: &str, nonce: &str) -> bool {
        self.ask(|r| Req::Has(nonce_key(token_hash, nonce), r))
            .unwrap_or(false)
    }
    fn size(&self) -> usize {
        self.ask(Req::Size).unwrap_or(0)
    }
}

// ── the authorizer a load-bearing seam takes ──

/// What a gated seam (the contract host) asks: does this presentation authorize its action, once?
pub trait Authorize: Send + Sync {
    fn authorize(&self, pres: &Value) -> Result<Decision, String>;
}

/// `makeAuthorizer(policy)`: [`verify_chain`], then the single-use burn of `(tokenHash, nonce)`; a second
/// presentation of one signature is `action-replayed`.
pub struct Authorizer {
    pub policy: Policy,
    pub nonces: Arc<dyn Nonces>,
}

impl Authorizer {
    /// `nonces` `None` is a fresh in-memory [`NonceRegistry`].
    pub fn new(policy: Policy, nonces: Option<Arc<dyn Nonces>>) -> Self {
        Authorizer {
            policy,
            nonces: nonces.unwrap_or_else(|| Arc::new(NonceRegistry::default())),
        }
    }
}

impl Authorize for Authorizer {
    fn authorize(&self, pres: &Value) -> Result<Decision, String> {
        let res = verify_chain(pres, &self.policy)?;
        if !res.ok {
            return Ok(res);
        }
        let exp = get(get(Some(pres), "token"), "exp");
        if !self.nonces.consume(
            res.token_hash.as_deref().unwrap_or(""),
            res.nonce.as_deref().unwrap_or(""),
            exp,
        ) {
            return Ok(Decision::fail("action-replayed", 3));
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_as_js_reads_them() {
        for (s, n) in [
            ("", 0.0),
            ("  12 ", 12.0),
            ("0x1f", 31.0),
            ("-0x1f", f64::NAN),
            ("1e3", 1000.0),
            (".5", 0.5),
            ("5.", 5.0),
            ("Infinity", f64::INFINITY),
            ("inf", f64::NAN),
            ("1_0", f64::NAN),
            ("\u{feff}7\u{a0}", 7.0),
            ("\u{85}7", f64::NAN),
        ] {
            let got = string_to_number(s);
            assert!(got == n || (got.is_nan() && n.is_nan()), "{s:?}: {got}");
        }
        assert_eq!(to_number(Some(&json!([5]))), 5.0);
        assert!(to_number(Some(&json!([1, 2]))).is_nan());
        assert_eq!(to_number(Some(&json!([]))), 0.0);
        assert!(to_number(None).is_nan());
    }

    #[test]
    fn canonical_sorts_by_utf16() {
        let v = json!({ "b": 1, "a": [1, { "d": null, "c": "x" }], "\u{ffff}": 0, "\u{10000}": 0 });
        assert_eq!(
            canonical(Some(&v)),
            "{\"a\":[1,{\"c\":\"x\",\"d\":null}],\"b\":1,\"\u{10000}\":0,\"\u{ffff}\":0}"
        );
    }

    #[test]
    fn durable_burns_survive_a_reopen() {
        let dir = std::env::temp_dir().join(format!("xmbl-nonces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let r = DurableNonceRegistry::open(Some(&dir), 2).unwrap();
            assert!(r.consume("zsp_a", "n1", Some(&json!(4_000_000_000u64))));
            assert!(!r.consume("zsp_a", "n1", Some(&json!(4_000_000_000u64))));
            assert!(r.consume("zsp_a", "old", Some(&json!(5))));
            assert!(r.consume("zsp_a", "forever", None));
            assert_eq!(
                r.size(),
                2,
                "the expired entry went at the second claim's sweep"
            );
        }
        let r = DurableNonceRegistry::open(Some(&dir), 1024).unwrap();
        assert!(!r.consume("zsp_a", "n1", None), "burned before the reopen");
        assert!(r.has("zsp_a", "forever"));
        assert_eq!(r.sweep_expired(i64::MAX).unwrap(), 1);
        assert_eq!(r.size(), 1);
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
