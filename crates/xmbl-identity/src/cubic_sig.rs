//! Cubic-SIG verification (`cubic-sig.js` `verify`): a Schnorr signature over secp256k1 whose Fiat-Shamir challenge
//! is bound to a cube's 3-point plane. Classical only. The arithmetic is the JS arithmetic: affine points with no
//! on-curve check and unreduced inputs compared as given, so the verdict is the JS verdict for any input.
//!
//! [`verify_staged`] takes the material a contract call stages (`opts.crypto.cubicSig`, `{sig:{R:{x,y},s}, pk:{x,y},
//! cubeContext}`) as the control socket hands it over: each scalar a `{"__bigint__":"…"}` tag.

use num_bigint::{BigInt, Sign};
use num_traits::{One, Zero};
use serde_json::Value;
use sha2::{Digest, Sha256};

const DOMAIN_SIG: &str = "xmbl/xid/cubic-sig/v1";
pub(crate) const P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
pub(crate) const N_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const GX_HEX: &str = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const GY_HEX: &str = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

/// The JS `TypeError` an arithmetic on a non-BigInt staged value throws.
pub const MIX_ERROR: &str = "Cannot mix BigInt and other types, use explicit conversions";

pub(crate) fn big(hex: &str) -> BigInt {
    BigInt::parse_bytes(hex.as_bytes(), 16).expect("constant")
}

pub(crate) struct Field(pub(crate) BigInt);

impl Field {
    pub(crate) fn m(&self, a: &BigInt) -> BigInt {
        ((a % &self.0) + &self.0) % &self.0
    }
    pub(crate) fn add(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a + b))
    }
    pub(crate) fn sub(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a - b))
    }
    pub(crate) fn mul(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a * b))
    }
    fn inv(&self, a: &BigInt) -> BigInt {
        // pow(a, p − 2), as `CubicField.inv` computes it (0 → 0)
        self.m(a).modpow(&(&self.0 - BigInt::from(2)), &self.0)
    }
}

type Point = Option<(BigInt, BigInt)>;

fn ec_add(f: &Field, p: &Point, q: &Point) -> Point {
    let (Some((px, py)), Some((qx, qy))) = (p, q) else {
        return if p.is_none() { q.clone() } else { p.clone() };
    };
    if px == qx && py != qy {
        return None;
    }
    let lambda = if px == qx && py == qy {
        if py.is_zero() {
            return None;
        }
        let three = BigInt::from(3);
        let two = BigInt::from(2);
        f.mul(
            &f.add(&f.mul(&three, &f.mul(px, px)), &BigInt::zero()),
            &f.inv(&f.mul(&two, py)),
        )
    } else {
        f.mul(&f.sub(qy, py), &f.inv(&f.sub(qx, px)))
    };
    let x3 = f.sub(&f.sub(&f.mul(&lambda, &lambda), px), qx);
    let y3 = f.sub(&f.mul(&lambda, &f.sub(px, &x3)), py);
    Some((x3, y3))
}

fn ec_mul(f: &Field, k: &BigInt, p: &Point) -> Point {
    let (mut r, mut b, mut e): (Point, Point, BigInt) = (None, p.clone(), k.clone());
    while e > BigInt::zero() {
        if (&e & BigInt::one()) == BigInt::one() {
            r = ec_add(f, &r, &b);
        }
        b = ec_add(f, &b, &b);
        e >>= 1;
    }
    r
}

/// `x.toString(16).padStart(64, '0')` for a BigInt.
pub(crate) fn hex64(x: &BigInt) -> String {
    let s = x.to_str_radix(16);
    if s.len() >= 64 {
        s
    } else {
        format!("{}{s}", "0".repeat(64 - s.len()))
    }
}

/// A staged BigInt: `{"__bigint__":"…"}` (what `reviveBigInts` turns into a BigInt).
fn bigint_of(v: &Value) -> Result<BigInt, String> {
    match v.get("__bigint__").and_then(Value::as_str) {
        Some(s) => parse_js_bigint(s).ok_or_else(|| format!("Cannot convert {s} to a BigInt")),
        None => Err(MIX_ERROR.into()),
    }
}

/// `BigInt(string)`: whitespace trimmed, an optional sign on decimals, `0x`/`0o`/`0b` prefixes, `""` → 0.
pub fn parse_js_bigint(s: &str) -> Option<BigInt> {
    let t = s.trim();
    if t.is_empty() {
        return Some(BigInt::zero());
    }
    let lower = t.to_ascii_lowercase();
    for (pre, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(rest) = lower.strip_prefix(pre) {
            if rest.is_empty() || !rest.chars().all(|c| c.is_digit(radix)) {
                return None;
            }
            return BigInt::parse_bytes(rest.as_bytes(), radix);
        }
    }
    let (neg, digits) = match t.as_bytes()[0] {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v = BigInt::parse_bytes(digits.as_bytes(), 10)?;
    Some(if neg { -v } else { v })
}

/// A JS value in a template literal (`${v}`), for the values JSON can carry.
pub(crate) fn js_template(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => crate::jsjson::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_template(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(o) => match o.get("__bigint__").and_then(Value::as_str) {
            Some(s) => parse_js_bigint(s)
                .map(|b| b.to_string())
                .unwrap_or_default(),
            None => "[object Object]".into(),
        },
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// JS `ToNumber` for the primitive values a JSON coordinate can hold (objects and arrays are not coordinates: NaN).
fn to_number(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Null => 0.0,
        Value::String(s) => {
            let t = s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
            if t.is_empty() {
                return 0.0;
            }
            let radix = |p: &str, r: u32| {
                u64::from_str_radix(p, r)
                    .map(|n| n as f64)
                    .unwrap_or(f64::NAN)
            };
            match t.get(..2) {
                Some("0x") | Some("0X") => radix(&t[2..], 16),
                Some("0o") | Some("0O") => radix(&t[2..], 8),
                Some("0b") | Some("0B") => radix(&t[2..], 2),
                _ => match t {
                    "Infinity" | "+Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    _ if t.chars().all(|c| c.is_ascii_digit() || "+-.eE".contains(c)) => {
                        t.parse().unwrap_or(f64::NAN)
                    }
                    _ => f64::NAN,
                },
            }
        }
        _ => f64::NAN,
    }
}

/// The plane normal `(P₂ − P₁) × (P₃ − P₁)` over F_p of the first three coordinates, evaluated in the JS order
/// (`c1.x` before `c0.x`, then `c2`), with the JS errors for a missing coordinate object or a non-integer difference.
pub(crate) fn normal_of(fp: &Field, coords: &[Value]) -> Result<[BigInt; 3], String> {
    let [d12, d13] = edges_of(fp, coords)?;
    Ok([
        fp.sub(&fp.mul(&d12[1], &d13[2]), &fp.mul(&d12[2], &d13[1])),
        fp.sub(&fp.mul(&d12[2], &d13[0]), &fp.mul(&d12[0], &d13[2])),
        fp.sub(&fp.mul(&d12[0], &d13[1]), &fp.mul(&d12[1], &d13[0])),
    ])
}

/// The two edge vectors `d12 = P₂ − P₁` and `d13 = P₃ − P₁` over F_p (`describeDerivation`).
pub(crate) fn edges_of(fp: &Field, coords: &[Value]) -> Result<[[BigInt; 3]; 2], String> {
    // `c.x` of a missing (`undefined`) or `null` coordinate throws; any other value reads `undefined` or the field
    let present = |c: Option<&Value>| match c {
        None => Err("Cannot read properties of undefined (reading 'x')".to_string()),
        Some(Value::Null) => Err("Cannot read properties of null (reading 'x')".to_string()),
        Some(_) => Ok(()),
    };
    let (c0, c1, c2) = (coords.first(), coords.get(1), coords.get(2));
    fn field<'a>(c: Option<&'a Value>, k: &str) -> Option<&'a Value> {
        c.and_then(|c| c.get(k))
    }
    let d = |a: Option<&Value>, k: &str| coord_diff(field(a, k), field(c0, k)).map(|x| fp.m(&x));
    present(c1)?;
    present(c0)?;
    let d12 = [d(c1, "x")?, d(c1, "y")?, d(c1, "z")?];
    present(c2)?;
    let d13 = [d(c2, "x")?, d(c2, "y")?, d(c2, "z")?];
    Ok([d12, d13])
}

/// `BigInt(c1.x - c0.x)`: JS subtraction (ToNumber, or BigInt minus BigInt for revived tags), then `BigInt(n)`, which
/// refuses a non-integer.
pub(crate) fn coord_diff(a: Option<&Value>, b: Option<&Value>) -> Result<BigInt, String> {
    let tag = |v: Option<&Value>| {
        v.and_then(|v| v.get("__bigint__"))
            .and_then(Value::as_str)
            .and_then(parse_js_bigint)
    };
    match (tag(a), tag(b)) {
        (Some(x), Some(y)) => return Ok(x - y),
        (None, None) => {}
        _ => return Err(MIX_ERROR.to_string()),
    }
    let num = |v: Option<&Value>| v.map_or(f64::NAN, to_number);
    let x = num(a) - num(b);
    if !x.is_finite() || x.fract() != 0.0 {
        let shown = if x.is_nan() {
            "NaN".to_string()
        } else if x.is_infinite() {
            if x > 0.0 { "Infinity" } else { "-Infinity" }.to_string()
        } else {
            crate::jsjson::number_to_string(x)
        };
        return Err(format!(
            "The number {shown} cannot be converted to a BigInt because it is not an integer"
        ));
    }
    Ok(num_traits::FromPrimitive::from_f64(x).expect("a finite integer"))
}

fn challenge(
    fp: &Field,
    fnn: &Field,
    r: &(BigInt, BigInt),
    pk: &(BigInt, BigInt),
    message: &[u8],
    ctx: &Value,
    coords: &[Value],
) -> Result<BigInt, String> {
    let mut h = Sha256::new();
    h.update(DOMAIN_SIG);
    h.update(hex64(&r.0));
    h.update(hex64(&r.1));
    h.update(hex64(&pk.0));
    h.update(hex64(&pk.1));
    h.update(message);
    if coords.len() >= 3 {
        let [nx, ny, nz] = normal_of(fp, coords)?;
        h.update("n=");
        h.update(hex64(&nx));
        h.update(hex64(&ny));
        h.update(hex64(&nz));
    }
    for c in coords {
        if c.is_null() {
            return Err("Cannot read properties of null (reading 'x')".into());
        }
        let get = |k: &str| {
            c.get(k)
                .map(js_template)
                .unwrap_or_else(|| "undefined".into())
        };
        h.update(format!("{},{},{}", get("x"), get("y"), get("z")));
        if let Some(m) = c.get("magnitude") {
            h.update(format!(",m={}", js_template(m)));
        }
    }
    if let Some(a) = ctx.get("cubeAddress") {
        h.update(js_template(a));
    }
    Ok(fnn.m(&BigInt::from_bytes_be(Sign::Plus, &h.finalize())))
}

/// The `env.xmbl_cubic_sig_verify` verdict over staged `cubicSig` material: `Ok(false)` where the JS returns 0 without
/// computing, `Err` with the JS error text where the JS computation throws (a trap in the guest).
pub fn verify_staged(message: &[u8], staged: &Value) -> Result<bool, String> {
    let (sig, pk, ctx) = (
        staged.get("sig"),
        staged.get("pk"),
        staged.get("cubeContext"),
    );
    if !truthy(Some(staged)) || !truthy(sig) || !truthy(pk) || !truthy(ctx) {
        return Ok(false);
    }
    let (sig, pk, ctx) = (sig.unwrap(), pk.unwrap(), ctx.unwrap());
    if !truthy(sig.get("R")) || sig.get("s").is_none() {
        return Ok(false);
    }
    let coords = match coord_seq(ctx.get("coordinates")) {
        Coords::List(c, len) if len >= 3 => c,
        Coords::Falsy | Coords::List(..) => return Ok(false),
        Coords::Other => return Err(NOT_ITERABLE.into()),
    };
    let coords = coords.as_slice();
    let rv = &sig["R"];
    let r = (bigint_of(&rv["x"])?, bigint_of(&rv["y"])?);
    let pkp = (bigint_of(&pk["x"])?, bigint_of(&pk["y"])?);
    let fp = Field(big(P_HEX));
    let fnn = Field(big(N_HEX));
    let e = challenge(&fp, &fnn, &r, &pkp, message, ctx, coords)?;
    let g = Some((big(GX_HEX), big(GY_HEX)));
    // `ecMul(s, G)` loops `while (e > 0n)`: a plain JS value that does not compare above zero yields the point at
    // infinity without ever touching BigInt arithmetic; one that does reaches `e & 1n` and throws.
    let sg = match bigint_of(&sig["s"]) {
        Ok(s) => ec_mul(&fp, &s, &g),
        Err(e) => {
            let positive = match &sig["s"] {
                Value::Number(n) => n.as_f64().is_some_and(|f| f > 0.0),
                Value::Bool(b) => *b,
                Value::String(t) => parse_js_bigint(t).is_some_and(|b| b.sign() == Sign::Plus),
                _ => false,
            };
            if positive {
                return Err(e);
            }
            None
        }
    };
    let epk = ec_mul(&fp, &e, &Some(pkp));
    let repk = ec_add(&fp, &Some(r), &epk);
    Ok(sg == repk)
}

/// Sign (`cubic-sig.js` `sign` with a caller-chosen nonce `k`), for tests and vectors: `(R, s)`.
pub fn sign_with_nonce(
    message: &[u8],
    sk: &BigInt,
    k: &BigInt,
    cube_context: &Value,
) -> Result<((BigInt, BigInt), BigInt), String> {
    let fp = Field(big(P_HEX));
    let fnn = Field(big(N_HEX));
    let g = Some((big(GX_HEX), big(GY_HEX)));
    let pk = ec_mul(&fp, sk, &g).ok_or("cubic-sig: degenerate key")?;
    let r = ec_mul(&fp, k, &g).ok_or("cubic-sig: degenerate nonce")?;
    let coords = cube_context["coordinates"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let e = challenge(&fp, &fnn, &r, &pk, message, cube_context, &coords)?;
    let s = fnn.add(k, &fnn.mul(&e, sk));
    Ok((r, s))
}

/// The public key of a secret scalar.
pub fn public_key(sk: &BigInt) -> Option<(BigInt, BigInt)> {
    let fp = Field(big(P_HEX));
    ec_mul(&fp, sk, &Some((big(GX_HEX), big(GY_HEX))))
}

// ── The typed API (`keyGen`, `sign`, `verify`, `verifyDetail`, `planeNormal`, the base64 envelopes, the `signer`
// cubic seam). A context is the JSON `cubeContext` the JS takes, a BigInt in it a `{"__bigint__":"…"}` tag. ──

/// An affine secp256k1 point `(x, y)`.
pub type Affine = (BigInt, BigInt);

/// `{ R, s, e }`, as `sign` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: Affine,
    pub s: BigInt,
    pub e: BigInt,
}

/// `{ ok, e, lhs, rhs }`, as `verifyDetail` returns it: `lhs = [s]G`, `rhs = R + [e]pk`, `None` the point at infinity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyDetail {
    pub ok: bool,
    pub e: BigInt,
    pub lhs: Option<Affine>,
    pub rhs: Option<Affine>,
}

fn g() -> Point {
    Some((big(GX_HEX), big(GY_HEX)))
}

/// The JS error a `for…of` over a coordinate value that is neither an array nor a string throws in `challengeHash`.
const NOT_ITERABLE: &str = "coords is not iterable";

/// `cubeContext.coordinates` as the JS reads it: falsy, iterable (an array, or a string iterated by code point, with
/// its UTF-16 `length`), or anything else.
enum Coords {
    Falsy,
    List(Vec<Value>, usize),
    Other,
}

fn coord_seq(v: Option<&Value>) -> Coords {
    match v {
        _ if !truthy(v) => Coords::Falsy,
        Some(Value::Array(a)) => Coords::List(a.clone(), a.len()),
        Some(Value::String(s)) => Coords::List(
            s.chars().map(|c| Value::String(c.into())).collect(),
            s.encode_utf16().count(),
        ),
        _ => Coords::Other,
    }
}

/// `cubeContext.coordinates || []`, as `challengeHash` iterates it.
fn coords_of(ctx: &Value) -> Result<Vec<Value>, String> {
    if ctx.is_null() {
        return Err("Cannot read properties of null (reading 'coordinates')".into());
    }
    match coord_seq(ctx.get("coordinates")) {
        Coords::Falsy => Ok(Vec::new()),
        Coords::List(c, _) => Ok(c),
        Coords::Other => Err(NOT_ITERABLE.into()),
    }
}

fn draw_scalar(fnn: &Field, rng: &mut dyn crate::entropy::Entropy) -> BigInt {
    fnn.m(&BigInt::from_bytes_be(Sign::Plus, &rng.bytes(32)))
}

/// `keyGen()`: `sk` from 32 random bytes reduced mod n, `pk = [sk]G`. (A draw that reduces to 0 — probability
/// 2⁻²⁵⁶, and a JS key with a null `pk` — is drawn again.)
pub fn key_gen(rng: &mut dyn crate::entropy::Entropy) -> (BigInt, Affine) {
    let fp = Field(big(P_HEX));
    let fnn = Field(big(N_HEX));
    loop {
        let sk = draw_scalar(&fnn, rng);
        if let Some(pk) = ec_mul(&fp, &sk, &g()) {
            return (sk, pk);
        }
    }
}

/// `planeNormal(cubeContext)`: `(nx, ny, nz)` of the first three coordinates.
pub fn plane_normal(cube_context: &Value) -> Result<[BigInt; 3], String> {
    if cube_context.is_null() {
        return Err("Cannot read properties of null (reading 'coordinates')".into());
    }
    let coords = match (
        cube_context.get("coordinates"),
        coord_seq(cube_context.get("coordinates")),
    ) {
        (_, Coords::List(c, _)) => c,
        (None, _) => {
            return Err(
                "undefined is not iterable (cannot read property Symbol(Symbol.iterator))".into(),
            )
        }
        (Some(Value::Null), _) => {
            return Err(
                "object null is not iterable (cannot read property Symbol(Symbol.iterator))".into(),
            )
        }
        (Some(_), _) => return Err("cubeContext.coordinates is not iterable".into()),
    };
    normal_of(&Field(big(P_HEX)), &coords)
}

/// `sign(message, sk, pk, cubeContext)`: refuses fewer than 3 coordinates and a collinear plane with the JS errors,
/// then draws the nonce. The challenge binds the `pk` passed, as the JS does, whether or not it is `[sk]G`.
pub fn sign(
    message: &[u8],
    sk: &BigInt,
    pk: &Affine,
    cube_context: &Value,
    rng: &mut dyn crate::entropy::Entropy,
) -> Result<Signature, String> {
    let coords = match coord_seq(cube_context.get("coordinates")) {
        Coords::List(c, len) if len >= 3 => c,
        Coords::Other => return Err("cubeContext.coordinates is not iterable".into()),
        _ => return Err("cubic-sig: cubeContext must contain ≥ 3 coordinates".into()),
    };
    let coords = coords.as_slice();
    let fp = Field(big(P_HEX));
    let fnn = Field(big(N_HEX));
    if normal_of(&fp, coords)?.iter().all(Zero::is_zero) {
        return Err("cubic-sig: the 3 coordinates are collinear (plane normal = 0); a spatially-bound signature needs a real plane".into());
    }
    let k = draw_scalar(&fnn, rng);
    let r = ec_mul(&fp, &k, &g()).ok_or("Cannot read properties of null (reading 'x')")?;
    let e = challenge(&fp, &fnn, &r, pk, message, cube_context, coords)?;
    let s = fnn.add(&k, &fnn.mul(&e, sk));
    Ok(Signature { r, s, e })
}

/// `verifyDetail(message, sig, pk, cubeContext)`: the recomputed challenge and both sides of `[s]G == R + [e]pk`.
/// Unlike `verify` it does not require 3 coordinates.
pub fn verify_detail(
    message: &[u8],
    sig: &Signature,
    pk: &Affine,
    cube_context: &Value,
) -> Result<VerifyDetail, String> {
    let fp = Field(big(P_HEX));
    let fnn = Field(big(N_HEX));
    let coords = coords_of(cube_context)?;
    let e = challenge(&fp, &fnn, &sig.r, pk, message, cube_context, &coords)?;
    let lhs = ec_mul(&fp, &sig.s, &g());
    let rhs = ec_add(
        &fp,
        &Some(sig.r.clone()),
        &ec_mul(&fp, &e, &Some(pk.clone())),
    );
    Ok(VerifyDetail {
        ok: lhs == rhs,
        e,
        lhs,
        rhs,
    })
}

/// `verify(message, sig, pk, cubeContext)`: `false` with fewer than 3 coordinates; an `Err` where the JS throws.
pub fn verify(
    message: &[u8],
    sig: &Signature,
    pk: &Affine,
    cube_context: &Value,
) -> Result<bool, String> {
    match coord_seq(cube_context.get("coordinates")) {
        Coords::List(_, len) if len >= 3 => {}
        Coords::Other => return Err(NOT_ITERABLE.into()),
        _ => return Ok(false),
    }
    Ok(verify_detail(message, sig, pk, cube_context)?.ok)
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn hex_of(x: &BigInt) -> String {
    x.to_str_radix(16)
}

/// `String(v)` for a value `JSON.parse` produced (`undefined` for a missing one).
fn js_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Object(_)) => "[object Object]".into(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                x => js_string(Some(x)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(other) => js_template(other),
    }
}

/// `BigInt('0x' + v)`.
fn hex_field(v: Option<&Value>) -> Result<BigInt, String> {
    let s = format!("0x{}", js_string(v));
    parse_js_bigint(&s).ok_or_else(|| format!("Cannot convert {s} to a BigInt"))
}

/// `JSON.parse(Buffer.from(str, 'base64').toString('utf8'))`, refusing a `null` document as the property read would.
fn envelope(s: &str, first: &str) -> Result<Value, String> {
    let bytes = crate::keystore::base64_decode(s)?;
    let v: Value = serde_json::from_str(&String::from_utf8_lossy(&bytes))
        .map_err(|e| format!("cubic-sig: envelope is not JSON: {e}"))?;
    if v.is_null() {
        return Err(format!(
            "Cannot read properties of null (reading '{first}')"
        ));
    }
    Ok(v)
}

/// `serializeSignature(sig)`: base64 of `{"Rx","Ry","s","e"}` in hex (`e` of 0 is `"0"`).
pub fn serialize_signature(sig: &Signature) -> String {
    let body = serde_json::json!({
        "Rx": hex_of(&sig.r.0),
        "Ry": hex_of(&sig.r.1),
        "s": hex_of(&sig.s),
        "e": hex_of(&sig.e),
    });
    b64(body.to_string().as_bytes())
}

/// `deserializeSignature(str)`.
pub fn deserialize_signature(s: &str) -> Result<Signature, String> {
    let o = envelope(s, "Rx")?;
    let r = (hex_field(o.get("Rx"))?, hex_field(o.get("Ry"))?);
    let s = hex_field(o.get("s"))?;
    let e = if truthy(o.get("e")) {
        hex_field(o.get("e"))?
    } else {
        BigInt::zero()
    };
    Ok(Signature { r, s, e })
}

/// `serializePublicKey(pk)`: base64 of `{"x","y"}` in hex.
pub fn serialize_public_key(pk: &Affine) -> String {
    let body = serde_json::json!({ "x": hex_of(&pk.0), "y": hex_of(&pk.1) });
    b64(body.to_string().as_bytes())
}

/// `deserializePublicKey(str)`.
pub fn deserialize_public_key(s: &str) -> Result<Affine, String> {
    let o = envelope(s, "x")?;
    Ok((hex_field(o.get("x"))?, hex_field(o.get("y"))?))
}

/// `serializePrivateKey(sk)`: `Buffer.from(hex64(sk), 'hex')` in base64 (Node's hex reader: whole pairs, up to the
/// first that is not hex).
pub fn serialize_private_key(sk: &BigInt) -> String {
    let h = hex64(sk);
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(h.len() / 2);
    for p in h.as_bytes().chunks_exact(2) {
        match (nib(p[0]), nib(p[1])) {
            (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
            _ => break,
        }
    }
    b64(&out)
}

/// `deserializePrivateKey(str)`: the big-endian integer of the base64 bytes (no bytes is the JS SyntaxError).
pub fn deserialize_private_key(s: &str) -> Result<BigInt, String> {
    let bytes = crate::keystore::base64_decode(s)?;
    if bytes.is_empty() {
        return Err("Cannot convert 0x to a BigInt".into());
    }
    Ok(BigInt::from_bytes_be(Sign::Plus, &bytes))
}

/// The context `signer` uses when the caller gives none.
pub fn default_signer_context() -> Value {
    serde_json::json!({
        "cubeAddress": 0,
        "coordinates": [{ "x": 1, "y": 2, "z": 3 }, { "x": 4, "y": 0, "z": -1 }, { "x": -2, "y": 5, "z": 2 }],
    })
}

/// `signer.sign(message, secretKey, { scheme: 'cubic', cubeContext, pk })`: a falsy context is the default one; with
/// no `pk` the JS binds a freshly generated ephemeral key's `pk` (one `keyGen` draw before the nonce), and so does
/// this.
pub fn signer_sign(
    message: &[u8],
    secret_key: &str,
    cube_context: Option<&Value>,
    pk: Option<&Affine>,
    rng: &mut dyn crate::entropy::Entropy,
) -> Result<String, String> {
    let default = default_signer_context();
    let ctx = cube_context.filter(|c| truthy(Some(c))).unwrap_or(&default);
    let sk = deserialize_private_key(secret_key)?;
    let pk = match pk {
        Some(p) => p.clone(),
        None => key_gen(rng).1,
    };
    Ok(serialize_signature(&sign(message, &sk, &pk, ctx, rng)?))
}

/// `signer.verify(message, signature, publicKey, { scheme: 'cubic', cubeContext })`, the signature and key in base64.
pub fn signer_verify(
    message: &[u8],
    signature: &str,
    public_key: &str,
    cube_context: Option<&Value>,
) -> Result<bool, String> {
    let default = default_signer_context();
    let ctx = cube_context.filter(|c| truthy(Some(c))).unwrap_or(&default);
    let pk = deserialize_public_key(public_key)?;
    let sig = deserialize_signature(signature)?;
    verify(message, &sig, &pk, ctx)
}
