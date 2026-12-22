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
const P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
const N_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const GX_HEX: &str = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const GY_HEX: &str = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

/// The JS `TypeError` an arithmetic on a non-BigInt staged value throws.
pub const MIX_ERROR: &str = "Cannot mix BigInt and other types, use explicit conversions";

fn big(hex: &str) -> BigInt {
    BigInt::parse_bytes(hex.as_bytes(), 16).expect("constant")
}

struct Field(BigInt);

impl Field {
    fn m(&self, a: &BigInt) -> BigInt {
        ((a % &self.0) + &self.0) % &self.0
    }
    fn add(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a + b))
    }
    fn sub(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a - b))
    }
    fn mul(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.m(&(a * b))
    }
    fn inv(&self, a: &BigInt) -> BigInt {
        // pow(a, p - 2) by square-and-multiply, as `CubicField.pow` does (0 → 0)
        let mut b = self.m(a);
        let mut e = &self.0 - BigInt::from(2);
        let mut r = BigInt::one();
        while e > BigInt::zero() {
            if (&e & BigInt::one()) == BigInt::one() {
                r = self.mul(&r, &b);
            }
            b = self.mul(&b, &b);
            e >>= 1;
        }
        r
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
fn hex64(x: &BigInt) -> String {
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
fn js_template(v: &Value) -> String {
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

/// `BigInt(c1.x - c0.x)`: JS subtraction (ToNumber, or BigInt minus BigInt for revived tags), then `BigInt(n)`, which
/// refuses a non-integer.
fn coord_diff(a: Option<&Value>, b: Option<&Value>) -> Result<BigInt, String> {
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
        return Err(format!(
            "The number {} cannot be converted to a BigInt because it is not an integer",
            crate::jsjson::number_to_string(x)
        ));
    }
    Ok(BigInt::from(x as i128))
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
        let (c0, c1, c2) = (&coords[0], &coords[1], &coords[2]);
        let d12 = [
            fp.m(&coord_diff(c1.get("x"), c0.get("x"))?),
            fp.m(&coord_diff(c1.get("y"), c0.get("y"))?),
            fp.m(&coord_diff(c1.get("z"), c0.get("z"))?),
        ];
        let d13 = [
            fp.m(&coord_diff(c2.get("x"), c0.get("x"))?),
            fp.m(&coord_diff(c2.get("y"), c0.get("y"))?),
            fp.m(&coord_diff(c2.get("z"), c0.get("z"))?),
        ];
        let nx = fp.sub(&fp.mul(&d12[1], &d13[2]), &fp.mul(&d12[2], &d13[1]));
        let ny = fp.sub(&fp.mul(&d12[2], &d13[0]), &fp.mul(&d12[0], &d13[2]));
        let nz = fp.sub(&fp.mul(&d12[0], &d13[1]), &fp.mul(&d12[1], &d13[0]));
        h.update("n=");
        h.update(hex64(&nx));
        h.update(hex64(&ny));
        h.update(hex64(&nz));
    }
    for c in coords {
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
    let coords = match ctx.get("coordinates") {
        Some(Value::Array(a)) if a.len() >= 3 => a.as_slice(),
        _ => return Ok(false),
    };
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
