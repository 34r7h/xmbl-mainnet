//! The curve-source seam (`packages/identity/src/curve-source.js`): the canonical form of a curve request, the finite
//! field shared with Cubic-SIG, the rank of a matrix over F_p, and `CubicCurveSource` — a non-singular elliptic curve
//! `y² = x³ + a·x + b (mod p)` derived from the plane of three ledger coordinates.
//!
//! NOT FINAL, NO SECURITY CLAIM: this is the JS construction, unaudited (MAINNET-GATES.md "Cubic construction"), and
//! [`CubicCurveSource::describe`] says so in the same words.
//!
//! A request is JSON as the JS receives it: `{ cubeAddress, coordinates: [{x, y, z, magnitude?}, …] }`, a BigInt as
//! a `{"__bigint__": "…"}` tag. Every refusal carries the JS error text.
use crate::cubic_sig::{big, edges_of, hex64, normal_of, parse_js_bigint, Field, N_HEX, P_HEX};
use crate::jsjson::number_to_string;
use num_bigint::{BigInt, Sign};
use num_traits::{One, Zero};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// `CURVE_PARAM_BLOCK_SIZE`: the bytes of a parameter block any curve source returns.
pub const CURVE_PARAM_BLOCK_SIZE: usize = 64;
const CUBIC_DOMAIN: &str = "xmbl/xid/cubic-curve-source/v1";

/// `SECP256K1_P`, the secp256k1 field prime.
pub fn secp256k1_p() -> BigInt {
    big(P_HEX)
}
/// `SECP256K1_N`, the secp256k1 group order.
pub fn secp256k1_n() -> BigInt {
    big(N_HEX)
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Object(o) if o.contains_key("__bigint__") => "bigint",
        _ => "object",
    }
}

/// `encodeScalar`: `b:` and the decimal of a BigInt, `n:` and the JS text of a number, `s:` and a string.
fn encode_scalar(v: &Value) -> Result<String, String> {
    match v {
        Value::Number(n) => Ok(format!(
            "n:{}",
            number_to_string(n.as_f64().unwrap_or(f64::NAN))
        )),
        Value::String(s) => Ok(format!("s:{s}")),
        Value::Object(o) if o.contains_key("__bigint__") => {
            let s = o["__bigint__"].as_str().unwrap_or("");
            parse_js_bigint(s)
                .map(|b| format!("b:{b}"))
                .ok_or_else(|| format!("Cannot convert {s} to a BigInt"))
        }
        other => Err(format!(
            "CurveSource: unsupported scalar type {}",
            type_of(other)
        )),
    }
}

/// `canonicalizeRequest(request)`: `addr=…|n=…|0:x,y,z[,m=…]|…`, in the caller's coordinate order.
pub fn canonicalize_request(request: &Value) -> Result<String, String> {
    // an array is an object to `typeof`: it reaches the field checks, with no fields
    if !matches!(request, Value::Object(_) | Value::Array(_)) {
        return Err("CurveSource: request must be an object".into());
    }
    let req = request;
    let addr = match req.get("cubeAddress") {
        None | Some(Value::Null) => {
            return Err("CurveSource: request.cubeAddress is required".into())
        }
        Some(a) => a,
    };
    let Some(coords) = req.get("coordinates").and_then(Value::as_array) else {
        return Err("CurveSource: request.coordinates must be an array".into());
    };
    let mut parts = vec![
        format!("addr={}", encode_scalar(addr)?),
        format!("n={}", coords.len()),
    ];
    for (i, c) in coords.iter().enumerate() {
        if !matches!(c, Value::Object(_) | Value::Array(_)) {
            return Err(format!("CurveSource: coordinate[{i}] must be an object"));
        }
        let (x, y, z) = (c.get("x"), c.get("y"), c.get("z"));
        let (Some(x), Some(y), Some(z)) = (x, y, z) else {
            return Err(format!("CurveSource: coordinate[{i}] must have x, y, z"));
        };
        let mut seg = format!(
            "{i}:{},{},{}",
            encode_scalar(x)?,
            encode_scalar(y)?,
            encode_scalar(z)?
        );
        if let Some(m) = c.get("magnitude") {
            seg.push_str(&format!(",m={}", encode_scalar(m)?));
        }
        parts.push(seg);
    }
    Ok(parts.join("|"))
}

/// One argument to [`CubicField::hash_to_field`]: a BigInt hashes as 64 hex digits, a string or bytes as given.
pub enum HashArg<'a> {
    Big(&'a BigInt),
    Str(&'a str),
    Bytes(&'a [u8]),
}

/// `CubicField`: arithmetic modulo a prime (secp256k1's field prime by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CubicField {
    pub p: BigInt,
}

impl Default for CubicField {
    fn default() -> Self {
        CubicField { p: secp256k1_p() }
    }
}

impl CubicField {
    pub fn new(p: BigInt) -> Self {
        CubicField { p }
    }
    pub fn modulo(&self, a: &BigInt) -> BigInt {
        ((a % &self.p) + &self.p) % &self.p
    }
    pub fn add(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.modulo(&(a + b))
    }
    pub fn sub(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.modulo(&(a - b))
    }
    pub fn mul(&self, a: &BigInt, b: &BigInt) -> BigInt {
        self.modulo(&(a * b))
    }
    /// Square and multiply; `e ≤ 0` gives 1.
    pub fn pow(&self, b: &BigInt, e: &BigInt) -> BigInt {
        // the JS square-and-multiply gives exactly the modular power for e > 0, and 1 otherwise
        if e <= &BigInt::zero() {
            return BigInt::one();
        }
        self.modulo(b).modpow(e, &self.p)
    }
    /// `a^(p−2)` (0 for 0).
    pub fn inv(&self, a: &BigInt) -> BigInt {
        self.pow(a, &(&self.p - 2))
    }
    /// `hashToField(...args)`: SHA-256 over the arguments, reduced into F_p.
    pub fn hash_to_field(&self, args: &[HashArg]) -> BigInt {
        let mut h = Sha256::new();
        for a in args {
            match a {
                HashArg::Big(b) => h.update(hex64(b)),
                HashArg::Str(s) => h.update(s),
                HashArg::Bytes(b) => h.update(b),
            }
        }
        self.modulo(&BigInt::from_bytes_be(Sign::Plus, &h.finalize()))
    }
    /// `sqrt(n)`: a root `r` with `r² ≡ n`, or `None` for a non-residue; `p ≡ 3 (mod 4)` directly, otherwise
    /// Tonelli–Shanks, as the JS.
    pub fn sqrt(&self, n: &BigInt) -> Option<BigInt> {
        let n = self.modulo(n);
        if n.is_zero() {
            return Some(BigInt::zero());
        }
        let p = &self.p;
        let one = BigInt::one();
        let two = BigInt::from(2);
        if self.pow(&n, &((p - 1) / 2)) != one {
            return None;
        }
        if p % 4 == BigInt::from(3) {
            let r = self.pow(&n, &((p + 1) / 4));
            return (self.mul(&r, &r) == n).then_some(r);
        }
        let (mut q, mut s): (BigInt, BigInt) = (p - 1, BigInt::zero());
        while (&q % &two).is_zero() {
            q /= &two;
            s += 1;
        }
        let mut z = two.clone();
        while self.pow(&z, &((p - 1) / 2)) != p - 1 {
            z += 1;
        }
        let (mut m, mut c, mut t, mut r) = (
            s,
            self.pow(&z, &q),
            self.pow(&n, &q),
            self.pow(&n, &((&q + 1) / 2)),
        );
        while t != one {
            let (mut i, mut tt) = (BigInt::zero(), t.clone());
            while tt != one {
                tt = self.mul(&tt, &tt);
                i += 1;
                if i == m {
                    return None;
                }
            }
            let b = self.pow(&c, &self.pow(&two, &(&m - &i - 1)));
            m = i;
            c = self.mul(&b, &b);
            t = self.mul(&t, &c);
            r = self.mul(&r, &b);
        }
        (self.mul(&r, &r) == n).then_some(r)
    }
}

/// `matrixRankModP(rows, p)`: the rank over F_p by Gaussian elimination.
pub fn matrix_rank_mod_p(rows: &[Vec<BigInt>], p: &BigInt) -> usize {
    let f = CubicField::new(p.clone());
    let mut m: Vec<Vec<BigInt>> = rows
        .iter()
        .map(|r| r.iter().map(|v| f.modulo(v)).collect())
        .collect();
    let n_rows = m.len();
    let n_cols = m.first().map_or(0, Vec::len);
    let mut rank = 0;
    let mut col = 0;
    while col < n_cols && rank < n_rows {
        if let Some(pivot) = (rank..n_rows).find(|&r| !m[r][col].is_zero()) {
            m.swap(rank, pivot);
            let inv = f.inv(&m[rank][col]);
            for v in m[rank][col..n_cols].iter_mut() {
                *v = f.mul(v, &inv);
            }
            let pivot_row = m[rank].clone();
            for (r, row) in m.iter_mut().enumerate() {
                if r == rank || row[col].is_zero() {
                    continue;
                }
                let factor = row[col].clone();
                for (v, pv) in row[col..n_cols].iter_mut().zip(&pivot_row[col..n_cols]) {
                    let sub = f.mul(&factor, pv);
                    *v = f.sub(v, &sub);
                }
            }
            rank += 1;
        }
        col += 1;
    }
    rank
}

/// `CurveSource`: given a curve request, a fixed-size ([`CURVE_PARAM_BLOCK_SIZE`]) parameter block.
pub trait CurveSource {
    fn get_curve_params(&self, request: &Value) -> Result<[u8; CURVE_PARAM_BLOCK_SIZE], String>;
    /// The source's self-description, as the JS `describe()`.
    fn describe(&self) -> Value;
}

/// Every intermediate value of a derivation (`describeDerivation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derivation {
    pub p: BigInt,
    pub canonical: String,
    pub d12: [BigInt; 3],
    pub d13: [BigInt; 3],
    pub normal: [BigInt; 3],
    pub seed: BigInt,
    pub a: BigInt,
    pub b: BigInt,
    pub delta: BigInt,
    pub non_singular: bool,
    pub attempts: u32,
    pub point: Option<(BigInt, BigInt)>,
    pub point_on_curve: bool,
}

/// `CubicCurveSource`: the specified construction — plane normal, consensus seed, `a` and `b` hashed from it, a
/// discriminant check, `[a_be(32) | b_be(32)]`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CubicCurveSource;

const COLLINEAR: &str = "CubicCurveSource: the 3 transaction coordinates are collinear (plane normal = 0); no planar section exists";

impl CubicCurveSource {
    fn coords(request: &Value) -> Result<&[Value], String> {
        if request.is_null() {
            return Err(
                "Cannot destructure property 'cubeAddress' of 'request' as it is null.".into(),
            );
        }
        match request.get("coordinates") {
            Some(Value::Array(a)) if a.len() >= 3 => Ok(a),
            _ => Err("CubicCurveSource: requires ≥ 3 transaction coordinates".into()),
        }
    }

    /// Steps 1–4, shared by the block and the trace: `(canonical, edges, normal, seed, a, b, delta, attempts)`.
    #[allow(clippy::type_complexity)]
    fn derive(
        request: &Value,
        f: &CubicField,
        singular_msg: &str,
    ) -> Result<
        (
            String,
            [[BigInt; 3]; 2],
            [BigInt; 3],
            BigInt,
            BigInt,
            BigInt,
            BigInt,
            u32,
        ),
        String,
    > {
        let coords = Self::coords(request)?;
        let fp = Field(f.p.clone());
        let edges = edges_of(&fp, coords)?;
        let normal = normal_of(&fp, coords)?;
        if normal.iter().all(Zero::is_zero) {
            return Err(COLLINEAR.into());
        }
        let canonical = canonicalize_request(request)?;
        let addr = encode_scalar(request.get("cubeAddress").unwrap_or(&Value::Null))?;
        let seed = f.hash_to_field(&[
            HashArg::Str(CUBIC_DOMAIN),
            HashArg::Str(&canonical),
            HashArg::Big(&normal[0]),
            HashArg::Big(&normal[1]),
            HashArg::Big(&normal[2]),
            HashArg::Str(&addr),
        ]);
        let a = f.hash_to_field(&[HashArg::Big(&seed), HashArg::Big(&BigInt::one())]);
        let mut b = f.hash_to_field(&[HashArg::Big(&seed), HashArg::Big(&BigInt::from(2))]);
        let mut attempts = 0u32;
        let delta = loop {
            let delta = f.add(
                &f.mul(&BigInt::from(4), &f.pow(&a, &BigInt::from(3))),
                &f.mul(&BigInt::from(27), &f.pow(&b, &BigInt::from(2))),
            );
            if !delta.is_zero() {
                break delta;
            }
            attempts += 1;
            b = f.hash_to_field(&[
                HashArg::Big(&seed),
                HashArg::Big(&BigInt::from(2 + attempts)),
            ]);
            if attempts > 255 {
                return Err(singular_msg.into());
            }
        };
        Ok((canonical, edges, normal, seed, a, b, delta, attempts))
    }

    /// `CubicCurveSource.unpackParams(block)`: `(a, b)`.
    pub fn unpack_params(block: &[u8]) -> Result<(BigInt, BigInt), String> {
        if block.len() != CURVE_PARAM_BLOCK_SIZE {
            return Err("CubicCurveSource.unpackParams: block must be exactly 64 bytes".into());
        }
        Ok((
            BigInt::from_bytes_be(Sign::Plus, &block[..32]),
            BigInt::from_bytes_be(Sign::Plus, &block[32..]),
        ))
    }

    /// `describeDerivation(request)`: the whole derivation, and a point on the curve (the first `x` in 1..=64 whose
    /// right-hand side is a square).
    pub fn describe_derivation(&self, request: &Value) -> Result<Derivation, String> {
        let f = CubicField::default();
        let (canonical, [d12, d13], normal, seed, a, b, delta, attempts) = Self::derive(
            request,
            &f,
            "CubicCurveSource: failed to find non-singular curve",
        )?;
        let rhs = |x: &BigInt| f.add(&f.add(&f.pow(x, &BigInt::from(3)), &f.mul(&a, x)), &b);
        let point = (1..=64)
            .map(BigInt::from)
            .find_map(|x| f.sqrt(&rhs(&x)).map(|y| (x, y)));
        let point_on_curve = point.as_ref().is_some_and(|(x, y)| f.mul(y, y) == rhs(x));
        Ok(Derivation {
            p: f.p.clone(),
            canonical,
            d12,
            d13,
            normal,
            seed,
            a,
            b,
            non_singular: !delta.is_zero(),
            delta,
            attempts,
            point,
            point_on_curve,
        })
    }
}

impl CurveSource for CubicCurveSource {
    fn get_curve_params(&self, request: &Value) -> Result<[u8; CURVE_PARAM_BLOCK_SIZE], String> {
        let f = CubicField::default();
        let (.., a, b, _, _) = Self::derive(
            request,
            &f,
            "CubicCurveSource: failed to find non-singular curve (should never happen)",
        )?;
        let mut out = [0u8; CURVE_PARAM_BLOCK_SIZE];
        let put = |x: &BigInt, dst: &mut [u8]| {
            let bytes = x.to_bytes_be().1;
            dst[32 - bytes.len()..].copy_from_slice(&bytes);
        };
        put(&a, &mut out[..32]);
        put(&b, &mut out[32..]);
        Ok(out)
    }

    fn describe(&self) -> Value {
        json!({
            "name": "CubicCurveSource",
            "blockSize": CURVE_PARAM_BLOCK_SIZE,
            "placeholder": false,
            "secure": false,
            "audited": false,
            "note": "3-point planar section on cubic hypersurface; construction is verifiable-nonsingular but UNAUDITED; do not rely on for value until MAINNET-GATES.md is closed; see whitepaper §3.1",
        })
    }
}
