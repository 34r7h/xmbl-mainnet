//! `packages/identity/src/bfv.js`: the BFV ring (N = 4096, a 109-bit Q, plaintext modulus 65537), its negacyclic
//! NTT, key generation, encryption and decryption (single values and 4096-slot batches), the noise budget,
//! ciphertext and plaintext addition and multiplication, the integer-lifted tensor product with its T/Q scaling, the
//! base-2^32 relinearization, and the serialization a contract host digests.
//!
//! The samplers draw from an [`Entropy`] exactly as the JS draws from `randomBytes` (one call per sampler, the same
//! byte layout), so a seeded stream gives byte-identical keys and ciphertexts on both sides; [`OsEntropy`] is the
//! production source. The key-free operations are deterministic, so the same inputs give the same coefficients on a
//! JS node and a Rust node.
//!
//! The arithmetic is the JS's step for step, on BigInts with its truncating `%`: a coefficient is never reduced
//! where the JS does not reduce it, so a staged input outside `[0, Q)` (or a negative relinearization key) gives
//! the same — possibly negative — coefficients the JS gives. EXPERIMENTAL and UNAUDITED, as the JS is.
use num_bigint::BigInt;
use num_traits::{One, Signed, Zero};
use std::sync::OnceLock;

pub use crate::entropy::{Entropy, OsEntropy};

/// Ring degree.
pub const N: usize = 4096;
/// Relinearization digits (base 2^32).
pub const L: usize = 4;
const LOG_W: u32 = 32;

fn num(s: &str) -> BigInt {
    s.parse().expect("constant")
}

struct Consts {
    q: BigInt,
    t: BigInt,
    p: BigInt,
    half_q: BigInt,
    half_p: BigInt,
    w: BigInt,
}

fn k() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        let q = num("649037107316853453566312040923137");
        let p = num("13803492693581127574869511724554050904902217944340773110325048446550017");
        Consts {
            half_q: &q / 2,
            half_p: &p / 2,
            q,
            t: BigInt::from(65537),
            p,
            w: BigInt::one() << LOG_W,
        }
    })
}

/// The ciphertext modulus Q.
pub fn q() -> &'static BigInt {
    &k().q
}

/// The plaintext modulus T.
pub fn t() -> &'static BigInt {
    &k().t
}

/// `mod(a, m)`: `((a % m) + m) % m`.
fn md(a: &BigInt, m: &BigInt) -> BigInt {
    ((a % m) + m) % m
}

fn pw(b: &BigInt, e: &BigInt, m: &BigInt) -> BigInt {
    let mut b = md(b, m);
    let mut e = e.clone();
    let mut r = BigInt::one();
    while e.is_positive() {
        if (&e & BigInt::one()).is_one() {
            r = (r * &b) % m;
        }
        b = (&b * &b) % m;
        e >>= 1;
    }
    r
}

fn inv(a: &BigInt, m: &BigInt) -> BigInt {
    pw(a, &(m - 2), m)
}

/// `center(a, m)`: `a > m/2 ? a - m : a` — not a reduction: a value outside `[0, m)` stays outside.
fn center(a: &BigInt, half: &BigInt, m: &BigInt) -> BigInt {
    if a > half {
        a - m
    } else {
        a.clone()
    }
}

/// `divRound(a, b)` for `b > 0`.
fn div_round(a: &BigInt, b: &BigInt) -> BigInt {
    let h: BigInt = b / 2;
    if !a.is_negative() {
        (a + h) / b
    } else {
        -((-a + h) / b)
    }
}

struct Tables {
    m: BigInt,
    roots: Vec<BigInt>,
    iroots: Vec<BigInt>,
    psi_pow: Vec<BigInt>,
    psi_inv_pow: Vec<BigInt>,
    n_inv: BigInt,
}

fn ntt_tables(m: BigInt, psi: BigInt) -> Tables {
    let w = (&psi * &psi) % &m;
    let w_inv = inv(&w, &m);
    let psi_inv = inv(&psi, &m);
    let half = N >> 1;
    let (mut roots, mut iroots) = (Vec::with_capacity(half), Vec::with_capacity(half));
    let (mut r, mut ir) = (BigInt::one(), BigInt::one());
    for _ in 0..half {
        roots.push(r.clone());
        iroots.push(ir.clone());
        r = (r * &w) % &m;
        ir = (ir * &w_inv) % &m;
    }
    let (mut psi_pow, mut psi_inv_pow) = (Vec::with_capacity(N), Vec::with_capacity(N));
    let (mut s, mut si) = (BigInt::one(), BigInt::one());
    for _ in 0..N {
        psi_pow.push(s.clone());
        psi_inv_pow.push(si.clone());
        s = (s * &psi) % &m;
        si = (si * &psi_inv) % &m;
    }
    let n_inv = inv(&BigInt::from(N), &m);
    Tables {
        m,
        roots,
        iroots,
        psi_pow,
        psi_inv_pow,
        n_inv,
    }
}

fn tb_q() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| ntt_tables(k().q.clone(), num("181145884629300350837539773330249")))
}

fn tb_t() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| ntt_tables(k().t.clone(), BigInt::from(6561)))
}

fn tb_p() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        ntt_tables(
            k().p.clone(),
            num("8669121704055414691083489645901562672527146056326585486711437215039666"),
        )
    })
}

fn transform(a: &mut [BigInt], m: &BigInt, roots: &[BigInt]) {
    let mut j = 0usize;
    for i in 1..N {
        let mut bit = N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= N {
        let half = len >> 1;
        let step = N / len;
        for i in (0..N).step_by(len) {
            for kk in 0..half {
                let v = (&a[i + kk + half] * &roots[kk * step]) % m;
                let u = std::mem::take(&mut a[i + kk]);
                a[i + kk + half] = (&u - &v + m) % m;
                a[i + kk] = (u + v) % m;
            }
        }
        len <<= 1;
    }
}

/// `ringMul`: the negacyclic product in Z_m[X]/(X^N+1) of the first N coefficients of `a` and `b`.
fn ring_mul(a: &[BigInt], b: &[BigInt], tb: &Tables) -> Vec<BigInt> {
    let m = &tb.m;
    let mut aa: Vec<BigInt> = (0..N).map(|i| (&a[i] * &tb.psi_pow[i]) % m).collect();
    let mut bb: Vec<BigInt> = (0..N).map(|i| (&b[i] * &tb.psi_pow[i]) % m).collect();
    transform(&mut aa, m, &tb.roots);
    transform(&mut bb, m, &tb.roots);
    for (x, y) in aa.iter_mut().zip(&bb) {
        *x = &*x * y % m;
    }
    transform(&mut aa, m, &tb.iroots);
    for (i, x) in aa.iter_mut().enumerate() {
        *x = (&*x * &tb.n_inv % m) * &tb.psi_inv_pow[i] % m;
    }
    aa
}

/// `rAdd(a, b, m)`: `(a[i] + b[i]) % m` over the first N coefficients, truncating.
fn r_add(a: &[BigInt], b: &[BigInt], m: &BigInt) -> Vec<BigInt> {
    (0..N).map(|i| (&a[i] + &b[i]) % m).collect()
}

/// `addCipher` on two components (each at least N long): `(a[i] + b[i]) % Q`.
pub fn add_poly(a: &[BigInt], b: &[BigInt]) -> Vec<BigInt> {
    r_add(a, b, &k().q)
}

/// The zero polynomial.
pub fn zero() -> Vec<BigInt> {
    vec![BigInt::zero(); N]
}

/// One relinearization key digit: `rlk[i] = { b, a }` (each at least N coefficients).
pub struct RlkDigit<'a> {
    pub b: &'a [BigInt],
    pub a: &'a [BigInt],
}

/// `mulCipher(x, y, rlk)` on `x = (c0, c1)`, `y = (d0, d1)`. Each component is the whole staged coefficient array
/// (at least N long: the JS lifts every element and multiplies the first N). Without `rlk` the product keeps its
/// three components.
pub fn mul(
    c0: &[BigInt],
    c1: &[BigInt],
    d0: &[BigInt],
    d1: &[BigInt],
    rlk: Option<&[RlkDigit]>,
) -> Vec<Vec<BigInt>> {
    let kc = k();
    let to_p = |v: &[BigInt]| -> Vec<BigInt> {
        v.iter()
            .take(N)
            .map(|z| md(&center(z, &kc.half_q, &kc.q), &kc.p))
            .collect()
    };
    let (pc0, pc1, pd0, pd1) = (to_p(c0), to_p(c1), to_p(d0), to_p(d1));
    let tp = tb_p();
    let r0 = ring_mul(&pc0, &pd0, tp);
    let r1 = r_add(&ring_mul(&pc0, &pd1, tp), &ring_mul(&pc1, &pd0, tp), &kc.p);
    let r2 = ring_mul(&pc1, &pd1, tp);
    let scale = |r: Vec<BigInt>| -> Vec<BigInt> {
        r.iter()
            .map(|z| {
                md(
                    &div_round(&(center(z, &kc.half_p, &kc.p) * &kc.t), &kc.q),
                    &kc.q,
                )
            })
            .collect()
    };
    let out = vec![scale(r0), scale(r1), scale(r2)];
    match rlk {
        Some(rlk) => relinearize(out, rlk),
        None => out,
    }
}

/// `decompose`: L digits base 2^32 of each coefficient (`v % W`, then `v /= W`, truncating).
pub fn decompose(poly: &[BigInt]) -> Vec<Vec<BigInt>> {
    let w = &k().w;
    let mut digits = (0..L)
        .map(|_| Vec::with_capacity(N))
        .collect::<Vec<Vec<BigInt>>>();
    for v in poly.iter().take(N) {
        let mut v = v.clone();
        for d in digits.iter_mut() {
            d.push(&v % w);
            v /= w;
        }
    }
    digits
}

/// `relinearize`: shrink a three-component ciphertext to two with the public key digits.
pub fn relinearize(ct: Vec<Vec<BigInt>>, rlk: &[RlkDigit]) -> Vec<Vec<BigInt>> {
    if ct.len() < 3 {
        return ct;
    }
    let q = &k().q;
    let tq = tb_q();
    let digits = decompose(&ct[2]);
    let mut it = ct.into_iter();
    let (mut b, mut a) = (it.next().expect("c0"), it.next().expect("c1"));
    for (i, d) in digits.iter().enumerate().take(L) {
        b = r_add(&b, &ring_mul(rlk[i].b, d, tq), q);
        a = r_add(&a, &ring_mul(rlk[i].a, d, tq), q);
    }
    vec![b, a]
}

/// The contract host's content hash of a ciphertext: sha256 over `[parts, ...data.map(x => x.toString(16))]`
/// joined with commas, where `serialize(ct) = { parts: c.length, data: c.flat() }`.
pub fn digest(ct: &[Vec<BigInt>]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(ct.len().to_string().as_bytes());
    for c in ct {
        for x in c {
            h.update(b",");
            h.update(x.to_str_radix(16).as_bytes());
        }
    }
    h.finalize().into()
}

/// `rSub`: `mod(a[i] - b[i], m)`.
fn r_sub(a: &[BigInt], b: &[BigInt], m: &BigInt) -> Vec<BigInt> {
    (0..N).map(|i| md(&(&a[i] - &b[i]), m)).collect()
}

/// `rNeg`: `mod(-x, m)` over every coefficient.
fn r_neg(a: &[BigInt], m: &BigInt) -> Vec<BigInt> {
    a.iter().map(|x| md(&-x, m)).collect()
}

/// `DELTA = Q / T`, the plaintext scaling.
pub fn delta() -> BigInt {
    q() / t()
}

/// Plaintext slots one ciphertext carries.
pub const SLOTS: usize = N;
/// The centered-binomial error parameter.
pub const ETA: usize = 21;

/// `sampleUniform`: 16 bytes per coefficient, big-endian, `% Q`.
fn sample_uniform(rng: &mut dyn Entropy) -> Vec<BigInt> {
    let rb = rng.bytes(16 * N);
    rb.chunks_exact(16)
        .map(|c| BigInt::from_bytes_be(num_bigint::Sign::Plus, c) % q())
        .collect()
}

/// `sampleTernary`: `(byte % 3) - 1`, reduced into `[0, Q)`.
fn sample_ternary(rng: &mut dyn Entropy) -> Vec<BigInt> {
    let rb = rng.bytes(N);
    rb.iter()
        .map(|b| md(&BigInt::from(i32::from(b % 3) - 1), q()))
        .collect()
}

/// `sampleError`: the centered binomial with `ETA` bit pairs, from `ceil(2·ETA/8)` bytes per coefficient.
fn sample_error(rng: &mut dyn Entropy) -> Vec<BigInt> {
    let need = (2 * ETA).div_ceil(8);
    let rb = rng.bytes(need * N);
    (0..N)
        .map(|i| {
            let mut s = 0i32;
            for kk in 0..ETA {
                let bit_a = (rb[i * need + ((2 * kk) >> 3)] >> ((2 * kk) & 7)) & 1;
                let bit_b = (rb[i * need + ((2 * kk + 1) >> 3)] >> ((2 * kk + 1) & 7)) & 1;
                s += i32::from(bit_a) - i32::from(bit_b);
            }
            md(&BigInt::from(s), q())
        })
        .collect()
}

/// The secret key `{ s }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKey {
    pub s: Vec<BigInt>,
}

/// The public key `{ b, a }`, `b = -(a·s + e)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub b: Vec<BigInt>,
    pub a: Vec<BigInt>,
}

/// One public relinearization key digit `{ b, a }`, `b = -(a·s + e) + W^i·s²`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RlkKey {
    pub b: Vec<BigInt>,
    pub a: Vec<BigInt>,
}

/// `keyGen()`'s `{ sk, pk, rlk }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    pub sk: SecretKey,
    pub pk: PublicKey,
    pub rlk: Vec<RlkKey>,
}

impl KeySet {
    /// The relinearization key as [`mul`] takes it.
    pub fn rlk_digits(&self) -> Vec<RlkDigit<'_>> {
        self.rlk
            .iter()
            .map(|r| RlkDigit { b: &r.b, a: &r.a })
            .collect()
    }
}

/// `keyGen`: a ternary secret, its public key and the `L` relinearization digits, drawn in the JS order
/// (`s`, `a`, `e`, then `a_i`, `e_i` per digit).
pub fn key_gen(rng: &mut dyn Entropy) -> KeySet {
    let (qm, tq) = (q(), tb_q());
    let s = sample_ternary(rng);
    let a = sample_uniform(rng);
    let e = sample_error(rng);
    let b = r_neg(&r_add(&ring_mul(&a, &s, tq), &e, qm), qm);
    let s2 = ring_mul(&s, &s, tq);
    let mut rlk = Vec::with_capacity(L);
    let mut wi = BigInt::one();
    for _ in 0..L {
        let ai = sample_uniform(rng);
        let ei = sample_error(rng);
        let sw: Vec<BigInt> = s2.iter().map(|x| x * &wi % qm).collect();
        let bi = r_add(&r_neg(&r_add(&ring_mul(&ai, &s, tq), &ei, qm), qm), &sw, qm);
        rlk.push(RlkKey { b: bi, a: ai });
        wi = wi * &k().w % qm;
    }
    KeySet {
        sk: SecretKey { s },
        pk: PublicKey { b, a },
        rlk,
    }
}

/// `encode(v)`: `v mod T` as the constant coefficient.
pub fn encode(v: &BigInt) -> Vec<BigInt> {
    let mut m = zero();
    m[0] = md(v, t());
    m
}

/// `decode(m)`: the constant coefficient.
pub fn decode(m: &[BigInt]) -> BigInt {
    m[0].clone()
}

/// `encodeBatch(values)`: up to N values, one per slot (the inverse plaintext NTT).
pub fn encode_batch(values: &[BigInt]) -> Vec<BigInt> {
    let tb = tb_t();
    let m = &tb.m;
    let mut a = zero();
    for (i, v) in values.iter().take(N).enumerate() {
        a[i] = md(v, t());
    }
    transform(&mut a, m, &tb.iroots);
    for (i, x) in a.iter_mut().enumerate() {
        *x = (&*x * &tb.n_inv % m) * &tb.psi_inv_pow[i] % m;
    }
    a
}

/// `decodeBatch(poly)`: the N slot values.
pub fn decode_batch(poly: &[BigInt]) -> Vec<BigInt> {
    let tb = tb_t();
    let m = &tb.m;
    let mut a: Vec<BigInt> = (0..N)
        .map(|i| md(&poly[i], m) * &tb.psi_pow[i] % m)
        .collect();
    transform(&mut a, m, &tb.roots);
    a
}

/// `encrypt(pk, m)`: `(b·u + e1 + DELTA·m, a·u + e2)`, drawing `u`, `e1`, `e2` in that order.
pub fn encrypt(pk: &PublicKey, m: &[BigInt], rng: &mut dyn Entropy) -> Vec<Vec<BigInt>> {
    let (qm, tq, d) = (q(), tb_q(), delta());
    let u = sample_ternary(rng);
    let e1 = sample_error(rng);
    let e2 = sample_error(rng);
    let scaled: Vec<BigInt> = m.iter().map(|x| x * &d % qm).collect();
    vec![
        r_add(&r_add(&ring_mul(&pk.b, &u, tq), &e1, qm), &scaled, qm),
        r_add(&ring_mul(&pk.a, &u, tq), &e2, qm),
    ]
}

/// `encryptInt(pk, v)`.
pub fn encrypt_int(pk: &PublicKey, v: &BigInt, rng: &mut dyn Entropy) -> Vec<Vec<BigInt>> {
    encrypt(pk, &encode(v), rng)
}

/// `encryptVec(pk, values)`: up to N values in one ciphertext.
pub fn encrypt_vec(pk: &PublicKey, values: &[BigInt], rng: &mut dyn Entropy) -> Vec<Vec<BigInt>> {
    encrypt(pk, &encode_batch(values), rng)
}

/// `c0 + c1·s (+ c2·s²)`, the phase both decryption and the noise budget read.
fn phase(sk: &SecretKey, ct: &[Vec<BigInt>]) -> Vec<BigInt> {
    let (qm, tq) = (q(), tb_q());
    let mut acc = ct[0].clone();
    if ct.len() > 1 {
        acc = r_add(&acc, &ring_mul(&ct[1], &sk.s, tq), qm);
    }
    if ct.len() > 2 {
        acc = r_add(&acc, &ring_mul(&ct[2], &ring_mul(&sk.s, &sk.s, tq), tq), qm);
    }
    acc
}

/// `decrypt(sk, ct)`: `round(T·(c0 + c1·s [+ c2·s²]) / Q) mod T`, for two or three components.
pub fn decrypt(sk: &SecretKey, ct: &[Vec<BigInt>]) -> Vec<BigInt> {
    let (qm, tm, kc) = (q(), t(), k());
    phase(sk, ct)
        .iter()
        .map(|x| md(&div_round(&(center(x, &kc.half_q, qm) * tm), qm), tm))
        .collect()
}

/// `decryptInt(sk, ct)`.
pub fn decrypt_int(sk: &SecretKey, ct: &[Vec<BigInt>]) -> BigInt {
    decode(&decrypt(sk, ct))
}

/// `decryptVec(sk, ct)`: the N slot values.
pub fn decrypt_vec(sk: &SecretKey, ct: &[Vec<BigInt>]) -> Vec<BigInt> {
    decode_batch(&decrypt(sk, ct))
}

/// `noiseBudget(sk, ct)`: bits of noise headroom left (0 when decryption is about to fail).
pub fn noise_budget(sk: &SecretKey, ct: &[Vec<BigInt>]) -> u64 {
    let (qm, tm, kc, d) = (q(), t(), k(), delta());
    let mut max_err = BigInt::zero();
    for x in phase(sk, ct) {
        let x = center(&x, &kc.half_q, qm);
        let m = div_round(&(&x * tm), qm);
        let err = (&x - m * &d).abs();
        if err > max_err {
            max_err = err;
        }
    }
    let denom = if max_err.is_zero() {
        BigInt::one()
    } else {
        max_err
    };
    let budget = qm / (BigInt::from(2) * tm) / denom;
    if budget <= BigInt::one() {
        0
    } else {
        budget.bits() - 1
    }
}

fn comp(x: &[Vec<BigInt>], i: usize) -> Vec<BigInt> {
    x.get(i).cloned().unwrap_or_else(zero)
}

/// `addCipher(x, y)`: componentwise, the missing components of the shorter one zero.
pub fn add_cipher(x: &[Vec<BigInt>], y: &[Vec<BigInt>]) -> Vec<Vec<BigInt>> {
    (0..x.len().max(y.len()))
        .map(|i| r_add(&comp(x, i), &comp(y, i), q()))
        .collect()
}

/// `subCipher(x, y)`.
pub fn sub_cipher(x: &[Vec<BigInt>], y: &[Vec<BigInt>]) -> Vec<Vec<BigInt>> {
    (0..x.len().max(y.len()))
        .map(|i| r_sub(&comp(x, i), &comp(y, i), q()))
        .collect()
}

/// `addPlain(x, m)`: adds `DELTA·m` to the first component.
pub fn add_plain(x: &[Vec<BigInt>], m: &[BigInt]) -> Vec<Vec<BigInt>> {
    let (qm, d) = (q(), delta());
    let mut c = x.to_vec();
    let scaled: Vec<BigInt> = m.iter().map(|v| v * &d % qm).collect();
    c[0] = r_add(&c[0], &scaled, qm);
    c
}

/// `mulPlain(x, m)`: every component times the plaintext polynomial.
pub fn mul_plain(x: &[Vec<BigInt>], m: &[BigInt]) -> Vec<Vec<BigInt>> {
    let mm: Vec<BigInt> = m.iter().map(|v| md(v, q())).collect();
    x.iter().map(|ci| ring_mul(ci, &mm, tb_q())).collect()
}

/// `mulCipher(x, y, rlk)` on two-component ciphertexts.
pub fn mul_cipher(
    x: &[Vec<BigInt>],
    y: &[Vec<BigInt>],
    rlk: Option<&[RlkDigit]>,
) -> Vec<Vec<BigInt>> {
    mul(&x[0], &x[1], &y[0], &y[1], rlk)
}

/// `recompose(digits)`: the inverse of [`decompose`], mod Q.
pub fn recompose(digits: &[Vec<BigInt>]) -> Vec<BigInt> {
    let qm = q();
    let mut out = zero();
    let mut wi = BigInt::one();
    for d in digits.iter().take(L) {
        for (o, x) in out.iter_mut().zip(d) {
            *o = (&*o + x * &wi) % qm;
        }
        wi = wi * &k().w % qm;
    }
    out
}

/// `serialize(ct)`: `{ parts, data }`, the components concatenated.
pub fn serialize(ct: &[Vec<BigInt>]) -> (usize, Vec<BigInt>) {
    (ct.len(), ct.concat())
}

/// `deserialize({ parts, data })`.
pub fn deserialize(parts: usize, data: &[BigInt]) -> Vec<Vec<BigInt>> {
    (0..parts)
        .map(|i| {
            data.get(i * N..((i + 1) * N).min(data.len()))
                .unwrap_or(&[])
                .to_vec()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompose_recomposes() {
        let q = q();
        let poly: Vec<BigInt> = (0..N)
            .map(|i| (q - 1 - BigInt::from(i * 7919)) % q)
            .collect();
        let d = decompose(&poly);
        for (j, want) in poly.iter().enumerate() {
            let mut acc = BigInt::zero();
            for i in (0..L).rev() {
                acc = (acc << LOG_W) + &d[i][j];
            }
            assert_eq!(&acc, want);
        }
    }

    #[test]
    fn ring_mul_is_negacyclic() {
        // X^(N-1) * X = X^N = -1.
        let tq = tb_q();
        let mut a = zero();
        a[N - 1] = BigInt::one();
        let mut b = zero();
        b[1] = BigInt::one();
        let r = ring_mul(&a, &b, tq);
        assert_eq!(r[0], q() - 1);
        assert!(r[1..].iter().all(Zero::is_zero));
    }
}
