//! `packages/identity/src/cubic-lwe.js`: PQ-Cubic-LWE, a Regev-style matrix-LWE scheme with ternary secrets and
//! errors in `{-1, 0, 1}^N` over `Z_q` — key generation, single-bit encryption and decryption (with the decryption
//! detail), the key-free ciphertext sum, and the 256-bit KEM that `seal.js` rides on.
//!
//! The samplers draw from an [`Entropy`] exactly as the JS draws from `randomBytes` (a ternary vector is one byte
//! per entry, `byte % 3 - 1`; a uniform entry is two bytes big-endian `% q`, one call per entry), so a seeded
//! stream gives the same keys and ciphertexts on both sides. Residues are `u64`, every product and sum is
//! reduced in `u128`, so any `q < 2^64` is exact, as the JS BigInt path is; the JS double-precision fast path
//! returns the same residues, so both of its paths agree with this one.
use crate::entropy::Entropy;
use sha2::{Digest, Sha256};

/// `DEFAULT_Q`: Kyber's prime.
pub const DEFAULT_Q: u64 = 3329;
/// `DEFAULT_N`: the atomic cube. A demonstration ring with no post-quantum margin.
pub const DEFAULT_N: usize = 27;
/// `MAINNET_N`: the Level-2 supercube. A value-bearing seal must use it.
pub const MAINNET_N: usize = 729;

/// `{ s, n, q }`, `s` as residues mod `q`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKey {
    pub s: Vec<u64>,
    pub n: usize,
    pub q: u64,
}

/// `{ A, b, n, q }`, `b = A·s + e mod q`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub a: Vec<Vec<u64>>,
    pub b: Vec<u64>,
    pub n: usize,
    pub q: u64,
}

/// `{ u, v }`: one encrypted bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub u: Vec<u64>,
    pub v: u64,
}

/// `decryptBitDetail`: the bit, the recovered `d = v − sᵀu`, `⌊q/2⌋`, and the ring distance from `d` to each
/// decision anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    pub bit: u8,
    pub d: u64,
    pub half: u64,
    pub dist_to_zero: u64,
    pub dist_to_half: u64,
}

/// `sampleTernary(dim, q)`: `{-1, 0, 1}^dim` reduced mod `q`.
pub fn sample_ternary(dim: usize, q: u64, rng: &mut dyn Entropy) -> Vec<u64> {
    rng.bytes(dim)
        .iter()
        .map(|&r| match r % 3 {
            0 => q - 1,
            1 => 0,
            _ => 1,
        })
        .collect()
}

/// `sampleUniform(dim, q)`: each entry two bytes, big-endian, mod `q`.
pub fn sample_uniform(dim: usize, q: u64, rng: &mut dyn Entropy) -> Vec<u64> {
    (0..dim)
        .map(|_| {
            let b = rng.bytes(2);
            u64::from(u16::from_be_bytes([b[0], b[1]])) % q
        })
        .collect()
}

fn dot(a: &[u64], b: &[u64], q: u64) -> u64 {
    let q = u128::from(q);
    let mut sum = 0u128;
    for (x, y) in a.iter().zip(b) {
        sum = (sum + u128::from(*x) * u128::from(*y)) % q;
    }
    sum as u64
}

fn add(a: u64, b: u64, q: u64) -> u64 {
    ((u128::from(a) + u128::from(b)) % u128::from(q)) as u64
}

/// `keyGen({ n, q })`: draws `s`, then `e`, then `A` row by row.
pub fn key_gen(n: usize, q: u64, rng: &mut dyn Entropy) -> (SecretKey, PublicKey) {
    let s = sample_ternary(n, q, rng);
    let e = sample_ternary(n, q, rng);
    let a: Vec<Vec<u64>> = (0..n).map(|_| sample_uniform(n, q, rng)).collect();
    let b = a
        .iter()
        .zip(&e)
        .map(|(row, ei)| add(dot(row, &s, q), *ei, q))
        .collect();
    (SecretKey { s, n, q }, PublicKey { a, b, n, q })
}

/// `encryptBit(pk, bit)`: `u = Aᵀr + e₁`, `v = bᵀr + e₂ + bit·⌊q/2⌋`; draws `r`, `e₁`, then `e₂`.
pub fn encrypt_bit(pk: &PublicKey, bit: u8, rng: &mut dyn Entropy) -> Ciphertext {
    let (n, q) = (pk.n, pk.q);
    let r = sample_ternary(n, q, rng);
    let e1 = sample_ternary(n, q, rng);
    let e2 = sample_ternary(1, q, rng)[0];
    let qq = u128::from(q);
    let u = (0..n)
        .map(|i| {
            let mut s = 0u128;
            for (j, rj) in r.iter().enumerate() {
                s = (s + u128::from(pk.a[j][i]) * u128::from(*rj)) % qq;
            }
            ((s + u128::from(e1[i])) % qq) as u64
        })
        .collect();
    let m = u128::from(bit) * u128::from(q / 2);
    let v = ((u128::from(dot(&pk.b, &r, q)) + u128::from(e2) + m) % qq) as u64;
    Ciphertext { u, v }
}

fn phase(sk: &SecretKey, ct: &Ciphertext) -> u64 {
    let q = sk.q;
    let stu = dot(&sk.s, &ct.u, q);
    ((u128::from(ct.v % q) + u128::from(q) - u128::from(stu)) % u128::from(q)) as u64
}

/// `decryptBit(sk, ct)`: 1 when `d` lies in `(⌊q/4⌋, 3⌊q/4⌋)`.
pub fn decrypt_bit(sk: &SecretKey, ct: &Ciphertext) -> u8 {
    let (d, quarter) = (phase(sk, ct), sk.q / 4);
    u8::from(d > quarter && d < 3 * quarter)
}

/// `decryptBitDetail(sk, ct)`.
pub fn decrypt_bit_detail(sk: &SecretKey, ct: &Ciphertext) -> Detail {
    let q = sk.q;
    let d = phase(sk, ct);
    let (half, quarter) = (q / 2, q / 4);
    let ring = |a: u64| a.min(q - a);
    Detail {
        bit: u8::from(d > quarter && d < 3 * quarter),
        d,
        half,
        dist_to_zero: ring(d),
        dist_to_half: ring(d.abs_diff(half)),
    }
}

/// `addCiphertexts(a, b, q)`: the key-free component-wise sum; decrypts to the sum of the bits mod 2.
pub fn add_ciphertexts(a: &Ciphertext, b: &Ciphertext, q: u64) -> Result<Ciphertext, String> {
    if a.u.len() != b.u.len() {
        return Err("addCiphertexts: ciphertext dimension mismatch".into());
    }
    Ok(Ciphertext {
        u: a.u.iter().zip(&b.u).map(|(x, y)| add(*x, *y, q)).collect(),
        v: add(a.v, b.v, q),
    })
}

/// `encapsulate(pk, { secretBits })`: a random secret of `⌈bits/8⌉` bytes (drawn first), each of its bits encrypted
/// MSB first, and `sharedSecret = SHA-256(secret)`.
pub fn encapsulate(
    pk: &PublicKey,
    secret_bits: usize,
    rng: &mut dyn Entropy,
) -> (Vec<Ciphertext>, [u8; 32]) {
    let secret = rng.bytes(secret_bits.div_ceil(8));
    let cts = (0..secret_bits)
        .map(|k| encrypt_bit(pk, (secret[k >> 3] >> (7 - (k & 7))) & 1, rng))
        .collect();
    (cts, Sha256::digest(&secret).into())
}

/// `decapsulate(sk, ciphertext)`: SHA-256 of the decrypted bits.
pub fn decapsulate(sk: &SecretKey, cts: &[Ciphertext]) -> [u8; 32] {
    let mut secret = vec![0u8; cts.len().div_ceil(8)];
    for (i, ct) in cts.iter().enumerate() {
        if decrypt_bit(sk, ct) == 1 {
            secret[i >> 3] |= 1 << (7 - (i & 7));
        }
    }
    Sha256::digest(&secret).into()
}
