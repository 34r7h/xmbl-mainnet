//! `packages/identity/src/fhew.js`: bootstrapped boolean FHE (FHEW/TFHE style) — key generation (the LWE secret,
//! the RGSW bootstrapping key and the key-switching key), bit encryption and decryption, the noise margin, blind
//! rotation with sample extraction and key switching, and the NAND / AND / OR / XOR / NOT gates. A gate's output is
//! as clean as a fresh encryption, so circuits of any depth evaluate.
//!
//! Every product stays below 2^53 in the JS (Q < 2^25), so the JS doubles are exact integers and this port keeps
//! them in `i64` with the same reductions; the samplers draw from an [`Entropy`] exactly as the JS draws from
//! `randomBytes`, so a seeded stream gives the same keys and ciphertexts on both sides. Separate from
//! [`crate::bfv`]: no key material or ciphertext converts between them. EXPERIMENTAL and UNAUDITED, as the JS is.
// The index loops follow the JS line for line, so the two read side by side.
#![allow(clippy::needless_range_loop)]
use crate::entropy::Entropy;
use std::sync::OnceLock;

/// RLWE ring degree.
pub const N: usize = 1024;
/// RLWE modulus (prime, `Q = 1 mod 2N`).
pub const Q: i64 = 33_550_337;
const PSI: i64 = 21_935_027;
/// LWE dimension.
pub const LWE_N: usize = 512;
/// LWE modulus during rotation (`2N`): the phase is an exponent of X.
pub const LWE_Q: i64 = 2 * N as i64;
const BG_BITS: u32 = 5;
const BG: i64 = 1 << BG_BITS;
const LG: usize = 5;
const KS_BITS: u32 = 5;
const KS_BASE: i64 = 1 << KS_BITS;
const L_KS: usize = 5;
const ETA: usize = 21;

fn md(a: i64, m: i64) -> i64 {
    a.rem_euclid(m)
}

fn pw(mut b: i64, mut e: i64, m: i64) -> i64 {
    b %= m;
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % m;
        }
        b = b * b % m;
        e >>= 1;
    }
    r
}

fn inv(a: i64, m: i64) -> i64 {
    pw(a, m - 2, m)
}

struct Tables {
    roots: Vec<i64>,
    iroots: Vec<i64>,
    psi_pow: Vec<i64>,
    psi_inv_pow: Vec<i64>,
    n_inv: i64,
}

fn tb() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let w = PSI * PSI % Q;
        let (w_inv, psi_inv) = (inv(w, Q), inv(PSI, Q));
        let (mut roots, mut iroots) = (Vec::with_capacity(N / 2), Vec::with_capacity(N / 2));
        let (mut r, mut ir) = (1i64, 1i64);
        for _ in 0..N / 2 {
            roots.push(r);
            iroots.push(ir);
            r = r * w % Q;
            ir = ir * w_inv % Q;
        }
        let (mut psi_pow, mut psi_inv_pow) = (Vec::with_capacity(N), Vec::with_capacity(N));
        let (mut s, mut si) = (1i64, 1i64);
        for _ in 0..N {
            psi_pow.push(s);
            psi_inv_pow.push(si);
            s = s * PSI % Q;
            si = si * psi_inv % Q;
        }
        Tables {
            roots,
            iroots,
            psi_pow,
            psi_inv_pow,
            n_inv: inv(N as i64, Q),
        }
    })
}

fn transform(a: &mut [i64], roots: &[i64]) {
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
        let (half, step) = (len >> 1, N / len);
        for i in (0..N).step_by(len) {
            for k in 0..half {
                let u = a[i + k];
                let v = a[i + k + half] * roots[k * step] % Q;
                a[i + k] = (u + v) % Q;
                a[i + k + half] = (u - v + Q) % Q;
            }
        }
        len <<= 1;
    }
}

/// `fwd`: the forward negacyclic NTT.
fn fwd(p: &[i64]) -> Vec<i64> {
    let t = tb();
    let mut a: Vec<i64> = (0..N).map(|i| p[i] * t.psi_pow[i] % Q).collect();
    transform(&mut a, &t.roots);
    a
}

/// `invNtt`: back to coefficients.
fn inv_ntt(a: &[i64]) -> Vec<i64> {
    let t = tb();
    let mut a = a.to_vec();
    transform(&mut a, &t.iroots);
    (0..N)
        .map(|i| a[i] * t.n_inv % Q * t.psi_inv_pow[i] % Q)
        .collect()
}

fn read_u32_le(b: &[u8], i: usize) -> i64 {
    i64::from(u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]))
}

fn uniform_poly(rng: &mut dyn Entropy) -> Vec<i64> {
    let rb = rng.bytes(4 * N);
    (0..N).map(|i| read_u32_le(&rb, i * 4) % Q).collect()
}

fn cbd(rb: &[u8]) -> i64 {
    let mut s = 0i64;
    for k in 0..ETA {
        let a = (rb[(2 * k) >> 3] >> ((2 * k) & 7)) & 1;
        let b = (rb[(2 * k + 1) >> 3] >> ((2 * k + 1) & 7)) & 1;
        s += i64::from(a) - i64::from(b);
    }
    s
}

fn err_poly(rng: &mut dyn Entropy) -> Vec<i64> {
    let rb = rng.bytes(6 * N);
    (0..N).map(|i| md(cbd(&rb[i * 6..i * 6 + 6]), Q)).collect()
}

fn err_scalar(rng: &mut dyn Entropy) -> i64 {
    cbd(&rng.bytes(6))
}

fn binary_vec(len: usize, rng: &mut dyn Entropy) -> Vec<i64> {
    rng.bytes(len).iter().map(|b| i64::from(b & 1)).collect()
}

/// The signed gadget decomposition: `LG` digits in `[-BG/2, BG/2)` of each centered coefficient.
fn decompose(poly: &[i64]) -> Vec<Vec<i64>> {
    let mut digits = vec![vec![0i64; N]; LG];
    for i in 0..N {
        let mut v = if poly[i] * 2 > Q {
            poly[i] - Q
        } else {
            poly[i]
        };
        for d in digits.iter_mut() {
            let mut x = v.rem_euclid(BG);
            if x >= BG / 2 {
                x -= BG;
            }
            d[i] = x;
            v = (v - x) / BG;
        }
    }
    digits
}

/// An RLWE ciphertext `{ a, b }`, `b = a·z + e + mu`, in coefficients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rlwe {
    pub a: Vec<i64>,
    pub b: Vec<i64>,
}

/// One RGSW row, kept in the NTT domain (`{ A, B }`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgswRow {
    pub a: Vec<i64>,
    pub b: Vec<i64>,
}

/// An LWE ciphertext `{ a, b }`, `b = <a, s> + e + mu`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lwe {
    pub a: Vec<i64>,
    pub b: i64,
}

fn rlwe_zero(z: &[i64], rng: &mut dyn Entropy) -> Rlwe {
    let a = uniform_poly(rng);
    let e = err_poly(rng);
    let (aa, zz) = (fwd(&a), fwd(z));
    let bn: Vec<i64> = (0..N).map(|i| aa[i] * zz[i] % Q).collect();
    let mut b = inv_ntt(&bn);
    for i in 0..N {
        b[i] = (b[i] + e[i]) % Q;
    }
    Rlwe { a, b }
}

fn rgsw_encrypt(z: &[i64], m: i64, rng: &mut dyn Entropy) -> Vec<RgswRow> {
    let mut rows = Vec::with_capacity(2 * LG);
    for in_b in [false, true] {
        let mut g = 1i64;
        for _ in 0..LG {
            let mut r = rlwe_zero(z, rng);
            if in_b {
                r.b[0] = md(r.b[0] + m * g, Q);
            } else {
                r.a[0] = md(r.a[0] + m * g, Q);
            }
            rows.push(RgswRow {
                a: fwd(&r.a),
                b: fwd(&r.b),
            });
            g = g * BG % Q;
        }
    }
    rows
}

fn external_product(c: &[RgswRow], ct: &Rlwe) -> Rlwe {
    let (da, db) = (decompose(&ct.a), decompose(&ct.b));
    let (mut acc_a, mut acc_b) = (vec![0i64; N], vec![0i64; N]);
    for (j, row) in c.iter().enumerate().take(2 * LG) {
        let d = if j < LG { &da[j] } else { &db[j - LG] };
        if d.iter().all(|&x| x == 0) {
            continue;
        }
        let tmp: Vec<i64> = d.iter().map(|&x| md(x, Q)).collect();
        let dd = fwd(&tmp);
        for i in 0..N {
            acc_a[i] = (acc_a[i] + dd[i] * row.a[i]) % Q;
            acc_b[i] = (acc_b[i] + dd[i] * row.b[i]) % Q;
        }
    }
    Rlwe {
        a: inv_ntt(&acc_a),
        b: inv_ntt(&acc_b),
    }
}

fn rotate_poly(p: &[i64], k: i64) -> Vec<i64> {
    let mut out = vec![0i64; N];
    let r = md(k, 2 * N as i64) as usize;
    for i in 0..N {
        let mut j = i + r;
        if j >= 2 * N {
            j -= 2 * N;
        }
        let neg = j >= N;
        if neg {
            j -= N;
        }
        out[j] = if neg { md(-p[i], Q) } else { p[i] };
    }
    out
}

fn rotate(ct: &Rlwe, k: i64) -> Rlwe {
    Rlwe {
        a: rotate_poly(&ct.a, k),
        b: rotate_poly(&ct.b, k),
    }
}

fn cmux(c: &[RgswRow], d0: &Rlwe, d1: &Rlwe) -> Rlwe {
    let diff = Rlwe {
        a: (0..N).map(|i| md(d1.a[i] - d0.a[i], Q)).collect(),
        b: (0..N).map(|i| md(d1.b[i] - d0.b[i], Q)).collect(),
    };
    let p = external_product(c, &diff);
    Rlwe {
        a: (0..N).map(|i| (d0.a[i] + p.a[i]) % Q).collect(),
        b: (0..N).map(|i| (d0.b[i] + p.b[i]) % Q).collect(),
    }
}

fn lwe_encrypt(s: &[i64], mu: i64, m: i64, rng: &mut dyn Entropy) -> Lwe {
    let rb = rng.bytes(4 * s.len());
    let mut acc = 0i64;
    let mut a = Vec::with_capacity(s.len());
    for (i, si) in s.iter().enumerate() {
        let ai = read_u32_le(&rb, i * 4) % m;
        acc = (acc + ai * si) % m;
        a.push(ai);
    }
    let e = err_scalar(rng);
    Lwe {
        a,
        b: md(acc + mu + e, m),
    }
}

fn lwe_phase(s: &[i64], ct: &Lwe, m: i64) -> i64 {
    let mut acc = 0i64;
    for (ai, si) in ct.a.iter().zip(s) {
        acc = (acc + ai * si) % m;
    }
    md(ct.b - acc, m)
}

/// `Math.round`: the nearest integer, halves toward +∞.
fn js_round(x: f64) -> i64 {
    let f = x.floor();
    (if x - f >= 0.5 { f + 1.0 } else { f }) as i64
}

fn mod_switch(ct: &Lwe, from: i64, to: i64) -> Lwe {
    let sw = |x: i64| md(js_round((x * to) as f64 / from as f64), to);
    Lwe {
        a: ct.a.iter().map(|&x| sw(x)).collect(),
        b: sw(ct.b),
    }
}

/// `keyGen()`: the LWE secret `sk` (binary, dimension [`LWE_N`]), the RLWE secret `z`, the bootstrapping key `bsk`
/// (an RGSW encryption of each bit of `sk` under `z`) and the key-switching key `ksk` (`z` back to `sk`). `bsk`
/// and `ksk` are public: they are what an evaluator needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub sk: Vec<i64>,
    pub z: Vec<i64>,
    pub bsk: Vec<Vec<RgswRow>>,
    pub ksk: Vec<Vec<Lwe>>,
}

/// `keyGen`, drawing in the JS order: `sk`, `z`, each RGSW row's `a` then `e`, each key-switch sample's `a` then
/// its error.
pub fn key_gen(rng: &mut dyn Entropy) -> Keys {
    let s = binary_vec(LWE_N, rng);
    let z = binary_vec(N, rng);
    let bsk = s.iter().map(|&si| rgsw_encrypt(&z, si, rng)).collect();
    let ksk = z
        .iter()
        .map(|&zi| {
            let mut g = 1i64;
            (0..L_KS)
                .map(|_| {
                    let k = lwe_encrypt(&s, md(zi * g, Q), Q, rng);
                    g = g * KS_BASE % Q;
                    k
                })
                .collect()
        })
        .collect();
    Keys { sk: s, z, bsk, ksk }
}

/// `encryptBit(sk, bit)`: the message at `(bit & 1)·q/4`, mod q.
pub fn encrypt_bit(sk: &[i64], bit: i32, rng: &mut dyn Entropy) -> Lwe {
    lwe_encrypt(sk, i64::from(bit & 1) * (LWE_Q >> 2), LWE_Q, rng)
}

/// `decryptBit(sk, ct)`: 1 when the phase lies in `(q/8, 3q/8)`.
pub fn decrypt_bit(sk: &[i64], ct: &Lwe) -> u8 {
    let phi = lwe_phase(sk, ct, LWE_Q);
    u8::from(phi * 8 > LWE_Q && phi * 8 < 3 * LWE_Q)
}

/// `noiseMargin(sk, ct)`, as the JS computes it.
pub fn noise_margin(sk: &[i64], ct: &Lwe) -> i64 {
    let phi = lwe_phase(sk, ct, LWE_Q) as f64;
    let q = LWE_Q as f64;
    let d0 = phi.min(q - phi);
    let d1 = (phi - q / 4.0).abs();
    if (d0 - q / 8.0).abs().min((d1 - q / 8.0).abs()) == 0.0 {
        return 0;
    }
    let m = d0.min(d1);
    js_round(if q / 8.0 - m > 0.0 { m } else { q / 8.0 - m })
}

fn sample_extract(ct: &Rlwe) -> Lwe {
    let mut a = vec![0i64; N];
    a[0] = ct.a[0];
    for i in 1..N {
        a[i] = md(-ct.a[N - i], Q);
    }
    Lwe { a, b: ct.b[0] }
}

fn key_switch(ct: &Lwe, ksk: &[Vec<Lwe>]) -> Lwe {
    let mut a = vec![0i64; LWE_N];
    let mut b = ct.b;
    for i in 0..N {
        let mut v = if ct.a[i] * 2 > Q {
            ct.a[i] - Q
        } else {
            ct.a[i]
        };
        for k in ksk[i].iter().take(L_KS) {
            let mut d = v.rem_euclid(KS_BASE);
            if d >= KS_BASE / 2 {
                d -= KS_BASE;
            }
            v = (v - d) / KS_BASE;
            if d == 0 {
                continue;
            }
            for t in 0..LWE_N {
                a[t] = md(a[t] - d * k.a[t], Q);
            }
            b = md(b - d * k.b, Q);
        }
    }
    Lwe { a, b }
}

/// `bootstrap(ct, bsk, ksk)`: a fresh encryption of the gate-encoded bit, its noise set by the keys alone.
pub fn bootstrap(ct: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    let bq = md(ct.b - (N as i64) / 2, LWE_Q);
    let tv = vec![Q / 8; N];
    let mut acc = Rlwe {
        a: vec![0; N],
        b: rotate_poly(&tv, -bq),
    };
    for i in 0..LWE_N {
        if ct.a[i] == 0 {
            continue;
        }
        let rot = rotate(&acc, ct.a[i]);
        acc = cmux(&bsk[i], &acc, &rot);
    }
    let mut extracted = sample_extract(&acc);
    extracted.b = md(extracted.b + Q / 8, Q);
    mod_switch(&key_switch(&extracted, ksk), Q, LWE_Q)
}

/// `refresh(ct, bsk, ksk)`: bootstrap a plain encryption (its phases shifted by q/8 first).
pub fn refresh(ct: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    bootstrap(
        &Lwe {
            a: ct.a.clone(),
            b: md(ct.b + LWE_Q / 8, LWE_Q),
        },
        bsk,
        ksk,
    )
}

fn combine(s1: i64, c1: &Lwe, s2: i64, c2: &Lwe, const_b: i64) -> Lwe {
    Lwe {
        a: (0..LWE_N)
            .map(|i| md(s1 * c1.a[i] + s2 * c2.a[i], LWE_Q))
            .collect(),
        b: md(const_b + s1 * c1.b + s2 * c2.b, LWE_Q),
    }
}

/// NAND, functionally complete.
pub fn nand(c1: &Lwe, c2: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    bootstrap(&combine(-1, c1, -1, c2, 5 * LWE_Q / 8), bsk, ksk)
}

/// AND = NOT(NAND).
pub fn and(c1: &Lwe, c2: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    not(&nand(c1, c2, bsk, ksk))
}

/// OR.
pub fn or(c1: &Lwe, c2: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    bootstrap(&combine(1, c1, 1, c2, LWE_Q / 8), bsk, ksk)
}

/// XOR = (a OR b) AND (a NAND b).
pub fn xor(c1: &Lwe, c2: &Lwe, bsk: &[Vec<RgswRow>], ksk: &[Vec<Lwe>]) -> Lwe {
    and(&or(c1, c2, bsk, ksk), &nand(c1, c2, bsk, ksk), bsk, ksk)
}

/// NOT: free, no bootstrap.
pub fn not(ct: &Lwe) -> Lwe {
    Lwe {
        a: ct.a.iter().take(LWE_N).map(|&x| md(-x, LWE_Q)).collect(),
        b: md(LWE_Q / 4 - ct.b, LWE_Q),
    }
}

/// `params()`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Params {
    pub n_ring: usize,
    pub q_ring: i64,
    pub n: usize,
    pub q: i64,
    pub gadget_base: i64,
    pub gadget_digits: usize,
    pub ks_base: i64,
    pub ks_digits: usize,
    pub eta: usize,
    pub sigma: f64,
}

/// `params()`: the scheme's parameters, as the JS reports them.
pub fn params() -> Params {
    Params {
        n_ring: N,
        q_ring: Q,
        n: LWE_N,
        q: LWE_Q,
        gadget_base: BG,
        gadget_digits: LG,
        ks_base: KS_BASE,
        ks_digits: L_KS,
        eta: ETA,
        sigma: 3.2,
    }
}
