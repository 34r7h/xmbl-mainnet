//! Reed-Solomon erasure coding — port of `packages/storage-compute/src/reed-solomon.js`, byte-identical.
//!
//! Systematic code over GF(2^8) (primitive polynomial 0x11d): shards `0..k` are the data split into `k`
//! zero-padded pieces of `ceil(len/k)` bytes; shards `k..k+m` are parity rows of a Cauchy matrix
//! `C[i][j] = 1 / ((k+i) XOR j)`. Every square submatrix of `[I; C]` is invertible, so ANY `k` of the `k+m`
//! shards rebuild the object, and losing up to `m` is recoverable. Decode takes the first `k` present shards
//! in index order, exactly as the JS does, so both produce the same bytes from the same survivors.

use std::fmt;

const fn tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u32 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
const TABLES: ([u8; 512], [u8; 256]) = tables();
const EXP: [u8; 512] = TABLES.0;
const LOG: [u8; 256] = TABLES.1;

/// GF(256) multiply.
#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        EXP[LOG[a as usize] as usize + LOG[b as usize] as usize]
    }
}

/// GF(256) inverse. Panics on zero, which no caller here can produce (Cauchy denominators are non-zero).
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "reed-solomon: inverse of zero in GF(256)");
    EXP[255 - LOG[a as usize] as usize]
}

fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    match c {
        0 => {}
        1 => dst.iter_mut().zip(src).for_each(|(d, s)| *d ^= *s),
        _ => {
            let lc = LOG[c as usize] as usize;
            for (d, &s) in dst.iter_mut().zip(src) {
                if s != 0 {
                    *d ^= EXP[lc + LOG[s as usize] as usize];
                }
            }
        }
    }
}

/// Errors, worded as the JS throws them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsError {
    InvalidParams {
        k: usize,
        m: usize,
    },
    ShardCount {
        expected: usize,
    },
    ShardSize {
        index: usize,
        size: usize,
        expected: usize,
    },
    Unrecoverable {
        present: usize,
        n: usize,
        k: usize,
    },
    LengthRange {
        length: usize,
        k: usize,
        shard_size: usize,
    },
    Singular,
}

impl fmt::Display for RsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RsError::InvalidParams { k, m } => write!(f, "reed-solomon: invalid parameters k={k}, m={m} (need integers 1<=k, 0<=m, k+m<=255)"),
            RsError::ShardCount { expected } => write!(f, "reed-solomon: expected an array of {expected} shards (null for missing)"),
            RsError::ShardSize { index, size, expected } => write!(f, "reed-solomon: shard {index} has size {size}, expected {expected}"),
            RsError::Unrecoverable { present, n, k } => write!(f, "reed-solomon: unrecoverable — {present} of {n} shards present, need {k}"),
            RsError::LengthRange { length, k, shard_size } => write!(f, "reed-solomon: length {length} out of range for {k}×{shard_size} shards"),
            RsError::Singular => write!(f, "reed-solomon: singular decode matrix"),
        }
    }
}
impl std::error::Error for RsError {}

/// The result of [`ReedSolomon::encode`]: what a placement record stores alongside the shard ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    pub k: usize,
    pub m: usize,
    pub length: usize,
    pub shard_size: usize,
    pub shards: Vec<Vec<u8>>,
}

/// A `(k, m)` code: `k` data shards, `m` parity shards, `k + m <= 255`.
#[derive(Debug, Clone)]
pub struct ReedSolomon {
    pub k: usize,
    pub m: usize,
    /// Parity rows, `m × k`: `parity[i][j] = 1 / ((k+i) ^ j)`.
    pub parity: Vec<Vec<u8>>,
}

fn invert(mut a: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, RsError> {
    let n = a.len();
    let mut inv: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut r = vec![0u8; n];
            r[i] = 1;
            r
        })
        .collect();
    for col in 0..n {
        let piv = (col..n)
            .find(|&p| a[p][col] != 0)
            .ok_or(RsError::Singular)?;
        a.swap(piv, col);
        inv.swap(piv, col);
        let s = gf_inv(a[col][col]);
        if s != 1 {
            for j in 0..n {
                a[col][j] = gf_mul(s, a[col][j]);
                inv[col][j] = gf_mul(s, inv[col][j]);
            }
        }
        let (pr, ir) = (a[col].clone(), inv[col].clone());
        for r in 0..n {
            if r == col {
                continue;
            }
            let f = a[r][col];
            if f == 0 {
                continue;
            }
            for j in 0..n {
                a[r][j] ^= gf_mul(f, pr[j]);
                inv[r][j] ^= gf_mul(f, ir[j]);
            }
        }
    }
    Ok(inv)
}

impl ReedSolomon {
    pub fn new(k: usize, m: usize) -> Result<Self, RsError> {
        if k < 1 || k + m > 255 {
            return Err(RsError::InvalidParams { k, m });
        }
        let parity = (0..m)
            .map(|i| (0..k).map(|j| gf_inv(((k + i) ^ j) as u8)).collect())
            .collect();
        Ok(ReedSolomon { k, m, parity })
    }

    pub fn n(&self) -> usize {
        self.k + self.m
    }

    fn row(&self, r: usize) -> Vec<u8> {
        if r >= self.k {
            return self.parity[r - self.k].clone();
        }
        let mut row = vec![0u8; self.k];
        row[r] = 1;
        row
    }

    /// Split `data` into `k` data shards and compute `m` parity shards.
    pub fn encode(&self, data: &[u8]) -> Encoded {
        let (k, m, length) = (self.k, self.m, data.len());
        let shard_size = length.div_ceil(k);
        let mut shards: Vec<Vec<u8>> = (0..k)
            .map(|j| {
                let mut s = vec![0u8; shard_size];
                let start = j * shard_size;
                if start < length {
                    let end = (start + shard_size).min(length);
                    s[..end - start].copy_from_slice(&data[start..end]);
                }
                s
            })
            .collect();
        for row in self.parity.iter().take(m) {
            let mut p = vec![0u8; shard_size];
            for (s, &c) in shards.iter().take(k).zip(row) {
                mul_add(&mut p, s, c);
            }
            shards.push(p);
        }
        Encoded {
            k,
            m,
            length,
            shard_size,
            shards,
        }
    }

    fn survey(&self, shards: &[Option<Vec<u8>>]) -> Result<(Vec<usize>, usize), RsError> {
        if shards.len() != self.n() {
            return Err(RsError::ShardCount { expected: self.n() });
        }
        let mut present = Vec::new();
        let mut size: Option<usize> = None;
        for (i, s) in shards.iter().enumerate() {
            let Some(s) = s else { continue };
            match size {
                None => size = Some(s.len()),
                Some(e) if e != s.len() => {
                    return Err(RsError::ShardSize {
                        index: i,
                        size: s.len(),
                        expected: e,
                    })
                }
                _ => {}
            }
            present.push(i);
        }
        if present.len() < self.k {
            return Err(RsError::Unrecoverable {
                present: present.len(),
                n: self.n(),
                k: self.k,
            });
        }
        Ok((present, size.unwrap_or(0)))
    }

    fn data_shards(
        &self,
        shards: &[Option<Vec<u8>>],
        present: &[usize],
        shard_size: usize,
    ) -> Result<Vec<Vec<u8>>, RsError> {
        let k = self.k;
        let missing: Vec<usize> = (0..k).filter(|&j| shards[j].is_none()).collect();
        let mut data: Vec<Vec<u8>> = (0..k)
            .map(|j| shards[j].clone().unwrap_or_default())
            .collect();
        if missing.is_empty() {
            return Ok(data);
        }
        let rows = &present[..k];
        let inv = invert(rows.iter().map(|&r| self.row(r)).collect())?;
        for &j in &missing {
            let mut out = vec![0u8; shard_size];
            for (t, &r) in rows.iter().enumerate() {
                mul_add(&mut out, shards[r].as_ref().expect("present"), inv[j][t]);
            }
            data[j] = out;
        }
        Ok(data)
    }

    /// Rebuild the original `length` bytes from any `k` shards (`None` for missing).
    pub fn decode(&self, shards: &[Option<Vec<u8>>], length: usize) -> Result<Vec<u8>, RsError> {
        let (present, shard_size) = self.survey(shards)?;
        if length > self.k * shard_size {
            return Err(RsError::LengthRange {
                length,
                k: self.k,
                shard_size,
            });
        }
        let data = self.data_shards(shards, &present, shard_size)?;
        let mut out = Vec::with_capacity(length);
        for d in &data {
            if out.len() >= length {
                break;
            }
            let take = shard_size.min(length - out.len());
            out.extend_from_slice(&d[..take]);
        }
        Ok(out)
    }

    /// Rebuild every missing shard (data and parity) — what repair re-places.
    pub fn reconstruct(&self, shards: &[Option<Vec<u8>>]) -> Result<Vec<Vec<u8>>, RsError> {
        let (present, shard_size) = self.survey(shards)?;
        let data = self.data_shards(shards, &present, shard_size)?;
        let mut out = data.clone();
        for i in 0..self.m {
            if let Some(s) = &shards[self.k + i] {
                out.push(s.clone());
                continue;
            }
            let mut p = vec![0u8; shard_size];
            for (d, &c) in data.iter().take(self.k).zip(&self.parity[i]) {
                mul_add(&mut p, d, c);
            }
            out.push(p);
        }
        Ok(out)
    }
}
