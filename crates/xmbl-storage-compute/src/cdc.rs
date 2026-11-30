//! FastCDC content-defined chunking — port of `chunkCDC` in `packages/storage-compute/src/chunk-store.js`.
//!
//! Gear hash `h = (h << 1) + GEAR[b]` (u32), normalized chunking level 1: a stricter mask (`bits+1` top bits)
//! until the average size, a looser one (`bits-1`) after it, hard cut at `max`. GEAR\[i\] is the first 4 bytes
//! (big-endian) of `sha256("xmbl-fastcdc-gear-v1|" + i)`, so the table — and therefore every cut point, and
//! therefore cross-version dedup — is identical in JS and Rust.
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Chunk-size bounds in bytes. Defaults: 16 KiB / 64 KiB / 256 KiB, as in JS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CdcOptions {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}
impl Default for CdcOptions {
    fn default() -> Self {
        CdcOptions { min: 16 * 1024, avg: 64 * 1024, max: 256 * 1024 }
    }
}

/// The gear table.
pub fn gear() -> &'static [u32; 256] {
    static G: OnceLock<[u32; 256]> = OnceLock::new();
    G.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let d = Sha256::digest(format!("xmbl-fastcdc-gear-v1|{i}").as_bytes());
            *e = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
        }
        t
    })
}

fn top_mask(bits: u32) -> u32 {
    if bits == 0 { 0 } else { u32::MAX << (32 - bits) }
}

fn cut_point(b: &[u8], o: &CdcOptions, mask_s: u32, mask_l: u32) -> usize {
    let g = gear();
    let mut n = b.len();
    if n <= o.min {
        return n;
    }
    if n > o.max {
        n = o.max;
    }
    let normal = o.avg.min(n);
    let mut h: u32 = 0;
    let mut i = o.min;
    while i < normal {
        h = (h << 1).wrapping_add(g[b[i] as usize]);
        if h & mask_s == 0 {
            return i + 1;
        }
        i += 1;
    }
    while i < n {
        h = (h << 1).wrapping_add(g[b[i] as usize]);
        if h & mask_l == 0 {
            return i + 1;
        }
        i += 1;
    }
    n
}

/// Split `buf` into content-defined chunks; returns the slices (empty input → empty vec).
/// Errors with the JS message when the bounds are not `0 < min <= avg <= max`.
pub fn chunk_cdc<'a>(buf: &'a [u8], o: CdcOptions) -> Result<Vec<&'a [u8]>, String> {
    if !(o.min > 0 && o.min <= o.avg && o.avg <= o.max) {
        return Err("chunkCDC: require 0 < min <= avg <= max".into());
    }
    let bits = (o.avg as f64).log2().round() as i64;
    let mask_s = top_mask(bits.saturating_add(1).clamp(0, 32) as u32);
    let mask_l = top_mask((bits - 1).clamp(1, 32) as u32);
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let len = cut_point(&buf[off..], &o, mask_s, mask_l);
        out.push(&buf[off..off + len]);
        off += len;
    }
    Ok(out)
}
