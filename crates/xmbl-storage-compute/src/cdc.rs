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
        CdcOptions {
            min: 16 * 1024,
            avg: 64 * 1024,
            max: 256 * 1024,
        }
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
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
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

fn masks(o: &CdcOptions) -> Result<(u32, u32), String> {
    if !(o.min > 0 && o.min <= o.avg && o.avg <= o.max) {
        return Err("chunkCDC: require 0 < min <= avg <= max".into());
    }
    let bits = (o.avg as f64).log2().round() as i64;
    Ok((
        top_mask(bits.saturating_add(1).clamp(0, 32) as u32),
        top_mask((bits - 1).clamp(1, 32) as u32),
    ))
}

/// Split `buf` into content-defined chunks; returns the slices (empty input → empty vec).
/// Errors with the JS message when the bounds are not `0 < min <= avg <= max`.
pub fn chunk_cdc(buf: &[u8], o: CdcOptions) -> Result<Vec<&[u8]>, String> {
    let (mask_s, mask_l) = masks(&o)?;
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let len = cut_point(&buf[off..], &o, mask_s, mask_l);
        out.push(&buf[off..off + len]);
        off += len;
    }
    Ok(out)
}

/// Streaming FastCDC — port of `chunkCDCStream`. Feed bytes in pieces of any size with [`CdcStream::push`] and
/// end with [`CdcStream::finish`]; the chunks are exactly the ones [`chunk_cdc`] cuts from the whole input, while
/// at most `max` bytes plus one pushed piece are ever buffered. A cut is taken as soon as `max` bytes are
/// buffered past the last one, because no cut point can depend on bytes beyond that.
#[derive(Debug, Clone)]
pub struct CdcStream {
    o: CdcOptions,
    mask_s: u32,
    mask_l: u32,
    buf: Vec<u8>,
}

impl CdcStream {
    pub fn new(o: CdcOptions) -> Result<Self, String> {
        let (mask_s, mask_l) = masks(&o)?;
        Ok(CdcStream {
            o,
            mask_s,
            mask_l,
            buf: Vec::new(),
        })
    }

    /// Bytes held back for the next cut.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Add a piece; returns every chunk that is now final.
    pub fn push(&mut self, part: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(part);
        let mut out = Vec::new();
        let mut off = 0;
        while self.buf.len() - off >= self.o.max {
            let len = cut_point(&self.buf[off..], &self.o, self.mask_s, self.mask_l);
            out.push(self.buf[off..off + len].to_vec());
            off += len;
        }
        if off > 0 {
            self.buf.drain(..off);
        }
        out
    }

    /// End of input: the remaining chunks.
    pub fn finish(mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < self.buf.len() {
            let len = cut_point(&self.buf[off..], &self.o, self.mask_s, self.mask_l);
            out.push(self.buf[off..off + len].to_vec());
            off += len;
        }
        self.buf.clear();
        out
    }
}

/// Chunks of a [`std::io::Read`], cut by [`CdcStream`]: an iterator of `io::Result<Vec<u8>>`.
pub struct CdcReader<R: std::io::Read> {
    src: Option<R>,
    cdc: Option<CdcStream>,
    ready: std::collections::VecDeque<Vec<u8>>,
    read_size: usize,
}

impl<R: std::io::Read> CdcReader<R> {
    pub fn new(src: R, o: CdcOptions) -> Result<Self, String> {
        Ok(CdcReader {
            src: Some(src),
            cdc: Some(CdcStream::new(o)?),
            ready: Default::default(),
            read_size: o.max.max(64 * 1024),
        })
    }
}

impl<R: std::io::Read> Iterator for CdcReader<R> {
    type Item = std::io::Result<Vec<u8>>;
    fn next(&mut self) -> Option<Self::Item> {
        let mut piece = Vec::new();
        loop {
            if let Some(c) = self.ready.pop_front() {
                return Some(Ok(c));
            }
            let src = self.src.as_mut()?;
            piece.resize(self.read_size, 0);
            match src.read(&mut piece) {
                Ok(0) => {
                    self.src = None;
                    self.ready.extend(self.cdc.take()?.finish());
                }
                Ok(n) => {
                    let chunks = self.cdc.as_mut()?.push(&piece[..n]);
                    self.ready.extend(chunks);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.src = None;
                    self.cdc = None;
                    return Some(Err(e));
                }
            }
        }
    }
}
