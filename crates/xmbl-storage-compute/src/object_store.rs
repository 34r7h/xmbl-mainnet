//! The client-side encrypted object store — port of `EncryptedChunkStore` in
//! `packages/storage-compute/src/chunk-store.js` (`putStream` / `putObject`, `getObject`, `getStream`, `dropObject`,
//! `verifyManifest`).
//!
//! An object is cut by content-defined chunking ([`crate::cdc`]), each chunk is sealed under a key derived from a
//! per-object `object_key` only the client holds ([`crate::chunk_crypto`]), and a backend stores each sealed blob
//! under `sha256(blob)`. The manifest is plaintext JSON with no key and no plaintext hash (those are in its
//! `encryptedIndex`), signed by its owner; a reader verifies that signature before it fetches a chunk.
//!
//! INCREMENTAL: a put with `base` = an earlier object reuses its `object_key`, so a chunk whose plaintext did not
//! change seals to the same blob and id, is not uploaded again, and keeps the base's placement. A put reads its source
//! as a stream, so memory stays bounded by one chunk, whatever the object's size; a get can stream too.
//!
//! The Rust store is synchronous and uploads one chunk at a time (the JS keeps `concurrency` in flight); the bytes,
//! ids, manifest and stats are the same. Signing and verification are injected (the JS default is MAYO via
//! `@xmbl/identity`), as are randomness and the clock.
use crate::cdc::{CdcOptions, CdcReader};
use crate::chunk_crypto::{canonical_json, derive_chunk_key, derive_index_key, gcm_open, gcm_seal};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;

fn sha256hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (Node `buf.toString('base64')`).
pub fn base64_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// Node's lenient `Buffer.from(s, 'base64')`: standard and url-safe alphabets, other characters skipped, decoding
/// stops at the first `=`, a trailing partial byte is dropped.
pub fn base64_decode_lenient(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The XMBL address of a base64 public key as the JS `Identity.deriveAddress` gives it: `"xmb"` + the first 40 hex
/// digits of `sha256(key bytes)`. (The `xmbl-identity` crate's `derive_address` returns the full digest without the
/// prefix; a manifest's `owner` is this form.) `None` for an empty key, which the JS refuses.
pub fn owner_address(public_key_b64: &str) -> Option<String> {
    if public_key_b64.is_empty() {
        return None;
    }
    Some(format!(
        "xmb{}",
        &sha256hex(&base64_decode_lenient(public_key_b64))[..40]
    ))
}

/// Where sealed chunks go. `put` may return a placement record to keep with the object (the JS keeps whatever
/// `backend.put` resolves to other than the id itself); `get` and `delete` are handed it back.
pub trait ChunkBackend {
    fn put(
        &mut self,
        id: &str,
        blob: &[u8],
        ref_name: Option<&str>,
    ) -> Result<Option<Value>, String>;
    /// `Ok(None)` = not held.
    fn get(&mut self, id: &str, placement: Option<&Value>) -> Result<Option<Vec<u8>>, String>;
    fn delete(
        &mut self,
        _id: &str,
        _placement: Option<&Value>,
        _ref_name: Option<&str>,
    ) -> Result<Value, String> {
        Err("dropObject: the backend has no delete(id)".into())
    }
}

/// Signs manifests for their owner.
pub trait ManifestSigner {
    /// The owner's public key, base64.
    fn public_key(&self) -> String;
    fn sign(&self, msg: &[u8]) -> Result<String, String>;
}

/// `put` counters: `{ chunks, unique, uploaded, reused, bytesUploaded }`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PutStats {
    pub chunks: usize,
    pub unique: usize,
    pub uploaded: usize,
    pub reused: usize,
    pub bytes_uploaded: u64,
}

impl PutStats {
    pub fn to_json(&self) -> Value {
        json!({ "chunks": self.chunks, "unique": self.unique, "uploaded": self.uploaded, "reused": self.reused, "bytesUploaded": self.bytes_uploaded })
    }
}

/// A stored object: what a put returns and a get needs. `object_key` is the caller's alone — never send it to a
/// backend or publish it with the manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredObject {
    pub manifest: Value,
    pub signature: String,
    pub public_key: String,
    pub object_key: Vec<u8>,
    pub placements: Map<String, Value>,
    pub stats: PutStats,
}

impl StoredObject {
    /// From the JS result's JSON (`objectKey` as base64, as `Buffer.toJSON` cannot carry it otherwise).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(String::from)
                .ok_or_else(|| format!("object: {k} is required"))
        };
        let st = &v["stats"];
        let n = |k: &str| st.get(k).and_then(Value::as_u64).unwrap_or(0);
        Ok(StoredObject {
            manifest: v
                .get("manifest")
                .cloned()
                .ok_or("object: manifest is required")?,
            signature: s("signature")?,
            public_key: s("publicKey")?,
            object_key: base64_decode_lenient(
                v.get("objectKey").and_then(Value::as_str).unwrap_or(""),
            ),
            placements: v
                .get("placements")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            stats: PutStats {
                chunks: n("chunks") as usize,
                unique: n("unique") as usize,
                uploaded: n("uploaded") as usize,
                reused: n("reused") as usize,
                bytes_uploaded: n("bytesUploaded"),
            },
        })
    }

    pub fn to_json(&self) -> Value {
        json!({ "manifest": self.manifest, "signature": self.signature, "publicKey": self.public_key,
            "objectKey": base64_encode(&self.object_key), "placements": self.placements, "stats": self.stats.to_json() })
    }

    fn chunk_ids(&self) -> Vec<String> {
        self.manifest["chunks"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c["id"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Verify a signed manifest: its `owner` must be the address of `public_key`, and `verify(canonical bytes,
/// signature, public_key)` must hold. Any failure is the one JS error.
pub fn verify_manifest(
    manifest: &Value,
    signature: &str,
    public_key: &str,
    verify: &dyn Fn(&[u8], &str, &str) -> bool,
) -> Result<(), String> {
    let good = manifest.is_object()
        && owner_address(public_key)
            .is_some_and(|a| manifest["owner"].as_str() == Some(a.as_str()))
        && verify(canonical_json(manifest).as_bytes(), signature, public_key);
    if good {
        Ok(())
    } else {
        Err("manifest signature verification failed".into())
    }
}

/// What a drop did: `{ chunks, dropped, kept, results }`.
#[derive(Debug, Clone, PartialEq)]
pub struct Dropped {
    pub chunks: usize,
    pub dropped: usize,
    pub kept: usize,
    pub results: Vec<Value>,
}

/// The JS store's knobs (defaults: `tries` 3, `backoff_ms` 200, `cache_chunks` 256 for streamed gets).
/// Fills a buffer with random bytes (keys and nonces).
type RandomFill = Box<dyn FnMut(&mut [u8]) + Send>;
/// Wall clock in ms.
type Clock = Box<dyn FnMut() -> u64 + Send>;

pub struct ObjectStore<B: ChunkBackend> {
    pub backend: B,
    pub cdc: CdcOptions,
    pub tries: u32,
    pub backoff_ms: u64,
    pub cache_chunks: usize,
    random: RandomFill,
    clock: Clock,
}

/// Fill `b` from the OS (`/dev/urandom`). Panics if the OS has no random source: a store must not mint keys from
/// anything weaker. Inject another source with [`ObjectStore::with_random`].
pub fn os_random(b: &mut [u8]) {
    let mut f = std::fs::File::open("/dev/urandom")
        .expect("object store: /dev/urandom is required for object keys");
    f.read_exact(b).expect("object store: reading /dev/urandom");
}

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl<B: ChunkBackend> ObjectStore<B> {
    pub fn new(backend: B, cdc: CdcOptions) -> Self {
        ObjectStore {
            backend,
            cdc,
            tries: 3,
            backoff_ms: 200,
            cache_chunks: 256,
            random: Box::new(os_random),
            clock: Box::new(wall_ms),
        }
    }

    /// Replace the randomness (object keys, object ids, index nonces) — tests make it deterministic.
    pub fn with_random(mut self, f: impl FnMut(&mut [u8]) + Send + 'static) -> Self {
        self.random = Box::new(f);
        self
    }

    /// Replace the clock (`manifest.created`, ms).
    pub fn with_clock(mut self, f: impl FnMut() -> u64 + Send + 'static) -> Self {
        self.clock = Box::new(f);
        self
    }

    fn retry<T>(
        tries: u32,
        backoff_ms: u64,
        mut f: impl FnMut() -> Result<T, String>,
    ) -> Result<T, String> {
        let mut t = 1;
        loop {
            match f() {
                Ok(v) => return Ok(v),
                Err(e) if t >= tries.max(1) => return Err(e),
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(
                        backoff_ms.saturating_mul(1 << (t - 1).min(20)),
                    ));
                    t += 1;
                }
            }
        }
    }

    /// `putObject`: [`ObjectStore::put_stream`] over one buffer.
    pub fn put_object(
        &mut self,
        signer: &dyn ManifestSigner,
        plaintext: &[u8],
        base: Option<&StoredObject>,
        ref_name: Option<&str>,
    ) -> Result<StoredObject, String> {
        self.put_stream(signer, plaintext, base, ref_name)
    }

    /// Chunk, seal and upload `source` as it is read; return the signed object.
    pub fn put_stream<R: Read>(
        &mut self,
        signer: &dyn ManifestSigner,
        source: R,
        base: Option<&StoredObject>,
        ref_name: Option<&str>,
    ) -> Result<StoredObject, String> {
        let public_key = signer.public_key();
        let owner = owner_address(&public_key).ok_or(
            "EncryptedChunkStore.putObject: a signer with sign() and publicKey is required",
        )?;
        let mut object_key = vec![0u8; 32];
        (self.random)(&mut object_key);
        let mut reusable: HashMap<String, Option<Value>> = HashMap::new();
        if let Some(b) = base {
            if b.object_key.len() != 32 {
                return Err("putObject: base.objectKey must be 32 bytes".into());
            }
            let chunks = b
                .manifest
                .get("chunks")
                .and_then(Value::as_array)
                .ok_or("putObject: base.manifest is required")?;
            object_key.clone_from(&b.object_key);
            for c in chunks {
                if let Some(id) = c["id"].as_str() {
                    reusable.insert(id.to_string(), b.placements.get(id).cloned());
                }
            }
        }
        let mut oid = [0u8; 16];
        (self.random)(&mut oid);
        let object_id = hex::encode(oid);
        let (mut chunks, mut pt_hashes, mut seen, mut placements) =
            (Vec::new(), Vec::new(), HashSet::new(), Map::new());
        let mut stats = PutStats::default();
        let mut size: u64 = 0;
        let (tries, backoff) = (self.tries, self.backoff_ms);
        for piece in CdcReader::new(source, self.cdc)? {
            let piece = piece.map_err(|e| e.to_string())?;
            size += piece.len() as u64;
            let h = sha256hex(&piece);
            let (key, nonce) = derive_chunk_key(&object_key, &h);
            let blob = gcm_seal(&key, &nonce, &piece, &[]);
            let id = sha256hex(&blob);
            chunks.push(json!({ "id": id, "size_ct": blob.len() }));
            pt_hashes.push(h);
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(pl) = reusable.get(&id) {
                if let Some(pl) = pl {
                    placements.insert(id.clone(), pl.clone());
                }
                stats.reused += 1;
                continue;
            }
            let backend = &mut self.backend;
            let res = Self::retry(tries, backoff, || backend.put(&id, &blob, ref_name))?;
            if let Some(r) = res.filter(|r| r.as_str() != Some(id.as_str())) {
                placements.insert(id.clone(), r);
            }
            stats.uploaded += 1;
            stats.bytes_uploaded += blob.len() as u64;
        }
        stats.chunks = chunks.len();
        stats.unique = stats.uploaded + stats.reused;
        let mut nonce = [0u8; 12];
        (self.random)(&mut nonce);
        let index = serde_json::to_string(&pt_hashes).expect("hex strings serialize");
        let encrypted_index = base64_encode(&gcm_seal(
            &derive_index_key(&object_key),
            &nonce,
            index.as_bytes(),
            object_id.as_bytes(),
        ));
        let manifest = json!({ "v": 1, "objectId": object_id, "size": size, "chunks": chunks, "encryptedIndex": encrypted_index,
            "created": (self.clock)(), "owner": owner });
        let signature = signer.sign(canonical_json(&manifest).as_bytes())?;
        Ok(StoredObject {
            manifest,
            signature,
            public_key,
            object_key,
            placements,
            stats,
        })
    }

    fn open_index(
        obj: &StoredObject,
        verify: &dyn Fn(&[u8], &str, &str) -> bool,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        verify_manifest(&obj.manifest, &obj.signature, &obj.public_key, verify)?;
        if obj.object_key.len() != 32 {
            return Err("decryption failed: objectKey must be 32 bytes".into());
        }
        let m = &obj.manifest;
        let sealed = base64_decode_lenient(m["encryptedIndex"].as_str().unwrap_or(""));
        let object_id = m["objectId"].as_str().unwrap_or("");
        let pt = gcm_open(
            &derive_index_key(&obj.object_key),
            &sealed,
            object_id.as_bytes(),
        )?;
        let hashes: Vec<String> = serde_json::from_slice::<Value>(&pt)
            .ok()
            .and_then(|v| {
                v.as_array().map(|a| {
                    a.iter()
                        .map(|x| x.as_str().unwrap_or("").to_string())
                        .collect()
                })
            })
            .unwrap_or_default();
        let ids = obj.chunk_ids();
        if hashes.len() != ids.len() {
            return Err("integrity: encrypted index does not match the manifest chunk list".into());
        }
        Ok((ids, hashes))
    }

    fn fetch(&mut self, id: &str, placement: Option<&Value>) -> Result<Vec<u8>, String> {
        let (tries, backoff) = (self.tries, self.backoff_ms);
        let backend = &mut self.backend;
        Self::retry(tries, backoff, || {
            let blob = backend
                .get(id, placement)?
                .ok_or_else(|| format!("integrity: chunk {id} missing from backend"))?;
            if sha256hex(&blob) != id {
                return Err(format!("integrity: chunk {id} does not hash to its id"));
            }
            Ok(blob)
        })
    }

    fn open_chunk(
        object_key: &[u8],
        id: &str,
        pt_hash: &str,
        blob: &[u8],
    ) -> Result<Vec<u8>, String> {
        let piece = gcm_open(&derive_chunk_key(object_key, pt_hash).0, blob, &[])?;
        if sha256hex(&piece) != pt_hash {
            return Err(format!("integrity: chunk {id} plaintext hash mismatch"));
        }
        Ok(piece)
    }

    /// Verify, fetch every distinct chunk once, check, decrypt, and return the exact plaintext.
    pub fn get_object(
        &mut self,
        obj: &StoredObject,
        verify: &dyn Fn(&[u8], &str, &str) -> bool,
    ) -> Result<Vec<u8>, String> {
        let (ids, hashes) = Self::open_index(obj, verify)?;
        let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
        for id in &ids {
            if !blobs.contains_key(id) {
                let b = self.fetch(id, obj.placements.get(id))?;
                blobs.insert(id.clone(), b);
            }
        }
        let mut out = Vec::new();
        for (id, h) in ids.iter().zip(&hashes) {
            out.extend(Self::open_chunk(&obj.object_key, id, h, &blobs[id])?);
        }
        if out.len() as u64 != obj.manifest["size"].as_u64().unwrap_or(u64::MAX) {
            return Err("integrity: reassembled size does not match manifest".into());
        }
        Ok(out)
    }

    /// [`ObjectStore::get_object`] as a stream of plaintext chunks, in order, with memory bounded by `cache_chunks`
    /// recent blobs. The total is checked after the last chunk; an `Err` item means a partial read.
    pub fn get_stream<'a>(
        &'a mut self,
        obj: &'a StoredObject,
        verify: &dyn Fn(&[u8], &str, &str) -> bool,
    ) -> Result<ObjectReader<'a, B>, String> {
        let (ids, hashes) = Self::open_index(obj, verify)?;
        let cap = self.cache_chunks.max(2);
        Ok(ObjectReader {
            store: self,
            obj,
            ids,
            hashes,
            i: 0,
            total: 0,
            recent: VecDeque::new(),
            cap,
            done: false,
        })
    }

    /// Drop an object's chunks except those any object in `keep` still uses.
    pub fn drop_object(
        &mut self,
        obj: &StoredObject,
        keep: &[&StoredObject],
        ref_name: Option<&str>,
    ) -> Result<Dropped, String> {
        let live: HashSet<String> = keep.iter().flat_map(|o| o.chunk_ids()).collect();
        let mut ids: Vec<String> = Vec::new();
        for id in obj.chunk_ids() {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let drop: Vec<&String> = ids.iter().filter(|id| !live.contains(*id)).collect();
        let (tries, backoff) = (self.tries, self.backoff_ms);
        let mut results = Vec::with_capacity(drop.len());
        for id in &drop {
            let backend = &mut self.backend;
            results.push(Self::retry(tries, backoff, || {
                backend.delete(id, obj.placements.get(*id), ref_name)
            })?);
        }
        Ok(Dropped {
            chunks: ids.len(),
            dropped: drop.len(),
            kept: ids.len() - drop.len(),
            results,
        })
    }
}

/// The plaintext of a stored object, chunk by chunk.
pub struct ObjectReader<'a, B: ChunkBackend> {
    store: &'a mut ObjectStore<B>,
    obj: &'a StoredObject,
    ids: Vec<String>,
    hashes: Vec<String>,
    i: usize,
    total: u64,
    recent: VecDeque<(String, Vec<u8>)>,
    cap: usize,
    done: bool,
}

impl<B: ChunkBackend> Iterator for ObjectReader<'_, B> {
    type Item = Result<Vec<u8>, String>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if self.i == self.ids.len() {
            self.done = true;
            let size = self.obj.manifest["size"].as_u64().unwrap_or(u64::MAX);
            return (self.total != size)
                .then(|| Err("integrity: reassembled size does not match manifest".to_string()));
        }
        let id = self.ids[self.i].clone();
        let blob = match self.recent.iter().position(|(k, _)| *k == id) {
            Some(p) => {
                let e = self.recent.remove(p).expect("position is in range");
                let b = e.1.clone();
                self.recent.push_back(e);
                b
            }
            None => match self.store.fetch(&id, self.obj.placements.get(&id)) {
                Ok(b) => {
                    self.recent.push_back((id.clone(), b.clone()));
                    while self.recent.len() > self.cap {
                        self.recent.pop_front();
                    }
                    b
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            },
        };
        let r =
            ObjectStore::<B>::open_chunk(&self.obj.object_key, &id, &self.hashes[self.i], &blob);
        self.i += 1;
        match r {
            Ok(p) => {
                self.total += p.len() as u64;
                Some(Ok(p))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}
