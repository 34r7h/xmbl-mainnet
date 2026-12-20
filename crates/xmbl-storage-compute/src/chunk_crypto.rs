//! Client-side chunk encryption — port of the crypto in `packages/storage-compute/src/chunk-store.js`.
//!
//! Per chunk: `HKDF-SHA256(objectKey, salt = "", info = "xmbl-chunk|" + hex(sha256(pt)), 44)` → AES-256 key
//! `[0,32)` and GCM nonce `[32,44)`; the stored blob is `nonce ‖ ciphertext ‖ tag` and its chunk id is
//! `sha256(blob)`. Equal plaintext under one object key yields an equal blob (convergent within an object,
//! which is what lets FastCDC dedup across versions); a different object key shares nothing. The manifest is
//! signed over [`canonical_json`]. `objectKey` never leaves the owner — holders see only blobs.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `(key, nonce)` for a chunk whose plaintext sha256 is `pt_hash_hex`.
pub fn derive_chunk_key(object_key: &[u8], pt_hash_hex: &str) -> ([u8; 32], [u8; 12]) {
    let mut okm = [0u8; 44];
    Hkdf::<Sha256>::new(Some(&[]), object_key)
        .expand(format!("xmbl-chunk|{pt_hash_hex}").as_bytes(), &mut okm)
        .expect("44 bytes is a valid HKDF-SHA256 length");
    let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

/// The key that encrypts an object's private manifest index.
pub fn derive_index_key(object_key: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[]), object_key)
        .expand(b"xmbl-index", &mut k)
        .expect("32 bytes is valid");
    k
}

/// AES-256-GCM seal → `nonce ‖ ct ‖ tag`.
pub fn gcm_seal(key: &[u8; 32], nonce: &[u8; 12], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let ct = Aes256Gcm::new(key.into())
        .encrypt(nonce.into(), Payload { msg: pt, aad })
        .expect("gcm encrypt");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// Open a `nonce ‖ ct ‖ tag` blob. Errors are the JS messages.
pub fn gcm_open(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 28 {
        return Err("decryption failed: blob too short".into());
    }
    Aes256Gcm::new(key.into())
        .decrypt(
            &Nonce::from(<[u8; 12]>::try_from(&blob[..12]).expect("len checked")),
            Payload {
                msg: &blob[12..],
                aad,
            },
        )
        .map_err(|_| {
            "decryption failed: authentication tag mismatch (wrong objectKey or corrupted data)"
                .into()
        })
}

/// Encrypt one chunk: returns `(chunk_id_hex, blob)`.
pub fn seal_chunk(object_key: &[u8], pt: &[u8]) -> (String, Vec<u8>) {
    let h = hex::encode(Sha256::digest(pt));
    let (key, nonce) = derive_chunk_key(object_key, &h);
    let blob = gcm_seal(&key, &nonce, pt, &[]);
    (hex::encode(Sha256::digest(&blob)), blob)
}

/// Deterministic JSON with recursively sorted object keys — the exact bytes a manifest signature covers.
///
/// Matches JS `canonicalJSON` for every value a manifest holds (strings, integers, booleans, null, arrays,
/// objects, ordinary decimals). Keys sort by UTF-8 bytes; JS sorts by UTF-16 units — they differ only when a
/// key mixes astral-plane characters with U+E000..U+FFFF, which no manifest key does.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical_json).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).expect("string"),
                        canonical_json(&o[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => serde_json::to_string(other).expect("scalar"),
    }
}
