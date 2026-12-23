//! MAYO-1 signatures, from the same C as the JS node's WASM artifact (feature `mayo`).
//!
//! `build.rs` compiles `mayo-c/` with the sources and defines of `packages/identity/build-mayo-cube-wasm.sh`, so a key
//! or signature from either side is the other's: `sk` is the 24-byte compact secret key, `pk` the 1420-byte compact
//! public key, a signature 454 bytes (detached, the `crypto_sign_signature` form `wasm-wrapper.js` uses). Keys and
//! signatures travel as standard base64, as the JS keystore and wire carry them. Signing draws a fresh salt from
//! the OS, so two signatures of one message differ; both verify.

use base64::Engine as _;
use std::os::raw::c_int;

/// Bytes in a compact secret key.
pub const SECRET_KEY_BYTES: usize = 24;
/// Bytes in a compact public key.
pub const PUBLIC_KEY_BYTES: usize = 1420;
/// Bytes in a signature.
pub const SIGNATURE_BYTES: usize = 454;

extern "C" {
    fn pqmayo_MAYO_1_opt_crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn pqmayo_MAYO_1_opt_crypto_sign_signature(
        sig: *mut u8,
        siglen: *mut usize,
        m: *const u8,
        mlen: usize,
        sk: *const u8,
    ) -> c_int;
    fn pqmayo_MAYO_1_opt_crypto_sign_verify(
        sig: *const u8,
        siglen: usize,
        m: *const u8,
        mlen: usize,
        pk: *const u8,
    ) -> c_int;
}

/// A fresh keypair: `(public_key, secret_key)`.
pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut pk = vec![0u8; PUBLIC_KEY_BYTES];
    let mut sk = vec![0u8; SECRET_KEY_BYTES];
    // SAFETY: both buffers are exactly the sizes the MAYO_1 API writes.
    let r = unsafe { pqmayo_MAYO_1_opt_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if r != 0 {
        return Err(format!("mayo: key generation failed with code {r}"));
    }
    Ok((pk, sk))
}

/// Sign `message` with a compact secret key.
pub fn sign(message: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, String> {
    if secret_key.len() != SECRET_KEY_BYTES {
        return Err(format!(
            "mayo: secret key is {} bytes, not {SECRET_KEY_BYTES}",
            secret_key.len()
        ));
    }
    let mut sig = vec![0u8; SIGNATURE_BYTES];
    let mut len = SIGNATURE_BYTES;
    // SAFETY: `sig` holds SIGNATURE_BYTES, the most the API writes; `secret_key` is SECRET_KEY_BYTES long.
    let r = unsafe {
        pqmayo_MAYO_1_opt_crypto_sign_signature(
            sig.as_mut_ptr(),
            &mut len,
            message.as_ptr(),
            message.len(),
            secret_key.as_ptr(),
        )
    };
    if r != 0 || len != SIGNATURE_BYTES {
        return Err(format!("mayo: signing failed with code {r} (length {len})"));
    }
    Ok(sig)
}

/// Whether `signature` is a valid signature of `message` under `public_key`.
pub fn verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_BYTES || signature.len() != SIGNATURE_BYTES {
        return false;
    }
    // SAFETY: lengths checked above; the API reads exactly these sizes.
    unsafe {
        pqmayo_MAYO_1_opt_crypto_sign_verify(
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
            public_key.as_ptr(),
        ) == 0
    }
}

fn b64(s: &str, _what: &str) -> Result<Vec<u8>, String> {
    // JS hands keys and signatures to MAYO through `Buffer.from(…, 'base64')`; read them the same way.
    crate::keystore::base64_decode(s)
}

/// [`sign`] with the secret key and the signature in base64, as `signer.sign` takes and returns them.
pub fn sign_b64(message: &[u8], secret_key: &str) -> Result<String, String> {
    let sig = sign(message, &b64(secret_key, "secret key")?)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sig))
}

/// [`verify`] with the signature and the public key in base64, as `signer.verify` takes them. Undecodable input
/// does not verify.
///
/// One MAYO verify per (public key, signature, message) per process, as the JS `signer.verify` memo: a node checks
/// the same signed tx at the door, when it validates, when it finalizes and when the ledger seals it, and a verify
/// is a pure function of those inputs, so every check after the first is a lookup. Bounded by
/// `XMBL_VERIFY_MEMO_MAX` (default 16384), oldest first out; a refusal is remembered as well as an acceptance.
pub fn verify_b64(message: &[u8], signature: &str, public_key: &str) -> bool {
    let key = memo::key("mayo", public_key, signature, message);
    if let Some(known) = memo::get(&key) {
        return known;
    }
    let ok = match (b64(signature, "signature"), b64(public_key, "public key")) {
        (Ok(s), Ok(k)) => verify(message, &s, &k),
        _ => false,
    };
    memo::put(key, ok);
    ok
}

/// `{hits, misses, size, max}` of the verify memo, as the JS `verifyStats()` (the `chain` op reports it under
/// `perf.verify`).
pub fn verify_stats() -> serde_json::Value {
    memo::stats()
}

mod memo {
    use sha2::{Digest, Sha256};
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Mutex, OnceLock};

    #[derive(Default)]
    struct Memo {
        known: HashMap<[u8; 32], bool>,
        order: VecDeque<[u8; 32]>,
        hits: u64,
        misses: u64,
    }

    fn max() -> usize {
        static MAX: OnceLock<usize> = OnceLock::new();
        // `Number(env) || 16384`: unset, empty, zero or not a number all mean the default.
        *MAX.get_or_init(|| {
            std::env::var("XMBL_VERIFY_MEMO_MAX")
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 1.0)
                .map_or(16384, |v| v as usize)
        })
    }

    fn memo() -> &'static Mutex<Memo> {
        static M: OnceLock<Mutex<Memo>> = OnceLock::new();
        M.get_or_init(Mutex::default)
    }

    /// The JS key: SHA-256 of scheme, public key and signature (NUL-separated, none holds a NUL) then the message.
    pub(super) fn key(scheme: &str, public_key: &str, signature: &str, message: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        for part in [scheme, public_key, signature] {
            h.update(part.as_bytes());
            h.update([0u8]);
        }
        h.update(message);
        h.finalize().into()
    }

    pub(super) fn get(key: &[u8; 32]) -> Option<bool> {
        let mut m = memo().lock().unwrap_or_else(|e| e.into_inner());
        let known = m.known.get(key).copied();
        match known {
            Some(_) => m.hits += 1,
            None => m.misses += 1,
        }
        known
    }

    pub(super) fn put(key: [u8; 32], ok: bool) {
        let mut m = memo().lock().unwrap_or_else(|e| e.into_inner());
        if m.known.insert(key, ok).is_none() {
            m.order.push_back(key);
        }
        while m.known.len() > max() {
            match m.order.pop_front() {
                Some(old) => {
                    m.known.remove(&old);
                }
                None => break,
            }
        }
    }

    pub(super) fn stats() -> serde_json::Value {
        let m = memo().lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({ "hits": m.hits, "misses": m.misses, "size": m.known.len(), "max": max() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let (pk, sk) = keypair().unwrap();
        assert_eq!((pk.len(), sk.len()), (PUBLIC_KEY_BYTES, SECRET_KEY_BYTES));
        let m = b"xmbl";
        let sig = sign(m, &sk).unwrap();
        assert_eq!(sig.len(), SIGNATURE_BYTES);
        assert!(verify(m, &sig, &pk));
        assert!(!verify(b"xmbm", &sig, &pk));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(m, &bad, &pk));
        let mut bad_pk = pk.clone();
        bad_pk[0] ^= 1;
        assert!(!verify(m, &sig, &bad_pk));
        assert!(!verify(m, &sig[..453], &pk));
        let (other_pk, _) = keypair().unwrap();
        assert!(!verify(m, &sig, &other_pk));
        assert!(sign(m, &sk[..23]).is_err());
    }

    #[test]
    fn a_repeated_verify_is_a_lookup_with_the_same_answer() {
        use base64::Engine as _;
        let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let (pk, sk) = keypair().unwrap();
        let m = b"memo";
        let sig = e(&sign(m, &sk).unwrap());
        let pk = e(&pk);
        let k = memo::key("mayo", &pk, &sig, m);
        assert_eq!(memo::get(&k), None);
        assert!(verify_b64(m, &sig, &pk));
        assert_eq!(memo::get(&k), Some(true));
        assert!(verify_b64(m, &sig, &pk));
        // a refusal is remembered as well
        let k = memo::key("mayo", &pk, &sig, b"other");
        assert!(!verify_b64(b"other", &sig, &pk));
        assert_eq!(memo::get(&k), Some(false));
        assert!(!verify_b64(b"other", &sig, &pk));
        // the parts are NUL-separated: moving a byte from one to the next is another key
        assert_ne!(
            memo::key("mayo", "ab", "c", b""),
            memo::key("mayo", "a", "bc", b"")
        );
        let s = verify_stats();
        assert!(
            s["hits"].as_u64().unwrap() >= 4 && s["misses"].as_u64().unwrap() >= 2,
            "{s}"
        );
    }

    #[test]
    fn signing_is_salted() {
        let (pk, sk) = keypair().unwrap();
        let (a, b) = (sign(b"m", &sk).unwrap(), sign(b"m", &sk).unwrap());
        assert_ne!(a, b);
        assert!(verify(b"m", &a, &pk) && verify(b"m", &b, &pk));
    }
}
