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
pub fn verify_b64(message: &[u8], signature: &str, public_key: &str) -> bool {
    match (b64(signature, "signature"), b64(public_key, "public key")) {
        (Ok(s), Ok(k)) => verify(message, &s, &k),
        _ => false,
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
    fn signing_is_salted() {
        let (pk, sk) = keypair().unwrap();
        let (a, b) = (sign(b"m", &sk).unwrap(), sign(b"m", &sk).unwrap());
        assert_ne!(a, b);
        assert!(verify(b"m", &a, &pk) && verify(b"m", &b, &pk));
    }
}
