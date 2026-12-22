//! ⚠ NON-PRODUCTION (pre-mainnet stub) — this crate has NOT reached parity with its JS reference
//! in `packages/`; crates.io consumers must not rely on it. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL identity and signatures.
//!
//! The live signing scheme is MAYO (post-quantum, NIST PQC). The cubic-curve seam
//! (`CurveSource`) derives parameter material from the cube-of-cubes ledger geometry;
//! it is specified but not yet the production signer — see `packages/identity`.
//! Rust port target of `packages/identity` (JS/WASM MAYO artifact in `mayo-cube/`).
//!
//! PORTED against JS-emitted vectors (`tests/vectors/snp.json`): the SEV-SNP report parser and report
//! checks plus the VM side of attested key release — [`snp`]. ⛔ [`snp`] does NOT verify the AMD
//! certificate chain; it is not an attestation verifier on its own (see its module docs).
//!
//! PORTED against the JS node itself (`tests/js_mayo.rs`): MAYO-1 keygen, signing and verification over bytes
//! ([`mayo`], feature `mayo`, built from the same C as the JS WASM artifact), the address ([`derive_address`]), and
//! reading the keystore record with its sealed secret ([`keystore`]), and the transaction signing message with
//! `signTransaction` / `verifyTransaction` ([`tx`] over [`jsjson`], byte-exact `JSON.stringify`; checked against
//! JS-emitted vectors in `tests/vectors/signing_message.json` and the JS signer in `tests/js_mayo.rs`). NOT ported:
//! delegation chains, keystore creation.

pub mod bfv;
pub mod cubic_sig;
pub mod jsjson;
pub mod keystore;
#[cfg(feature = "mayo")]
pub mod mayo;
#[cfg(feature = "settlement")]
pub mod settlement;
pub mod snp;
pub mod tx;

/// Signature schemes an identity's keypair may belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scheme {
    /// MAYO post-quantum signatures (default, live).
    #[default]
    Mayo,
    /// Cube-curve MAYO variant (seam wired; distinct crypto pending).
    MayoCube,
}

/// A public XMBL address, derived from a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address(pub String);

/// The address of a public key's bytes, as JS `Identity.deriveAddress` makes it: `xmb` and the first 40 hex digits
/// of the SHA-256 digest.
pub fn derive_address(public_key: &[u8]) -> Address {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(public_key);
    Address(format!("xmb{}", &hex_lower(&h.finalize())[..40]))
}

/// The address of a base64 public key, the form the keystore and the wire carry.
pub fn address_of(public_key_b64: &str) -> Result<Address, String> {
    keystore::base64_decode(public_key_b64)
        .map(|b| derive_address(&b))
        .map_err(|e| format!("public key: {e}"))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_is_deterministic() {
        assert_eq!(derive_address(b"pk"), derive_address(b"pk"));
        assert_ne!(derive_address(b"a"), derive_address(b"b"));
        let a = derive_address(b"pk").0;
        assert_eq!((a.len(), &a[..3]), (43, "xmb"));
        assert_eq!(address_of("cGs=").unwrap(), derive_address(b"pk"));
    }
    #[test]
    fn default_scheme_is_mayo() {
        assert_eq!(Scheme::default(), Scheme::Mayo);
    }
}
