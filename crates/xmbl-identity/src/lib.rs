//! ⚠ NON-PRODUCTION (pre-mainnet stub) — this crate has NOT reached parity with its JS reference
//! in `packages/`; crates.io consumers must not rely on it. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL identity and signatures.
//!
//! The live signing scheme is MAYO (post-quantum, NIST PQC). The cubic-curve seam
//! (`CurveSource`) derives parameter material from the cube-of-cubes ledger geometry;
//! it is ported (below) but, as in `packages/identity`, not the production signer.
//! Rust port target of `packages/identity` (JS/WASM MAYO artifact in `mayo-cube/`).
//!
//! PORTED against JS-emitted vectors (`tests/vectors/snp.json`) and the JS verifier itself (`tests/js_snp.rs`): SEV-SNP
//! attestation — the ARK pin, the ARK → ASK → VCEK chain, the report and its policy, and attested key release on
//! both sides — [`snp`].
//!
//! PORTED against the JS node itself (`tests/js_mayo.rs`): MAYO-1 keygen, signing and verification over bytes
//! ([`mayo`], feature `mayo`, built from the same C as the JS WASM artifact), the address ([`derive_address`]), and
//! reading the keystore record with its sealed secret ([`keystore`]), and the transaction signing message with
//! `signTransaction` / `verifyTransaction` ([`tx`] over [`jsjson`], byte-exact `JSON.stringify`; checked against
//! JS-emitted vectors in `tests/vectors/signing_message.json` and the JS signer in `tests/js_mayo.rs`), and keystore
//! creation.
//!
//! PORTED against the JS `delegation.js` itself (`tests/js_delegation.rs`): minting grants and ZSP tokens, signing
//! actions, `verifyChain` with every refusal reason and tier, the SEV-SNP binding to the coordinator key, single-use
//! nonces in memory and durable across a restart (`durable-nonce-registry.js`, over LevelDB) — [`delegation`].
//!
//! PORTED against the JS `settlement.js` and `seal.js` themselves (`tests/js_settlement.rs`, feature `settlement`):
//! `sealChainKey`, `sealSecret` (byte-identical from a seeded stream, the weak ring included) / `openSecret` (both
//! KEM encodings, the ring pinned to the receiver's key), the chain addresses, and the payee half — `releaseAndSign`
//! with the same signature and digest on every chain, `verifyRelease` each way — [`settlement`].
//!
//! PORTED against the JS `cubic-lwe.js` itself (`tests/js_cubic_lwe.rs`): PQ-Cubic-LWE key generation, bit
//! encryption and decryption with its detail, the ciphertext sum, and the KEM, byte-identical from a seeded stream
//! at N=27, N=729 and a modulus past the JS fast path — [`cubic_lwe`].
//!
//! PORTED against the JS `curve-source.js` and `cubic-sig.js` themselves (`tests/js_cubic_sig.rs`): the
//! `CubicCurveSource` derivation (edges, plane normal, canonical form, seed, `a`, `b`, the discriminant retry), its
//! parameter block and `describe()` text, `canonicalizeRequest`, `CubicField` and `matrixRankModP` ([`curve_source`]);
//! cubic-sig key generation and signing byte-identical from a seeded stream, verification and its detail, the
//! signature and key encodings, and the `Signer` cubic seam (`scheme: 'cubic'`), every refusal and thrown error
//! with the JS text, over well-formed and bent cube contexts ([`cubic_sig`]).
//!
//! The JS `signer.verify` memo is [`mayo::verify_b64`]'s: one MAYO verify per public key, signature and message,
//! bounded by `XMBL_VERIFY_MEMO_MAX`, its counts in the `chain` op's `perf.verify` ([`mayo::verify_stats`]).
//!
//! PORTED against the JS `bfv.js` and `fhew.js` themselves (`tests/js_bfv.rs`, `tests/js_fhew.rs`): BFV key
//! generation, encryption, decryption, the noise budget and every homomorphic operation ([`bfv`]); FHEW key
//! generation (the bootstrapping and key-switching keys), bit encryption and decryption, the noise margin,
//! bootstrapping and the NAND / AND / OR / XOR / NOT gates ([`fhew`]). Both draw their randomness from an
//! [`entropy::Entropy`] in the JS byte order, so a seeded stream gives byte-identical keys and ciphertexts.

pub mod bfv;
pub mod cubic_lwe;
pub mod cubic_sig;
pub mod curve_source;
pub mod delegation;
pub mod entropy;
pub mod fhew;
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
