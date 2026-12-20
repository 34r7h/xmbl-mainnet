//! Content-addressed micromining — port of `packages/cubic-ledger/src/micromine.js`.
//!
//! `oid = SHA256(JSON.stringify({ data }))`; the nonce is the smallest `n >= 0` with
//! `xid = SHA256(oid + n)` starting with the type prefix (`"0" + type`: 6 → `"06"`). The chain re-runs
//! [`verify_micromine`] on every incoming type-6 tx. Key order is part of the content, so callers pass the
//! body's JSON text exactly as `JSON.stringify(data)` writes it. Checked against `tests/vectors/micromine.json`.
use crate::sha256_hex;

/// `JSON.stringify(data)` → the content id.
pub fn oid_of(data_json: &str) -> String {
    sha256_hex(format!("{{\"data\":{data_json}}}").as_bytes())
}

/// The prefix a datum of numeric `ty` mines to: `"0" + ty`.
pub fn type_prefix(ty: u32) -> String {
    format!("0{ty}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mined {
    pub oid: String,
    pub nonce: u32,
    pub xid: String,
    /// `xid + "_" + nonce`, the store key.
    pub key: String,
}

/// The nonce search. Same bound and error as the JS (no nonce ≤ 1e6).
pub fn micromine(data_json: &str, ty: u32) -> Result<Mined, String> {
    let oid = oid_of(data_json);
    let prefix = type_prefix(ty);
    for nonce in 0..=1_000_000u32 {
        let xid = sha256_hex(format!("{oid}{nonce}").as_bytes());
        if xid.starts_with(&prefix) {
            let key = format!("{xid}_{nonce}");
            return Ok(Mined {
                oid,
                nonce,
                xid,
                key,
            });
        }
    }
    Err(format!(
        "micromine: no nonce<=1e6 for type {ty} (prefix {prefix})"
    ))
}

/// Recompute the oid from the body and confirm `xid = SHA256(oid + nonce)` and that it carries the type prefix.
pub fn verify_micromine(data_json: &str, nonce: u64, xid: &str, ty: u32) -> bool {
    sha256_hex(format!("{}{nonce}", oid_of(data_json)).as_bytes()) == xid
        && xid.starts_with(&type_prefix(ty))
}
