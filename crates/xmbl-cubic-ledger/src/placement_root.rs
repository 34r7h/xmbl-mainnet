//! Transaction placement root — port of `packages/cubic-ledger/src/digital-root.js`.
//!
//! Every node must derive the SAME root (1-9) for a transaction or they place it on different faces. The JS
//! hashes `JSON.stringify(txData) + timestamp`; Rust takes that JSON text as given (`tx_json`), because key
//! order is part of the input and only the caller holds the original object. Checked against
//! `tests/vectors/digital_root.json`, which the JS emits.
use sha2::{Digest, Sha256};

/// Root of a hex string's digit sum, as `calculateDigitalRootFromHash`: each hex digit counts its value
/// (non-hex characters count 0), the sum is reduced by digit sums to one digit, and 0 maps to 9.
pub fn digital_root_from_hash(hash: &str) -> u8 {
    let mut sum: u64 = hash.chars().map(|c| c.to_digit(16).unwrap_or(0) as u64).sum();
    while sum > 9 {
        sum = sum.to_string().bytes().map(|b| (b - b'0') as u64).sum();
    }
    if sum == 0 { 9 } else { sum as u8 }
}

/// `calculateDigitalRoot(txData, averageTimestamp)`: `tx_json` is exactly `JSON.stringify(txData)`;
/// `average_timestamp` is its decimal string (number and bigint stringify alike), `None` when absent.
pub fn calculate_digital_root(tx_json: &str, average_timestamp: Option<&str>) -> u8 {
    let mut h = Sha256::new();
    h.update(tx_json.as_bytes());
    h.update(average_timestamp.unwrap_or("").as_bytes());
    digital_root_from_hash(&hex_lower(&h.finalize()))
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
