//! Parity with `packages/cubic-ledger/src/digital-root.js` (vectors emitted by the JS).
use serde_json::Value;
use xmbl_cubic_ledger::placement_root::*;

#[test]
fn placement_roots_match_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/digital_root.json")).unwrap();
    let mut seen = [false; 10];
    for c in v["cases"].as_array().unwrap() {
        let r = calculate_digital_root(c["json"].as_str().unwrap(), c["ts"].as_str());
        assert_eq!(r as u64, c["root"].as_u64().unwrap(), "{}", c["json"]);
        seen[r as usize] = true;
    }
    assert!(!seen[0] && seen[1..].iter().all(|s| *s), "range is 1-9 and fully reached");
    for c in v["hashes"].as_array().unwrap() {
        assert_eq!(digital_root_from_hash(c["hash"].as_str().unwrap()) as u64, c["root"].as_u64().unwrap(), "{}", c["hash"]);
    }
}
