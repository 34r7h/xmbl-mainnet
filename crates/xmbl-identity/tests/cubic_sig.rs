//! Cubic-SIG verify against `packages/identity/src/cubic-sig.js`, over staged material as the contract crypto host
//! receives it (`tests/vectors/cubic_sig.json`, from scripts/gen-rust-vectors.mjs): every verdict and every JS error
//! text must match.
use serde_json::Value;
use xmbl_identity::cubic_sig::verify_staged;

#[test]
fn cubic_sig_verify_matches_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/cubic_sig.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut n = 0;
    for (i, c) in cases.iter().enumerate() {
        let msg = hex::decode(c["msg"].as_str().unwrap()).unwrap();
        let got = verify_staged(&msg, &c["staged"]);
        let want = &c["expect"];
        match (want.get("ok"), got) {
            (Some(ok), Ok(b)) => assert_eq!(ok.as_bool().unwrap(), b, "case {i}: {}", c["staged"]),
            (None, Err(e)) => assert_eq!(want["error"].as_str().unwrap(), e, "case {i}"),
            (_, got) => panic!("case {i}: want {want}, got {got:?} for {}", c["staged"]),
        }
        n += 1;
    }
    assert!(n >= 36, "{n} cases");
}
