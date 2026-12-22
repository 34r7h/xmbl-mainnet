//! Zero-knowledge parity: `vectors/zk.json` was emitted by `scripts/gen-rust-vectors.mjs` from
//! packages/zero-knowledge (fri.js, xzk.js) with seeded blinds. The Rust prover must reproduce each proof byte for
//! byte, and the Rust verifier must reach the JS verdict on every staged mutation.
#![cfg(feature = "contracts")]

use num_bigint::BigInt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_storage_compute::zk::fri::{self, Layer0, E};
use xmbl_storage_compute::zk::xzk::{self, Ctx};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/zk.json")).unwrap()
}

fn int(v: &Value) -> BigInt {
    match v {
        Value::String(s) => s.parse().unwrap(),
        Value::Number(n) => BigInt::from(n.as_u64().unwrap()),
        _ => panic!("not an integer: {v}"),
    }
}
fn felt(v: &Value) -> u64 {
    fri::reduce(&int(v))
}
fn pts(v: &Value) -> Vec<xzk::Pt> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| (felt(&p[0]), felt(&p[1])))
        .collect()
}
fn tagged_pts(v: &Value) -> Value {
    Value::Array(
        v.as_array()
            .unwrap()
            .iter()
            .map(|p| serde_json::json!({ "x": { "__bigint__": int(&p[0]).to_string() }, "y": { "__bigint__": int(&p[1]).to_string() } }))
            .collect(),
    )
}
fn tagged_big(v: &Value) -> BigInt {
    xmbl_identity::cubic_sig::parse_js_bigint(v["__bigint__"].as_str().unwrap()).unwrap()
}
fn small_ctx(s: &Value) -> Ctx {
    let n = |k: &str| s[k].as_u64().unwrap() as usize;
    Ctx::new(
        n("degreeBound"),
        n("domainSize"),
        n("nQueries"),
        n("nConstraints"),
        s["grindBits"].as_u64().unwrap() as u32,
    )
}

#[test]
fn seeded_proofs_match_js() {
    let v = vectors();
    let ctx = small_ctx(&v["small"]);
    for (n, st) in v["proofs"].as_array().unwrap().iter().enumerate() {
        let (public, secret) = (pts(&st["pub"]), pts(&st["sec"]));
        let dx = felt(&st["dx"]);
        let (pt, dy) = xzk::blinded_curve(
            &public,
            &secret,
            dx,
            st["blindDegree"].as_u64().unwrap() as usize,
            st["seed"].as_str(),
        )
        .unwrap();
        let want_pt: Vec<u64> = st["Pt"].as_array().unwrap().iter().map(felt).collect();
        assert_eq!(pt, want_pt, "statement {n}: Pt");
        assert_eq!(dy, felt(&st["derivedY"]), "statement {n}: derivedY");
        let proof = xzk::prove(&ctx, &pt, &public, dx, dy);
        assert_eq!(proof, st["proof"], "statement {n}: proof");
        let ok = xzk::verify(
            &ctx,
            &proof,
            &tagged_pts(&st["pub"]),
            &int(&st["dx"]),
            &BigInt::from(dy),
        );
        assert_eq!(ok, st["ok"].as_bool().unwrap(), "statement {n}: verdict");
    }
}

#[test]
fn staged_mutations_reach_the_js_verdict() {
    let v = vectors();
    let ctx = small_ctx(&v["small"]);
    let s0 = &v["proofs"][0];
    for t in v["tampers"].as_array().unwrap() {
        let mut proof = s0["proof"].clone();
        if let Some(path) = t.get("path").and_then(Value::as_array) {
            let mut cur = &mut proof;
            for k in &path[..path.len() - 1] {
                cur = match k {
                    Value::Number(i) => &mut cur[i.as_u64().unwrap() as usize],
                    Value::String(s) => &mut cur[s.as_str()],
                    _ => unreachable!(),
                };
            }
            let last = &path[path.len() - 1];
            let slot = match last {
                Value::Number(i) => &mut cur[i.as_u64().unwrap() as usize],
                Value::String(s) => &mut cur[s.as_str()],
                _ => unreachable!(),
            };
            if t["push"].as_bool() == Some(true) {
                slot.as_array_mut().unwrap().push(t["value"].clone());
            } else {
                *slot = t["value"].clone();
            }
        }
        let public = t
            .get("pts")
            .cloned()
            .unwrap_or_else(|| tagged_pts(&s0["pub"]));
        let dx = t.get("dx").map_or_else(|| int(&s0["dx"]), tagged_big);
        let dy = t.get("dy").map_or_else(|| int(&s0["derivedY"]), tagged_big);
        let ok = xzk::verify(&ctx, &proof, &public, &dx, &dy);
        assert_eq!(ok, t["ok"].as_bool().unwrap(), "tamper {:?}", t["name"]);
    }
}

#[test]
fn extension_input_fri_matches_js() {
    let v = vectors();
    let e = &v["ext"];
    let cw: Vec<E> = e["cw"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            let l: Vec<u64> = w.as_array().unwrap().iter().map(felt).collect();
            [l[0], l[1], l[2], l[3]]
        })
        .collect();
    let n = e["N"].as_u64().unwrap() as usize;
    let (k, nq, g) = (
        e["K"].as_u64().unwrap() as usize,
        e["nq"].as_u64().unwrap() as usize,
        e["grind"].as_u64().unwrap() as u32,
    );
    let dom = fri::domain_of_size(n);
    let proof = fri::fri_prove(Layer0::Ext(cw), &dom, k, nq, g);
    assert_eq!(proof, e["proof"]);
    let d = &e["verdicts"];
    assert_eq!(
        fri::fri_verify(Some(&proof), &dom, k, Some(nq), g, true),
        d["ext"].as_bool().unwrap()
    );
    assert_eq!(
        fri::fri_verify(Some(&proof), &dom, k, Some(nq), g, false),
        d["base"].as_bool().unwrap()
    );
    assert_eq!(
        fri::fri_verify(Some(&proof), &dom, 8, Some(nq), g, true),
        d["k8"].as_bool().unwrap()
    );
}

#[test]
fn shipped_parameters_match_js() {
    let v = vectors();
    let s = &v["shipped"];
    let ctx = Ctx::default();
    let (public, secret) = (pts(&s["pub"]), pts(&s["sec"]));
    let dx = felt(&s["dx"]);
    let (pt, dy) = xzk::blinded_curve(&public, &secret, dx, 18, s["seed"].as_str()).unwrap();
    assert_eq!(dy, felt(&s["derivedY"]));
    let proof = xzk::prove(&ctx, &pt, &public, dx, dy);
    let text = serde_json::to_string(&proof).unwrap();
    assert_eq!(text.len() as u64, s["proofBytes"].as_u64().unwrap());
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        s["proofSha256"].as_str().unwrap()
    );
    let staged = tagged_pts(&s["pub"]);
    assert_eq!(
        xzk::verify(&ctx, &proof, &staged, &int(&s["dx"]), &BigInt::from(dy)),
        s["ok"].as_bool().unwrap()
    );
    let forged = BigInt::from(fri::add(dy, 1));
    assert_eq!(
        xzk::verify(&ctx, &proof, &staged, &int(&s["dx"]), &forged),
        s["okForged"].as_bool().unwrap()
    );
}

#[test]
fn random_blinds_verify_and_differ() {
    let ctx = Ctx::new(8, 64, 6, 5, 4);
    let public = [(11, 101), (12, 205)];
    let secret = [(21, 5), (22, 6)];
    let (a, dy) = xzk::blinded_curve(&public, &secret, 99, 3, None).unwrap();
    let (b, _) = xzk::blinded_curve(&public, &secret, 99, 3, None).unwrap();
    assert_ne!(a, b);
    let proof = xzk::prove(&ctx, &a, &public, 99, dy);
    let staged = serde_json::json!([{ "x": {"__bigint__": "11"}, "y": {"__bigint__": "101"} }, { "x": {"__bigint__": "12"}, "y": {"__bigint__": "205"} }]);
    assert!(xzk::verify(
        &ctx,
        &proof,
        &staged,
        &BigInt::from(99),
        &BigInt::from(dy)
    ));
}
