//! AIR parity: `vectors/air.json` was emitted by `scripts/gen-rust-vectors.mjs` from packages/zero-knowledge/src/air.js
//! with a seeded `randomBytes` (call c of n bytes = the first n bytes of sha256(`air-vec:<seed>:<c>`)). The Rust
//! prover fed the same stream must rebuild each proof byte for byte, and the Rust verifier must reach the JS verdict
//! on every staged mutation and on every registered statement.
#![cfg(feature = "contracts")]

use num_bigint::BigInt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_storage_compute::zk::air::{self, Cell, Params, Rng};
use xmbl_storage_compute::zk::fri;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/air.json")).unwrap()
}

/// The generator's seeded `randomBytes`.
struct Seeded {
    seed: String,
    c: u64,
}
impl Rng for Seeded {
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let d = Sha256::digest(format!("air-vec:{}:{}", self.seed, self.c).as_bytes());
        self.c += 1;
        Ok(d[..n].to_vec())
    }
}
fn seeded(s: &str) -> Seeded {
    Seeded {
        seed: s.into(),
        c: 0,
    }
}

fn int(v: &Value) -> BigInt {
    v.as_str().unwrap().parse().unwrap()
}
fn trace(v: &Value) -> Vec<Vec<u64>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r.as_array()
                .unwrap()
                .iter()
                .map(|x| fri::reduce(&int(x)))
                .collect()
        })
        .collect()
}
fn cells(v: &Value) -> Vec<Cell> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| Cell {
            row: c["row"].as_u64().unwrap() as usize,
            col: c["col"].as_u64().unwrap() as usize,
            value: int(&c["value"]),
        })
        .collect()
}
fn params(v: &Value) -> Params {
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0) as usize;
    Params {
        trace_len: n("traceLen"),
        width: n("width"),
        constraint_deg: n("constraintDeg"),
        blowup: n("blowup"),
        nq: n("nq"),
        nc: n("nc"),
        grind_bits: v.get("grindBits").and_then(Value::as_u64).map(|g| g as u32),
        blind_degree: n("blindDegree"),
    }
}
fn check_ctx(ctx: &air::Ctx, want: &Value) {
    let got = serde_json::json!({
        "T": ctx.t, "W": ctx.w, "D": ctx.d, "K": ctx.k, "N": ctx.n, "blowup": ctx.blowup, "nq": ctx.nq, "nc": ctx.nc,
        "grind": ctx.grind, "blindDeg": ctx.blind_deg, "g": ctx.g.to_string(), "step": ctx.step,
    });
    assert_eq!(&got, want);
}

#[test]
fn seeded_proofs_match_js() {
    let v = vectors();
    for s in v["systems"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let ctx = air::setup(&params(&s["params"])).unwrap();
        check_ctx(&ctx, &s["ctx"]);
        let rules = air::statement(s["rules"].as_str().unwrap()).unwrap();
        let boundary = cells(&s["boundary"]);
        let proof = air::prove(
            &ctx,
            &trace(&s["trace"]),
            rules.transitions,
            &boundary,
            &mut seeded(s["seed"].as_str().unwrap()),
        )
        .unwrap();
        assert_eq!(proof, s["proof"], "{name}: proof");
        assert_eq!(
            air::verify(&ctx, &proof, rules.transitions, &boundary),
            s["ok"].as_bool().unwrap(),
            "{name}: verdict"
        );
    }
}

#[test]
fn staged_mutations_reach_the_js_verdict() {
    let v = vectors();
    let s0 = &v["systems"][0];
    let ctx = air::setup(&params(&s0["params"])).unwrap();
    let rules = air::statement("fib-32").unwrap();
    for t in v["tampers"].as_array().unwrap() {
        let mut proof = s0["proof"].clone();
        if let Some(path) = t["path"].as_array() {
            let mut cur = &mut proof;
            for k in &path[..path.len() - 1] {
                cur = match k {
                    Value::Number(i) => &mut cur[i.as_u64().unwrap() as usize],
                    Value::String(s) => &mut cur[s.as_str()],
                    _ => unreachable!(),
                };
            }
            match &path[path.len() - 1] {
                Value::String(k) if t["del"] == true => {
                    cur.as_object_mut().unwrap().shift_remove(k.as_str());
                }
                Value::Number(i) if t["push"] != true => {
                    cur[i.as_u64().unwrap() as usize] = t["value"].clone()
                }
                Value::String(k) if t["push"] != true => cur[k.as_str()] = t["value"].clone(),
                Value::String(k) => cur[k.as_str()]
                    .as_array_mut()
                    .unwrap()
                    .push(t["value"].clone()),
                _ => unreachable!(),
            }
        }
        let mut boundary = cells(&s0["boundary"]);
        boundary[2].value = int(&t["claimed"]);
        assert_eq!(
            air::verify(&ctx, &proof, rules.transitions, &boundary),
            t["ok"].as_bool().unwrap(),
            "tamper {:?}",
            t["name"]
        );
    }
}

/// The shipped proof of a registered statement, rebuilt from its seed and checked against the JS hash.
pub fn shipped_proof(s: &Value) -> Value {
    let name = s["name"].as_str().unwrap();
    let st = air::statement(name).unwrap();
    let ctx = air::statement_ctx(name).unwrap();
    check_ctx(&ctx, &s["ctx"]);
    let proof = air::prove(
        &ctx,
        &trace(&s["trace"]),
        st.transitions,
        &(st.boundary)(&int(&s["claimed"])),
        &mut seeded(s["seed"].as_str().unwrap()),
    )
    .unwrap();
    let text = serde_json::to_string(&proof).unwrap();
    assert_eq!(
        text.len() as u64,
        s["proofBytes"].as_u64().unwrap(),
        "{name}: bytes"
    );
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        s["proofSha256"].as_str().unwrap(),
        "{name}: proof hash"
    );
    proof
}

#[test]
fn registered_statements_match_js() {
    let v = vectors();
    let p = BigInt::from(fri::P);
    for s in v["shipped"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let proof = shipped_proof(s);
        let claimed = int(&s["claimed"]);
        let other = if name == "fib-32" {
            "hashchain-16"
        } else {
            "fib-32"
        };
        let d = &s["verdicts"];
        let want = |k: &str| d[k].as_bool().unwrap();
        assert_eq!(
            air::verify_statement(name, &proof, &claimed),
            want("genuine"),
            "{name}"
        );
        assert_eq!(
            air::verify_statement(name, &proof, &(&claimed + 1)),
            want("plusOne"),
            "{name} +1"
        );
        assert_eq!(
            air::verify_statement(name, &proof, &(&claimed + &p)),
            want("plusP"),
            "{name} +p"
        );
        assert_eq!(
            air::verify_statement(other, &proof, &claimed),
            want("other"),
            "{name} as {other}"
        );
        assert_eq!(
            air::verify_statement("nope", &proof, &claimed),
            want("unknown"),
            "{name} unknown"
        );
    }
}

#[test]
fn system_randomness_proves_and_hides_the_preimage() {
    let ctx = air::setup(&Params {
        trace_len: 8,
        width: 1,
        constraint_deg: 3,
        blowup: 4,
        nq: 4,
        nc: 3,
        grind_bits: Some(4),
        blind_degree: 0,
    })
    .unwrap();
    let rules = air::statement("hashchain-16").unwrap();
    let secret = 7_654_321u64;
    let mut t = vec![vec![secret]];
    for _ in 1..8 {
        let x = t[t.len() - 1][0];
        t.push(vec![fri::add(fri::mul(fri::mul(x, x), x), air::RC)]);
    }
    let boundary = [Cell {
        row: 7,
        col: 0,
        value: BigInt::from(t[7][0]),
    }];
    let a = air::prove(&ctx, &t, rules.transitions, &boundary, &mut air::OsRng).unwrap();
    let b = air::prove(&ctx, &t, rules.transitions, &boundary, &mut air::OsRng).unwrap();
    assert_ne!(a, b);
    assert!(air::verify(&ctx, &a, rules.transitions, &boundary));
    assert!(!serde_json::to_string(&a)
        .unwrap()
        .contains(&secret.to_string()));
}
