//! XCL contract host parity: every script in `vectors/xcl.json` was run through the JS `ContractHost` +
//! `ComputeRuntime` + `VerkleStateTree` by `scripts/gen-rust-vectors.mjs`; this replays each op on the Rust host
//! and compares the outcome op by op — ids, coordinates, results, raw and committed writes, frames, UTXO moves,
//! error text and the Verkle state root after every op.
#![cfg(feature = "contracts")]

use serde_json::{json, Value};
use xmbl_state_machine::verkle_tree::VerkleStateTree;
use xmbl_storage_compute::xcl::js::{bigint_or_zero, int32_json};
use xmbl_storage_compute::xcl::{
    CallOpts, ContractHost, ContractState, DeployOpts, JsOut, JsVal, Limits, Peer, StateWrite,
};

struct Verkle(VerkleStateTree);

impl ContractState for Verkle {
    fn get(&self, key: &str) -> Option<Value> {
        self.0.get(key).cloned()
    }
    fn insert_all(&mut self, entries: Vec<(String, Value)>) {
        for (k, v) in entries {
            self.0.insert(&k, v);
        }
    }
    fn root(&mut self) -> String {
        self.0.get_root()
    }
}

fn tag(v: &JsOut) -> Value {
    match v {
        JsOut::Undefined => json!({ "__undefined__": true }),
        JsOut::Null => Value::Null,
        JsOut::Num(x) => xmbl_storage_compute::xcl::js::num_json(*x),
        JsOut::Big(b) => json!({ "__bigint__": b.to_string() }),
        JsOut::List(l) => Value::Array(l.iter().map(tag).collect()),
    }
}

fn write_json(w: &StateWrite) -> Value {
    match w {
        StateWrite::Slot { id, slot, val } => {
            json!({ "id": id, "kind": "slot", "slot": slot, "val": val })
        }
        StateWrite::Bytes { id, hk, hv } => {
            json!({ "id": id, "kind": "bytes", "hk": hk, "hv": hv })
        }
    }
}

fn call_opts(o: &Value) -> Result<CallOpts, String> {
    Ok(CallOpts {
        caller: int32_json(o.get("caller")),
        inputs: o
            .get("inputs")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|x| {
                        x.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| x.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default(),
        crypto: o.get("crypto").cloned().unwrap_or(Value::Null),
        he: o.get("he").cloned().unwrap_or(Value::Null),
        zk: o.get("zk").cloned().unwrap_or(Value::Null),
        air: o.get("air").cloned().unwrap_or(Value::Null),
        fhe: o.get("fhe").cloned().unwrap_or(Value::Null),
        auth: o.get("auth").cloned(),
        fee: bigint_or_zero(o.get("fee"))?,
        max_frames: o.get("maxFrames").and_then(Value::as_u64).unwrap_or(0) as usize,
        deadline: None,
    })
}

/// The proof `{ "$ref": "zkShipped" }` stands for: rebuilt here with the Rust prover from the seeded statement
/// in `zkShipped`, and held to the JS proof's hash before it is staged.
fn zk_shipped(s: &Value) -> Value {
    use num_bigint::BigInt;
    use sha2::{Digest, Sha256};
    use xmbl_storage_compute::zk::{fri, xzk};
    let felt = |v: &Value| fri::reduce(&v.as_str().unwrap().parse::<BigInt>().unwrap());
    let pts = |v: &Value| -> Vec<xzk::Pt> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|p| (felt(&p[0]), felt(&p[1])))
            .collect()
    };
    let ctx = xzk::Ctx::default();
    let (public, secret, dx) = (pts(&s["pub"]), pts(&s["sec"]), felt(&s["dx"]));
    let (pt, dy) = xzk::blinded_curve(&public, &secret, dx, 18, s["seed"].as_str()).unwrap();
    let proof = xzk::prove(&ctx, &pt, &public, dx, dy);
    let text = serde_json::to_string(&proof).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        s["proofSha256"].as_str().unwrap(),
        "the rebuilt zk proof is not the JS proof"
    );
    proof
}

/// The proof `{ "$ref": "airFib32" }` stands for: the registered statement's proof, rebuilt with the Rust prover
/// from the generator's seeded `randomBytes` (call c of n bytes = sha256(`air-vec:<seed>:<c>`)[..n]) and held to the
/// JS proof's hash before it is staged.
fn air_shipped(s: &Value) -> Value {
    use num_bigint::BigInt;
    use sha2::{Digest, Sha256};
    use xmbl_storage_compute::zk::air;
    struct Seeded(String, u64);
    impl air::Rng for Seeded {
        fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
            let d = Sha256::digest(format!("air-vec:{}:{}", self.0, self.1).as_bytes());
            self.1 += 1;
            Ok(d[..n].to_vec())
        }
    }
    let name = s["name"].as_str().unwrap();
    let st = air::statement(name).unwrap();
    let ctx = air::statement_ctx(name).unwrap();
    let trace: Vec<Vec<u64>> = s["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().parse().unwrap())
                .collect()
        })
        .collect();
    let claimed: BigInt = s["claimed"].as_str().unwrap().parse().unwrap();
    let mut rng = Seeded(s["seed"].as_str().unwrap().into(), 0);
    let proof = air::prove(
        &ctx,
        &trace,
        st.transitions,
        &(st.boundary)(&claimed),
        &mut rng,
    )
    .unwrap();
    let text = serde_json::to_string(&proof).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        s["proofSha256"].as_str().unwrap(),
        "the rebuilt AIR proof is not the JS proof"
    );
    proof
}

/// A staged BFV value `fheShipped` describes: coefficient j of polynomial `seed` is sha256(`fhe-vec:<seed>:<j>`) mod Q,
/// and `wild` moves it outside [0, Q) by j mod 4 (negated, plus 3Q, kept, times -Q); `form: object` keys the
/// coefficients "0".."len-1", `len` and `tail` make it short or long. Rebuilt here, held to the generator's hash.
fn fhe_expand(t: &Value) -> Value {
    use num_bigint::BigInt;
    use sha2::{Digest, Sha256};
    match t {
        Value::Object(o) if o.get("$poly").is_some_and(Value::is_string) => {
            let seed = o["$poly"].as_str().unwrap();
            let wild = o.get("mode").and_then(Value::as_str) == Some("wild");
            let len = o
                .get("len")
                .and_then(Value::as_u64)
                .unwrap_or(xmbl_identity::bfv::N as u64) as usize;
            let q = xmbl_identity::bfv::q();
            let mut cs: Vec<Value> = (0..len)
                .map(|j| {
                    let d = Sha256::digest(format!("fhe-vec:{seed}:{j}").as_bytes());
                    let v = BigInt::from_bytes_be(num_bigint::Sign::Plus, &d) % q;
                    let v = if !wild {
                        v
                    } else {
                        match j % 4 {
                            0 => -v,
                            1 => v + q * 3,
                            2 => v,
                            _ => -(v * q),
                        }
                    };
                    json!({ "__bigint__": v.to_string() })
                })
                .collect();
            if let Some(tail) = o.get("tail").and_then(Value::as_array) {
                cs.extend(tail.iter().cloned());
            }
            if o.get("form").and_then(Value::as_str) == Some("object") {
                Value::Object(
                    cs.into_iter()
                        .enumerate()
                        .map(|(j, x)| (j.to_string(), x))
                        .collect(),
                )
            } else {
                Value::Array(cs)
            }
        }
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), fhe_expand(x))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(fhe_expand).collect()),
        other => other.clone(),
    }
}

fn fhe_shipped(refs: &mut serde_json::Map<String, Value>, s: &Value) {
    use sha2::{Digest, Sha256};
    for (name, r) in s.as_object().unwrap() {
        let v = fhe_expand(&r["template"]);
        assert_eq!(
            hex::encode(Sha256::digest(
                serde_json::to_string(&v).unwrap().as_bytes()
            )),
            r["sha256"].as_str().unwrap(),
            "fhe ref {name}"
        );
        refs.insert(name.clone(), v);
    }
}

fn deref(v: &Value, refs: &serde_json::Map<String, Value>) -> Value {
    match v {
        Value::Object(o) => match o.get("$ref").and_then(Value::as_str) {
            Some(name) => refs[name].clone(),
            None => Value::Object(o.iter().map(|(k, x)| (k.clone(), deref(x, refs))).collect()),
        },
        Value::Array(a) => Value::Array(a.iter().map(|x| deref(x, refs)).collect()),
        other => other.clone(),
    }
}

#[test]
fn xcl_matches_js_contract_host() {
    let v: Value = serde_json::from_str(include_str!("vectors/xcl.json")).unwrap();
    let mut refs = serde_json::Map::new();
    refs.insert("zkShipped".into(), zk_shipped(&v["zkShipped"]));
    refs.insert("airFib32".into(), air_shipped(&v["airShipped"]));
    fhe_shipped(&mut refs, &v["fheShipped"]);
    let max_memory = v["maxMemory"].as_u64().unwrap();
    let max_time = v["maxTime"].as_u64().unwrap();
    let mut checked = 0;
    let mut failures = Vec::new();
    for script in v["scripts"].as_array().unwrap() {
        let name = script["name"].as_str().unwrap();
        let mut host = ContractHost::new(Limits::new(max_memory, max_time));
        let mut state = Verkle(VerkleStateTree::new());
        for (i, op) in script["ops"].as_array().unwrap().iter().enumerate() {
            let expect = &op["expect"];
            let kind = op["op"].as_str().unwrap();
            let got: Value = match kind {
                "deploy" => {
                    let wasm = hex::decode(op["wasm"].as_str().unwrap()).unwrap();
                    let slots: Vec<i32> = op["slots"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s.as_i64().unwrap() as i32)
                        .collect();
                    let (id, coordinates) =
                        host.deploy(&wasm, &slots, DeployOpts::from_json(&op["opts"]));
                    json!({ "id": id, "coordinates": coordinates })
                }
                "link" => {
                    let peers = op.get("peers").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .map(|p| Peer {
                                id: p["id"].as_str().unwrap_or_default().to_string(),
                                func: p["fn"].as_str().unwrap_or_default().to_string(),
                            })
                            .collect()
                    });
                    let reads = op.get("reads").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .map(|r| {
                                (
                                    r[0].as_i64().unwrap_or(0) as i32,
                                    r[1].as_i64().unwrap_or(0) as i32,
                                )
                            })
                            .collect()
                    });
                    match host.link(op["id"].as_str().unwrap(), peers, reads) {
                        Ok(()) => json!({ "ok": true }),
                        Err(e) => json!({ "error": e }),
                    }
                }
                "seed" => {
                    state.insert_all(vec![(
                        op["key"].as_str().unwrap().to_string(),
                        op["value"].clone(),
                    )]);
                    json!({ "ok": true })
                }
                "call" => {
                    let args: Vec<JsVal> = op["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(JsVal::from_json)
                        .collect();
                    let empty = json!({});
                    let opts = deref(op.get("opts").unwrap_or(&empty), &refs);
                    let out = call_opts(&opts).and_then(|o| {
                        host.call(
                            &mut state,
                            op["id"].as_str().unwrap(),
                            op["fn"].as_str().unwrap(),
                            &args,
                            &o,
                        )
                    });
                    match out {
                        Ok(out) => json!({
                            "ok": true,
                            "result": tag(&out.result),
                            "writes": out.writes,
                            "allWrites": out.all_writes.iter().map(write_json).collect::<Vec<_>>(),
                            "frames": out.frames,
                            "utxo": out.utxo_json().unwrap_or(Value::Null),
                        }),
                        Err(e) => json!({ "error": e }),
                    }
                }
                other => panic!("unknown op {other}"),
            };
            let mut want = expect.clone();
            let root = want.as_object_mut().unwrap().remove("root").unwrap();
            let mut got = got;
            if op.get("loose").and_then(Value::as_bool) == Some(true)
                && want.get("error").is_some()
                && got.get("error").is_some()
            {
                got["error"] = want["error"].clone();
            }
            got["root"] = Value::String(state.root());
            want["root"] = root;
            if got != want {
                failures.push(format!(
                    "{name} op {i} ({kind} {}):\n  want {}\n  got  {}",
                    op.get("fn").and_then(Value::as_str).unwrap_or(""),
                    want,
                    got
                ));
            }
            checked += 1;
        }
    }
    assert!(checked >= 144, "only {checked} ops in the vectors");
    assert!(
        failures.is_empty(),
        "{} of {checked} ops differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
