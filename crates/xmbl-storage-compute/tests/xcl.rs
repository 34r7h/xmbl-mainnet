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
        auth: o.get("auth").cloned(),
        fee: bigint_or_zero(o.get("fee"))?,
        max_frames: o.get("maxFrames").and_then(Value::as_u64).unwrap_or(0) as usize,
        deadline: None,
    })
}

#[test]
fn xcl_matches_js_contract_host() {
    let v: Value = serde_json::from_str(include_str!("vectors/xcl.json")).unwrap();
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
                    let out = call_opts(op.get("opts").unwrap_or(&empty)).and_then(|o| {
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
