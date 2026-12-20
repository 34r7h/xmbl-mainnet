//! Parity with `packages/state-machine/src/verkle-tree.js`: scripted scenarios run on a JS `VerkleStateTree`
//! (`scripts/gen-rust-vectors.mjs`) are replayed here op for op. Every root, size, value, proof, key path, tree
//! shape and `verifyProof` verdict must be the JS answer; long answers are pinned as sha256 of their
//! `JSON.stringify` text, which `jsjson::stringify` reproduces.
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmbl_identity::jsjson;
use xmbl_state_machine::verkle_tree::{verify_proof, VerkleStateTree};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/verkle_tree.json")).unwrap()
}

fn sha_of(v: &Value) -> String {
    hex::encode(Sha256::digest(jsjson::stringify(v).as_bytes()))
}

fn js<T: Serialize>(t: &T) -> Value {
    serde_json::to_value(t).unwrap()
}

/// `expect` is the JS answer, or `{ sha256 }` of its JSON text when it was long.
fn same(actual: &Value, expect: &Value, what: &str) {
    if let Some(h) = expect.get("sha256").and_then(Value::as_str) {
        if expect.as_object().map(|o| o.len()) == Some(1) {
            assert_eq!(sha_of(actual), h, "{what}: {}", jsjson::stringify(actual));
            return;
        }
    }
    assert_eq!(actual, expect, "{what}");
}

fn f64s(v: &Value) -> Vec<f64> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_f64().unwrap())
        .collect()
}

fn usize_of(v: &Value) -> usize {
    v.as_u64().unwrap() as usize
}

#[test]
fn every_scenario_op_for_op() {
    let v = vectors();
    let golden = &v["golden"];
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let (mut gaps, mut throws) = (0, 0);
    for sc in v["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let mut t = VerkleStateTree::new();
        for (i, o) in sc["ops"].as_array().unwrap().iter().enumerate() {
            let op = o["op"].as_str().unwrap();
            *counts.entry(op.to_string()).or_default() += 1;
            let what = format!(
                "{name} op {i} {op} {}",
                o.get("note").or(o.get("key")).unwrap_or(&Value::Null)
            );
            let key = o["key"].as_str().unwrap_or("");
            let e = &o["expect"];
            match op {
                "insert" => t.insert(key, jsjson::parse(o["value"].as_str().unwrap()).unwrap()),
                "delete" => t.delete(key),
                "clear" => t.clear(),
                "rebuild" => t.rebuild_trie(),
                "root" => assert_eq!(t.get_root(), e.as_str().unwrap(), "{what}"),
                "size" => assert_eq!(t.len(), usize_of(e), "{what}"),
                "get" => {
                    let got = t.get(key).map(|x| json!({ "value": jsjson::stringify(x) }));
                    assert_eq!(got.unwrap_or(Value::Null), *e, "{what}");
                }
                "proof" => {
                    let got = match t.generate_proof(key) {
                        Ok(p) => json!({ "ok": js(&p) }),
                        Err(m) => json!({ "error": m }),
                    };
                    match (got.get("ok"), e.get("ok")) {
                        (Some(a), Some(b)) => same(a, b, &what),
                        _ => assert_eq!(got, *e, "{what}"),
                    }
                }
                "proofs_hash" | "paths_hash" => {
                    let all: Vec<Value> = o["keys"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|k| {
                            let k = k.as_str().unwrap();
                            if op == "proofs_hash" {
                                js(&t.generate_proof(k).unwrap())
                            } else {
                                js(&t.key_path(k))
                            }
                        })
                        .collect();
                    assert_eq!(sha_of(&Value::Array(all)), e.as_str().unwrap(), "{what}");
                }
                "path" => same(&js(&t.key_path(key)), e, &what),
                "shape" | "shape_hash" => {
                    let got = match t.get_tree_shape(
                        usize_of(&o["max_depth"]),
                        usize_of(&o["max_nodes"]),
                        &f64s(&o["at"]),
                    ) {
                        Ok(s) => js(&s),
                        Err(r) => js(&r),
                    };
                    if op == "shape" {
                        same(&got, e, &what)
                    } else {
                        assert_eq!(sha_of(&got), e.as_str().unwrap(), "{what}")
                    }
                }
                "verify" => {
                    let value = jsjson::parse(o["value"].as_str().unwrap()).unwrap();
                    let proof = jsjson::parse(o["proof"].as_str().unwrap()).unwrap();
                    let got = verify_proof(key, &value, &proof);
                    if o["gap"] == json!(true) {
                        // JS coerces a byte-array hash; Rust refuses it. Never a `true` JS would not give.
                        assert!(got.is_err(), "{what}: gap case answered {got:?}");
                        gaps += 1;
                    } else if e.get("throws").is_some() {
                        assert!(got.is_err(), "{what}: JS throws, Rust answered {got:?}");
                        throws += 1;
                    } else {
                        assert_eq!(got, Ok(e["ok"].as_bool().unwrap()), "{what}");
                    }
                }
                _ => panic!("unknown op {op}"),
            }
        }
        if name == "golden-209" {
            // the verkle-compression suite's own GOLDEN, from the uncompressed tree
            assert_eq!(t.get_root(), golden["empty"].as_str().unwrap());
        }
    }
    assert!(
        counts["proof"] >= 85
            && counts["path"] >= 52
            && counts["shape"] >= 27
            && counts["verify"] >= 82
            && counts["root"] >= 158,
        "{counts:?}"
    );
    assert_eq!(gaps, 2);
    assert_eq!(throws, 13);
}

/// The verkle-compression suite's GOLDEN digests, reproduced from scratch here.
#[test]
fn the_js_suite_golden_digests() {
    let v = vectors();
    let g = &v["golden"];
    let sharing = |n: usize, bytes: usize, tag: &str| {
        let t = Sha256::digest(format!("anchor-{tag}").as_bytes());
        let mut out = vec![];
        let mut i = 0;
        while out.len() < n {
            let k = format!("{tag}-{i}");
            if Sha256::digest(k.as_bytes())[..bytes] == t[..bytes] {
                out.push(k);
            }
            i += 1;
        }
        out
    };
    let mut keys: Vec<String> = (0..200).map(|i| format!("k{i}")).collect();
    keys.extend(sharing(5, 1, "one"));
    keys.extend(sharing(4, 2, "two"));
    let mut t = VerkleStateTree::new();
    assert_eq!(t.get_root(), g["empty"].as_str().unwrap());
    for (i, k) in keys.iter().enumerate() {
        t.insert(k, json!({ "i": i }));
    }
    assert_eq!(t.get_root(), g["all"].as_str().unwrap());
    let proofs = Value::Array(
        keys.iter()
            .map(|k| js(&t.generate_proof(k).unwrap()))
            .collect(),
    );
    assert_eq!(sha_of(&proofs), g["proofs"].as_str().unwrap());
    let paths = Value::Array(keys.iter().map(|k| js(&t.key_path(k))).collect());
    assert_eq!(sha_of(&paths), g["paths"].as_str().unwrap());
    for k in keys.iter().step_by(2) {
        t.delete(k);
    }
    assert_eq!(t.get_root(), g["odd"].as_str().unwrap());
    let odd = Value::Array(
        keys.iter()
            .skip(1)
            .step_by(2)
            .map(|k| js(&t.generate_proof(k).unwrap()))
            .collect(),
    );
    assert_eq!(sha_of(&odd), g["oddProofs"].as_str().unwrap());
    t.insert(&keys[1], json!("replaced"));
    assert_eq!(t.get_root(), g["replaced"].as_str().unwrap());
    for k in &keys {
        t.delete(k);
    }
    assert_eq!(t.get_root(), g["empty"].as_str().unwrap());
}
