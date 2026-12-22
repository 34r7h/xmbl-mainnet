//! Parity with `packages/cubic-ledger/src/ledger.js` and `packages/core/canon-digest.js`: `vectors/ledger.json`
//! was recorded by `scripts/gen-rust-vectors.mjs` from a JS ledger seeded with the same rows. Each step's reply, the
//! ledger's in-memory state and the whole keyspace after it must match.
use serde_json::{json, Value};
use xmbl_cubic_ledger::ledger::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/ledger.json")).unwrap()
}

/// JSON equality with JS numbers: `1` == `1.0`.
fn js_eq(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| js_eq(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, x)| b.get(k).is_some_and(|y| js_eq(x, y)))
        }
        _ => want == got,
    }
}

fn first_diff(path: &str, want: &Value, got: &Value) -> String {
    match (want, got) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, x) in a {
                match b.get(k) {
                    Some(y) if !js_eq(x, y) => return first_diff(&format!("{path}.{k}"), x, y),
                    None => return format!("{path}.{k}: missing"),
                    _ => {}
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return format!("{path}.{k}: extra");
                }
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                if !js_eq(x, y) {
                    return first_diff(&format!("{path}[{i}]"), x, y);
                }
            }
        }
        _ => {}
    }
    format!("{path}: want {want} got {got}")
}

fn dump(kv: &MemKv) -> Vec<(String, String)> {
    kv.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[test]
fn ledger_steps_match_js() {
    let v = vectors();
    let state_root = v["state_root"].clone();
    let mut kv = MemKv::default();
    for row in v["seed"].as_array().unwrap() {
        kv.0.insert(
            row[0].as_str().unwrap().into(),
            row[1].as_str().unwrap().into(),
        );
    }
    let mut ledger: Option<Ledger<MemKv>> = None;
    for (n, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let op = step["op"].as_str().unwrap();
        let sr = state_root.clone();
        let mut hook = move |e: &mut Value| e["cube"]["stateRoot"] = sr.clone();
        let reply = match op {
            "boot" => {
                let store = ledger.take().map(|l| l.kv).unwrap_or_else(|| kv.clone());
                ledger = Some(Ledger::open(store, Box::new(|| 1_700_000_000_000.0)));
                Value::Null
            }
            "rebuild" => ledger
                .as_mut()
                .unwrap()
                .rebuild(&step["anchors"], &mut hook)
                .unwrap(),
            "append" => ledger
                .as_mut()
                .unwrap()
                .append(&step["anchors"], &mut hook)
                .unwrap(),
            other => panic!("step {other}"),
        };
        let l = ledger.as_ref().unwrap();
        let want_reply = step.get("reply").cloned().unwrap_or(Value::Null);
        assert!(
            js_eq(&want_reply, &reply),
            "step {n} {op} reply: {}",
            first_diff("", &want_reply, &reply)
        );
        let mem = l.snapshot();
        assert!(
            js_eq(&step["mem"], &mem),
            "step {n} {op} mem: {}",
            first_diff("", &step["mem"], &mem)
        );
        let want_rows: Vec<(String, String)> = step["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r[0].as_str().unwrap().into(), r[1].as_str().unwrap().into()))
            .collect();
        let got_rows = dump(&l.kv);
        for (w, g) in want_rows.iter().zip(&got_rows) {
            assert_eq!(w, g, "step {n} {op} row");
        }
        assert_eq!(want_rows.len(), got_rows.len(), "step {n} {op} row count");
    }
}

#[test]
fn evict_drops_rows_and_pool() {
    let v = vectors();
    let mut kv = MemKv::default();
    for row in v["seed"].as_array().unwrap() {
        kv.0.insert(
            row[0].as_str().unwrap().into(),
            row[1].as_str().unwrap().into(),
        );
    }
    let mut l = Ledger::open(kv, Box::new(|| 0.0));
    assert_eq!(l.pool_len(), 1);
    let raw: Value = serde_json::from_str(l.kv.0.get("block:c998712cda935bad").unwrap()).unwrap();
    let key = content_key(raw.get("tx")).unwrap();
    let out = l.evict(&key, "invalid", "2026-01-01T00:00:00.000Z");
    assert_eq!(
        out,
        json!({ "evicted": true, "rows_deleted": 1, "pooled": 0 })
    );
    assert!(!l.kv.0.contains_key("block:c998712cda935bad"));
    assert!(!l.kv.0.contains_key("pool:m:c998712cda935bad"));
    assert!(l.kv.0.contains_key(&format!("evicted:{key}")));
    assert!(l.is_evicted(&key));
    assert_eq!(
        l.evict("", "x", "t"),
        json!({ "evicted": false, "rows_deleted": 0 })
    );
}

#[test]
fn canon_digest_matches_js() {
    let v = vectors();
    let c = &v["canon"];
    assert_eq!(canon_d0(), c["d0"].as_str().unwrap());
    for run in c["runs"].as_array().unwrap() {
        let prev = run["prev"].as_str().unwrap();
        let from = run["from"].as_f64().unwrap();
        let got = verify_canon_run(&run["rows"], prev, from);
        assert!(
            js_eq(&run["out"], &got),
            "{}: want {} got {got}",
            run["name"],
            run["out"]
        );
        if run["name"] == "whole" {
            assert_eq!(
                canon_root(&run["rows"], prev, from),
                c["root_whole"].as_str().unwrap()
            );
        }
    }
}
