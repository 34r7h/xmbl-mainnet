//! Parity with `packages/state-machine/src/state-machine.js`: `_stateChangesFor` over 700 blocks of every type with
//! mutated fields, and scripted scenarios run on a JS `StateMachine` (`scripts/gen-rust-vectors.mjs`) replayed here op
//! for op. Every report, root, assembled state, proof, cube commit and the applied diffs after each op must be the JS
//! answer; long answers are pinned as sha256 of their `JSON.stringify` text, which `jsjson::stringify` reproduces.
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use xmbl_identity::jsjson;
use xmbl_state_machine::state_machine::StateMachine;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/state_machine.json")).unwrap()
}

fn js<T: Serialize>(t: &T) -> Value {
    serde_json::to_value(t).unwrap()
}

/// `expect` is the JS answer, or `{ sha256 }` of its JSON text when it was long. Compared as JSON text, so a
/// number is the same whether it came in as an integer or was computed as an f64.
fn same(actual: &Value, expect: &Value, what: &str) {
    let text = jsjson::stringify(actual);
    if let Some(h) = expect.get("sha256").and_then(Value::as_str) {
        if expect.as_object().map(|o| o.len()) == Some(1) {
            assert_eq!(
                hex::encode(Sha256::digest(text.as_bytes())),
                h,
                "{what}: {text}"
            );
            return;
        }
    }
    assert_eq!(text, jsjson::stringify(expect), "{what}");
}

/// The diffs as the generator shows them: `{ id, txId, ts, changes }`, undefined fields left out.
fn diffs_view(sm: &StateMachine) -> Value {
    Value::Array(
        sm.diffs()
            .iter()
            .map(|d| {
                let mut o = Map::new();
                if let Some(id) = d.identity() {
                    o.insert("id".into(), id);
                }
                if let Some(t) = &d.tx_id {
                    o.insert("txId".into(), t.clone());
                }
                o.insert("ts".into(), json!(d.timestamp));
                o.insert("changes".into(), Value::Object(d.changes.clone()));
                Value::Object(o)
            })
            .collect(),
    )
}

#[test]
fn state_changes_for_every_block() {
    let v = vectors();
    let cases = v["changes"].as_array().unwrap();
    let (mut some, mut none) = (0, 0);
    for (i, c) in cases.iter().enumerate() {
        let block = jsjson::parse(c["block"].as_str().unwrap()).unwrap();
        let got = StateMachine::state_changes_for(&block).map_or(Value::Null, Value::Object);
        same(&got, &c["expect"], &format!("changes #{i} {}", c["block"]));
        if got.is_null() {
            none += 1
        } else {
            some += 1
        }
    }
    assert_eq!(cases.len(), 700);
    assert!(some >= 300 && none >= 300, "{some} mapped, {none} not");
}

#[test]
fn every_scenario_op_for_op() {
    let v = vectors();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for s in v["scenarios"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let mut sm = StateMachine::default();
        for (i, o) in s["ops"].as_array().unwrap().iter().enumerate() {
            let op = o["op"].as_str().unwrap();
            let what = format!("{name} #{i} {op}");
            let now = o["now"].as_f64().unwrap();
            let mut arg = o
                .get("arg")
                .map(|a| jsjson::parse(a.as_str().unwrap()).unwrap());
            let key = o.get("key").and_then(Value::as_str).unwrap_or("");
            let got = match op {
                "apply" => {
                    sm.apply_block(arg.as_ref().unwrap(), now);
                    None
                }
                "backfill" => {
                    let rows: Vec<&str> = arg
                        .as_ref()
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r.as_str().unwrap())
                        .collect();
                    Some(js(&sm.backfill(rows, now)))
                }
                "rebuild" => Some(js(&sm.rebuild_from_canonical(arg.as_ref().unwrap(), now))),
                "append" => Some(js(&sm.append_canonical(arg.as_ref().unwrap(), now))),
                "forget" => Some(js(&sm.forget(arg.as_ref().unwrap()))),
                "cube" => {
                    let evt = arg.as_mut().unwrap();
                    let (root, committed) = sm.handle_cube_complete(evt);
                    let committed: Vec<Value> = committed.iter().map(js).collect();
                    Some(
                        json!({ "root": root, "evt": jsjson::stringify(evt), "committed": committed }),
                    )
                }
                "state" => Some(sm.get_state(key, o.get("at").and_then(Value::as_f64))),
                "proof" => Some(match sm.generate_proof(key) {
                    Ok(p) => json!({ "ok": js(&p) }),
                    Err(e) => json!({ "error": e }),
                }),
                "stats" => Some(js(&sm.get_statistics())),
                other => panic!("unknown op {other}"),
            };
            match (got, o.get("expect")) {
                (Some(g), Some(e)) => {
                    // a pinned proof is pinned inside { ok }
                    if let (Some(gp), Some(ep)) = (g.get("ok"), e.get("ok")) {
                        same(gp, ep, &what);
                    } else {
                        same(&g, e, &what);
                    }
                }
                (None, None) => {}
                (g, e) => panic!("{what}: answer {g:?} against expect {e:?}"),
            }
            assert_eq!(
                sm.get_state_root(),
                o["root"].as_str().unwrap(),
                "{what}: root"
            );
            same(&diffs_view(&sm), &o["diffs"], &format!("{what}: diffs"));
            *counts.entry(op.to_string()).or_default() += 1;
        }
    }
    let n = |k: &str| counts.get(k).copied().unwrap_or(0);
    assert_eq!(
        (
            n("apply"),
            n("backfill"),
            n("rebuild"),
            n("append"),
            n("forget"),
            n("cube"),
            n("state"),
            n("proof"),
            n("stats")
        ),
        (286, 2, 3, 6, 4, 8, 19, 2, 11),
        "{counts:?}"
    );
}
