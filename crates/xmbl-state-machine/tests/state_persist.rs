//! Parity of [`PersistentStateMachine`] with the JS `StateMachine` over its LevelDB store
//! (`scripts/gen-rust-vectors.mjs`, `state_persist`): every scenario of `state_machine.json` again, with restarts
//! between ops, and stores seeded with rows (legacy keys, an empty `state:` keyspace, corrupt rows, canonical
//! counts, the legacy log, keyspace bounds). After every op the root, the diffs and every row of the store must be
//! what the JS store holds; a restart's canonical set and legacy count too.
use rusty_leveldb::{Options, DB};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use xmbl_identity::jsjson;
use xmbl_state_machine::persist::PersistentStateMachine;
use xmbl_state_machine::state_machine::StateMachine;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/state_persist.json")).unwrap()
}

fn js<T: Serialize>(t: &T) -> Value {
    serde_json::to_value(t).unwrap()
}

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

fn rows_view(p: &mut PersistentStateMachine) -> Value {
    Value::Array(
        p.rows()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                json!([
                    String::from_utf8(k.clone()).unwrap(),
                    String::from_utf8(v.clone()).unwrap()
                ])
            })
            .collect(),
    )
}

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "xvsm-persist-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn boot(dir: &Path) -> (PersistentStateMachine, Value) {
    let (p, _) = PersistentStateMachine::open(dir, 4).unwrap();
    let canon = p.machine().canon_keys().map(|k| k.len());
    let report = json!({ "canon": canon, "legacy": p.machine().legacy_transactions });
    (p, report)
}

#[test]
fn every_scenario_across_restarts_and_seeded_stores() {
    let v = vectors();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut seeded = 0;
    for s in v["scenarios"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let dir = Dir::new(name);
        let (mut p, _) = boot(&dir.0);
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
                    p.apply_block(arg.as_ref().unwrap(), now);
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
                    Some(js(&p.backfill(rows, now)))
                }
                "rebuild" => Some(js(&p.rebuild_from_canonical(arg.as_ref().unwrap(), now))),
                "append" => Some(js(&p.append_canonical(arg.as_ref().unwrap(), now))),
                "forget" => Some(js(&p.forget(arg.as_ref().unwrap()))),
                "cube" => {
                    let (root, committed) = p.handle_cube_complete(arg.as_mut().unwrap());
                    let committed: Vec<Value> = committed.iter().map(js).collect();
                    Some(json!({ "root": root, "committed": committed }))
                }
                "state" => Some(p.get_state(key, o.get("at").and_then(Value::as_f64))),
                "proof" => Some(match p.generate_proof(key) {
                    Ok(pr) => json!({ "ok": js(&pr) }),
                    Err(e) => json!({ "error": e }),
                }),
                "stats" => Some(js(&p.get_statistics())),
                "restart" => {
                    p.close().unwrap();
                    let (np, report) = boot(&dir.0);
                    p = np;
                    Some(report)
                }
                "seed" => {
                    p.close().unwrap();
                    {
                        let mut db = DB::open(&dir.0, Options::default()).unwrap();
                        for row in arg.as_ref().unwrap().as_array().unwrap() {
                            let k = row[0].as_str().unwrap().as_bytes();
                            match row[1].as_str() {
                                Some(val) => db.put(k, val.as_bytes()).unwrap(),
                                None => db.delete(k).unwrap(),
                            }
                        }
                        db.close().unwrap();
                    }
                    seeded += 1;
                    let (np, report) = boot(&dir.0);
                    p = np;
                    Some(report)
                }
                other => panic!("unknown op {other}"),
            };
            match (got, o.get("expect")) {
                (Some(g), Some(e)) => {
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
                p.get_state_root(),
                o["root"].as_str().unwrap(),
                "{what}: root"
            );
            same(
                &diffs_view(p.machine()),
                &o["diffs"],
                &format!("{what}: diffs"),
            );
            same(&rows_view(&mut p), &o["rows"], &format!("{what}: rows"));
            assert_eq!(p.write_failures(), 0, "{what}: write failures");
            *counts.entry(op.to_string()).or_default() += 1;
        }
        p.close().unwrap();
    }
    let n = |k: &str| counts.get(k).copied().unwrap_or(0);
    assert_eq!(
        (
            n("apply"),
            n("rebuild"),
            n("append"),
            n("forget"),
            n("restart"),
            seeded
        ),
        (288, 5, 12, 6, 28, 19),
        "{counts:?}"
    );
}

/// A store a node wrote survives the process: the same root, diffs and rows come back from disk alone.
#[test]
fn reopen_reads_back_what_was_written() {
    let dir = Dir::new("reopen");
    let (mut p, _) = boot(&dir.0);
    for i in 0..40 {
        let b = json!({ "id": format!("b{i}"), "tx": { "type": "anchor", "event": "e", "hash": format!("h{}", i % 30), "ts": i } });
        assert!(p.apply_block(&b, 1000.0 + i as f64));
    }
    let anchors: Vec<Value> = (0..5)
        .map(|i| json!({ "event": "task.created", "hash": format!("c{i}"), "ts": i }))
        .collect();
    p.rebuild_from_canonical(&Value::Array(anchors), 2000.0);
    p.append_canonical(
        &json!([{ "event": "task.created", "hash": "c9", "ts": 9 }]),
        2001.0,
    );
    let root = p.get_state_root();
    let diffs = diffs_view(p.machine());
    let rows = rows_view(&mut p);
    p.close().unwrap();
    let (mut q, report) = boot(&dir.0);
    assert_eq!(report, json!({ "canon": 6, "legacy": 0 }));
    assert_eq!(q.get_state_root(), root);
    assert_eq!(diffs_view(q.machine()), diffs);
    assert_eq!(rows_view(&mut q), rows);
    assert_eq!(q.machine().diffs().len(), 6);
}

/// A store the JS node wrote (classic-level: a compacted snappy table plus a log of later writes), copied to a
/// temp dir and opened: the root, the canonical set, the legacy count, the diffs and every row are what JS reads
/// back from the same files.
#[test]
fn opens_a_store_the_js_node_wrote() {
    let expect: Value = serde_json::from_str(include_str!("vectors/js_store.json")).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/js_store");
    let mut files: Vec<String> = std::fs::read_dir(&src)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    same(&json!(files), &expect["files"], "fixture files");
    let dir = Dir::new("js-store");
    std::fs::create_dir_all(&dir.0).unwrap();
    for f in &files {
        std::fs::copy(src.join(f), dir.0.join(f)).unwrap();
    }
    let (mut p, report) = boot(&dir.0);
    same(
        &report,
        &json!({ "canon": expect["canon"], "legacy": expect["legacy"] }),
        "boot",
    );
    assert_eq!(p.get_state_root(), expect["root"].as_str().unwrap());
    same(&diffs_view(p.machine()), &expect["diffs"], "diffs");
    let rows = rows_view(&mut p);
    assert_eq!(
        rows.as_array().unwrap().len() as u64,
        expect["count"].as_u64().unwrap()
    );
    same(&rows, &expect["rows"], "rows");
    // and it keeps working on top of what the JS wrote
    assert!(
        p.append_canonical(
            &json!([{ "event": "task.created", "hash": "rust-1", "ts": 1 }]),
            1.0
        )
        .started
    );
    p.close().unwrap();
    let (_, again) = boot(&dir.0);
    assert_eq!(again["canon"], json!(expect["canon"].as_u64().unwrap() + 1));
}
