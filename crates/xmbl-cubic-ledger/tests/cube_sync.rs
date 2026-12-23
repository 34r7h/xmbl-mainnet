//! Parity with `packages/cubic-ledger/src/cube-sync.js`, `verifyPlacement` and `Ledger.adoptCube`:
//! `vectors/cube_sync.json` was recorded by `scripts/gen-rust-vectors.mjs`. Every verdict and reason, every
//! adoption plan, and the rows and in-memory state of a ledger that adopts a peer's cube must match the JS.
use std::collections::HashSet;

use serde_json::{json, Value};
use xmbl_cubic_ledger::cube_sync::*;
use xmbl_cubic_ledger::deterministic_placement::verify_placement;
use xmbl_cubic_ledger::ledger::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/cube_sync.json")).unwrap()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn set(v: &Value) -> HashSet<String> {
    strs(v).into_iter().collect()
}

fn rows(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| (r[0].as_str().unwrap().into(), r[1].as_str().unwrap().into()))
        .collect()
}

fn dump(kv: &MemKv) -> Vec<(String, String)> {
    kv.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[test]
fn verify_cube_gives_the_js_verdict_and_reason() {
    let v = vectors();
    for c in v["verify"].as_array().unwrap() {
        let payload: Value = serde_json::from_str(c["payload"].as_str().unwrap()).unwrap();
        let got = match verify_cube(&payload, c["expected"].as_str()) {
            Ok(r) => {
                json!({ "ok": true, "id": r.id, "merkleRoot": r.merkle_root, "faceRoots": r.face_roots })
            }
            Err(reason) => json!({ "ok": false, "reason": reason }),
        };
        assert_eq!(got, c["out"], "{}", c["name"]);
    }
}

#[test]
fn verify_placement_gives_the_js_verdict_and_reason() {
    let v = vectors();
    for c in v["placement"].as_array().unwrap() {
        let payload: Value = serde_json::from_str(c["payload"].as_str().unwrap()).unwrap();
        let got = match verify_placement(&payload) {
            Ok(fs) => {
                json!({ "ok": true, "faces": fs.iter().map(|f| json!({ "root": f.root, "faceIndex": f.face_index, "positions": f.positions })).collect::<Vec<_>>() })
            }
            Err(reason) => json!({ "ok": false, "reason": reason }),
        };
        assert_eq!(got, c["out"], "{}", c["name"]);
    }
}

#[test]
fn plans_diffs_and_digests_match_js() {
    let v = vectors();
    let verified = verify_cube(&v["good"], v["goodId"].as_str()).unwrap();
    assert_eq!(verified.id, v["goodId"]);
    assert_eq!(verified.merkle_root, v["goodRoot"]);
    assert_eq!(cube_id_of(&strs(&v["roots"])), v["goodId"]);
    assert_eq!(cube_root_of(&strs(&v["roots"])).unwrap(), v["goodRoot"]);
    for c in v["plans"].as_array().unwrap() {
        let ctx = AdoptCtx {
            have_cube_ids: set(&c["ctx"]["haveCubeIds"]),
            pool_hashes: set(&c["ctx"]["poolHashes"]),
            known_block_hashes: set(&c["ctx"]["knownBlockHashes"]),
            next_seq: c["ctx"].get("nextSeq").cloned(),
        };
        let got = match plan_adoption(&verified, &v["good"], &ctx) {
            None => json!({ "skip": true, "reason": "already held" }),
            Some(p) => json!({
                "cubeRecord": xmbl_identity::jsjson::stringify(&p.cube_record),
                "blocks": p.blocks.iter().map(|b| json!({ "hash": b.hash, "location": xmbl_identity::jsjson::stringify(&b.location), "neverSeen": b.never_seen })).collect::<Vec<_>>(),
                "evictFromPool": p.evict_from_pool,
                "countTowardRecursion": false,
                "admitToMempool": false,
            }),
        };
        assert_eq!(got, c["out"], "{}", c["name"]);
    }
    let peer = v["peer"].as_array().unwrap().clone();
    for d in v["diffs"].as_array().unwrap() {
        let got = diff_wanted(&set(&d["mine"]), &peer, d["max"].as_u64().unwrap() as usize);
        assert_eq!(json!(got), d["out"], "{d}");
    }
    for d in v["digests"].as_array().unwrap() {
        let cubes: Vec<(String, String)> = rows(&d["cubes"]);
        assert_eq!(json!(set_digest(&cubes)), d["out"]);
    }
}

fn check(l: &Ledger<MemKv>, want: &Value, at: &str) {
    let mem = l.snapshot();
    for k in ["block_ids", "pool", "persisted_pool", "anchor_keys"] {
        assert_eq!(mem[k], want["mem"][k], "{at}: {k}");
    }
    let (w, g) = (rows(&want["rows"]), dump(&l.kv));
    for (a, b) in w.iter().zip(&g) {
        assert_eq!(a, b, "{at}: row");
    }
    assert_eq!(w.len(), g.len(), "{at}: row count");
}

fn adopt(l: &mut Ledger<MemKv>, payload: &Value) -> Option<usize> {
    let verified = verify_cube(payload, None).unwrap();
    let have: HashSet<String> = l.local_cubes().into_iter().map(|(id, _)| id).collect();
    let ctx = AdoptCtx {
        next_seq: Some(json!(have.len())),
        have_cube_ids: have,
        pool_hashes: l.pool_hashes(),
        known_block_hashes: HashSet::new(),
    };
    let plan = plan_adoption(&verified, payload, &ctx)?;
    Some(l.adopt_cube(&plan).unwrap())
}

#[test]
fn a_ledger_adopts_a_peers_cube_row_for_row_as_js() {
    let v = vectors();
    let lv = &v["ledger"];
    let now = lv["now"].as_f64().unwrap();
    let mut kv = MemKv::default();
    kv.0.insert(
        lv["heldRow"][0].as_str().unwrap().into(),
        lv["heldRow"][1].as_str().unwrap().into(),
    );
    let mut l = Ledger::open(kv, Box::new(move || now));
    let pooled = lv["pooled"].as_array().unwrap().clone();
    l.add_sealed_batch(
        &pooled,
        None,
        None,
        "2026-01-01T00:00:00.000Z",
        &mut |_: &mut Value| {},
    )
    .unwrap();
    check(&l, &lv["before"], "before");

    assert_eq!(
        adopt(&mut l, &v["good"]),
        lv["after"]["rowsWritten"].as_u64().map(|n| n as usize)
    );
    check(&l, &lv["after"], "after");
    // the same cube again: already held
    assert_eq!(adopt(&mut l, &v["good"]), None);
    assert!(lv["second"].is_null());
    // a cube sharing a member: that member keeps its row
    assert_eq!(
        adopt(&mut l, &lv["shared"]["good2"]),
        lv["shared"]["rowsWritten"].as_u64().map(|n| n as usize)
    );
    check(&l, &lv["shared"], "shared");
    // what this node now serves of each id, as JS `buildPayload` reads the same rows
    for c in lv["served"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let got = l.build_payload(id).unwrap_or(Value::Null);
        assert_eq!(got, c["payload"], "served {id}");
        if !got.is_null() {
            assert_eq!(verify_cube(&got, Some(id)).unwrap().id, id);
        }
    }

    let l = Ledger::open(l.kv, Box::new(move || now));
    check(&l, &lv["reboot"], "reboot");
}
