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

fn synth_cube(cube_seq: usize, pad_bytes: usize) -> (String, Value) {
    use sha2::{Digest, Sha256};
    use xmbl_cubic_ledger::micromine::micromine;
    use xmbl_cubic_ledger::tx_validator::micromine_body;

    let sha256_hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };

    let pad = "p".repeat(pad_bytes);
    let mut blocks: Vec<(String, Value)> = Vec::with_capacity(27);
    for j in 0..27 {
        let seq = cube_seq * 27 + j + 1;
        let ev_hash = sha256_hex(format!("bounded-cube-{seq}").as_bytes());
        let stub = json!({
            "type": "anchor",
            "event": "task.created",
            "hash": ev_hash,
            "ts": 1_700_000_000_000u64 + seq as u64,
            "prior": "",
        });
        let body = micromine_body(&stub).unwrap();
        let mined = micromine(&xmbl_identity::jsjson::stringify(&body), 7).unwrap();
        let mut tx = stub;
        tx["xid"] = json!(mined.xid);
        tx["nonce"] = json!(mined.nonce);
        if pad_bytes > 0 {
            tx["payload"] = json!(pad);
        }
        let cbody = consensus_body(Some(&tx)).unwrap();
        let bhash = sha256_hex(cbody.as_bytes());
        blocks.push((bhash, tx));
    }
    let mut faces_with_root: Vec<(String, Value)> = Vec::with_capacity(3);
    for chunk in blocks.chunks(9) {
        let mut grp = chunk.to_vec();
        grp.sort_by(|a, b| a.0.cmp(&b.0));
        let hashes: Vec<String> = grp.iter().map(|(h, _)| h.clone()).collect();
        let root = face_root_of(&hashes).unwrap();
        let face_blocks: Vec<Value> = grp
            .into_iter()
            .map(|(h, tx)| json!({ "hash": h, "tx": tx }))
            .collect();
        faces_with_root.push((root, json!({ "blocks": face_blocks })));
    }
    faces_with_root.sort_by(|a, b| a.0.cmp(&b.0));
    let faces: Vec<Value> = faces_with_root.into_iter().map(|(_, f)| f).collect();
    let payload = json!({ "faces": faces });
    let verified = verify_cube(&payload, None).unwrap();
    (verified.id, payload)
}

#[test]
fn adopted_cubes_are_disk_backed_with_bounded_cache() {
    let cap_cubes = 4;
    let total_cubes = 12;
    let now = 1_700_000_000_000.0;
    let mut l = Ledger::open_with_cache(MemKv::default(), Box::new(move || now), cap_cubes);

    let mut ids = Vec::with_capacity(total_cubes);
    for i in 0..total_cubes {
        let (id, payload) = synth_cube(i, 64);
        assert_eq!(adopt(&mut l, &payload), Some(27));
        assert!(
            l.adopted_cache_len() <= cap_cubes * 27,
            "cache exceeded cap after cube {i}: {} > {}",
            l.adopted_cache_len(),
            cap_cubes * 27
        );
        ids.push(id);
    }

    assert_eq!(l.adopted_cache_len(), cap_cubes * 27);
    assert_eq!(l.blocks_len(), cap_cubes * 27);
    assert_eq!(l.local_cubes().len(), total_cubes);

    // Oldest evicted cube is served cleanly from disk and verifies against its id.
    let evicted_payload = l
        .build_payload(&ids[0])
        .expect("evicted cube must still be servable from disk");
    assert_eq!(
        verify_cube(&evicted_payload, Some(&ids[0])).unwrap().id,
        ids[0]
    );

    // Newest cached cube is served cleanly from RAM and verifies against its id.
    let cached_payload = l
        .build_payload(&ids[total_cubes - 1])
        .expect("cached cube must be servable");
    assert_eq!(
        verify_cube(&cached_payload, Some(&ids[total_cubes - 1]))
            .unwrap()
            .id,
        ids[total_cubes - 1]
    );

    // Reopening from disk keeps the in-memory cache bounded while preserving every persisted cube.
    let reopened = Ledger::open_with_cache(l.kv, Box::new(move || now), cap_cubes);
    assert_eq!(reopened.adopted_cache_len(), cap_cubes * 27);
    assert_eq!(reopened.blocks_len(), cap_cubes * 27);
    assert_eq!(reopened.local_cubes().len(), total_cubes);
    let after_reboot = reopened
        .build_payload(&ids[0])
        .expect("evicted cube must survive reboot and serve from disk");
    assert_eq!(
        verify_cube(&after_reboot, Some(&ids[0])).unwrap().id,
        ids[0]
    );

    // Zero-cache mode keeps 0 adopted blocks in memory while still persisting and serving from disk.
    let mut disk_only = Ledger::open_with_cache(MemKv::default(), Box::new(move || now), 0);
    for i in 100..103 {
        let (id, payload) = synth_cube(i, 32);
        assert_eq!(adopt(&mut disk_only, &payload), Some(27));
        assert_eq!(disk_only.adopted_cache_len(), 0);
        assert_eq!(disk_only.blocks_len(), 0);
        let served = disk_only
            .build_payload(&id)
            .expect("disk-only cube must be servable");
        assert_eq!(verify_cube(&served, Some(&id)).unwrap().id, id);
    }
    assert_eq!(disk_only.local_cubes().len(), 3);
}

#[test]
fn evicted_adopted_anchor_dedupes_across_eviction_and_restart() {
    let cap_cubes = 2;
    let total_cubes = 6;
    let now = 1_700_000_000_000.0;
    let mut l = Ledger::open_with_cache(MemKv::default(), Box::new(move || now), cap_cubes);

    let mut cube0_anchor_tx: Option<Value> = None;
    let mut cube0_block_id: Option<String> = None;
    for i in 0..total_cubes {
        let (_id, payload) = synth_cube(i, 64);
        if i == 0 {
            let b0 = &payload["faces"][0]["blocks"][0];
            let hash = b0["hash"].as_str().unwrap();
            cube0_block_id = Some(hash.chars().take(16).collect());
            cube0_anchor_tx = Some(b0["tx"].clone());
        }
        assert_eq!(adopt(&mut l, &payload), Some(27));
    }

    let anchor_x = cube0_anchor_tx.unwrap();
    let block_id = cube0_block_id.unwrap();
    assert_eq!(l.adopted_cache_len(), cap_cubes * 27);
    assert!(l.pool_ids().is_empty());

    // Confirm cube #0's block was evicted from the in-memory cache.
    let in_mem_ids = l.snapshot()["block_ids"].as_array().unwrap().clone();
    assert!(
        !in_mem_ids
            .iter()
            .any(|v| v.as_str() == Some(block_id.as_str())),
        "block {block_id} should have been evicted from RAM cache"
    );

    let assert_row_still_adopted = |kv: &MemKv, context: &str| {
        let raw = kv
            .get(&format!("block:{block_id}"))
            .unwrap()
            .expect("adopted block row must still exist");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            parsed["adopted"],
            json!(true),
            "{context}: adopted:true row was overwritten: {raw}"
        );
    };
    assert_row_still_adopted(&l.kv, "initial eviction");

    // Re-submitting the evicted anchor X via add_transaction must return Duplicate, leave adopted:true intact, and not grow the pool.
    let mut quiet = |_: &mut Value| {};
    let res = l
        .add_transaction(&anchor_x, "2026-01-01T00:00:00.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res, Added::Duplicate { pooled: 0 });
    assert!(l.pool_ids().is_empty());
    assert_row_still_adopted(&l.kv, "after add_transaction(X)");

    // Re-submitting the same anchor (event:hash) with a fresh ts/xid must also dedupe via disk-backed akey: without pooling.
    let mut anchor_x_resub = anchor_x.clone();
    anchor_x_resub["ts"] = json!(1_700_999_999_999u64);
    let res2 = l
        .add_transaction(&anchor_x_resub, "2026-01-01T00:00:01.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res2, Added::Duplicate { pooled: 0 });
    assert!(l.pool_ids().is_empty());

    // add_sealed_batch must also skip X without pooling or overwriting adopted:true.
    let sb = l
        .add_sealed_batch(
            std::slice::from_ref(&anchor_x),
            None,
            None,
            "2026-01-01T00:00:02.000Z",
            &mut quiet,
        )
        .unwrap();
    assert_eq!(sb.sealed_faces, 0);
    assert_eq!(sb.pooled, 0);
    assert!(l.pool_ids().is_empty());
    assert_row_still_adopted(&l.kv, "after add_sealed_batch(X)");

    // Repeat after restart (reopen with same small cache cap).
    let mut reopened = Ledger::open_with_cache(l.kv, Box::new(move || now), cap_cubes);
    assert_eq!(reopened.adopted_cache_len(), cap_cubes * 27);
    assert!(reopened.pool_ids().is_empty());
    let res_r = reopened
        .add_transaction(&anchor_x, "2026-01-01T00:00:03.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res_r, Added::Duplicate { pooled: 0 });
    assert!(reopened.pool_ids().is_empty());
    assert_row_still_adopted(&reopened.kv, "after restart add_transaction(X)");

    let res_r2 = reopened
        .add_transaction(&anchor_x_resub, "2026-01-01T00:00:04.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res_r2, Added::Duplicate { pooled: 0 });
    assert!(reopened.pool_ids().is_empty());

    let sb_r = reopened
        .add_sealed_batch(
            std::slice::from_ref(&anchor_x),
            None,
            None,
            "2026-01-01T00:00:05.000Z",
            &mut quiet,
        )
        .unwrap();
    assert_eq!(sb_r.sealed_faces, 0);
    assert_eq!(sb_r.pooled, 0);
    assert!(reopened.pool_ids().is_empty());
    assert_row_still_adopted(&reopened.kv, "after restart add_sealed_batch(X)");

    // Simulate restarting an existing DB that predated akey: rows: rehydrate must backfill akey: for evicted adopted blocks.
    let mut legacy_kv = reopened.kv;
    legacy_kv.0.retain(|k, _| !k.starts_with("akey:"));
    let mut migrated = Ledger::open_with_cache(legacy_kv, Box::new(move || now), cap_cubes);
    let res_m = migrated
        .add_transaction(&anchor_x, "2026-01-01T00:00:06.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res_m, Added::Duplicate { pooled: 0 });
    assert!(migrated.pool_ids().is_empty());
    assert_row_still_adopted(&migrated.kv, "after legacy DB backfill restart");
    let res_m2 = migrated
        .add_transaction(&anchor_x_resub, "2026-01-01T00:00:07.000Z", &mut quiet)
        .unwrap();
    assert_eq!(res_m2, Added::Duplicate { pooled: 0 });
    assert!(migrated.pool_ids().is_empty());
}
