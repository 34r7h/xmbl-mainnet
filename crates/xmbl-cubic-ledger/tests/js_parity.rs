//! Parity with `packages/cubic-ledger/src/digital-root.js` (vectors emitted by the JS).
use serde_json::Value;
use xmbl_cubic_ledger::placement_root::*;

#[test]
fn placement_roots_match_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/digital_root.json")).unwrap();
    let mut seen = [false; 10];
    for c in v["cases"].as_array().unwrap() {
        let r = calculate_digital_root(c["json"].as_str().unwrap(), c["ts"].as_str());
        assert_eq!(r as u64, c["root"].as_u64().unwrap(), "{}", c["json"]);
        seen[r as usize] = true;
    }
    assert!(
        !seen[0] && seen[1..].iter().all(|s| *s),
        "range is 1-9 and fully reached"
    );
    for c in v["hashes"].as_array().unwrap() {
        assert_eq!(
            digital_root_from_hash(c["hash"].as_str().unwrap()) as u64,
            c["root"].as_u64().unwrap(),
            "{}",
            c["hash"]
        );
    }
}

// ── micromine.js ──
use xmbl_cubic_ledger::micromine::*;

#[test]
fn micromine_oid_nonce_xid_and_verify_match_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/micromine.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 45);
    for c in cases {
        let json = c["json"].as_str().unwrap();
        let ty = c["type"].as_u64().unwrap() as u32;
        let m = micromine(json, ty).unwrap();
        assert_eq!(m.oid, c["oid"].as_str().unwrap(), "{json}");
        assert_eq!(m.nonce as u64, c["nonce"].as_u64().unwrap(), "{json}");
        assert_eq!(m.xid, c["xid"].as_str().unwrap(), "{json}");
        assert_eq!(m.key, c["key"].as_str().unwrap(), "{json}");
        for t in c["verify"].as_array().unwrap() {
            let got = verify_micromine(
                json,
                t[0].as_u64().unwrap(),
                t[1].as_str().unwrap(),
                t[2].as_u64().unwrap() as u32,
            );
            assert_eq!(got, t[3].as_bool().unwrap(), "{json} {t}");
        }
    }
    // the golden v1 vector, pinned app/broker/chain-wide
    assert_eq!(cases[0]["nonce"], 91);
    assert_eq!(
        cases[0]["xid"],
        "0687f086db1d8e1c57277494f24fb87d8baedee05bcb522abc85b23e561279ee"
    );
}

// ── deterministic-placement.js ──
use xmbl_cubic_ledger::deterministic_placement::*;

fn blocks_of(v: &Value) -> Vec<Block> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| Block {
            hash: b["hash"].as_str().unwrap().to_string(),
            validation_timestamp: b["validationTimestamp"].as_str().map(String::from),
        })
        .collect()
}

fn digest(p: &Placement, input_hashes: &[Option<String>]) -> Value {
    serde_json::json!({
        "faces": p.faces.iter().map(|f| serde_json::json!({"index": f.index, "root": f.merkle_root, "keys": f.keys})).collect::<Vec<_>>(),
        "cubes": p.cubes.iter().map(|c| serde_json::json!({"id": c.id, "root": c.merkle_root, "faceRoots": c.face_roots, "seq": c.sequential_index,
            "level": c.level, "placements": c.placements.iter().map(|(k, f, pos)| serde_json::json!([k, f, pos])).collect::<Vec<_>>()})).collect::<Vec<_>>(),
        "pendingBlocks": p.pending_members,
        "pendingFaces": p.pending_faces.iter().map(|r| r.iter().map(|(s, root)| serde_json::json!([s, root])).collect::<Vec<_>>()).collect::<Vec<_>>(),
        "unplaceable": p.unplaceable.iter().map(|i| input_hashes[*i].clone()).collect::<Vec<_>>(),
    })
}

#[test]
fn placement_of_every_case_is_identical_to_js_in_any_input_order() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/deterministic_placement.json")).unwrap();
    let mut cubes_seen = 0;
    for c in v["cases"].as_array().unwrap() {
        let bs = blocks_of(&c["blocks"]);
        let opts = PlaceOpts {
            start_face_index: c["opts"]["startFaceIndex"].as_u64().unwrap_or(0) as usize,
            start_cube_index: c["opts"]["startCubeIndex"].as_u64().unwrap_or(0) as usize,
            level: 1,
        };
        let hashes: Vec<Option<String>> = bs.iter().map(|b| Some(b.hash.clone())).collect();
        assert_eq!(
            digest(&place(&bs, &opts), &hashes),
            c["out"],
            "{}",
            c["name"]
        );
        // the determinism contract: reversed input, same placement
        let mut rev = bs.clone();
        rev.reverse();
        let rh: Vec<Option<String>> = rev.iter().map(|b| Some(b.hash.clone())).collect();
        let (a, b) = (
            digest(&place(&bs, &opts), &hashes),
            digest(&place(&rev, &opts), &rh),
        );
        assert_eq!(a["cubes"], b["cubes"], "{} reversed", c["name"]);
        assert_eq!(a["faces"], b["faces"], "{} reversed", c["name"]);
        cubes_seen += c["out"]["cubes"].as_array().unwrap().len();
        // sealed_faces is exact for placeable blocks; sealed_cubes is only an upper bound
        let placeable = bs.iter().filter(|b| is_placeable(b)).count();
        let faces = c["out"]["faces"].as_array().unwrap().len();
        assert_eq!(xmbl_cubic_ledger::sealed_faces(placeable), faces);
        assert!(
            xmbl_cubic_ledger::sealed_cubes(faces) >= c["out"]["cubes"].as_array().unwrap().len()
        );
    }
    assert!(cubes_seen >= 17, "the vectors must actually seal cubes");
}

#[test]
fn level_two_placement_matches_js() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/deterministic_placement.json")).unwrap();
    let ids: Vec<String> = v["level2"]["cubeIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    let p = place_level(
        &ids,
        &PlaceOpts {
            level: 1,
            ..Default::default()
        },
    );
    assert!(!p.cubes.is_empty() && p.cubes.iter().all(|c| c.level == 2));
    assert_eq!(digest(&p, &[]), v["level2"]["out"]);
}

#[test]
fn placement_primitives_match_js() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/deterministic_placement.json")).unwrap();
    for t in v["ts"].as_array().unwrap() {
        assert_eq!(
            normalize_timestamp(t[0].as_str()).as_deref(),
            t[1].as_str(),
            "{t}"
        );
    }
    for s in v["slots"].as_array().unwrap() {
        let k = s[0].as_str().unwrap();
        assert_eq!(slot_of(k, 3).unwrap() as u64, s[1].as_u64().unwrap());
        assert_eq!(slot_of(k, 9).unwrap() as u64, s[2].as_u64().unwrap());
    }
    let strs = |x: &Value| {
        x.as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    for m in v["merkle"].as_array().unwrap() {
        assert_eq!(merkle_root(&strs(&m[0])).unwrap(), m[1].as_str().unwrap());
    }
    assert_eq!(
        face_root_of(&strs(&v["face"][0])).unwrap(),
        v["face"][1].as_str().unwrap()
    );
    assert_eq!(
        cube_id_of(&strs(&v["cube"][0])).unwrap(),
        v["cube"][1].as_str().unwrap()
    );
    assert_eq!(
        cube_root_of(&strs(&v["cube"][0])).unwrap(),
        v["cube"][2].as_str().unwrap()
    );
    assert!(
        merkle_root(&[]).is_err()
            && face_root_of(&strs(&v["cube"][0])).is_err()
            && slot_of("abc", 3).is_err()
    );
}
