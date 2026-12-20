//! Parity with `packages/cubic-ledger/src/{geometry,face,cube,face-sealing,cube-extraction}.js`: every case in
//! `vectors/cube_geometry.json` was run through the JS modules by `scripts/gen-rust-vectors.mjs`.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmbl_cubic_ledger::cube_geometry::*;
use xmbl_identity::jsjson;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/cube_geometry.json")).unwrap()
}

/// JSON equality with JS numbers: `1` == `1.0`, `-0` == `0`, NaN / ±Infinity as `null`.
fn js_eq(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Null, Value::Number(n)) => !n.as_f64().unwrap().is_finite(),
        (Value::Null, Value::Null) => true,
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

/// A JSON number that may be NaN (serde_json drops NaN to null, which is what JS writes too).
fn n(x: f64) -> Value {
    serde_json::Number::from_f64(x)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn xyz(c: Coords) -> Value {
    json!({ "x": n(c.x), "y": n(c.y), "z": n(c.z) })
}

fn num(v: Option<&Value>) -> f64 {
    v.and_then(Value::as_f64).unwrap_or(f64::NAN)
}

/// `level` as JS reads it after its default: missing → 1, `null` → 0 under arithmetic.
fn level(v: Option<&Value>) -> f64 {
    match v {
        None => 1.0,
        Some(Value::Null) => 0.0,
        Some(x) => x.as_f64().unwrap(),
    }
}

fn seq(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}

fn cube_index(v: Option<&Value>) -> CubeIndex {
    match v {
        None | Some(Value::Null) => CubeIndex::Num(0.0),
        Some(Value::String(s)) => CubeIndex::Str(s.clone()),
        Some(x) => CubeIndex::Num(x.as_f64().unwrap()),
    }
}

fn location(a: &Value) -> BlockLocation {
    BlockLocation {
        face_index: num(a.get("faceIndex")),
        position: num(a.get("position")),
        cube_index: cube_index(a.get("cubeIndex")),
        cube_sequential_index: seq(a.get("cubeSequentialIndex")),
        level: level(a.get("level")),
    }
}

fn geometry(fname: &str, a: &Value) -> Value {
    match fname {
        "positionToLocalCoords" => {
            let (x, y) = position_to_local_coords(num(a.get("position")));
            json!({ "x": n(x), "y": n(y) })
        }
        "faceIndexToZ" => n(face_index_to_z(num(a.get("faceIndex")))),
        "calculateBlockCoords" => xyz(calculate_block_coords(
            num(a.get("faceIndex")),
            num(a.get("position")),
        )),
        "calculateCubeCoords" => xyz(calculate_cube_coords(
            &cube_index(a.get("cubeIndex")),
            level(a.get("level")),
            seq(a.get("seq")),
        )),
        "calculateVector" => {
            let c = Coords {
                x: num(a.get("x")),
                y: num(a.get("y")),
                z: num(a.get("z")),
            };
            let (m, d) = calculate_vector(c);
            json!({ "x": n(c.x), "y": n(c.y), "z": n(c.z), "magnitude": n(m), "direction": xyz(d) })
        }
        "calculateAbsoluteCoords" => xyz(calculate_absolute_coords(&location(a))),
        "calculateFractalAddress" => {
            calculate_fractal_address(&location(a), a.get("cubeIndex").unwrap_or(&json!(0)))
        }
        other => panic!("unknown fn {other}"),
    }
}

#[test]
fn every_geometry_call_matches_js() {
    let v = vectors();
    let cases = v["geometry"].as_array().unwrap();
    assert_eq!(cases.len(), 618);
    let mut by_fn = std::collections::BTreeMap::<&str, usize>::new();
    for c in cases {
        let f = c["fn"].as_str().unwrap();
        let got = geometry(f, &c["args"]);
        assert!(
            js_eq(&c["out"], &got),
            "{f}({}): want {} got {}",
            c["args"],
            c["out"],
            got
        );
        *by_fn.entry(f).or_default() += 1;
    }
    assert_eq!(by_fn.len(), 7, "{by_fn:?}");
}

fn ns(r: Result<i128, String>) -> Value {
    match r {
        Ok(x) => json!({ "ok": x.to_string() }),
        Err(e) => json!({ "err": e }),
    }
}

fn id_of(b: &Value) -> Value {
    b.get("id").cloned().unwrap_or(Value::Null)
}

fn face_view(f: &Face) -> Value {
    json!({
        "pending": f.pending.iter().map(id_of).collect::<Vec<_>>(),
        "positions": f.blocks.iter().enumerate().map(|(p, b)| json!([p, id_of(b)])).collect::<Vec<_>>(),
        "complete": f.is_complete(),
        "root": match f.merkle_root() { Ok(r) => json!({ "ok": r }), Err(e) => json!({ "err": e }) },
        "avg": ns(f.average_timestamp()),
    })
}

fn block(text: &Value) -> Value {
    jsjson::parse(text.as_str().unwrap()).unwrap()
}

fn big(v: &Value) -> i128 {
    v.as_str().unwrap().parse().unwrap()
}

#[test]
fn every_face_add_and_view_matches_js() {
    let v = vectors();
    let faces = v["faces"].as_array().unwrap();
    assert_eq!(faces.len(), 40);
    let (mut full, mut complete, mut errs) = (0, 0, 0);
    for (i, c) in faces.iter().enumerate() {
        let mut f = Face::new(c["index"].as_f64().unwrap(), big(&c["timestamp"]));
        for a in c["adds"].as_array().unwrap() {
            let ret = match f.add_block(block(&a["block"])) {
                AddBlock::Undefined => json!("undefined"),
                AddBlock::Full => {
                    full += 1;
                    json!(false)
                }
            };
            assert_eq!(ret, a["ret"], "face {i} add {}", a["block"]);
        }
        let view = face_view(&f);
        assert_eq!(view, c["view"], "face {i}");
        complete += usize::from(f.is_complete());
        errs += usize::from(view["root"].get("err").is_some() || view["avg"].get("err").is_some());
    }
    assert!(
        full > 0 && complete > 0 && errs > 0,
        "{full} {complete} {errs}"
    );
}

#[test]
fn every_seal_matches_js() {
    let v = vectors();
    let seals = v["seals"].as_array().unwrap();
    assert_eq!(seals.len(), 14);
    for (i, s) in seals.iter().enumerate() {
        let pool: Vec<Value> = s["pool"].as_array().unwrap().iter().map(block).collect();
        let (faces, leftover) = seal_blocks_into_faces(&pool, || Face::new(0.0, 0));
        let got = json!({
            "faces": faces.iter().map(face_view).collect::<Vec<_>>(),
            "leftover": leftover.iter().map(id_of).collect::<Vec<_>>(),
        });
        assert_eq!(got["faces"], s["faces"], "seal {i}");
        assert_eq!(got["leftover"], s["leftover"], "seal {i}");
    }
}

#[test]
fn every_cube_matches_js() {
    let v = vectors();
    let cubes = v["cubes"].as_array().unwrap();
    assert_eq!(cubes.len(), 30);
    let mut complete = 0;
    for (i, c) in cubes.iter().enumerate() {
        let mut cube = Cube::new(big(&c["timestamp"]));
        for (k, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            let mut f = Face::new(st["index"].as_f64().unwrap(), big(&st["timestamp"]));
            for b in st["blocks"].as_array().unwrap() {
                f.add_block(block(b));
            }
            cube.add_face(f).unwrap();
            let after = json!({ "id": cube.id, "complete": cube.is_complete() });
            assert_eq!(after, st["after"], "cube {i} step {k}");
        }
        if let Some(ms) = c["vat"].as_f64() {
            cube.set_validator_average_ms(ms);
        }
        assert_eq!(json!(cube.id), c["id"], "cube {i}");
        assert_eq!(json!(cube.is_complete()), c["complete"], "cube {i}");
        assert_eq!(json!(cube.merkle_root().unwrap()), c["root"], "cube {i}");
        assert_eq!(ns(cube.average_timestamp()), c["avg"], "cube {i}");
        complete += usize::from(cube.is_complete());
    }
    assert_eq!(complete, 8);
}

fn spec(s: &Value) -> ExtractCube {
    ExtractCube {
        id: s["id"].clone(),
        level: s.get("level").map(|l| l.as_f64().unwrap_or(f64::NAN)),
        faces: s["faces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| ExtractFace {
                index: f["index"].as_f64().unwrap(),
                hash: f["hash"].as_str().unwrap().into(),
                blocks: f.get("blocks").map(|b| {
                    b.as_array()
                        .unwrap()
                        .iter()
                        .map(|p| p.as_u64().unwrap() as u32)
                        .collect()
                }),
                cubes: f.get("cubes").map(|m| {
                    m.as_object()
                        .unwrap()
                        .iter()
                        .map(|(p, c)| (p.parse().unwrap(), spec(c)))
                        .collect()
                }),
            })
            .collect(),
    }
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn every_extraction_matches_js() {
    let v = vectors();
    let cases = v["extraction"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    let (mut ok, mut pinned) = (0, 0);
    for (i, c) in cases.iter().enumerate() {
        let cube = spec(&block(&c["cube"]));
        let got = match extract_cube(&cube).and_then(|e| serialize_extraction(&e)) {
            Ok(t) if t.len() > 1500 => {
                pinned += 1;
                json!({ "ok": { "sha256": hex(t.as_bytes()), "len": t.len() } })
            }
            Ok(t) => {
                ok += 1;
                json!({ "ok": t })
            }
            Err(e) => json!({ "err": e }),
        };
        assert_eq!(got, c["out"], "extraction {i}");
    }
    assert_eq!((ok, pinned), (7, 3));
}

#[test]
fn level_one_extraction_is_27_leaves_with_the_centre_block_at_the_origin() {
    let mut cube = Cube::new(1);
    for k in 0..3 {
        let mut f = Face::new(k as f64, 10 + k);
        for p in 0..9 {
            f.add_block(json!({ "id": format!("{k}-{p}"), "hash": format!("{:064x}", k * 9 + p) }));
        }
        cube.add_face(f).unwrap();
    }
    let e = extract_cube(&ExtractCube::from_cube(&cube).unwrap()).unwrap();
    assert_eq!(e.coordinates.len(), 27);
    assert_eq!(e.coordinates[13], [0.0, 0.0, 0.0, 0.0]);
    assert_eq!(e.cube_address, json!(cube.id));
}

#[test]
fn every_serialization_matches_js() {
    let v = vectors();
    let cases = v["serialize"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let got = match serialize_extraction_json(&block(&c["arg"])) {
            Ok(t) => json!({ "ok": t }),
            Err(e) => json!({ "err": e }),
        };
        assert_eq!(got, c["out"], "{}", c["arg"]);
    }
}
