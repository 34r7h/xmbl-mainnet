//! Parity with the JS reference. Every vector under `tests/vectors/` was produced by running the JS package
//! (`node scripts/gen-rust-vectors.mjs`); these tests demand byte-identical output from the Rust port.
use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_storage_compute::cdc::{chunk_cdc, gear, CdcOptions, CdcReader, CdcStream};
use xmbl_storage_compute::chunk_crypto::*;
use xmbl_storage_compute::placement::{choose, choose_preferring, prefer_list, Candidate};
use xmbl_storage_compute::{probe_proof, ReedSolomon, RsError};

fn v(s: &str) -> Value {
    serde_json::from_str(s).expect("vector json")
}
fn h(x: &Value) -> Vec<u8> {
    hex::decode(x.as_str().expect("hex string")).expect("hex")
}
fn u(x: &Value) -> usize {
    x.as_u64().expect("int") as usize
}
/// The generator's deterministic stream: sha256(label|0) ‖ sha256(label|1) ‖ … truncated to n.
fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(&Sha256::digest(format!("{label}|{i}").as_bytes()));
        i += 1;
    }
    out.truncate(n);
    out
}

#[test]
fn reed_solomon_parity_matrix_matches_js() {
    let vec = v(include_str!("vectors/reed_solomon.json"));
    for (key, rows) in vec["parity"].as_object().unwrap() {
        let mut it = key.split(',').map(|x| x.parse::<usize>().unwrap());
        let rs = ReedSolomon::new(it.next().unwrap(), it.next().unwrap()).unwrap();
        let js: Vec<Vec<u8>> = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                r.as_array()
                    .unwrap()
                    .iter()
                    .map(|b| b.as_u64().unwrap() as u8)
                    .collect()
            })
            .collect();
        assert_eq!(rs.parity, js, "parity rows for ({key})");
    }
}

#[test]
fn reed_solomon_encode_is_byte_identical_and_every_loss_pattern_decodes() {
    let vec = v(include_str!("vectors/reed_solomon.json"));
    let mut patterns = 0usize;
    let mut expected = 0usize;
    for c in vec["cases"].as_array().unwrap() {
        let (k, m, len) = (u(&c["k"]), u(&c["m"]), u(&c["length"]));
        let data = h(&c["data"]);
        assert_eq!(
            data,
            stream(&format!("rs|{k}|{m}|{len}"), len),
            "stream generator agrees with JS"
        );
        let rs = ReedSolomon::new(k, m).unwrap();
        let enc = rs.encode(&data);
        assert_eq!(enc.shard_size, u(&c["shardSize"]));
        let js: Vec<Vec<u8>> = c["shards"].as_array().unwrap().iter().map(h).collect();
        assert_eq!(enc.shards, js, "shards for k={k} m={m} len={len}");
        let n = k + m;
        expected += 1 << n;
        // every subset of lost shards: up to m lost decodes and reconstructs exactly; more is unrecoverable
        for mask in 0u32..(1 << n) {
            let lost = mask.count_ones() as usize;
            let shards: Vec<Option<Vec<u8>>> = (0..n)
                .map(|i| {
                    if mask & (1 << i) != 0 {
                        None
                    } else {
                        Some(js[i].clone())
                    }
                })
                .collect();
            if lost <= m {
                assert_eq!(
                    rs.decode(&shards, len).unwrap(),
                    data,
                    "decode k={k} m={m} mask={mask:b}"
                );
                assert_eq!(
                    rs.reconstruct(&shards).unwrap(),
                    js,
                    "reconstruct k={k} m={m} mask={mask:b}"
                );
            } else {
                let e = rs.decode(&shards, len).unwrap_err();
                assert!(matches!(e, RsError::Unrecoverable { .. }));
                assert!(e.to_string().contains("unrecoverable"));
            }
            patterns += 1;
        }
    }
    assert_eq!(
        patterns, expected,
        "every loss pattern of every case was checked"
    );
    assert_eq!(expected, 17_366);
}

#[test]
fn reed_solomon_rejects_bad_params_like_js() {
    assert_eq!(
        ReedSolomon::new(0, 1).unwrap_err().to_string(),
        "reed-solomon: invalid parameters k=0, m=1 (need integers 1<=k, 0<=m, k+m<=255)"
    );
    assert!(ReedSolomon::new(200, 56).is_err());
    assert!(ReedSolomon::new(200, 55).is_ok());
}

#[test]
fn fastcdc_gear_and_cut_points_match_js() {
    let vec = v(include_str!("vectors/cdc.json"));
    let js_gear: Vec<u32> = vec["gear"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u32)
        .collect();
    assert_eq!(gear().to_vec(), js_gear);
    let buf = stream("cdc", 1 << 20);
    for run in vec["runs"].as_array().unwrap() {
        let o = &run["opts"];
        let opts = if o.as_object().unwrap().is_empty() {
            CdcOptions::default()
        } else {
            CdcOptions {
                min: u(&o["min"]),
                avg: u(&o["avg"]),
                max: u(&o["max"]),
            }
        };
        let input = match run.get("prefix") {
            Some(p) => &buf[..u(p)],
            None => &buf[..],
        };
        let lens: Vec<usize> = chunk_cdc(input, opts)
            .unwrap()
            .iter()
            .map(|c| c.len())
            .collect();
        let js: Vec<usize> = run["lens"].as_array().unwrap().iter().map(u).collect();
        assert_eq!(lens, js, "cut points for {opts:?}");
        assert_eq!(lens.iter().sum::<usize>(), input.len());
    }
    assert!(chunk_cdc(
        &buf,
        CdcOptions {
            min: 10,
            avg: 5,
            max: 20
        }
    )
    .is_err());
    assert!(chunk_cdc(&[], CdcOptions::default()).unwrap().is_empty());
}

fn cdc_opts(o: &Value) -> CdcOptions {
    if o.as_object().unwrap().is_empty() {
        CdcOptions::default()
    } else {
        CdcOptions {
            min: u(&o["min"]),
            avg: u(&o["avg"]),
            max: u(&o["max"]),
        }
    }
}

#[test]
fn streaming_cdc_cuts_what_js_chunk_cdc_stream_cuts() {
    let vec = v(include_str!("vectors/cdc.json"));
    let buf = stream("cdc", 1 << 20);
    let random: Vec<usize> = vec["randomSizes"]
        .as_array()
        .unwrap()
        .iter()
        .map(u)
        .collect();
    let streamed = vec["streamed"].as_array().unwrap();
    for s in streamed {
        let o = cdc_opts(&s["opts"]);
        let input = &buf[..u(&s["prefix"])];
        let sizes: Vec<usize> = match &s["sizes"] {
            Value::String(_) => random.clone(),
            a => a.as_array().unwrap().iter().map(u).collect(),
        };
        let mut cdc = CdcStream::new(o).unwrap();
        let (mut lens, mut off, mut i) = (Vec::new(), 0, 0);
        while off < input.len() {
            let n = sizes[i % sizes.len()].min(input.len() - off);
            for c in cdc.push(&input[off..off + n]) {
                lens.push(c.len());
            }
            assert!(cdc.buffered() < o.max + n.max(1), "buffer stays bounded");
            off += n;
            i += 1;
        }
        lens.extend(cdc.finish().iter().map(Vec::len));
        let js: Vec<usize> = s["lens"].as_array().unwrap().iter().map(u).collect();
        assert_eq!(lens, js, "streamed cuts for {o:?} sizes {}", s["sizes"]);
        // and over io::Read, with the bytes themselves equal to the one-shot chunks
        let whole: Vec<&[u8]> = chunk_cdc(input, o).unwrap();
        let read: Vec<Vec<u8>> = CdcReader::new(input, o)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(read.len(), whole.len());
        assert!(read.iter().zip(&whole).all(|(a, b)| a.as_slice() == *b));
    }
    assert_eq!(streamed.len(), 21);
    // one byte at a time, over a short prefix, also cuts the same
    let o = CdcOptions {
        min: 64,
        avg: 256,
        max: 1024,
    };
    let mut cdc = CdcStream::new(o).unwrap();
    let mut lens: Vec<usize> = Vec::new();
    for b in &buf[..20000] {
        lens.extend(cdc.push(std::slice::from_ref(b)).iter().map(Vec::len));
    }
    lens.extend(cdc.finish().iter().map(Vec::len));
    assert_eq!(
        lens,
        chunk_cdc(&buf[..20000], o)
            .unwrap()
            .iter()
            .map(|c| c.len())
            .collect::<Vec<_>>()
    );
    assert!(CdcStream::new(CdcOptions {
        min: 10,
        avg: 5,
        max: 20
    })
    .is_err());
    assert!(CdcStream::new(CdcOptions::default())
        .unwrap()
        .finish()
        .is_empty());
}

#[test]
fn chunk_keys_blobs_and_ids_match_js() {
    let vec = v(include_str!("vectors/chunk_crypto.json"));
    let ok = h(&vec["objectKey"]);
    for c in vec["cases"].as_array().unwrap() {
        let pt = h(&c["pt"]);
        let ph = hex::encode(Sha256::digest(&pt));
        assert_eq!(ph, c["ptHash"].as_str().unwrap());
        let (key, nonce) = derive_chunk_key(&ok, &ph);
        assert_eq!(key.to_vec(), h(&c["key"]));
        assert_eq!(nonce.to_vec(), h(&c["nonce"]));
        let (id, blob) = seal_chunk(&ok, &pt);
        assert_eq!(blob, h(&c["blob"]), "blob for {}-byte chunk", pt.len());
        assert_eq!(id, c["chunkId"].as_str().unwrap());
        assert_eq!(gcm_open(&key, &blob, &[]).unwrap(), pt);
        let mut bad = blob.clone();
        let at = 13 % bad.len();
        bad[at] ^= 1;
        assert!(gcm_open(&key, &bad, &[])
            .unwrap_err()
            .contains("authentication tag mismatch"));
    }
    assert_eq!(
        gcm_open(&[0; 32], &[0; 27], &[]).unwrap_err(),
        "decryption failed: blob too short"
    );
    // index key + AAD-bound blob sealed by JS, opened by Rust
    let ik = derive_index_key(&ok);
    assert_eq!(ik.to_vec(), h(&vec["indexKey"]));
    let ix = &vec["index"];
    let aad = ix["aad"].as_str().unwrap().as_bytes();
    let blob = h(&ix["blob"]);
    assert_eq!(
        gcm_open(&ik, &blob, aad).unwrap(),
        ix["pt"].as_str().unwrap().as_bytes()
    );
    assert!(
        gcm_open(&ik, &blob, b"obj-2").is_err(),
        "wrong AAD must fail"
    );
    let mut n = [0u8; 12];
    n.copy_from_slice(&h(&ix["nonce"]));
    assert_eq!(
        gcm_seal(&ik, &n, ix["pt"].as_str().unwrap().as_bytes(), aad),
        blob
    );
}

#[test]
fn canonical_json_matches_js() {
    let vec = v(include_str!("vectors/chunk_crypto.json"));
    for c in vec["canon"].as_array().unwrap() {
        assert_eq!(
            canonical_json(&c["value"]),
            c["canonical"].as_str().unwrap()
        );
    }
}

#[test]
fn placement_choice_matches_js() {
    let vec = v(include_str!("vectors/placement.json"));
    let cands: Vec<Candidate> = vec["cands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Candidate {
            peer: c["peer"].as_str().unwrap().into(),
            free: c["free"].as_u64().unwrap(),
            domain: c["domain"].as_str().unwrap().into(),
        })
        .collect();
    for c in vec["cases"].as_array().unwrap() {
        let used: Vec<&str> = c["used"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let got = choose(&cands, u(&c["n"]), &used);
        match &c["error"] {
            Value::String(e) => assert_eq!(&got.unwrap_err(), e),
            _ => {
                let js: Vec<&str> = c["picked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap())
                    .collect();
                assert_eq!(
                    got.unwrap()
                        .iter()
                        .map(|c| c.peer.as_str())
                        .collect::<Vec<_>>(),
                    js,
                    "n={} used={used:?}",
                    c["n"]
                );
            }
        }
    }
}

#[test]
fn preferred_placement_and_spares_match_js() {
    let vec = v(include_str!("vectors/placement.json"));
    let cands: Vec<Candidate> = vec["cands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Candidate {
            peer: c["peer"].as_str().unwrap().into(),
            free: c["free"].as_u64().unwrap(),
            domain: c["domain"].as_str().unwrap().into(),
        })
        .collect();
    let strs = |x: &Value| -> Vec<String> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let cases = vec["preferred"].as_array().unwrap();
    for c in cases {
        let prefer = strs(&c["prefer"]);
        let prefer: Vec<&str> = prefer.iter().map(String::as_str).collect();
        let used = strs(&c["used"]);
        let used: Vec<&str> = used.iter().map(String::as_str).collect();
        let got = choose_preferring(&cands, u(&c["n"]), &used, prefer_list(&prefer));
        match &c["error"] {
            Value::String(e) => assert_eq!(&got.unwrap_err(), e),
            _ => {
                let got = got.unwrap();
                let names = |v: &[&Candidate]| v.iter().map(|c| c.peer.clone()).collect::<Vec<_>>();
                assert_eq!(
                    names(&got.picked),
                    strs(&c["picked"]),
                    "picked prefer={prefer:?} n={} used={used:?}",
                    c["n"]
                );
                assert_eq!(
                    names(&got.spares),
                    strs(&c["spares"]),
                    "spares prefer={prefer:?} n={}",
                    c["n"]
                );
            }
        }
    }
    assert_eq!(cases.len(), 36);
}

#[test]
fn probe_proof_matches_js() {
    let vec = v(include_str!("vectors/probe.json"));
    for c in vec["cases"].as_array().unwrap() {
        assert_eq!(
            probe_proof(&h(&c["nonce"]), &h(&c["data"])),
            c["proof"].as_str().unwrap()
        );
    }
}

#[test]
fn host_memory_parsers_match_js() {
    use xmbl_storage_compute::host_memory::{parse_mem_available, parse_vm_stat};
    let vec = v(include_str!("vectors/host_memory.json"));
    let vm = vec["vmStat"].as_array().unwrap();
    let mi = vec["memAvailable"].as_array().unwrap();
    assert!(vm.len() >= 7 && mi.len() >= 6);
    for c in vm {
        assert_eq!(
            parse_vm_stat(c["text"].as_str().unwrap()),
            c["out"].as_u64().unwrap(),
            "vm_stat {:?}",
            c["text"]
        );
    }
    for c in mi {
        assert_eq!(
            parse_mem_available(c["text"].as_str().unwrap()),
            c["out"].as_u64(),
            "meminfo {:?}",
            c["text"]
        );
    }
}

/// JS `Number(x)` for the values the compute-slot vectors use.
fn js_num(x: &Value) -> f64 {
    match x {
        Value::Null => 0.0,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Number(n) => n.as_f64().unwrap(),
        Value::String(s) if s.trim().is_empty() => 0.0,
        Value::String(s) => s.trim().parse().unwrap_or(f64::NAN),
        _ => f64::NAN,
    }
}

struct ScriptHost {
    total: f64,
    free: f64,
    cpus: f64,
}
impl xmbl_storage_compute::host_memory::HostProbe for ScriptHost {
    fn totalmem(&mut self) -> f64 {
        self.total
    }
    fn freemem(&mut self) -> f64 {
        self.free
    }
    fn cpus(&mut self) -> f64 {
        self.cpus
    }
}

#[test]
fn compute_slots_match_js() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use xmbl_storage_compute::compute_slots::{ComputeSlots, SlotConfig};
    let vec = v(include_str!("vectors/compute_slots.json"));
    let scenarios = vec["scenarios"].as_array().unwrap();
    assert!(scenarios.len() >= 10);
    let (mut steps_checked, mut errors_checked, mut events_checked) = (0, 0, 0);
    for sc in scenarios {
        let name = sc["name"].as_str().unwrap();
        let c = &sc["cfg"];
        let d = SlotConfig::default();
        let f = |k: &str, dv: f64| c.get(k).map_or(dv, js_num);
        let cfg = SlotConfig {
            slot_mem_mb: f("slotMemMb", d.slot_mem_mb),
            slot_cpus: f("slotCpus", d.slot_cpus),
            reserve_mem_mb: f("reserveMemMb", d.reserve_mem_mb),
            reserve_cpus: f("reserveCpus", d.reserve_cpus),
            max_slots: c.get("maxSlots").map(js_num),
            lessees: c
                .get("lessees")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
            default_ttl_ms: f("defaultTtlMs", d.default_ttl_ms),
            max_ttl_ms: f("maxTtlMs", d.max_ttl_ms),
            failure_domain: c
                .get("failureDomain")
                .and_then(Value::as_str)
                .map(String::from),
        };
        let host = ScriptHost {
            total: js_num(&sc["host"]["total"]),
            free: js_num(&sc["host"]["free"]),
            cpus: js_num(&sc["host"]["cpus"]),
        };
        let mut now = sc["start"].as_u64().unwrap();
        let made = ComputeSlots::new(cfg, host, now);
        if let Some(msg) = sc["ctor"].as_str() {
            assert_eq!(
                made.err().map(|e| e.message).as_deref(),
                Some(msg),
                "{name}: constructor"
            );
            continue;
        }
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let mut cs = made
            .unwrap()
            .with_lease_ids(move || format!("L{}", n2.fetch_add(1, Ordering::SeqCst)));
        let ops = sc["ops"].as_array().unwrap();
        let steps = sc["steps"].as_array().unwrap();
        assert_eq!(ops.len(), steps.len());
        for (i, (op, want)) in ops.iter().zip(steps).enumerate() {
            if let Some(at) = op.get("at").and_then(Value::as_u64) {
                now = at;
            }
            let id_of = |x: &Value| match x {
                Value::Number(k) => format!("L{k}"),
                other => other.as_str().unwrap().to_string(),
            };
            let lessee = op.get("lessee").and_then(Value::as_str);
            let ttl = op.get("ttl").map(js_num);
            let got: Result<Value, _> = match op["op"].as_str().unwrap() {
                "cap" => Ok(cs.capacity(now).to_json()),
                "total" => Ok(serde_json::json!(cs.total_slots())),
                "leases" => Ok(Value::Array(
                    cs.leases(now).iter().map(|l| l.to_json()).collect(),
                )),
                "host" => {
                    if let Some(x) = op["host"].get("free") {
                        cs.host_mut().free = js_num(x);
                    }
                    Ok(Value::Null)
                }
                "setLessees" => {
                    cs.set_lessees(
                        op["list"]
                            .as_array()
                            .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
                    );
                    Ok(Value::Null)
                }
                "lease" => {
                    let slots = op.get("slots").map_or(1.0, js_num);
                    cs.lease(
                        lessee,
                        slots,
                        ttl,
                        op.get("meta").cloned().unwrap_or(Value::Null),
                        now,
                    )
                    .map(|v| v.to_json())
                }
                "renew" => {
                    let epoch = js_num(&want["epoch"]);
                    cs.renew(&id_of(&op["lease"]), epoch, lessee, ttl, now)
                        .map(|v| v.to_json())
                }
                "release" => {
                    let epoch = js_num(&want["epoch"]);
                    cs.release(&id_of(&op["lease"]), epoch, lessee, now)
                        .map(|(id, e)| serde_json::json!({ "released": true, "leaseId": id, "epoch": e }))
                }
                other => panic!("unknown op {other}"),
            };
            let at = format!("{name} step {i} {op}");
            match got {
                Ok(v) => assert_eq!(Some(&v), want.get("ok"), "{at}"),
                Err(e) => {
                    assert_eq!(Some(e.message.as_str()), want["err"].as_str(), "{at}");
                    assert_eq!(e.code.js(), want["code"].as_str(), "{at}");
                    errors_checked += 1;
                }
            }
            let evs: Vec<Value> = cs
                .take_events()
                .iter()
                .map(|e| serde_json::json!([e.name(), e.view().to_json()]))
                .collect();
            events_checked += evs.len();
            assert_eq!(Value::Array(evs), want["events"], "{at} events");
            steps_checked += 1;
        }
    }
    assert!(
        steps_checked >= 70 && errors_checked >= 20 && events_checked >= 15,
        "{steps_checked} {errors_checked} {events_checked}"
    );
}

#[test]
fn shard_index_matches_js_storage_node() {
    use serde_json::json;
    use xmbl_storage_compute::shard_index::{shard_id, ShardIndex, ShardMeta};
    let vec = v(include_str!("vectors/shard_index.json"));
    let s = |x: &Value| x.as_str().map(String::from);
    let (mut steps, mut errs) = (0, 0);
    for sc in vec["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let o = &sc["opts"];
        let mut ix = ShardIndex::new(
            o.get("capacity")
                .and_then(Value::as_u64)
                .unwrap_or(1_000_000),
            o.get("acceptPeerPuts") == Some(&Value::Bool(true)),
            o.get("writers")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
        );
        for (i, (op, want)) in sc["ops"]
            .as_array()
            .unwrap()
            .iter()
            .zip(sc["steps"].as_array().unwrap())
            .enumerate()
        {
            let at = format!("{name} step {i} {op}");
            let writer = op.get("writer").and_then(Value::as_str);
            let rf = op.get("ref").and_then(Value::as_str);
            let got: Result<Value, String> = match op["op"].as_str().unwrap() {
                "store" | "legacy" => {
                    let data = stream(op["data"].as_str().unwrap(), u(&op["size"]));
                    let id = shard_id(op["index"].as_u64().unwrap(), &data);
                    if op["op"] == "legacy" {
                        ix.restore(ShardMeta {
                            shard_id: id.clone(),
                            size: data.len() as u64,
                            refs: None,
                        });
                        Ok(json!(id))
                    } else {
                        ix.store(&id, data.len() as u64, writer, rf)
                            .map(|_| json!(id))
                    }
                }
                "unref" => {
                    let r = ix.unref(op["id"].as_str().unwrap(), writer, rf);
                    let mut j =
                        json!({ "shardId": r.shard_id, "deleted": r.deleted, "refs": r.refs });
                    if r.missing {
                        j["missing"] = json!(true);
                    }
                    Ok(j)
                }
                "list" => {
                    // absent writer = "self"; null = every writer
                    let w = match op.get("writer") {
                        None => Some("self"),
                        Some(x) => x.as_str(),
                    };
                    let limit = op.get("limit").map(js_num);
                    let after = op.get("after").and_then(s);
                    let l = ix.list(w, rf, after.as_deref(), limit);
                    Ok(
                        json!({ "shards": l.shards.iter().map(|x| json!({ "shardId": x.shard_id, "size": x.size, "refs": x.refs })).collect::<Vec<_>>(), "next": l.next }),
                    )
                }
                "assertWriter" => ix
                    .assert_writer(op["peer"].as_str().unwrap())
                    .map(|_| Value::Null),
                "setWriters" => {
                    ix.set_writers(
                        op["list"]
                            .as_array()
                            .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
                    );
                    Ok(Value::Null)
                }
                other => panic!("op {other}"),
            };
            match got {
                Ok(v) => assert_eq!(Some(&v), want.get("ok"), "{at}"),
                Err(e) => {
                    assert_eq!(Some(e.as_str()), want["err"].as_str(), "{at}");
                    errs += 1;
                }
            }
            assert_eq!(ix.used(), want["used"].as_u64().unwrap(), "{at} used");
            assert_eq!(ix.len() as u64, want["held"].as_u64().unwrap(), "{at} held");
            steps += 1;
        }
    }
    assert!(steps >= 70 && errs >= 4, "{steps} {errs}");
}

#[test]
fn peer_breaker_matches_js_storage_node() {
    use serde_json::json;
    use xmbl_storage_compute::shard_index::{iso8601_ms, PeerBreaker, PeerDownError};
    let vec = v(include_str!("vectors/shard_index.json"));
    for c in vec["iso"].as_array().unwrap() {
        assert_eq!(
            iso8601_ms(c["ms"].as_f64().unwrap() as u64),
            c["iso"].as_str().unwrap()
        );
    }
    let b = &vec["breaker"];
    let mut br = PeerBreaker::new(b["downForMs"].as_u64().unwrap());
    let mut now = b["start"].as_u64().unwrap();
    let ops = b["ops"].as_array().unwrap();
    let steps = b["steps"].as_array().unwrap();
    assert!(ops.len() >= 18);
    for (i, (op, want)) in ops.iter().zip(steps).enumerate() {
        if let Some(t) = op.get("at").and_then(Value::as_u64) {
            now = t;
        }
        assert_eq!(now, want["now"].as_u64().unwrap());
        let at = format!("breaker step {i} {op}");
        let peer = op["peer"].as_str().unwrap_or("");
        let got: Result<Value, (String, Option<u64>)> = match op["op"].as_str().unwrap() {
            // the network under test refuses every dial
            "call" => br
                .check(peer, now)
                .map_err(|e: PeerDownError| (e.to_string(), Some(e.until)))
                .and_then(|_| {
                    br.record_failure(peer, now, "dial refused", false, false);
                    Err(("dial refused".to_string(), None))
                }),
            "abort" => br
                .check(peer, now)
                .map_err(|e| (e.to_string(), Some(e.until)))
                .and_then(|_| {
                    br.record_failure(peer, now, "caller gave up", false, true);
                    Err(("caller gave up".to_string(), None))
                }),
            "down" => Ok(br.peer_down(peer, now).map_or(
                Value::Null,
                |d| json!({ "until": d.until, "error": d.error }),
            )),
            "downs" => Ok(Value::Array(
                br.down_peers(now)
                    .into_iter()
                    .map(|(p, d)| json!({ "peer": p, "until": d.until, "error": d.error }))
                    .collect(),
            )),
            "up" => {
                br.mark_up(peer);
                Ok(Value::Null)
            }
            other => panic!("op {other}"),
        };
        match got {
            Ok(v) => assert_eq!(Some(&v), want.get("ok"), "{at}"),
            Err((msg, until)) => {
                assert_eq!(Some(msg.as_str()), want["err"].as_str(), "{at}");
                assert_eq!(until.is_some(), want["peerDown"] == true, "{at}");
                assert_eq!(until, want["until"].as_u64(), "{at}");
                if until.is_some() {
                    assert_eq!(want["code"], PeerDownError::CODE);
                }
            }
        }
    }
}

mod object_store_parity {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use xmbl_storage_compute::object_store::{
        base64_decode_lenient, base64_encode, owner_address, ChunkBackend, ManifestSigner,
        ObjectStore, StoredObject,
    };

    /// The generator's backend: keeps blobs, answers each put with `{ at: "node-<id[..6]>" }`, logs `(id, ref)`.
    #[derive(Default)]
    struct Mem {
        blobs: HashMap<String, Vec<u8>>,
        puts: Vec<(String, Option<String>)>,
    }
    impl ChunkBackend for Mem {
        fn put(&mut self, id: &str, blob: &[u8], r: Option<&str>) -> Result<Option<Value>, String> {
            self.blobs.insert(id.to_string(), blob.to_vec());
            self.puts.push((id.to_string(), r.map(String::from)));
            Ok(Some(json!({ "at": format!("node-{}", &id[..6]) })))
        }
        fn get(&mut self, id: &str, _p: Option<&Value>) -> Result<Option<Vec<u8>>, String> {
            Ok(self.blobs.get(id).cloned())
        }
    }
    /// The generator's signer: sha256("sig|" ‖ bytes).
    struct Sig(String);
    impl ManifestSigner for Sig {
        fn public_key(&self) -> String {
            self.0.clone()
        }
        fn sign(&self, m: &[u8]) -> Result<String, String> {
            Ok(sig_of(m))
        }
    }
    fn sig_of(m: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(b"sig|");
        h.update(m);
        hex::encode(h.finalize())
    }
    fn verify(m: &[u8], sig: &str, _pk: &str) -> bool {
        sig == sig_of(m)
    }

    fn fixture() -> (Value, Vec<u8>, Vec<u8>, ObjectStore<Mem>) {
        let vec = v(include_str!("vectors/object_store.json"));
        let mut v1 = stream("object v1", 9000);
        v1.extend(stream("object v1", 2000));
        let mut v2 = v1[..4000].to_vec();
        v2.extend(b"an edit in the middle");
        v2.extend(&v1[4100..]);
        v2.extend(stream("appended", 700));
        let c = &vec["cdc"];
        let cdc = CdcOptions {
            min: u(&c["min"]),
            avg: u(&c["avg"]),
            max: u(&c["max"]),
        };
        let mut store = ObjectStore::new(Mem::default(), cdc);
        store.tries = 1;
        for (id, b) in vec["blobs"].as_object().unwrap() {
            store
                .backend
                .blobs
                .insert(id.clone(), base64_decode_lenient(b.as_str().unwrap()));
        }
        (vec, v1, v2, store)
    }

    #[test]
    fn rust_reads_objects_js_stored() {
        let (vec, v1, v2, mut store) = fixture();
        for (k, want) in [("o1", &v1), ("o2", &v2), ("empty", &Vec::new())] {
            let o = StoredObject::from_json(&vec[k]).unwrap();
            assert_eq!(
                &store.get_object(&o, &verify).unwrap(),
                want,
                "{k} get_object"
            );
            let streamed: Vec<u8> = store
                .get_stream(&o, &verify)
                .unwrap()
                .map(|r| r.unwrap())
                .collect::<Vec<_>>()
                .concat();
            assert_eq!(&streamed, want, "{k} get_stream");
            assert_eq!(
                base64_encode(&o.object_key),
                vec[k]["objectKey"].as_str().unwrap()
            );
        }
        assert!(vec["o1"]["manifest"]["chunks"].as_array().unwrap().len() >= 20);
    }

    #[test]
    fn rust_new_generation_over_a_js_base_reuses_what_js_reuses() {
        let (vec, v1, v2, mut store) = fixture();
        let o1 = StoredObject::from_json(&vec["o1"]).unwrap();
        let js2 = StoredObject::from_json(&vec["o2"]).unwrap();
        store.backend.blobs.clear();
        let signer = Sig(o1.public_key.clone());
        let mut src: &[u8] = &v2;
        let r2 = store
            .put_stream(&signer, &mut src, Some(&o1), Some("gen2"))
            .unwrap();
        assert_eq!(
            r2.manifest["chunks"], js2.manifest["chunks"],
            "same chunk ids and sizes as the JS generation"
        );
        assert_eq!(r2.stats, js2.stats);
        assert_eq!(
            r2.placements, js2.placements,
            "base placements carried, new ones recorded"
        );
        assert_eq!(r2.manifest["size"], js2.manifest["size"]);
        assert_eq!(r2.manifest["owner"], js2.manifest["owner"]);
        assert_eq!(r2.object_key, o1.object_key);
        let js_puts: Vec<(String, Option<String>)> = vec["puts2"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p[0].as_str().unwrap().to_string(),
                    p[1].as_str().map(String::from),
                )
            })
            .collect();
        let mut got = store.backend.puts.clone();
        let mut want = js_puts.clone();
        got.sort();
        want.sort();
        assert_eq!(
            got, want,
            "uploads exactly the chunks JS uploads, with the ref"
        );
        for (id, _) in &js_puts {
            assert_eq!(
                base64_encode(&store.backend.blobs[id]),
                vec["blobs"][id].as_str().unwrap(),
                "blob {id} byte-identical"
            );
        }
        // the Rust object reads back through Rust, once the base's blobs are there too
        for (id, b) in vec["blobs"].as_object().unwrap() {
            store
                .backend
                .blobs
                .entry(id.clone())
                .or_insert_with(|| base64_decode_lenient(b.as_str().unwrap()));
        }
        assert_eq!(store.get_object(&r2, &verify).unwrap(), v2);
        let _ = v1;
    }

    #[test]
    fn rust_fresh_put_is_js_shaped_and_round_trips() {
        let (vec, v1, _, store) = fixture();
        let mut n = 0u8;
        let mut store = store.with_random(move |b| {
            for x in b.iter_mut() {
                n = n.wrapping_add(37);
                *x = n;
            }
        });
        store = store.with_clock(|| 1_700_000_000_123);
        let o1 = StoredObject::from_json(&vec["o1"]).unwrap();
        let signer = Sig(o1.public_key.clone());
        let r = store.put_object(&signer, &v1, None, None).unwrap();
        let mut keys: Vec<&String> = r.manifest.as_object().unwrap().keys().collect();
        keys.sort();
        let mut js_keys: Vec<&String> = o1.manifest.as_object().unwrap().keys().collect();
        js_keys.sort();
        assert_eq!(keys, js_keys);
        assert_eq!(r.manifest["owner"], o1.manifest["owner"]);
        assert_eq!(r.manifest["size"], o1.manifest["size"]);
        assert_eq!(r.manifest["created"], json!(1_700_000_000_123u64));
        assert_eq!(
            r.manifest["chunks"].as_array().unwrap().len(),
            o1.manifest["chunks"].as_array().unwrap().len()
        );
        assert_eq!(r.stats.chunks, o1.stats.chunks);
        assert_eq!(r.stats.unique, o1.stats.unique);
        assert_eq!(store.get_object(&r, &verify).unwrap(), v1);
        let streamed: Vec<u8> = store
            .get_stream(&r, &verify)
            .unwrap()
            .map(|x| x.unwrap())
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(streamed, v1);
    }

    #[test]
    fn refusals_match_js() {
        let (vec, v1, _, mut store) = fixture();
        let e = &vec["errs"];
        let o1 = StoredObject::from_json(&vec["o1"]).unwrap();
        let mut bad = o1.clone();
        bad.signature = "f".repeat(64);
        assert_eq!(
            store.get_object(&bad, &verify).err().as_deref(),
            e["badSignature"].as_str()
        );
        let mut bad = o1.clone();
        bad.manifest["owner"] = json!(format!("xmb{}", "0".repeat(40)));
        assert_eq!(
            store.get_object(&bad, &verify).err().as_deref(),
            e["otherOwner"].as_str()
        );
        let mut bad = o1.clone();
        bad.object_key.truncate(31);
        assert_eq!(
            store.get_object(&bad, &verify).err().as_deref(),
            e["shortKey"].as_str()
        );
        let c0 = o1.manifest["chunks"][0]["id"].as_str().unwrap().to_string();
        let saved = store.backend.blobs[&c0].clone();
        store.backend.blobs.get_mut(&c0).unwrap().push(0);
        assert_eq!(
            store.get_object(&o1, &verify).err().as_deref(),
            e["corruptChunk"].as_str()
        );
        assert_eq!(
            store
                .get_stream(&o1, &verify)
                .unwrap()
                .next()
                .unwrap()
                .err()
                .as_deref(),
            e["corruptChunk"].as_str()
        );
        store.backend.blobs.remove(&c0);
        assert_eq!(
            store.get_object(&o1, &verify).err().as_deref(),
            e["missingChunk"].as_str()
        );
        store.backend.blobs.insert(c0, saved);
        let mut base = o1.clone();
        base.object_key = vec![0; 16];
        let signer = Sig(o1.public_key.clone());
        assert_eq!(
            store
                .put_object(&signer, &v1, Some(&base), None)
                .err()
                .as_deref(),
            e["badBase"].as_str()
        );
    }

    #[test]
    fn owner_addresses_match_identity_derive_address() {
        let (vec, ..) = fixture();
        let owners = vec["owners"].as_array().unwrap();
        assert!(owners.len() >= 10);
        for o in owners {
            let k = o["key"].as_str().unwrap();
            assert_eq!(
                hex::encode(base64_decode_lenient(k)),
                o["bytes"].as_str().unwrap(),
                "decode {k:?}"
            );
            assert_eq!(
                owner_address(k).as_deref(),
                o["owner"].as_str(),
                "owner of {k:?}"
            );
        }
    }
}
