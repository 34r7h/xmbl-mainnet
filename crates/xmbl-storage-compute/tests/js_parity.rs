//! Parity with the JS reference. Every vector under `tests/vectors/` was produced by running the JS package
//! (`node scripts/gen-rust-vectors.mjs`); these tests demand byte-identical output from the Rust port.
use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_storage_compute::cdc::{chunk_cdc, gear, CdcOptions};
use xmbl_storage_compute::chunk_crypto::*;
use xmbl_storage_compute::placement::{choose, Candidate};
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
        let js: Vec<Vec<u8>> = rows.as_array().unwrap().iter().map(|r| r.as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u8).collect()).collect();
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
        assert_eq!(data, stream(&format!("rs|{k}|{m}|{len}"), len), "stream generator agrees with JS");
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
            let shards: Vec<Option<Vec<u8>>> = (0..n).map(|i| if mask & (1 << i) != 0 { None } else { Some(js[i].clone()) }).collect();
            if lost <= m {
                assert_eq!(rs.decode(&shards, len).unwrap(), data, "decode k={k} m={m} mask={mask:b}");
                assert_eq!(rs.reconstruct(&shards).unwrap(), js, "reconstruct k={k} m={m} mask={mask:b}");
            } else {
                let e = rs.decode(&shards, len).unwrap_err();
                assert!(matches!(e, RsError::Unrecoverable { .. }));
                assert!(e.to_string().contains("unrecoverable"));
            }
            patterns += 1;
        }
    }
    assert_eq!(patterns, expected, "every loss pattern of every case was checked");
    assert_eq!(expected, 17_366);
}

#[test]
fn reed_solomon_rejects_bad_params_like_js() {
    assert_eq!(ReedSolomon::new(0, 1).unwrap_err().to_string(), "reed-solomon: invalid parameters k=0, m=1 (need integers 1<=k, 0<=m, k+m<=255)");
    assert!(ReedSolomon::new(200, 56).is_err());
    assert!(ReedSolomon::new(200, 55).is_ok());
}

#[test]
fn fastcdc_gear_and_cut_points_match_js() {
    let vec = v(include_str!("vectors/cdc.json"));
    let js_gear: Vec<u32> = vec["gear"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
    assert_eq!(gear().to_vec(), js_gear);
    let buf = stream("cdc", 1 << 20);
    for run in vec["runs"].as_array().unwrap() {
        let o = &run["opts"];
        let opts = if o.as_object().unwrap().is_empty() { CdcOptions::default() } else { CdcOptions { min: u(&o["min"]), avg: u(&o["avg"]), max: u(&o["max"]) } };
        let input = match run.get("prefix") { Some(p) => &buf[..u(p)], None => &buf[..] };
        let lens: Vec<usize> = chunk_cdc(input, opts).unwrap().iter().map(|c| c.len()).collect();
        let js: Vec<usize> = run["lens"].as_array().unwrap().iter().map(u).collect();
        assert_eq!(lens, js, "cut points for {opts:?}");
        assert_eq!(lens.iter().sum::<usize>(), input.len());
    }
    assert!(chunk_cdc(&buf, CdcOptions { min: 10, avg: 5, max: 20 }).is_err());
    assert!(chunk_cdc(&[], CdcOptions::default()).unwrap().is_empty());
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
        assert!(gcm_open(&key, &bad, &[]).unwrap_err().contains("authentication tag mismatch"));
    }
    assert_eq!(gcm_open(&[0; 32], &[0; 27], &[]).unwrap_err(), "decryption failed: blob too short");
    // index key + AAD-bound blob sealed by JS, opened by Rust
    let ik = derive_index_key(&ok);
    assert_eq!(ik.to_vec(), h(&vec["indexKey"]));
    let ix = &vec["index"];
    let aad = ix["aad"].as_str().unwrap().as_bytes();
    let blob = h(&ix["blob"]);
    assert_eq!(gcm_open(&ik, &blob, aad).unwrap(), ix["pt"].as_str().unwrap().as_bytes());
    assert!(gcm_open(&ik, &blob, b"obj-2").is_err(), "wrong AAD must fail");
    let mut n = [0u8; 12];
    n.copy_from_slice(&h(&ix["nonce"]));
    assert_eq!(gcm_seal(&ik, &n, ix["pt"].as_str().unwrap().as_bytes(), aad), blob);
}

#[test]
fn canonical_json_matches_js() {
    let vec = v(include_str!("vectors/chunk_crypto.json"));
    for c in vec["canon"].as_array().unwrap() {
        assert_eq!(canonical_json(&c["value"]), c["canonical"].as_str().unwrap());
    }
}

#[test]
fn placement_choice_matches_js() {
    let vec = v(include_str!("vectors/placement.json"));
    let cands: Vec<Candidate> = vec["cands"].as_array().unwrap().iter()
        .map(|c| Candidate { peer: c["peer"].as_str().unwrap().into(), free: c["free"].as_u64().unwrap(), domain: c["domain"].as_str().unwrap().into() })
        .collect();
    for c in vec["cases"].as_array().unwrap() {
        let used: Vec<&str> = c["used"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        let got = choose(&cands, u(&c["n"]), &used);
        match &c["error"] {
            Value::String(e) => assert_eq!(&got.unwrap_err(), e),
            _ => {
                let js: Vec<&str> = c["picked"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
                assert_eq!(got.unwrap().iter().map(|c| c.peer.as_str()).collect::<Vec<_>>(), js, "n={} used={used:?}", c["n"]);
            }
        }
    }
}

#[test]
fn probe_proof_matches_js() {
    let vec = v(include_str!("vectors/probe.json"));
    for c in vec["cases"].as_array().unwrap() {
        assert_eq!(probe_proof(&h(&c["nonce"]), &h(&c["data"])), c["proof"].as_str().unwrap());
    }
}
