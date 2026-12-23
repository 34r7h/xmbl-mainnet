//! FHEW parity with the JS node's own `fhew.js` (`tests/js_fhew.mjs`): from the same seeded byte stream, both sides
//! generate the same keys (the LWE secret, the bootstrapping key and the key-switching key) and the same bit
//! ciphertexts, and every gate (NAND, AND, OR, XOR, NOT, refresh) returns the same ciphertext with the same
//! decryption and noise margin; with fresh randomness, each side decrypts what the other encrypted. Needs node and
//! the monorepo's packages; without them the test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::entropy::{Entropy, OsEntropy};
use xmbl_identity::fhew::{self, Lwe};

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ok = here.join("../../packages/identity/src/fhew.js").exists()
            && Command::new("node")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !ok {
            if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
                panic!("XMBL_INTEROP_REQUIRED=1 but node or the monorepo packages are missing");
            }
            eprintln!("skipping: node or the monorepo packages are missing");
            return None;
        }
        let mut child = Command::new("node")
            .arg(here.join("tests/js_fhew.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn node");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "js exited before ready"
        );
        Some(Js {
            child,
            stdin,
            out,
            seq: 0,
        })
    }

    fn call(&mut self, mut req: Value) -> Value {
        self.seq += 1;
        req["id"] = json!(self.seq);
        writeln!(self.stdin, "{req}").unwrap();
        let mut line = String::new();
        assert!(self.out.read_line(&mut line).unwrap() > 0, "js exited");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], json!(true), "js {}: {v}", req["op"]);
        v
    }
}

impl Drop for Js {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The harness's seeded stream: SHA-256(seed ‖ u32be(counter)) blocks, consumed in order.
struct Stream {
    seed: Vec<u8>,
    ctr: u32,
    buf: Vec<u8>,
}

impl Stream {
    fn new(seed: &str) -> Self {
        Stream {
            seed: hex::decode(seed).unwrap(),
            ctr: 0,
            buf: Vec::new(),
        }
    }
}

impl Entropy for Stream {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            let mut h = Sha256::new();
            h.update(&self.seed);
            h.update(self.ctr.to_be_bytes());
            self.ctr += 1;
            self.buf.extend_from_slice(&h.finalize());
        }
        self.buf.drain(..n).collect()
    }
}

fn digest(vecs: &[&[i64]]) -> String {
    let mut h = Sha256::new();
    for v in vecs {
        for x in *v {
            h.update((*x as u32).to_le_bytes());
        }
    }
    hex::encode(h.finalize())
}

fn lwe_json(ct: &Lwe) -> Value {
    json!({ "a": ct.a, "b": ct.b })
}

fn lwe(v: &Value) -> Lwe {
    Lwe {
        a: v["a"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_i64().unwrap())
            .collect(),
        b: v["b"].as_i64().unwrap(),
    }
}

fn check(name: &str, sk: &[i64], ct: &Lwe, j: &Value, want: u8) {
    assert_eq!(lwe_json(ct)["a"], j["a"], "{name}: a");
    assert_eq!(json!(ct.b), j["b"], "{name}: b");
    let bit = fhew::decrypt_bit(sk, ct);
    assert_eq!(json!(bit), j["bit"], "{name}: decrypted bit");
    assert_eq!(bit, want, "{name}: the bit the gate computes");
    assert_eq!(
        json!(fhew::noise_margin(sk, ct)),
        j["margin"],
        "{name}: noise margin"
    );
}

#[test]
fn fhew_keys_ciphertexts_and_gates_match_js() {
    let Some(mut js) = Js::start() else { return };
    let p = fhew::params();
    let jp = js.call(json!({ "op": "params" }));
    assert_eq!(
        json!({ "N": p.n_ring, "Q": p.q_ring, "n": p.n, "q": p.q, "gadgetBase": p.gadget_base, "gadgetDigits": p.gadget_digits,
                "ksBase": p.ks_base, "ksDigits": p.ks_digits, "eta": p.eta, "sigma": p.sigma }),
        jp["params"],
        "params"
    );

    let seed = "666865776b657973";
    let bits = [0, 1, 1, 0, 0];
    let j = js.call(json!({ "op": "run", "seed": seed, "bits": bits }));
    let mut rng = Stream::new(seed);
    let k = fhew::key_gen(&mut rng);
    assert_eq!(json!(k.sk), j["sk"], "LWE secret");
    assert!(
        k.sk.iter().all(|&x| x == 0 || x == 1) && k.z.iter().all(|&x| x == 0 || x == 1),
        "binary secrets"
    );
    assert_eq!(json!(digest(&[&k.z])), j["z"], "RLWE secret");
    let bsk: Vec<&[i64]> = k
        .bsk
        .iter()
        .flat_map(|rows| rows.iter().flat_map(|r| [&r.a[..], &r.b[..]]))
        .collect();
    assert_eq!(json!(digest(&bsk)), j["bsk"], "bootstrapping key");
    let kb: Vec<[i64; 1]> = k
        .ksk
        .iter()
        .flat_map(|row| row.iter().map(|x| [x.b]))
        .collect();
    let ksk: Vec<&[i64]> = k
        .ksk
        .iter()
        .flatten()
        .zip(&kb)
        .flat_map(|(x, b)| [&x.a[..], &b[..]])
        .collect();
    assert_eq!(json!(digest(&ksk)), j["ksk"], "key-switching key");

    let cts: Vec<Lwe> = bits
        .iter()
        .map(|&b| fhew::encrypt_bit(&k.sk, b, &mut rng))
        .collect();
    for (i, ct) in cts.iter().enumerate() {
        check(
            &format!("encryptBit {i}"),
            &k.sk,
            ct,
            &j["cts"][i],
            bits[i] as u8,
        );
    }
    let (bsk, ksk) = (&k.bsk, &k.ksk);
    let g = &j["gates"];
    check(
        "nand",
        &k.sk,
        &fhew::nand(&cts[0], &cts[1], bsk, ksk),
        &g["nand"],
        1,
    );
    check(
        "and",
        &k.sk,
        &fhew::and(&cts[1], &cts[2], bsk, ksk),
        &g["and"],
        1,
    );
    check(
        "or",
        &k.sk,
        &fhew::or(&cts[0], &cts[3], bsk, ksk),
        &g["or"],
        0,
    );
    check(
        "xor",
        &k.sk,
        &fhew::xor(&cts[2], &cts[4], bsk, ksk),
        &g["xor"],
        1,
    );
    check("not", &k.sk, &fhew::not(&cts[1]), &g["not"], 0);
    check(
        "refresh",
        &k.sk,
        &fhew::refresh(&cts[1], bsk, ksk),
        &g["refresh"],
        1,
    );

    // Fresh randomness: each side decrypts what the other encrypted.
    let sk: Vec<i64> = OsEntropy
        .bytes(fhew::LWE_N)
        .iter()
        .map(|b| i64::from(b & 1))
        .collect();
    let pattern: Vec<i32> = (0..64i32).map(|i| (i * 7 + 3) % 5 % 2).collect();
    let mine: Vec<Lwe> = pattern
        .iter()
        .map(|&b| fhew::encrypt_bit(&sk, b, &mut OsEntropy))
        .collect();
    let jd = js.call(
        json!({ "op": "decrypt", "sk": sk, "cts": mine.iter().map(lwe_json).collect::<Vec<_>>() }),
    );
    assert_eq!(
        jd["bits"],
        json!(pattern),
        "JS decrypts what Rust encrypted"
    );
    let margins: Vec<i64> = mine.iter().map(|c| fhew::noise_margin(&sk, c)).collect();
    assert_eq!(jd["margins"], json!(margins), "noise margins");
    let je = js.call(json!({ "op": "encrypt", "sk": sk, "bits": pattern }));
    let theirs: Vec<u8> = je["cts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| fhew::decrypt_bit(&sk, &lwe(c)))
        .collect();
    assert_eq!(
        theirs,
        pattern.iter().map(|&b| b as u8).collect::<Vec<_>>(),
        "Rust decrypts what JS encrypted"
    );
}
