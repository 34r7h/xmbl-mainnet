//! PQ-Cubic-LWE parity with the JS node's own `cubic-lwe.js` (`tests/js_cubic_lwe.mjs`): from the same seeded byte
//! stream, both sides generate the same keys, bit ciphertexts and KEM ciphertexts with the same shared secret, at the
//! demonstration ring, the mainnet ring, and a modulus past the JS double-precision fast path; decryption, its
//! detail, decapsulation and the ciphertext sum agree; with fresh randomness each side opens what the other sealed.
//! Needs node and the monorepo's packages; without them the test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes
//! that a failure.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::cubic_lwe::{self, Ciphertext, Detail, PublicKey, SecretKey};
use xmbl_identity::entropy::{Entropy, OsEntropy};

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ok = here
            .join("../../packages/identity/src/cubic-lwe.js")
            .exists()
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
            .arg(here.join("tests/js_cubic_lwe.mjs"))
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

fn s(v: &[u64]) -> Value {
    Value::Array(v.iter().map(|x| json!(x.to_string())).collect())
}
fn us(v: &Value) -> Vec<u64> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().parse().unwrap())
        .collect()
}
fn ct_json(c: &Ciphertext) -> Value {
    json!({ "u": s(&c.u), "v": c.v.to_string() })
}
fn ct(v: &Value) -> Ciphertext {
    Ciphertext {
        u: us(&v["u"]),
        v: v["v"].as_str().unwrap().parse().unwrap(),
    }
}
fn detail_json(d: &Detail) -> Value {
    json!({ "bit": d.bit, "d": d.d.to_string(), "half": d.half.to_string(),
            "distToZero": d.dist_to_zero.to_string(), "distToHalf": d.dist_to_half.to_string() })
}

fn seeded_case(js: &mut Js, seed: &str, n: usize, q: u64, secret_bits: usize) {
    let bits = [1u8, 0, 1, 1, 0, 0, 1];
    let j = js.call(json!({ "op": "run", "seed": seed, "n": n, "q": q.to_string(), "bits": bits, "secretBits": secret_bits }));
    let rng = &mut Stream::new(seed);
    let (sk, pk) = cubic_lwe::key_gen(n, q, rng);
    let tag = format!("n={n} q={q}");
    assert_eq!(s(&sk.s), j["s"], "{tag}: secret");
    assert_eq!(
        Value::Array(pk.a.iter().map(|r| s(r)).collect()),
        j["A"],
        "{tag}: matrix A"
    );
    assert_eq!(s(&pk.b), j["b"], "{tag}: b");
    let cts: Vec<Ciphertext> = bits
        .iter()
        .map(|&b| cubic_lwe::encrypt_bit(&pk, b, rng))
        .collect();
    assert_eq!(
        Value::Array(cts.iter().map(ct_json).collect()),
        j["cts"],
        "{tag}: bit ciphertexts"
    );
    let decrypted: Vec<u8> = cts.iter().map(|c| cubic_lwe::decrypt_bit(&sk, c)).collect();
    assert_eq!(decrypted, bits, "{tag}: round trip");
    assert_eq!(json!(decrypted), j["bits"], "{tag}: decrypted bits");
    let details: Vec<Value> = cts
        .iter()
        .map(|c| detail_json(&cubic_lwe::decrypt_bit_detail(&sk, c)))
        .collect();
    assert_eq!(
        Value::Array(details),
        j["details"],
        "{tag}: decryption detail"
    );
    let sum = cubic_lwe::add_ciphertexts(&cts[0], &cts[1], q).unwrap();
    assert_eq!(ct_json(&sum), j["sum"], "{tag}: ciphertext sum");
    assert_eq!(
        cubic_lwe::decrypt_bit(&sk, &sum),
        1,
        "{tag}: the sum decrypts to 1 + 0"
    );
    let (kem, shared) = cubic_lwe::encapsulate(&pk, secret_bits, rng);
    assert_eq!(
        Value::Array(kem.iter().map(ct_json).collect()),
        j["kem"],
        "{tag}: KEM ciphertexts"
    );
    assert_eq!(
        json!(hex::encode(shared)),
        j["shared"],
        "{tag}: shared secret"
    );
    assert_eq!(
        cubic_lwe::decapsulate(&sk, &kem),
        shared,
        "{tag}: decapsulation"
    );
    assert_eq!(j["decap"], j["shared"], "{tag}: JS decapsulation");
    assert_eq!(
        s(&cubic_lwe::sample_ternary(9, q, rng)),
        j["ternary"],
        "{tag}: sampleTernary"
    );
    assert_eq!(
        s(&cubic_lwe::sample_uniform(9, q, rng)),
        j["uniform"],
        "{tag}: sampleUniform"
    );
}

#[test]
fn cubic_lwe_keys_ciphertexts_and_kem_match_js() {
    let Some(mut js) = Js::start() else { return };
    seeded_case(
        &mut js,
        "63756269632d6c7765",
        cubic_lwe::DEFAULT_N,
        cubic_lwe::DEFAULT_Q,
        64,
    );
    seeded_case(
        &mut js,
        "6d61696e6e6574",
        cubic_lwe::MAINNET_N,
        cubic_lwe::DEFAULT_Q,
        256,
    );
    // Past the JS double-precision fast path: its BigInt path, which this matches residue for residue.
    seeded_case(&mut js, "626967", 40, 1_099_511_627_689, 24);

    // Fresh randomness, both directions, at the mainnet ring.
    let (sk, pk): (SecretKey, PublicKey) =
        cubic_lwe::key_gen(cubic_lwe::MAINNET_N, cubic_lwe::DEFAULT_Q, &mut OsEntropy);
    let bits: Vec<u8> = OsEntropy.bytes(40).iter().map(|b| b & 1).collect();
    let mine: Vec<Ciphertext> = bits
        .iter()
        .map(|&b| cubic_lwe::encrypt_bit(&pk, b, &mut OsEntropy))
        .collect();
    let jd = js.call(json!({ "op": "decrypt", "s": s(&sk.s), "q": sk.q.to_string(), "cts": mine.iter().map(ct_json).collect::<Vec<_>>() }));
    assert_eq!(jd["bits"], json!(bits), "JS decrypts what Rust encrypted");
    let details: Vec<Value> = mine
        .iter()
        .map(|c| detail_json(&cubic_lwe::decrypt_bit_detail(&sk, c)))
        .collect();
    assert_eq!(jd["details"], Value::Array(details), "decryption detail");
    let (kem, shared) = cubic_lwe::encapsulate(&pk, 256, &mut OsEntropy);
    let jk = js.call(json!({ "op": "decrypt", "s": s(&sk.s), "q": sk.q.to_string(), "cts": kem.iter().map(ct_json).collect::<Vec<_>>() }));
    assert_eq!(
        jk["decap"],
        json!(hex::encode(shared)),
        "JS decapsulates what Rust encapsulated"
    );
    let pk_json = json!({ "A": pk.a.iter().map(|r| s(r)).collect::<Vec<_>>(), "b": s(&pk.b), "q": pk.q.to_string() });
    let mut req = json!({ "op": "encrypt", "bits": bits, "secretBits": 256 });
    for (k, v) in pk_json.as_object().unwrap() {
        req[k] = v.clone();
    }
    let je = js.call(req);
    let theirs: Vec<u8> = je["cts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| cubic_lwe::decrypt_bit(&sk, &ct(c)))
        .collect();
    assert_eq!(theirs, bits, "Rust decrypts what JS encrypted");
    let jkem: Vec<Ciphertext> = je["kem"].as_array().unwrap().iter().map(ct).collect();
    assert_eq!(
        json!(hex::encode(cubic_lwe::decapsulate(&sk, &jkem))),
        je["shared"],
        "Rust decapsulates what JS encapsulated"
    );

    // The sum refuses mismatched dimensions, with the JS message.
    let short = Ciphertext {
        u: vec![1, 2],
        v: 3,
    };
    let ja =
        js.call(json!({ "op": "add", "a": ct_json(&mine[0]), "b": ct_json(&short), "q": "3329" }));
    assert_eq!(
        json!(cubic_lwe::add_ciphertexts(&mine[0], &short, 3329).unwrap_err()),
        ja["error"]
    );
}
