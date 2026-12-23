//! BFV parity with the JS node's own `bfv.js` (`tests/js_bfv.mjs`): from the same seeded byte stream, both sides
//! generate the same keys and the same ciphertexts, coefficient for coefficient; each decrypts what the other
//! encrypted to the same values and noise budget; and the homomorphic operations agree on the same inputs. Needs
//! node and the monorepo's packages; without them the test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes that a
//! failure.
use num_bigint::BigInt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::bfv::{self, Entropy, KeySet, PublicKey, RlkDigit, SecretKey, N};

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ok = here.join("../../packages/identity/src/bfv.js").exists()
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
            .arg(here.join("tests/js_bfv.mjs"))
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

fn p(poly: &[BigInt]) -> Value {
    Value::Array(poly.iter().map(|x| json!(x.to_str_radix(16))).collect())
}
fn u(v: &Value) -> Vec<BigInt> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| BigInt::parse_bytes(x.as_str().unwrap().as_bytes(), 16).unwrap())
        .collect()
}
fn c(ct: &[Vec<BigInt>]) -> Value {
    Value::Array(ct.iter().map(|x| p(x)).collect())
}
fn uc(v: &Value) -> Vec<Vec<BigInt>> {
    v.as_array().unwrap().iter().map(u).collect()
}
fn rlk_json(k: &KeySet) -> Value {
    Value::Array(
        k.rlk
            .iter()
            .map(|r| json!({ "b": p(&r.b), "a": p(&r.a) }))
            .collect(),
    )
}
fn pk_json(pk: &PublicKey) -> Value {
    json!({ "b": p(&pk.b), "a": p(&pk.a) })
}
fn dec(v: &Value) -> Vec<BigInt> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().parse().unwrap())
        .collect()
}
fn strs(v: &[BigInt]) -> Value {
    Value::Array(v.iter().map(|x| json!(x.to_string())).collect())
}

#[test]
fn bfv_keys_ciphertexts_and_operations_match_js() {
    let Some(mut js) = Js::start() else { return };
    let seed = "7862666b657973";
    // Keys: byte-identical from the same stream.
    let rk = bfv::key_gen(&mut Stream::new(seed));
    let jk = js.call(json!({ "op": "keygen", "seed": seed }));
    assert_eq!(u(&jk["sk"]), rk.sk.s, "secret key");
    assert_eq!(u(&jk["pk"]["b"]), rk.pk.b, "public key b");
    assert_eq!(u(&jk["pk"]["a"]), rk.pk.a, "public key a");
    assert_eq!(jk["rlk"], rlk_json(&rk), "relinearization key");
    // A secret is ternary, as the parameter set assumes.
    let q = bfv::q();
    assert!(rk
        .sk
        .s
        .iter()
        .all(|x| *x == BigInt::from(0) || *x == BigInt::from(1) || *x == q - 1));
    let sk_j = json!(p(&rk.sk.s));
    let rlk = rk.rlk_digits();

    let t = bfv::t().clone();
    let cases: Vec<(bool, Vec<BigInt>)> = vec![
        (false, vec![BigInt::from(1234)]),
        (false, vec![BigInt::from(-5)]),
        (false, vec![&t + 9]),
        (
            true,
            (0..N as i64)
                .map(|i| BigInt::from(i * 31 % 65537))
                .collect(),
        ),
        (
            true,
            vec![BigInt::from(3), BigInt::from(65536), BigInt::from(-1)],
        ),
    ];
    let mut cts = Vec::new();
    for (i, (batch, values)) in cases.iter().enumerate() {
        let s = format!("{seed}{i:02x}");
        let rc = if *batch {
            bfv::encrypt_vec(&rk.pk, values, &mut Stream::new(&s))
        } else {
            bfv::encrypt_int(&rk.pk, &values[0], &mut Stream::new(&s))
        };
        let jc = js.call(json!({ "op": "encrypt", "seed": s, "pk": pk_json(&rk.pk), "values": strs(values), "batch": batch }));
        assert_eq!(uc(&jc["ct"]), rc, "ciphertext {i}");
        // Each side decrypts the other's (here the same) ciphertext to the same values, raw plaintext and budget.
        let jd = js.call(json!({ "op": "decrypt", "sk": sk_j, "ct": c(&rc), "batch": batch }));
        let rv = if *batch {
            bfv::decrypt_vec(&rk.sk, &rc)
        } else {
            vec![bfv::decrypt_int(&rk.sk, &rc)]
        };
        assert_eq!(dec(&jd["values"]), rv, "decrypt {i}");
        assert_eq!(
            u(&jd["raw"]),
            bfv::decrypt(&rk.sk, &rc),
            "raw plaintext {i}"
        );
        assert_eq!(
            jd["budget"].as_u64().unwrap(),
            bfv::noise_budget(&rk.sk, &rc),
            "budget {i}"
        );
        let want: Vec<BigInt> = values.iter().map(|v| ((v % &t) + &t) % &t).collect();
        assert_eq!(&rv[..want.len()], &want[..], "round trip {i}");
        cts.push(rc);
    }

    // Unseeded: keys and ciphertexts minted on one side open on the other.
    let os = bfv::key_gen(&mut bfv::OsEntropy);
    let jk2 = js.call(json!({ "op": "keygen", "seed": "00" }));
    let jsk = SecretKey { s: u(&jk2["sk"]) };
    let jpk = PublicKey {
        b: u(&jk2["pk"]["b"]),
        a: u(&jk2["pk"]["a"]),
    };
    let rc = bfv::encrypt_int(&jpk, &BigInt::from(4242), &mut bfv::OsEntropy);
    let jd = js.call(json!({ "op": "decrypt", "sk": jk2["sk"], "ct": c(&rc), "batch": false }));
    assert_eq!(jd["values"], json!(["4242"]));
    let jc = js.call(json!({ "op": "encrypt", "seed": "01", "pk": pk_json(&os.pk), "values": ["777"], "batch": false }));
    assert_eq!(bfv::decrypt_int(&os.sk, &uc(&jc["ct"])), BigInt::from(777));
    assert_eq!(bfv::decrypt_int(&jsk, &rc), BigInt::from(4242));

    // The key-free operations on the same inputs.
    let (x, y) = (&cts[0], &cts[3]);
    let m = bfv::encode_batch(&[BigInt::from(2), BigInt::from(5)]);
    let vals = strs(&[BigInt::from(7), BigInt::from(-7), BigInt::from(70000)]);
    let jo = js.call(json!({ "op": "ops", "x": c(x), "y": c(y), "m": p(&m), "rlk": rlk_json(&rk), "values": vals }));
    let mul = bfv::mul_cipher(x, y, Some(&rlk));
    assert_eq!(uc(&jo["add"]), bfv::add_cipher(x, y), "add");
    assert_eq!(uc(&jo["sub"]), bfv::sub_cipher(x, y), "sub");
    assert_eq!(uc(&jo["addPlain"]), bfv::add_plain(x, &m), "addPlain");
    assert_eq!(uc(&jo["mulPlain"]), bfv::mul_plain(x, &m), "mulPlain");
    assert_eq!(uc(&jo["mul"]), mul, "mul");
    assert_eq!(
        uc(&jo["mul3"]),
        bfv::mul_cipher(x, y, None::<&[RlkDigit]>),
        "mul without rlk"
    );
    assert_eq!(
        u(&jo["recompose"]),
        bfv::recompose(&bfv::decompose(&x[0])),
        "recompose"
    );
    assert_eq!(u(&jo["recompose"]), x[0], "decompose round trip");
    assert_eq!(
        u(&jo["encodeBatch"]),
        bfv::encode_batch(&dec(&vals)),
        "encodeBatch"
    );
    assert_eq!(
        dec(&jo["decodeBatch"]),
        bfv::decode_batch(&m),
        "decodeBatch"
    );
    let (parts, data) = bfv::serialize(x);
    assert_eq!(
        jo["serialize"],
        json!({ "parts": parts, "data": p(&data) }),
        "serialize"
    );
    assert_eq!(bfv::deserialize(parts, &data), *x, "deserialize");
    // Batched products: slot i of ENC(1234)·ENC(v) is 1234·v[i] only in slot arithmetic; the constant-coefficient
    // product of two ints and a batched product of two vectors both decrypt as expected.
    let sq = bfv::mul_cipher(&cts[3], &cts[3], Some(&rlk));
    let got = bfv::decrypt_vec(&rk.sk, &sq);
    for (i, g) in got.iter().enumerate().take(64) {
        let v = BigInt::from(i as i64 * 31 % 65537);
        assert_eq!(*g, &v * &v % &t, "slot {i}");
    }
    assert!(bfv::noise_budget(&rk.sk, &sq) > 0);
}
