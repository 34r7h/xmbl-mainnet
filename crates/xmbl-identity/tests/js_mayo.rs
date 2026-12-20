//! MAYO-1, the address and the keystore against the JS node's own code (tests/js_mayo.mjs: signer.js over the
//! committed WASM artifact, Identity, agent-keystore.js). Keys and signatures cross in both directions. Needs node and
//! the monorepo's packages; without them the test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
#![cfg(feature = "mayo")]

use base64::Engine as _;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::keystore::{decrypt_secret, Record};
use xmbl_identity::{address_of, derive_address, mayo};

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = here.join("../..");
        let ok = root.join("packages/identity/mayo-cube/mayo.wasm").exists()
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
            .arg(here.join("tests/js_mayo.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn node");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert!(
                out.read_line(&mut line).unwrap() > 0,
                "js exited before ready"
            );
            if serde_json::from_str::<Value>(&line).is_ok_and(|v| v["ready"] == json!(true)) {
                break;
            }
        }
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
        loop {
            let mut line = String::new();
            assert!(self.out.read_line(&mut line).unwrap() > 0, "js exited");
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v["id"] == json!(self.seq) {
                    assert_eq!(v["ok"], json!(true), "js {req}: {v}");
                    return v;
                }
            }
        }
    }

    fn verify(&mut self, msg: &[u8], sig: &str, pk: &str) -> bool {
        self.call(json!({ "op": "verify", "msg": b64(msg), "sig": sig, "pk": pk }))["valid"]
            .as_bool()
            .unwrap()
    }
    fn sign(&mut self, msg: &[u8], sk: &str) -> String {
        self.call(json!({ "op": "sign", "msg": b64(msg), "sk": sk }))["sig"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

impl Drop for Js {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn flip(b64s: &str, at: usize) -> String {
    let mut b = unb64(b64s);
    b[at] ^= 1;
    b64(&b)
}

fn messages() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"xmbl-signing-self-test:xmb0000".to_vec(),
        "{\"amount\":1,\"memo\":\"caf\u{e9} \u{1f9ca}\"}"
            .as_bytes()
            .to_vec(),
        (0..100_000u32).map(|i| (i * 31 % 251) as u8).collect(),
    ]
}

#[test]
fn rust_and_js_sign_for_each_other() {
    let Some(mut js) = Js::start() else { return };

    // A JS key: JS signs, Rust verifies; Rust signs with the JS secret, JS verifies under the JS public key.
    let k = js.call(json!({ "op": "keygen" }));
    let (pk, sk) = (
        k["publicKey"].as_str().unwrap(),
        k["privateKey"].as_str().unwrap(),
    );
    assert_eq!(unb64(pk).len(), mayo::PUBLIC_KEY_BYTES);
    assert_eq!(unb64(sk).len(), mayo::SECRET_KEY_BYTES);
    assert_eq!(address_of(pk).unwrap().0, k["address"].as_str().unwrap());
    let mut n = 0;
    for m in messages() {
        let js_sig = js.sign(&m, sk);
        assert_eq!(unb64(&js_sig).len(), mayo::SIGNATURE_BYTES);
        assert!(mayo::verify_b64(&m, &js_sig, pk), "rust verifies js");
        assert!(!mayo::verify_b64(&m, &flip(&js_sig, 7), pk));
        assert!(!mayo::verify_b64(&m, &js_sig, &flip(pk, 3)));
        let rs_sig = mayo::sign_b64(&m, sk).unwrap();
        assert!(js.verify(&m, &rs_sig, pk), "js verifies rust");
        assert!(!js.verify(&m, &flip(&rs_sig, 200), pk));
        let mut m2 = m.clone();
        m2.push(0);
        assert!(!js.verify(&m2, &rs_sig, pk));
        assert!(!mayo::verify_b64(&m2, &js_sig, pk));
        n += 1;
    }
    assert_eq!(n, 4);

    // A Rust key: the same, the other way round.
    let (rpk, rsk) = mayo::keypair().unwrap();
    let (rpk, rsk) = (b64(&rpk), b64(&rsk));
    let addr = js.call(json!({ "op": "address", "pk": rpk }))["address"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(addr, derive_address(&unb64(&rpk)).0);
    for m in messages() {
        assert!(js.verify(&m, &mayo::sign_b64(&m, &rsk).unwrap(), &rpk));
        assert!(mayo::verify_b64(&m, &js.sign(&m, &rsk), &rpk));
    }
    // Neither verifies a signature under the other key.
    let m = b"cross";
    assert!(!js.verify(m, &mayo::sign_b64(m, &rsk).unwrap(), pk));
    assert!(!mayo::verify_b64(m, &js.sign(m, sk), &rpk));
}

#[test]
fn rust_opens_the_js_keystore() {
    let Some(mut js) = Js::start() else { return };
    let dir = std::env::temp_dir().join(format!("xmbl-ks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let master_hex = "0f".repeat(32);
    let master: [u8; 32] = [0x0f; 32];

    // An envelope sealed by JS opens in Rust, and only under its own key and agent id.
    let env = js.call(json!({ "op": "encrypt", "plaintext": "c2VjcmV0", "master": master_hex, "agent_id": "agent-x" }))
        ["envelope"]
        .clone();
    assert_eq!(
        decrypt_secret(&env, &master, "agent-x").unwrap(),
        "c2VjcmV0"
    );
    assert!(decrypt_secret(&env, &master, "agent-y").is_err());
    assert!(decrypt_secret(&env, &[0x0e; 32], "agent-x").is_err());
    let mut bad = env.clone();
    bad["ct"] = json!(flip(env["ct"].as_str().unwrap(), 0));
    assert!(decrypt_secret(&bad, &master, "agent-x").is_err());

    // A whole record the JS keystore wrote: Rust reads it, opens its secret, and signs as it.
    let path = dir.join("node-a/xmbl.json");
    let id = js.call(json!({ "op": "ensure_at_path", "path": path, "master": master_hex }));
    let rec = Record::read(&path).unwrap();
    assert_eq!(rec.agent_id, "node-a");
    assert_eq!(rec.public_key, id["publicKey"].as_str().unwrap());
    assert_eq!(rec.address().unwrap(), id["address"].as_str().unwrap());
    assert!(rec.address_consistent());
    let sk = rec.secret_key(&master).unwrap();
    assert_eq!(sk, id["privateKey"].as_str().unwrap());
    assert!(rec.secret_key(&[1; 32]).is_err());
    let probe = format!("xmbl-signing-self-test:{}", rec.address().unwrap());
    let sig = mayo::sign_b64(probe.as_bytes(), &sk).unwrap();
    assert!(js.verify(probe.as_bytes(), &sig, &rec.public_key));
    let _ = std::fs::remove_dir_all(&dir);
}
