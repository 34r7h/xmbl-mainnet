//! Settlement sealing against the JS node's own code (tests/js_settlement.mjs): the JS opens every envelope this
//! crate seals and signs for the account inside it, at the address this crate minted; this crate opens an envelope the
//! JS sealed; a tampered authorization fails the JS GCM tag. Releasing, this crate opens the same envelopes (its own
//! and the JS's) and signs with the same bytes and digest as the JS `releaseAndSign`, each side verifies the other's
//! signatures, and from the same seeded byte stream `seal_secret_with` builds the JS `sealSecret` envelope byte for
//! byte. Needs node and the monorepo's packages; without them the
//! test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
#![cfg(feature = "settlement")]

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::entropy::Entropy;
use xmbl_identity::settlement::{
    chain_address, open_secret, release_and_sign, seal_chain_key, seal_key_pair, seal_secret_with,
    verify_release, LwePublicKey, SUPPORTED_CHAINS,
};

/// The seeded stream `seededStream` in tests/seeded_crypto.mjs draws: SHA-256(seed ‖ u32be(counter)) blocks.
struct Stream {
    seed: Vec<u8>,
    ctr: u32,
    buf: Vec<u8>,
}
impl Stream {
    fn new(seed_hex: &str) -> Stream {
        Stream {
            seed: hex::decode(seed_hex).unwrap(),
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

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ok = here.join("../../node_modules/@noble/curves").exists()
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
            .arg(here.join("tests/js_settlement.mjs"))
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

#[test]
fn sealed_keys_open_and_sign_in_js() {
    let Some(mut js) = Js::start() else { return };
    let kp = js.call(json!({ "op": "keygen" }));
    let pk = &kp["pk"];
    let s: Vec<u64> = kp["s"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap())
        .collect();
    let q: u64 = pk["q"]["__bigint__"].as_str().unwrap().parse().unwrap();
    let auth = json!({ "contract": "xc1_abc", "method": "payout", "payout_id": "p-1", "amount": "100", "asset": "USDC", "state_key": null });
    for chain in SUPPORTED_CHAINS {
        let m = seal_chain_key(chain, pk, "XMBLreceiver01", &auth).unwrap();
        assert_eq!(m.envelope["meta"]["chain"], json!(chain));
        assert_eq!(m.envelope["meta"]["address"], json!(m.address));
        let r = js.call(json!({ "op": "release", "chain": chain, "envelope": m.envelope, "payload": "sweep to treasury" }));
        assert_eq!(
            r["address"],
            json!(m.address),
            "{chain}: JS opened a key for a different account"
        );
        assert_eq!(r["publicKey"], json!(m.public_key), "{chain}");
        assert_eq!(r["verified"], json!(true), "{chain}");
        let mine = release_and_sign(chain, &s, q, &m.envelope, b"sweep to treasury").unwrap();
        assert_eq!(
            mine.address, m.address,
            "{chain}: Rust opened a key for a different account"
        );
        assert_eq!(json!(mine.public_key), r["publicKey"], "{chain}");
        assert_eq!(mine.signature, r["signature"], "{chain}: signature");
        assert_eq!(json!(mine.digest), r["digest"], "{chain}: digest");
        let pk_bytes = hex::decode(&mine.public_key).unwrap();
        assert!(
            verify_release(chain, b"sweep to treasury", &r["signature"], &pk_bytes).unwrap(),
            "{chain}"
        );
        assert!(
            !verify_release(chain, b"sweep to attacker", &r["signature"], &pk_bytes).unwrap(),
            "{chain}"
        );
        let jv = js.call(json!({ "op": "verify", "chain": chain, "payload": "sweep to attacker", "signature": mine.signature, "publicKey": mine.public_key }));
        assert_eq!(
            jv["verified"],
            json!(false),
            "{chain}: JS refuses a tampered payload"
        );
        // the JS mints and seals, this crate releases to the same account with the same signature
        let jm = js.call(json!({ "op": "sealChain", "chain": chain, "receiver": "XMBLreceiver01", "authorization": auth }));
        let theirs = release_and_sign(
            chain,
            &s,
            q,
            &jm["envelope"],
            "pay \u{1f4b8} out".as_bytes(),
        )
        .unwrap();
        assert_eq!(
            json!(theirs.address),
            jm["address"],
            "{chain}: Rust opened the JS key to a different account"
        );
        assert_eq!(json!(theirs.public_key), jm["publicKey"], "{chain}");
        let jr = js.call(json!({ "op": "release", "chain": chain, "envelope": jm["envelope"], "payload": "pay \u{1f4b8} out" }));
        assert_eq!(
            theirs.signature, jr["signature"],
            "{chain}: signature over the JS envelope"
        );
        assert_eq!(json!(theirs.digest), jr["digest"], "{chain}");
        let jv = js.call(json!({ "op": "verify", "chain": chain, "payload": "pay \u{1f4b8} out", "signature": theirs.signature, "publicKey": theirs.public_key }));
        assert_eq!(
            jv["verified"],
            json!(true),
            "{chain}: JS verifies the Rust signature"
        );
        let pub_bytes = hex::decode(&m.public_key).unwrap();
        let js_addr =
            js.call(json!({ "op": "address", "chain": chain, "publicKey": m.public_key }));
        assert_eq!(
            js_addr["address"],
            json!(chain_address(chain, &pub_bytes).unwrap()),
            "{chain}"
        );
        // a tampered authorization fails the tag instead of decrypting
        let mut bad = m.envelope.clone();
        bad["meta"]["amount"] = json!("1000000");
        assert!(
            js.call(json!({ "op": "open", "envelope": bad }))["error"].is_string(),
            "{chain}"
        );
    }
    // a compressed secp256k1 key still yields the true EVM account
    let btc = seal_chain_key("bitcoin", pk, "XMBLreceiver01", &auth).unwrap();
    let compressed = hex::decode(&btc.public_key).unwrap();
    assert_eq!(compressed.len(), 33);
    let js_evm = js.call(json!({ "op": "address", "chain": "evm", "publicKey": btc.public_key }));
    assert_eq!(
        js_evm["address"],
        json!(chain_address("evm", &compressed).unwrap())
    );
    // the JS seals, this crate opens
    let meta = json!({ "contract": "xc1_abc", "z": [1, 2.5, "x", null], "a": { "k": true } });
    let env = js.call(json!({ "op": "seal", "secret": "00ff10203040", "receiver": "XMBLreceiver01", "meta": meta }))["envelope"].clone();
    assert_eq!(
        open_secret(&s, q, &env).unwrap(),
        hex::decode("00ff10203040").unwrap()
    );
    let mut bad = env.clone();
    bad["receiver"] = json!("someone-else");
    assert!(open_secret(&s, q, &bad).is_err());

    // the legacy decimal `kem` form opens on both sides
    let b64 = base64::engine::general_purpose::STANDARD;
    let (ub, vb) = (
        b64.decode(env["kemU"].as_str().unwrap()).unwrap(),
        b64.decode(env["kemV"].as_str().unwrap()).unwrap(),
    );
    let n = env["n"].as_u64().unwrap() as usize;
    let le = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]).to_string();
    let kem: Vec<Value> = vb
        .chunks(2)
        .enumerate()
        .map(|(i, v)| json!({ "u": ub[i * n * 2..(i + 1) * n * 2].chunks(2).map(le).collect::<Vec<_>>(), "v": le(v) }))
        .collect();
    let mut legacy = env.clone();
    for k in ["enc", "kemU", "kemV", "count"] {
        legacy.as_object_mut().unwrap().remove(k);
    }
    legacy["kem"] = json!(kem);
    assert_eq!(
        open_secret(&s, q, &legacy).unwrap(),
        hex::decode("00ff10203040").unwrap()
    );
    assert_eq!(
        js.call(json!({ "op": "open", "envelope": legacy }))["plaintext"],
        json!("00ff10203040")
    );

    // refusals while opening: the ring is pinned to the receiver's key, and the messages are the JS ones
    let s_json: Vec<String> = s.iter().map(u64::to_string).collect();
    let cases: Vec<(Vec<u64>, u64, Value)> = vec![
        (s[..27].to_vec(), q, env.clone()),
        (s.clone(), 7681, env.clone()),
        (s.clone(), q, {
            let mut e = env.clone();
            e["alg"] = json!("xmbl-seal-v0");
            e
        }),
        (s.clone(), q, {
            let mut e = env.clone();
            e["tag"] = json!(b64.encode([0u8; 16]));
            e
        }),
    ];
    for (sk, qq, e) in cases {
        let ours = open_secret(&sk, qq, &e).unwrap_err();
        let skj: Vec<&String> = s_json.iter().take(sk.len()).collect();
        let theirs =
            js.call(json!({ "op": "openWith", "s": skj, "q": qq.to_string(), "envelope": e }));
        assert!(
            theirs["error"].is_string(),
            "JS opened what it should refuse: {theirs}"
        );
        if ours.starts_with("seal:") {
            assert_eq!(json!(ours), theirs["error"]);
        }
    }
}

#[test]
fn seeded_seal_matches_js_byte_for_byte() {
    let Some(mut js) = Js::start() else { return };
    let meta = json!({ "contract": "xc1_abc", "amount": "100", "nested": { "b": [1, "two", null], "a": false } });
    for (seed, n, weak) in [
        ("7365616c2d6d61696e6e6574", 729usize, false),
        ("7365616c2d7765616b", 27, true),
    ] {
        let j = js.call(json!({ "op": "sealSeeded", "seed": seed, "n": n, "secret": "c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbcc", "receiver": "XMBLreceiver01", "meta": meta, "allowWeak": weak }));
        let rng = &mut Stream::new(seed);
        let (sk, pk) = seal_key_pair(Some(n), rng);
        let secret =
            hex::decode("c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbcc")
                .unwrap();
        let env = seal_secret_with(&pk, &secret, "XMBLreceiver01", &meta, weak, rng).unwrap();
        assert_eq!(env, j["envelope"], "n={n}: envelope");
        assert_eq!(open_secret(&sk.s, sk.q, &env).unwrap(), secret, "n={n}");
    }
    // a sub-mainnet ring without allowWeak is refused on both sides with the same message
    let j = js.call(json!({ "op": "sealSeeded", "seed": "00", "n": 27, "secret": "00", "receiver": "R", "meta": {}, "allowWeak": false }));
    let rng = &mut Stream::new("00");
    let (_, pk) = seal_key_pair(Some(27), rng);
    assert_eq!(
        json!(seal_secret_with(&pk, &[0], "R", &json!({}), false, rng).unwrap_err()),
        j["error"]
    );
}

#[test]
fn refusals_match_js() {
    let small = json!({ "A": [[1]], "b": [1], "n": 27, "q": 3329 });
    let auth = json!({ "contract": "xc1_abc" });
    let e = |r: Result<xmbl_identity::settlement::Minted, String>| r.err().unwrap();
    assert_eq!(
        e(seal_chain_key("evm", &small, "R", &auth)),
        "seal: receiver lattice N=27 is below mainnet N=729 — refusing to seal value to a sub-mainnet ring (pass allowWeak for a non-value demo)"
    );
    assert_eq!(
        e(seal_chain_key("evm", &json!({}), "R", &auth)),
        "seal: receiver pk missing lattice dimension n"
    );
    assert_eq!(
        e(seal_chain_key("doge", &small, "R", &auth)),
        "settlement: unsupported chain doge (have evm, bitcoin, solana, sui)"
    );
    assert_eq!(
        e(seal_chain_key("evm", &small, "", &auth)),
        "settlement: a receiver XMBL address is required — it is bound into the AAD"
    );
    assert_eq!(
        e(seal_chain_key("evm", &small, "R", &json!({ "contract": null }))),
        "settlement: authorization.contract is required — an envelope not bound to an authorizing contract is an ungated key release"
    );
    assert!(LwePublicKey::from_json(&small).is_err());
}
