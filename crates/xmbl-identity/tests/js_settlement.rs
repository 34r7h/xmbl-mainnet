//! Settlement sealing against the JS node's own code (tests/js_settlement.mjs): the JS opens every envelope this
//! crate seals and signs for the account inside it, at the address this crate minted; this crate opens an envelope the
//! JS sealed; a tampered authorization fails the JS GCM tag. Needs node and the monorepo's packages; without them the
//! test is skipped, unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
#![cfg(feature = "settlement")]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::settlement::{
    chain_address, open_secret, seal_chain_key, LwePublicKey, SUPPORTED_CHAINS,
};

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
    let q: u64 = pk["q"]["__bigint__"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        open_secret(&s, q, &env).unwrap(),
        hex::decode("00ff10203040").unwrap()
    );
    let mut bad = env.clone();
    bad["receiver"] = json!("someone-else");
    assert!(open_secret(&s, q, &bad).is_err());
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
