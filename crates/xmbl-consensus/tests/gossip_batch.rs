//! Parity with `ConsensusGossip._enqueue` / `flush` in `packages/consensus/src/gossip.js`: the same messages,
//! published while every live peer reads batches, put the same bytes on the wire (vectors emitted by the JS,
//! `scripts/gen-rust-vectors.mjs`), and a receiver hears a batch as exactly the messages sent one by one.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmbl_consensus::gossip::{batchable, decode, flush_ms_from, Gossip, Outbox, BATCH_MAX_BYTES};

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/gossip_batch.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// What the JS sender does with `msgs` and then a flush: each message to put on the wire, as JSON text.
fn send_all(msgs: &[Value], ts: u64) -> (Vec<String>, Outbox) {
    let mut o = Outbox::new();
    let mut wire = Vec::new();
    let mut put = |m: Value, o: &mut Outbox| {
        o.stats.messages += 1;
        wire.push(serde_json::to_string(&m).unwrap());
    };
    for m in msgs {
        if batchable(m) {
            if let Some(out) = o.enqueue(m.clone(), ts, 10) {
                put(out, &mut o);
            }
        } else {
            put(m.clone(), &mut o);
        }
    }
    if let Some(out) = o.flush(ts) {
        put(out, &mut o);
    }
    (wire, o)
}

#[test]
fn the_wire_matches_the_js_sender() {
    let v = vectors();
    assert_eq!(v["maxBytes"], json!(BATCH_MAX_BYTES));
    for s in v["scenarios"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let msgs = s["msgs"].as_array().unwrap();
        let (wire, o) = send_all(msgs, s["ts"].as_u64().unwrap());
        let want: Vec<&str> = s["wire"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(wire, want, "{name}");
        assert_eq!(o.stats.to_json(), s["stats"], "{name}");
        assert!(o.is_empty() && o.due().is_none(), "{name}");
        // A receiver hears the wire as the messages sent one by one, except that a raw tx sent without a key, in
        // a batch beside another from the same signer, is heard with that signer's key (as the JS receiver does).
        // Presence goes out at once, ahead of the held items: compare the held ones in order, then the rest.
        let held = |g: &Gossip| !matches!(g, Gossip::Presence(_));
        let order = |v: Vec<Gossip>| -> Vec<Gossip> {
            let (mut a, b): (Vec<_>, Vec<_>) = v.into_iter().partition(held);
            a.extend(b);
            a
        };
        let heard = order(wire.iter().flat_map(|w| decode(w.as_bytes())).collect());
        let alone = order(
            msgs.iter()
                .flat_map(|m| decode(&serde_json::to_vec(m).unwrap()))
                .collect(),
        );
        assert_eq!(heard.len(), alone.len(), "{name}");
        if name.starts_with("a signer whose key changes") {
            // One key per signer a batch: the last one wins for every tx of that signer, in the JS as here.
            let last = msgs.last().unwrap()["signerKey"].as_str().unwrap();
            assert!(heard
                .iter()
                .all(|g| matches!(g, Gossip::RawTx { signer_key: Some(k), .. } if k == last)));
            continue;
        }
        for (i, (h, a)) in heard.into_iter().zip(alone).enumerate() {
            let h = match (h, &a) {
                (
                    Gossip::RawTx {
                        leader_id,
                        tx,
                        leaders,
                        ..
                    },
                    Gossip::RawTx {
                        signer_key: None, ..
                    },
                ) => Gossip::RawTx {
                    leader_id,
                    tx,
                    leaders,
                    signer_key: None,
                },
                (h, _) => h,
            };
            assert!(h == a, "{name}: message {i} heard differently");
        }
    }
}

#[test]
fn a_flush_over_one_mib_splits_where_the_js_does() {
    let v = vectors();
    let s = &v["split"];
    let (ka, kb) = ("A".repeat(1896), "B".repeat(1896));
    let pad = "x".repeat(s["pad"].as_u64().unwrap() as usize);
    let msgs: Vec<Value> = (0..s["n"].as_u64().unwrap())
        .map(|j| {
            let (from, key) = if j % 3 != 0 { ("xmbA", &ka) } else { ("xmbB", &kb) };
            json!({ "type": "raw_tx", "leaderId": "L",
                    "tx": { "type": "state_diff", "function": "put", "args": { "j": j, "pad": pad }, "sig": format!("s{j}"), "from": from },
                    "leaders": if j % 2 == 1 { json!(["L", "M"]) } else { Value::Null },
                    "timestamp": 1000 + j, "signerKey": key })
        })
        .collect();
    let (wire, o) = send_all(&msgs, s["ts"].as_u64().unwrap());
    let got: Vec<Value> = wire
        .iter()
        .map(|w| {
            let m: Value = serde_json::from_str(w).unwrap();
            let items = m["items"].as_array().map_or(1, Vec::len);
            let sha: String = Sha256::digest(w.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            json!({ "type": m["type"], "items": items, "bytes": w.len(), "sha256": sha })
        })
        .collect();
    assert_eq!(Value::Array(got), s["wire"]);
    assert_eq!(o.stats.to_json(), s["stats"]);
    for w in &wire {
        assert!(
            w.len() < BATCH_MAX_BYTES + 4000,
            "a message of {} bytes",
            w.len()
        );
    }
    let js: Vec<u64> = wire
        .iter()
        .flat_map(|w| decode(w.as_bytes()))
        .map(|g| match g {
            Gossip::RawTx { tx, .. } => tx["args"]["j"].as_u64().unwrap(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(js, (0..1000).collect::<Vec<u64>>());
}

#[test]
fn the_first_queued_message_sets_the_flush_time() {
    let mut o = Outbox::new();
    let r = |j: u64| json!({ "type": "validation_report", "rawTxId": format!("r{j}") });
    assert!(o.enqueue(r(1), 100, 10).is_none());
    assert_eq!(o.due(), Some(110));
    assert!(o.enqueue(r(2), 105, 10).is_none());
    assert_eq!(
        o.due(),
        Some(110),
        "a later message does not push the flush back"
    );
    assert_eq!(o.len(), 2);
    assert_eq!(o.flush(110).unwrap()["type"], "batch");
    assert_eq!(o.due(), None);
    assert!(o.flush(111).is_none());
    assert!(!batchable(&json!({ "type": "presence" })));
    assert!(!batchable(&json!({ "type": "seal_proposal" })));
    assert!(batchable(&json!({ "type": "raw_tx" })));
}

#[test]
fn flush_ms_reads_like_the_js() {
    for (v, want) in [
        (None, 10),
        (Some(""), 10),
        (Some("0"), 10),
        (Some("abc"), 10),
        (Some("25"), 25),
        (Some(" 7 "), 7),
        (Some("-5"), 1),
        (Some("0.5"), 1),
        (Some("12.9"), 12),
        (Some("0x10"), 16),
        (Some("1e3"), 1000),
        (Some("inf"), 10),
        (Some("Infinity"), 1),
        (Some("3000000000"), 1),
    ] {
        assert_eq!(flush_ms_from(v), want, "{v:?}");
    }
}
