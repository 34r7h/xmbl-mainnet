//! The consensus gossip wire format — port of `packages/consensus/src/gossip.js`.
//!
//! Every message on [`TOPIC`] is one UTF-8 JSON object (the JS `PubSubManager` publishes `JSON.stringify(data)`).
//! A `batch` carries raw txs and validation reports that would each have been a message alone, with a raw tx's
//! signer key sent once per signer in `keys`; [`decode`] expands it so a receiver handles each item exactly as if it
//! had arrived alone, as the JS `_handleMessage` does. Unknown types are dropped, never an error: a node on an older
//! release ignores what it does not know.
//!
//! A node only batches while every live peer named `batch` in its presence ([`every_live_peer_has`]), so a node that
//! reads batches says so in [`CAPS`]. A presence `version` is untrusted: anything but `x.y.z` reads as `None`.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The one pubsub topic consensus gossip rides on.
pub const TOPIC: &str = "consensus:raw_tx";
/// What this decoder reads; announced in every presence.
pub const CAPS: [&str; 1] = ["batch"];
/// How often a node re-announces its presence (core/index.js `_presenceTimer`).
pub const PRESENCE_INTERVAL_MS: u64 = 4000;
/// How long a peer counts as live after its last presence (XPC_PRESENCE_TTL_MS default).
pub const PRESENCE_TTL_MS: u64 = 20000;

/// A version a peer states in its presence: `x.y.z` of at most six digits each, and nothing else.
pub fn presence_version(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let parts: Vec<&str> = s.split('.').collect();
    let ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then(|| s.to_string())
}

/// A node's presence: who it is, what it runs, and what it reads.
#[derive(Debug, Clone, PartialEq)]
pub struct Presence {
    pub address: String,
    pub public_key: Option<String>,
    pub roles: Map<String, Value>,
    pub caps: Vec<String>,
    pub version: Option<String>,
    pub seen: Option<String>,
}

/// One gossip message as a receiver handles it (a `batch` is already expanded).
#[derive(Debug, Clone, PartialEq)]
pub enum Gossip {
    RawTx {
        leader_id: Value,
        tx: Value,
        leaders: Option<Value>,
        signer_key: Option<String>,
    },
    ValidationReport {
        raw_tx_id: Value,
        task_id: Value,
        validator_id: Value,
        timestamp: Value,
    },
    Presence(Presence),
    SealProposal {
        level: Value,
        node_id: Value,
        set_hash: Value,
        member_ids: Vec<Value>,
    },
}

/// Decode one pubsub payload into the messages it carries. Not JSON, not an object, or an unknown type: nothing.
pub fn decode(bytes: &[u8]) -> Vec<Gossip> {
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        handle(&v, &mut out, true);
    }
    out
}

fn handle(m: &Value, out: &mut Vec<Gossip>, top: bool) {
    let Some(t) = m
        .get("type")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    else {
        return;
    };
    match t {
        "raw_tx" => out.push(Gossip::RawTx {
            leader_id: m["leaderId"].clone(),
            tx: m["tx"].clone(),
            leaders: Some(m["leaders"].clone()).filter(|l| !l.is_null()),
            signer_key: m["signerKey"].as_str().map(String::from),
        }),
        "validation_report" => out.push(Gossip::ValidationReport {
            raw_tx_id: m["rawTxId"].clone(),
            task_id: m["taskId"].clone(),
            validator_id: m["validatorId"].clone(),
            timestamp: m["timestamp"].clone(),
        }),
        "presence" => {
            let Some(address) = m["address"].as_str().filter(|a| !a.is_empty()) else {
                return;
            };
            out.push(Gossip::Presence(Presence {
                address: address.to_string(),
                public_key: m["publicKey"].as_str().map(String::from),
                roles: m["roles"].as_object().cloned().unwrap_or_default(),
                caps: m["caps"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|c| c.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                version: presence_version(&m["version"]),
                seen: presence_version(&m["seen"]),
            }))
        }
        "batch" if top => {
            let Some(items) = m["items"].as_array() else {
                return;
            };
            let keys = m["keys"].as_object();
            for item in items {
                if item["type"] == json!("batch") {
                    continue;
                }
                let key = keys
                    .filter(|_| item["type"] == json!("raw_tx") && item["signerKey"].is_null())
                    .and_then(|k| k.get(item["tx"]["from"].as_str()?))
                    .and_then(Value::as_str);
                match key {
                    Some(k) => {
                        let mut with = item.clone();
                        with["signerKey"] = json!(k);
                        handle(&with, out, false);
                    }
                    None => handle(item, out, false),
                }
            }
        }
        "seal_proposal" => out.push(Gossip::SealProposal {
            level: m["level"].clone(),
            node_id: m["nodeId"].clone(),
            set_hash: m["setHash"].clone(),
            member_ids: m["memberIds"].as_array().cloned().unwrap_or_default(),
        }),
        _ => {}
    }
}

/// The presence message this node publishes, as `broadcastPresence` builds it: the presence fields, `caps`, `ts`,
/// and any `extra` fields (a JS receiver ignores fields it does not read). `version` and `seen` are left out when
/// `None` — a JS node hands a newer version it hears to its OTA loop.
pub fn encode_presence(p: &Presence, ts_ms: u64, extra: Option<&Map<String, Value>>) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("type".into(), json!("presence"));
    m.insert("address".into(), json!(p.address));
    if let Some(k) = &p.public_key {
        m.insert("publicKey".into(), json!(k));
    }
    m.insert("roles".into(), Value::Object(p.roles.clone()));
    if let Some(v) = &p.version {
        m.insert("version".into(), json!(v));
    }
    if let Some(v) = &p.seen {
        m.insert("seen".into(), json!(v));
    }
    if let Some(e) = extra {
        for (k, v) in e {
            m.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    m.insert("caps".into(), json!(p.caps));
    m.insert("ts".into(), json!(ts_ms));
    serde_json::to_vec(&Value::Object(m)).unwrap_or_default()
}

/// What a node knows of one peer from its presence.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerEntry {
    pub public_key: Option<String>,
    pub roles: Map<String, Value>,
    pub caps: Vec<String>,
    pub version: Option<String>,
    pub last_seen: u64,
}

/// The address → peer registry presence gossip fills (core/index.js `peerRegistry`).
#[derive(Debug, Clone, Default)]
pub struct PeerRegistry {
    pub self_address: Option<String>,
    pub peers: BTreeMap<String, PeerEntry>,
}

impl PeerRegistry {
    pub fn new(self_address: Option<String>) -> Self {
        PeerRegistry {
            self_address,
            peers: BTreeMap::new(),
        }
    }

    /// Record a presence heard at `now_ms`. A node's own presence is ignored. True when it was recorded.
    pub fn observe(&mut self, p: &Presence, now_ms: u64) -> bool {
        if p.address.is_empty() || self.self_address.as_deref() == Some(p.address.as_str()) {
            return false;
        }
        self.peers.insert(
            p.address.clone(),
            PeerEntry {
                public_key: p.public_key.clone(),
                roles: p.roles.clone(),
                caps: p.caps.clone(),
                version: p.version.clone(),
                last_seen: now_ms,
            },
        );
        true
    }

    /// Peers heard from inside `ttl_ms` of `now_ms`.
    pub fn live(&self, ttl_ms: u64, now_ms: u64) -> impl Iterator<Item = (&String, &PeerEntry)> {
        self.peers
            .iter()
            .filter(move |(_, e)| now_ms.saturating_sub(e.last_seen) <= ttl_ms)
    }

    /// True when at least one peer is live and every live peer named `cap` (gossip.js `everyLivePeerHas`).
    pub fn every_live_peer_has(&self, cap: &str, ttl_ms: u64, now_ms: u64) -> bool {
        every_live_peer_has(self, cap, ttl_ms, now_ms)
    }

    /// The registry as JSON, live peers only, keyed by address.
    pub fn to_json(&self, ttl_ms: u64, now_ms: u64) -> Value {
        let mut m = Map::new();
        for (a, e) in self.live(ttl_ms, now_ms) {
            m.insert(
                a.clone(),
                json!({ "publicKey": e.public_key, "roles": e.roles, "caps": e.caps, "version": e.version,
                        "lastSeen": e.last_seen }),
            );
        }
        Value::Object(m)
    }
}

/// See [`PeerRegistry::every_live_peer_has`].
pub fn every_live_peer_has(r: &PeerRegistry, cap: &str, ttl_ms: u64, now_ms: u64) -> bool {
    let mut live = 0;
    for (_, e) in r.live(ttl_ms, now_ms) {
        live += 1;
        if !e.caps.iter().any(|c| c == cap) {
            return false;
        }
    }
    live > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_xyz_only() {
        assert_eq!(presence_version(&json!("0.1.31")), Some("0.1.31".into()));
        for bad in [
            json!("0.1"),
            json!("v0.1.2"),
            json!("1.2.3-rc"),
            json!("1234567.0.0"),
            json!(1),
            json!(null),
        ] {
            assert_eq!(presence_version(&bad), None, "{bad}");
        }
    }

    #[test]
    fn presence_round_trips_and_drops_a_bad_version() {
        let raw = br#"{"type":"presence","address":"xmbabc","publicKey":"cGs=","roles":{"validate":true},"version":"0.1.31","seen":"x","caps":["batch"],"ts":1}"#;
        let got = decode(raw);
        let Gossip::Presence(p) = &got[0] else {
            panic!("{got:?}")
        };
        assert_eq!(p.address, "xmbabc");
        assert_eq!(p.roles["validate"], json!(true));
        assert_eq!(p.version.as_deref(), Some("0.1.31"));
        assert_eq!(p.seen, None);
        assert_eq!(decode(&encode_presence(p, 1, None)), got);
    }

    #[test]
    fn a_batch_expands_with_its_signer_keys_and_skips_nested_batches() {
        let raw = br#"{"type":"batch","keys":{"xa":"KA"},"items":[
            {"type":"raw_tx","leaderId":"L","tx":{"from":"xa"}},
            {"type":"raw_tx","leaderId":"L","tx":{"from":"xb"},"signerKey":"KB"},
            {"type":"validation_report","rawTxId":"r","taskId":"t","validatorId":"v","timestamp":5},
            {"type":"batch","items":[{"type":"raw_tx","tx":{}}]},
            {"type":"presence","address":"inside"},
            {"type":"mystery"}],"ts":1}"#;
        let got = decode(raw);
        assert_eq!(got.len(), 4);
        assert!(
            matches!(&got[0], Gossip::RawTx { signer_key: Some(k), .. } if k == "KA"),
            "{got:?}"
        );
        assert!(matches!(&got[1], Gossip::RawTx { signer_key: Some(k), .. } if k == "KB"));
        assert!(
            matches!(&got[2], Gossip::ValidationReport { timestamp, .. } if *timestamp == json!(5))
        );
        assert!(matches!(&got[3], Gossip::Presence(p) if p.address == "inside"));
    }

    #[test]
    fn garbage_and_unknown_types_decode_to_nothing() {
        assert!(decode(b"not json").is_empty());
        assert!(decode(b"[1,2]").is_empty());
        assert!(decode(br#"{"type":"nope"}"#).is_empty());
        assert!(decode(br#"{"type":"presence"}"#).is_empty());
    }

    #[test]
    fn registry_ignores_self_and_batches_only_when_every_live_peer_reads_them() {
        let mut r = PeerRegistry::new(Some("me".into()));
        let p = |a: &str, caps: &[&str]| Presence {
            address: a.into(),
            public_key: None,
            roles: Map::new(),
            caps: caps.iter().map(|c| c.to_string()).collect(),
            version: None,
            seen: None,
        };
        assert!(!r.every_live_peer_has("batch", 100, 0));
        assert!(!r.observe(&p("me", &["batch"]), 0));
        assert!(r.observe(&p("a", &["batch"]), 0));
        assert!(r.every_live_peer_has("batch", 100, 50));
        r.observe(&p("b", &[]), 10);
        assert!(!r.every_live_peer_has("batch", 100, 50));
        assert_eq!(r.live(100, 105).count(), 1);
        assert!(!r.every_live_peer_has("batch", 100, 105));
        assert_eq!(r.live(100, 200).count(), 0);
    }
}
