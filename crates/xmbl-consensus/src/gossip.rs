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

/// The most multiaddrs a presence carries, or a registry entry keeps.
pub const MAX_PRESENCE_ADDRS: usize = 16;

/// A libp2p peer id as a presence states it: 1–128 base58 characters, and nothing else.
pub fn presence_peer_id(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'));
    ok.then(|| s.to_string())
}

/// The multiaddrs a presence states: strings that start with `/`, of at most 256 bytes, the first
/// [`MAX_PRESENCE_ADDRS`] of them, each once. Anything else is dropped. They are untrusted: a receiver keeps only
/// those it checked are for the peer id that signed the message.
pub fn presence_addrs(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in v.as_array().into_iter().flatten().filter_map(Value::as_str) {
        if a.starts_with('/') && a.len() <= 256 && !out.iter().any(|o| o == a) {
            out.push(a.to_string());
            if out.len() == MAX_PRESENCE_ADDRS {
                break;
            }
        }
    }
    out
}

/// A failure domain as a presence states it: 1–64 bytes with no control character, and nothing else.
pub fn presence_domain(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let ok = !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control);
    ok.then(|| s.to_string())
}

/// What a node offers, as its presence states it: `disk_mb`, the megabytes its shard store holds, and `slots`, the
/// compute slots it leases (0 when it does not run compute).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceCaps {
    pub disk_mb: Option<u64>,
    pub slots: Option<u64>,
}

impl ResourceCaps {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(d) = self.disk_mb {
            m.insert("disk_mb".into(), json!(d));
        }
        if let Some(s) = self.slots {
            m.insert("slots".into(), json!(s));
        }
        Value::Object(m)
    }
}

/// The largest integer a JSON number carries exactly (2^53 − 1).
const MAX_SAFE: u64 = (1 << 53) - 1;

/// The resource caps a presence states: `disk_mb` and `slots`, each a whole number from 0 to 2^53 − 1. Any other
/// key or value is dropped; `None` when neither is left.
pub fn presence_caps(v: &Value) -> Option<ResourceCaps> {
    let n = |k: &str| v.get(k)?.as_u64().filter(|n| *n <= MAX_SAFE);
    let c = ResourceCaps {
        disk_mb: n("disk_mb"),
        slots: n("slots"),
    };
    (c != ResourceCaps::default()).then_some(c)
}

/// An implementation name as a presence states it (`rust`): 1–32 of a–z, 0–9, `-` and `_`.
pub fn presence_implementation(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let ok = !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    ok.then(|| s.to_string())
}

/// A node's presence: who it is, what it runs, and what it reads. `peer_id` and `multiaddrs` are where it can be
/// dialled (a Rust node states them; a JS node does not, and a JS receiver ignores them).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Presence {
    pub address: String,
    pub public_key: Option<String>,
    pub roles: Map<String, Value>,
    pub caps: Vec<String>,
    pub version: Option<String>,
    pub seen: Option<String>,
    pub peer_id: Option<String>,
    pub multiaddrs: Vec<String>,
    /// The failure domain it places shards and slots in (`failure_domain` in its config).
    pub failure_domain: Option<String>,
    pub resource_caps: Option<ResourceCaps>,
    /// What it is built as (`rust`) and that build's version. A Rust node states these and no `version`.
    pub implementation: Option<String>,
    pub implementation_version: Option<String>,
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
                peer_id: presence_peer_id(&m["peerId"]),
                multiaddrs: presence_addrs(&m["multiaddrs"]),
                failure_domain: presence_domain(&m["failureDomain"]),
                resource_caps: presence_caps(&m["resourceCaps"]),
                implementation: presence_implementation(&m["implementation"]),
                implementation_version: presence_version(&m["implementation_version"]),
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
/// `None` — a JS node hands a newer version it hears to its OTA loop. `peerId`, `failureDomain`, `resourceCaps`,
/// `implementation` and `implementation_version` are left out when `None`, and `multiaddrs` when empty.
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
    if let Some(v) = &p.peer_id {
        m.insert("peerId".into(), json!(v));
    }
    if !p.multiaddrs.is_empty() {
        m.insert("multiaddrs".into(), json!(p.multiaddrs));
    }
    if let Some(v) = &p.failure_domain {
        m.insert("failureDomain".into(), json!(v));
    }
    if let Some(c) = &p.resource_caps {
        m.insert("resourceCaps".into(), c.to_json());
    }
    if let Some(v) = &p.implementation {
        m.insert("implementation".into(), json!(v));
    }
    if let Some(v) = &p.implementation_version {
        m.insert("implementation_version".into(), json!(v));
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

/// What a node knows of one peer from its presence. `peer_id` and `multiaddrs` are the presence's own: a caller
/// that knows who signed the message sets them first (the Rust daemon puts the signer's peer id there, and only
/// addresses for that peer id).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerEntry {
    pub public_key: Option<String>,
    pub roles: Map<String, Value>,
    pub caps: Vec<String>,
    pub version: Option<String>,
    pub last_seen: u64,
    pub peer_id: Option<String>,
    pub multiaddrs: Vec<String>,
    pub failure_domain: Option<String>,
    pub resource_caps: Option<ResourceCaps>,
    pub implementation: Option<String>,
    pub implementation_version: Option<String>,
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
                peer_id: p.peer_id.clone(),
                multiaddrs: p.multiaddrs.clone(),
                failure_domain: p.failure_domain.clone(),
                resource_caps: p.resource_caps,
                implementation: p.implementation.clone(),
                implementation_version: p.implementation_version.clone(),
            },
        );
        const MAX_REGISTRY_PEERS: usize = 4_096;
        if self.peers.len() > MAX_REGISTRY_PEERS {
            let cutoff = now_ms.saturating_sub(PRESENCE_TTL_MS.saturating_mul(10));
            self.peers.retain(|_, e| e.last_seen >= cutoff);
            while self.peers.len() > MAX_REGISTRY_PEERS {
                let oldest = self
                    .peers
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.peers.remove(&k);
                    }
                    None => break,
                }
            }
        }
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

    /// The registry as JSON, live peers only, keyed by address. `peerId`, `failureDomain`, `resourceCaps`,
    /// `implementation` and `implementationVersion` are null and `multiaddrs` empty for a peer whose presence did not
    /// say.
    pub fn to_json(&self, ttl_ms: u64, now_ms: u64) -> Value {
        let mut m = Map::new();
        for (a, e) in self.live(ttl_ms, now_ms) {
            m.insert(
                a.clone(),
                json!({ "publicKey": e.public_key, "roles": e.roles, "caps": e.caps, "version": e.version,
                        "lastSeen": e.last_seen, "peerId": e.peer_id, "multiaddrs": e.multiaddrs,
                        "failureDomain": e.failure_domain, "resourceCaps": e.resource_caps.map(|c| c.to_json()),
                        "implementation": e.implementation, "implementationVersion": e.implementation_version }),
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

/// The message types a sender may hold back and send together in a `batch`. Presence and seal proposals never wait.
pub const BATCHABLE: [&str; 2] = ["raw_tx", "validation_report"];
/// The most a flush carries before it is split: libp2p reads a frame of at most 4 MiB, and a MAYO-signed tx is about
/// 3 KB of JSON, so 1 MiB is some 300 txs a message with room to spare.
pub const BATCH_MAX_BYTES: usize = 1 << 20;

/// Whether `m` may wait in an [`Outbox`].
pub fn batchable(m: &Value) -> bool {
    m.get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| BATCHABLE.contains(&t))
}

/// How long a batchable message waits for others (`XPC_GOSSIP_FLUSH_MS`: `max(1, Number(v) || 10)`), as Node's
/// `setTimeout` takes it: a delay past 2^31-1 ms runs after 1 ms, and a fraction is cut to whole ms.
pub fn flush_ms_from(v: Option<&str>) -> u64 {
    let n = v.map_or(f64::NAN, crate::js::string_to_number);
    let n = if n == 0.0 || n.is_nan() {
        10.0
    } else {
        n.max(1.0)
    };
    if n > 2_147_483_647.0 {
        1
    } else {
        n as u64
    }
}

/// What a sender has sent: every message on the wire, the batches among them, and the items those carried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub messages: u64,
    pub batches: u64,
    pub batched_items: u64,
}

impl BatchStats {
    pub fn to_json(&self) -> Value {
        json!({ "messages": self.messages, "batches": self.batches, "batchedItems": self.batched_items })
    }
}

/// The sender's side of a `batch` — port of `ConsensusGossip._enqueue` and `flush`. It owns no timer and no
/// transport: [`Outbox::enqueue`] says when the next flush is due ([`Outbox::due`]), and each method hands back the
/// message to put on the wire.
///
/// A raw tx's `signerKey` is taken off it and kept once per signer address in `keys`; a flush of one item goes out
/// plain with its key put back, a flush of more as `{type:'batch', items, keys?, ts}`. A flush is split before it
/// passes [`BATCH_MAX_BYTES`] (counted in JSON bytes, which is what the frame limit counts).
#[derive(Debug, Default)]
pub struct Outbox {
    items: Vec<Value>,
    bytes: usize,
    keys: Option<Map<String, Value>>,
    due: Option<u64>,
    pub stats: BatchStats,
}

impl Outbox {
    pub fn new() -> Outbox {
        Outbox::default()
    }

    /// Items waiting.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// When the waiting items must go out (`now + flush_ms` of the first one queued since the last flush).
    pub fn due(&self) -> Option<u64> {
        self.due
    }

    /// Hold `message` (a [`batchable`] one) for the next flush. When it would push the waiting items past
    /// [`BATCH_MAX_BYTES`], the items already waiting are flushed first and that message is returned, to be sent now.
    pub fn enqueue(&mut self, message: Value, now: u64, flush_ms: u64) -> Option<Value> {
        let mut item = message;
        let mut signer: Option<(String, Value)> = None;
        if item["type"] == "raw_tx" && crate::js::truthy(item.get("signerKey")) {
            if let Some(from) = item["tx"]["from"].as_str().map(String::from) {
                if let Some(k) = item
                    .as_object_mut()
                    .and_then(|o| o.shift_remove("signerKey"))
                {
                    signer = Some((from, k));
                }
            }
        }
        let key_cost = |from: &str, k: &Value| k.as_str().map_or(0, str::len) + from.len() + 6;
        let size = serde_json::to_string(&item).map_or(0, |s| s.len())
            + signer.as_ref().map_or(0, |(f, k)| key_cost(f, k));
        let mut out = None;
        if !self.items.is_empty() && self.bytes + size > BATCH_MAX_BYTES {
            out = self.flush(now);
        }
        self.items.push(item);
        self.bytes += size;
        if let Some((from, k)) = signer {
            let keys = self.keys.get_or_insert_with(Map::new);
            if keys.get(&from) == Some(&k) {
                self.bytes -= key_cost(&from, &k);
            } else {
                keys.insert(from, k);
            }
        }
        if self.due.is_none() {
            self.due = Some(now + flush_ms);
        }
        out
    }

    /// Take everything waiting as the one message to send, `None` when nothing waits. `now` is the batch's `ts`.
    pub fn flush(&mut self, now: u64) -> Option<Value> {
        self.due = None;
        if self.items.is_empty() {
            return None;
        }
        let mut items = std::mem::take(&mut self.items);
        let keys = self.keys.take();
        self.bytes = 0;
        if items.len() > 1 {
            self.stats.batches += 1;
            self.stats.batched_items += items.len() as u64;
            let mut b = Map::new();
            b.insert("type".into(), json!("batch"));
            b.insert("items".into(), Value::Array(items));
            if let Some(k) = keys {
                b.insert("keys".into(), Value::Object(k));
            }
            b.insert("ts".into(), json!(now));
            return Some(Value::Object(b));
        }
        let mut one = items.pop()?;
        if one["type"] == "raw_tx" {
            let key = one["tx"]["from"]
                .as_str()
                .and_then(|f| keys.as_ref()?.get(f).cloned());
            if let (Some(k), Some(o)) = (key, one.as_object_mut()) {
                o.insert("signerKey".into(), k);
            }
        }
        Some(one)
    }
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
        assert_eq!((p.peer_id.clone(), p.multiaddrs.len()), (None, 0));
        let wire: Value = serde_json::from_slice(&encode_presence(p, 1, None)).unwrap();
        assert!(wire.get("peerId").is_none() && wire.get("multiaddrs").is_none());
    }

    #[test]
    fn presence_states_a_peer_id_and_multiaddrs_and_drops_bad_ones() {
        let id = "12D3KooWGzXmPsKkSQa7gbdbxYJyBd3cnRZ7zdwR5Ueq8wDFa1aB";
        let mut addrs: Vec<Value> = vec![
            json!(format!("/ip4/10.0.0.1/tcp/4001/p2p/{id}")),
            json!("/ip4/10.0.0.1/tcp/4001"),
            json!("/ip4/10.0.0.1/tcp/4001"),
            json!("ip4/no-slash"),
            json!(7),
            json!(format!("/{}", "a".repeat(256))),
        ];
        addrs.extend((0..20).map(|i| json!(format!("/ip4/10.0.1.{i}/tcp/1"))));
        let raw =
            json!({ "type": "presence", "address": "xmbabc", "peerId": id, "multiaddrs": addrs });
        let got = decode(raw.to_string().as_bytes());
        let Gossip::Presence(p) = &got[0] else {
            panic!("{got:?}")
        };
        assert_eq!(p.peer_id.as_deref(), Some(id));
        assert_eq!(p.multiaddrs.len(), MAX_PRESENCE_ADDRS);
        assert_eq!(p.multiaddrs[0], format!("/ip4/10.0.0.1/tcp/4001/p2p/{id}"));
        assert_eq!(p.multiaddrs[1], "/ip4/10.0.0.1/tcp/4001");
        assert_eq!(p.multiaddrs[2], "/ip4/10.0.1.0/tcp/1");
        assert_eq!(decode(&encode_presence(p, 1, None)), got);
        for bad in [
            json!(""),
            json!("0Oo"),
            json!("a/b"),
            json!(5),
            json!("x".repeat(129)),
        ] {
            let raw = json!({ "type": "presence", "address": "xmbabc", "peerId": bad });
            let got = decode(raw.to_string().as_bytes());
            assert!(
                matches!(&got[0], Gossip::Presence(p) if p.peer_id.is_none()),
                "{raw}"
            );
        }
        let mut r = PeerRegistry::new(None);
        assert!(r.observe(p, 5));
        let j = r.to_json(10, 5);
        assert_eq!(j["xmbabc"]["peerId"], json!(id));
        assert_eq!(
            j["xmbabc"]["multiaddrs"].as_array().unwrap().len(),
            MAX_PRESENCE_ADDRS
        );
        r.observe(
            &Presence {
                address: "xmbdef".into(),
                ..Presence::default()
            },
            5,
        );
        let j = r.to_json(10, 5);
        assert_eq!(
            (
                j["xmbdef"]["peerId"].clone(),
                j["xmbdef"]["multiaddrs"].clone()
            ),
            (Value::Null, json!([]))
        );
    }

    #[test]
    fn presence_states_a_failure_domain_resource_caps_and_implementation() {
        let p = Presence {
            address: "xmbabc".into(),
            failure_domain: Some("helen/rack-1".into()),
            resource_caps: Some(ResourceCaps {
                disk_mb: Some(2048),
                slots: Some(0),
            }),
            implementation: Some("rust".into()),
            implementation_version: Some("0.1.44".into()),
            ..Presence::default()
        };
        let wire: Value = serde_json::from_slice(&encode_presence(&p, 1, None)).unwrap();
        assert_eq!(wire["failureDomain"], json!("helen/rack-1"));
        assert_eq!(wire["resourceCaps"], json!({ "disk_mb": 2048, "slots": 0 }));
        assert_eq!(
            (
                wire["implementation"].clone(),
                wire["implementation_version"].clone()
            ),
            (json!("rust"), json!("0.1.44"))
        );
        assert!(wire.get("version").is_none(), "{wire}");
        let back = decode(&encode_presence(&p, 1, None));
        assert!(
            matches!(&back[..], [Gossip::Presence(q)] if *q == p),
            "{back:?}"
        );

        let mut r = PeerRegistry::new(None);
        r.observe(&p, 5);
        let j = &r.to_json(10, 5)["xmbabc"];
        assert_eq!(j["failureDomain"], json!("helen/rack-1"));
        assert_eq!(j["resourceCaps"], json!({ "disk_mb": 2048, "slots": 0 }));
        assert_eq!(
            (
                j["implementation"].clone(),
                j["implementationVersion"].clone()
            ),
            (json!("rust"), json!("0.1.44"))
        );

        // Bad values are dropped, each on its own.
        let raw = format!(
            r#"{{"type":"presence","address":"xmbabc","failureDomain":"{}","resourceCaps":{{"disk_mb":-1,"slots":3.5,"cpus":4}},"implementation":"Rust!","implementation_version":"v1"}}"#,
            "d".repeat(65)
        );
        let got = decode(raw.as_bytes());
        assert!(
            matches!(&got[..], [Gossip::Presence(q)] if q.failure_domain.is_none()
                && q.resource_caps.is_none() && q.implementation.is_none() && q.implementation_version.is_none()),
            "{got:?}"
        );
        assert_eq!(presence_domain(&json!("a\nb")), None);
        assert_eq!(presence_domain(&json!("")), None);
        assert_eq!(
            presence_caps(&json!({ "disk_mb": 9007199254740992u64, "slots": 2 })),
            Some(ResourceCaps {
                disk_mb: None,
                slots: Some(2)
            })
        );
        let mut r = PeerRegistry::new(None);
        r.observe(
            &Presence {
                address: "xmbdef".into(),
                ..Presence::default()
            },
            5,
        );
        let j = &r.to_json(10, 5)["xmbdef"];
        for k in [
            "failureDomain",
            "resourceCaps",
            "implementation",
            "implementationVersion",
        ] {
            assert_eq!(j[k], Value::Null, "{k}");
        }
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
            ..Presence::default()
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
