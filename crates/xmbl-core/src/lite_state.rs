//! Lite node state: cryptographically authenticated head commitment tracking, Verkle-proof-verified state
//! fetches from full nodes, bounded LRU cache (capped by `resource_caps`), and full-node state-proof serving
//! over `/xmbl/state/1.0.0`.
//!
//! A lite node holds NO cube store and NO full ledger history. It stores only:
//! - the latest sealed [`HeadCommitment`] signed by a trusted validator/lead in `trusted_validators`
//!   (config `trusted_validators`, `XMBL_TRUSTED_VALIDATORS`, or `XPC_LEAD_ALLOWLIST`), ordered strictly by
//!   signed `height` and never evicted, and
//! - the watched state entries requested by clients, verified against `head.state_root` using
//!   [`xmbl_state_machine::verkle_tree::verify_proof`] and bounded in RAM and on disk by `resource_caps`.
//!
//! Full nodes sign [`HeadCommitment`] with their MAYO-1 key, serve `/xmbl/state/1.0.0` (`head`, `get_state`),
//! and publish signed head updates on [`HEAD_TOPIC`]. Lite nodes verify every head's MAYO-1 signature and
//! validator membership before accepting or superseding their head, then refresh watched entries from full
//! nodes and verify each value and proof against the authenticated head root.
use crate::ledger_ops::LedgerOps;
use futures::{AsyncWriteExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::gossip::PeerRegistry;
use xmbl_identity::{address_of, mayo};
use xmbl_networking::net::{NetNode, PeerId, StreamProtocol};
use xmbl_state_machine::verkle_tree::verify_proof;
use xmbl_storage_compute::frames::{read_json, write_json};
use xmbl_storage_compute::net::{now_ms, SHARD_PROTOCOL};

/// Peer-to-peer libp2p stream protocol for head & Verkle-verified state queries.
pub const STATE_PROTOCOL: &str = "/xmbl/state/1.0.0";
/// Pubsub topic on which full nodes announce signed head commitments.
pub const HEAD_TOPIC: &str = "xmbl:head";

const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);

/// A validator/lead-signed sealed head commitment: binds the Verkle `state_root` and monotonic `height`
/// under a MAYO-1 signature verified against the lite node's pinned trusted validator set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeadCommitment {
    pub state_root: String,
    /// Monotonic signed height. Authenticated heads are ordered strictly by this signed field alone.
    pub height: u64,
    pub cubes: u64,
    pub ts: u64,
    /// Validator/lead `xmb...` address; must match `address_of(&public_key)` and be in `trusted_validators`.
    pub signer: String,
    /// Base64 MAYO-1 public key.
    pub public_key: String,
    /// Base64 MAYO-1 signature over [`HeadCommitment::signing_payload`].
    pub sig: String,
}

impl HeadCommitment {
    /// Deterministic canonical payload signed under MAYO-1.
    pub fn signing_payload(&self) -> String {
        serde_json::to_string(&json!({
            "v": 1,
            "type": "xmbl_head",
            "state_root": self.state_root,
            "height": self.height,
            "cubes": self.cubes,
            "ts": self.ts,
            "signer": self.signer,
        }))
        .unwrap_or_default()
    }

    /// Sign a head commitment with a validator/lead MAYO-1 keypair.
    pub fn sign(
        state_root: String,
        height: u64,
        cubes: u64,
        ts: u64,
        signer: String,
        public_key: String,
        secret_key: &str,
    ) -> Result<Self, String> {
        let mut h = HeadCommitment {
            state_root,
            height,
            cubes,
            ts,
            signer,
            public_key,
            sig: String::new(),
        };
        let payload = h.signing_payload();
        h.sig = mayo::sign_b64(payload.as_bytes(), secret_key)?;
        Ok(h)
    }

    /// Cryptographically authenticate this head commitment against `trusted_validators`.
    /// Fails closed when `trusted_validators` is empty, when `public_key` does not derive `signer`,
    /// when the derived address is not in `trusted_validators`, or when the MAYO-1 signature fails.
    pub fn verify(&self, trusted_validators: &HashSet<String>) -> Result<(), String> {
        if trusted_validators.is_empty() {
            return Err("no trusted validator set configured for head verification".into());
        }
        if !is_hex64(&self.state_root) {
            return Err("head commitment has invalid state_root".into());
        }
        if self.public_key.is_empty() || self.sig.is_empty() {
            return Err("head commitment is missing public_key or signature".into());
        }
        let derived = address_of(&self.public_key)
            .map_err(|e| format!("head commitment has invalid public_key: {e}"))?;
        if derived.0 != self.signer {
            return Err(format!(
                "head commitment signer {} does not match public_key address {}",
                self.signer, derived.0
            ));
        }
        if !trusted_validators.contains(&derived.0) {
            return Err(format!(
                "head commitment signer {} is not in trusted validator set",
                derived.0
            ));
        }
        let payload = self.signing_payload();
        if !mayo::verify_b64(payload.as_bytes(), &self.sig, &self.public_key) {
            return Err(format!(
                "head commitment MAYO signature invalid for signer {}",
                derived.0
            ));
        }
        Ok(())
    }

    /// Order authenticated heads strictly by signed `height` (never by unsigned seq, ts, or peer claims).
    pub fn is_superseded_by(&self, other: &HeadCommitment) -> bool {
        other.height > self.height
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Resolve the pinned trusted validator/lead set for a lite node from config `trusted_validators`,
/// `XMBL_TRUSTED_VALIDATORS`, or `XPC_LEAD_ALLOWLIST`. Never learns validators from untrusted peers.
pub fn resolve_trusted_validators(cfg: &Value) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Some(arr) = cfg.get("trusted_validators").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                set.insert(s.to_string());
            }
        }
    }
    if let Ok(raw) = std::env::var("XMBL_TRUSTED_VALIDATORS") {
        for s in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            set.insert(s.to_string());
        }
    }
    if set.is_empty() {
        if let Ok(raw) = std::env::var("XPC_LEAD_ALLOWLIST") {
            for s in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                set.insert(s.to_string());
            }
        }
    }
    set
}

/// Derive the byte ceiling for a lite node's watched state cache from `resource_caps` (bounded by both
/// `disk_mb` and `compute_mem_mb`). `XMBL_LITE_STATE_CAP_BYTES` overrides for fine-grained testing.
pub fn state_cap_bytes(cfg: &Value) -> usize {
    if let Ok(raw) = std::env::var("XMBL_LITE_STATE_CAP_BYTES") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            return n;
        }
    }
    let caps = &cfg["resource_caps"];
    let disk_mb = caps["disk_mb"].as_f64().unwrap_or(1024.0).max(0.0);
    let mem_mb = caps["compute_mem_mb"].as_f64().unwrap_or(512.0).max(0.0);
    let mb = disk_mb.min(mem_mb);
    (mb * 1024.0 * 1024.0).floor() as usize
}

/// Verify a `/xmbl/state/1.0.0` `get_state` reply against `expected_key` and an already-authenticated
/// `expected_root`. Returns `Ok(Some((value, proof)))` when found and cryptographically verified,
/// `Ok(None)` when absent under `expected_root`, or `Err(reason)` on malformed response, root mismatch,
/// or tampered value/proof.
pub fn verify_state_response(
    expected_key: &str,
    expected_root: &str,
    resp: &Value,
) -> Result<Option<(Value, Value)>, String> {
    if resp.get("ok") != Some(&Value::Bool(true)) {
        let e = resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("peer refused state request");
        return Err(e.to_string());
    }
    if resp.get("key").and_then(Value::as_str) != Some(expected_key) {
        return Err(format!(
            "state reply key mismatch (expected {expected_key})"
        ));
    }
    let claimed_root = resp
        .get("state_root")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if claimed_root != expected_root {
        return Err(format!(
            "state reply root {claimed_root} does not match head commitment {expected_root}"
        ));
    }
    if resp.get("found") == Some(&Value::Bool(false)) {
        return Ok(None);
    }
    let Some(value) = resp.get("value") else {
        return Err("state reply missing value".into());
    };
    let Some(proof) = resp.get("proof") else {
        return Err("state reply missing proof".into());
    };
    let proof_root = proof
        .get("root")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if proof_root != expected_root {
        return Err(format!(
            "state proof root {proof_root} does not match head commitment {expected_root}"
        ));
    }
    match verify_proof(expected_key, value, proof) {
        Ok(true) => Ok(Some((value.clone(), proof.clone()))),
        Ok(false) => Err(format!(
            "state proof verification failed for key {expected_key}: tampered value or proof"
        )),
        Err(e) => Err(format!("state proof invalid for key {expected_key}: {e}")),
    }
}

/// Serve `/xmbl/state/1.0.0` on a **full** node: answers `head` (signed [`HeadCommitment`]) and
/// `get_state` (value + Verkle inclusion proof + signed head).
pub fn serve_full_state(node: &NetNode, ledger: Arc<LedgerOps>) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(STATE_PROTOCOL))
        .map_err(|e| format!("{STATE_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((_peer, mut stream)) = incoming.next().await {
            let ledger = ledger.clone();
            rt.spawn(async move {
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let reply = match read_json(&mut stream).await {
                        Err(e) => json!({ "ok": false, "error": e }),
                        Ok(req) => match req["op"].as_str().unwrap_or("") {
                            "head" => {
                                let led = ledger.clone();
                                tokio::task::spawn_blocking(move || led.head_commitment())
                                    .await
                                    .unwrap_or_else(|e| Err(e.to_string()))
                                    .map(|head| json!({ "ok": true, "head": head }))
                                    .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
                            }
                            "get_state" => match req["key"].as_str().filter(|k| !k.is_empty()) {
                                Some(key) => {
                                    let k = key.to_string();
                                    let led = ledger.clone();
                                    tokio::task::spawn_blocking(move || led.state_with_proof(&k))
                                        .await
                                        .unwrap_or_else(|e| Err(e.to_string()))
                                        .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
                                }
                                None => json!({ "ok": false, "error": "get_state requires key" }),
                            },
                            _ => json!({ "ok": false, "error": "unknown state op" }),
                        },
                    };
                    let _ = write_json(&mut stream, &reply).await;
                    let _ = stream.close().await;
                })
                .await;
            });
        }
    });
    Ok(())
}

/// Publish a signed [`HeadCommitment`] onto [`HEAD_TOPIC`].
pub fn publish_head(node: &NetNode, head: &HeadCommitment) {
    if let Ok(bytes) = serde_json::to_vec(head) {
        let n = node.clone();
        node.runtime().spawn(async move {
            let _ = n.publish(HEAD_TOPIC, bytes).await;
        });
    }
}

/// Serve `/xmbl/shard/1.0.0` on a **lite** node by refusing every inbound shard/cube storage request.
pub fn serve_lite_refuse_shards(node: &NetNode) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(SHARD_PROTOCOL))
        .map_err(|e| format!("{SHARD_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((_peer, mut stream)) = incoming.next().await {
            rt.spawn(async move {
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let _ = read_json(&mut stream).await;
                    let reply = json!({
                        "ok": false,
                        "code": "PEER_REFUSED",
                        "error": "lite node does not store shards or cubes",
                    });
                    let _ = write_json(&mut stream, &reply).await;
                    let _ = stream.close().await;
                })
                .await;
            });
        }
    });
    Ok(())
}

/// Serve `/xmbl/state/1.0.0` on a **lite** node: answers `head` if known, refuses all cube store/sync
/// requests and full-node proof queries.
pub fn serve_lite_state(node: &NetNode, lite: Arc<LiteState>) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(STATE_PROTOCOL))
        .map_err(|e| format!("{STATE_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((_peer, mut stream)) = incoming.next().await {
            let lite = lite.clone();
            rt.spawn(async move {
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let reply = match read_json(&mut stream).await {
                        Err(e) => json!({ "ok": false, "error": e }),
                        Ok(req) => match req["op"].as_str().unwrap_or("") {
                            "head" => match lite.head() {
                                Some(h) => json!({ "ok": true, "head": h }),
                                None => json!({ "ok": false, "error": "no head commitment yet" }),
                            },
                            "store_cube" | "sync_cube" | "put_cube" | "adopt_cube" => json!({
                                "ok": false,
                                "code": "PEER_REFUSED",
                                "error": "lite node refuses cube store and sync requests",
                            }),
                            _ => json!({
                                "ok": false,
                                "code": "PEER_REFUSED",
                                "error": "lite node does not serve full state proofs",
                            }),
                        },
                    };
                    let _ = write_json(&mut stream, &reply).await;
                    let _ = stream.close().await;
                })
                .await;
            });
        }
    });
    Ok(())
}

/// One watched state entry held by a lite node, verified against `state_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedEntry {
    pub key: String,
    pub value: Value,
    pub proof: Value,
    pub state_root: String,
    pub verified_at: u64,
    #[serde(default)]
    pub bytes: usize,
    #[serde(skip)]
    gen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedLiteState {
    head: Option<HeadCommitment>,
    entries: Vec<WatchedEntry>,
}

struct Inner {
    head: Option<HeadCommitment>,
    entries: HashMap<String, WatchedEntry>,
    lru: VecDeque<(String, u64)>,
    next_gen: u64,
    total_bytes: usize,
    max_bytes: usize,
    evictions: u64,
    rejected_proofs: u64,
    rejected_heads: u64,
    path: PathBuf,
}

impl Inner {
    fn entry_bytes(e: &WatchedEntry) -> usize {
        serde_json::to_vec(e).map(|b| b.len()).unwrap_or(0)
    }

    fn touch(&mut self, key: &str) {
        if let Some(e) = self.entries.get_mut(key) {
            let g = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            e.gen = g;
            self.lru.push_back((key.to_string(), g));
            self.compact_lru();
        }
    }

    fn compact_lru(&mut self) {
        let limit = self.entries.len().saturating_mul(4).max(64);
        if self.lru.len() > limit {
            self.lru
                .retain(|(k, g)| self.entries.get(k).is_some_and(|e| e.gen == *g));
        }
    }

    fn remove_entry(&mut self, key: &str) -> bool {
        if let Some(old) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
            true
        } else {
            false
        }
    }

    fn evict_lru_one(&mut self) -> bool {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.entries.get(&k).is_some_and(|e| e.gen == g) {
                self.remove_entry(&k);
                self.evictions += 1;
                return true;
            }
        }
        false
    }

    fn evict_to_cap(&mut self, reserve: usize) {
        while self.total_bytes.saturating_add(reserve) > self.max_bytes {
            if !self.evict_lru_one() {
                break;
            }
        }
    }

    fn insert_verified(&mut self, mut entry: WatchedEntry) -> bool {
        entry.bytes = Self::entry_bytes(&entry);
        self.remove_entry(&entry.key);
        if entry.bytes > self.max_bytes {
            // Entry itself exceeds the configured cap: keep total_bytes within cap, never evict head.
            self.evict_to_cap(0);
            self.persist();
            return false;
        }
        self.evict_to_cap(entry.bytes);
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        entry.gen = g;
        self.total_bytes += entry.bytes;
        let k = entry.key.clone();
        self.entries.insert(k.clone(), entry);
        self.lru.push_back((k, g));
        self.compact_lru();
        self.persist();
        true
    }

    fn persist(&self) {
        // Persist entries in LRU order (oldest first, newest last) so reload preserves eviction order.
        let mut ordered: Vec<WatchedEntry> = self.entries.values().cloned().collect();
        ordered.sort_by_key(|e| e.gen);
        let snapshot = PersistedLiteState {
            head: self.head.clone(),
            entries: ordered,
        };
        if let Ok(bytes) = serde_json::to_vec(&snapshot) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    fn load(path: PathBuf, max_bytes: usize, trusted_validators: &HashSet<String>) -> Self {
        let mut inner = Inner {
            head: None,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 0,
            total_bytes: 0,
            max_bytes,
            evictions: 0,
            rejected_proofs: 0,
            rejected_heads: 0,
            path: path.clone(),
        };
        let Ok(raw) = std::fs::read(&path) else {
            return inner;
        };
        let Ok(saved) = serde_json::from_slice::<PersistedLiteState>(&raw) else {
            return inner;
        };
        // Re-verify persisted head against the currently configured trusted validator set.
        if let Some(h) = saved.head.filter(|h| h.verify(trusted_validators).is_ok()) {
            inner.head = Some(h);
        } else {
            return inner;
        }
        for mut e in saved.entries {
            if let Some(h) = &inner.head {
                if verify_proof(&e.key, &e.value, &e.proof) != Ok(true)
                    || e.proof.get("root").and_then(Value::as_str) != Some(h.state_root.as_str())
                {
                    continue;
                }
            }
            e.bytes = Self::entry_bytes(&e);
            if e.bytes <= inner.max_bytes {
                inner.evict_to_cap(e.bytes);
                let g = inner.next_gen;
                inner.next_gen = inner.next_gen.wrapping_add(1);
                e.gen = g;
                inner.total_bytes += e.bytes;
                let k = e.key.clone();
                inner.entries.insert(k.clone(), e);
                inner.lru.push_back((k, g));
            }
        }
        inner
    }
}

/// Lite node state manager: tracks authenticated sealed head commitments (verified against
/// `trusted_validators` and ordered strictly by signed `height`), caches Verkle-verified watched
/// entries under `resource_caps`, and fetches/refreshes entries from full peers.
pub struct LiteState {
    node: NetNode,
    registry: Arc<Mutex<PeerRegistry>>,
    trusted_validators: HashSet<String>,
    inner: Mutex<Inner>,
}

impl LiteState {
    pub fn open(
        dir: &Path,
        max_bytes: usize,
        trusted_validators: HashSet<String>,
        node: NetNode,
        registry: Arc<Mutex<PeerRegistry>>,
    ) -> Arc<Self> {
        let path = dir.join("lite-state.json");
        let inner = Inner::load(path, max_bytes, &trusted_validators);
        Arc::new(LiteState {
            node,
            registry,
            trusted_validators,
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn head(&self) -> Option<HeadCommitment> {
        self.lock().head.clone()
    }

    pub fn summary(&self) -> Value {
        let st = self.lock();
        let mut watched: Vec<String> = st.entries.keys().cloned().collect();
        watched.sort();
        let mut trusted: Vec<String> = self.trusted_validators.iter().cloned().collect();
        trusted.sort();
        json!({
            "ok": true,
            "mode": "lite",
            "head": st.head,
            "trusted_validators": trusted,
            "watched": watched,
            "entries": st.entries.len(),
            "bytes": st.total_bytes,
            "cap_bytes": st.max_bytes,
            "evictions": st.evictions,
            "rejected_proofs": st.rejected_proofs,
            "rejected_heads": st.rejected_heads,
            "cubes": 0,
        })
    }

    /// Subscribe to [`HEAD_TOPIC`] and refresh watched entries whenever an authenticated newer head arrives.
    pub fn start_head_follower(self: &Arc<Self>) -> Result<(), String> {
        let mut rx = self.node.messages_for(&[HEAD_TOPIC]);
        let _ = futures::executor::block_on(self.node.subscribe(HEAD_TOPIC));
        let me = self.clone();
        std::thread::Builder::new()
            .name("xmbl-lite-head".into())
            .spawn(move || loop {
                use tokio::sync::broadcast::error::RecvError;
                match futures::executor::block_on(rx.recv()) {
                    Ok(m) if m.topic == HEAD_TOPIC => {
                        match serde_json::from_slice::<HeadCommitment>(&m.data) {
                            Ok(head) => me.on_head_gossip(head),
                            Err(_) => {
                                me.lock().rejected_heads += 1;
                                eprintln!("[xmbl-lite] REJECT malformed head gossip payload");
                            }
                        }
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Authenticate a head heard over gossip against `trusted_validators`, order strictly by signed `height`,
    /// and refresh every watched entry against the new authenticated head.
    pub fn on_head_gossip(&self, head: HeadCommitment) {
        if let Err(reason) = head.verify(&self.trusted_validators) {
            self.lock().rejected_heads += 1;
            eprintln!("[xmbl-lite] REJECT head gossip: {reason}");
            return;
        }
        let watched_keys: Vec<String> = {
            let mut st = self.lock();
            let take = match &st.head {
                None => true,
                Some(cur) => cur.is_superseded_by(&head),
            };
            if !take {
                return;
            }
            st.head = Some(head.clone());
            st.persist();
            // Refresh MRU keys first so under tight caps the most recently used entries win.
            let mut entries: Vec<(String, u64)> =
                st.entries.iter().map(|(k, e)| (k.clone(), e.gen)).collect();
            entries.sort_by_key(|a| std::cmp::Reverse(a.1));
            entries.into_iter().map(|(k, _)| k).collect()
        };
        for key in watched_keys {
            let _ = self.refresh_key_at_head(&key, &head);
        }
    }

    /// Connected peers ordered with known full nodes first.
    fn candidate_peers(&self) -> Vec<PeerId> {
        let peers = futures::executor::block_on(self.node.peers()).unwrap_or_default();
        if peers.is_empty() {
            return peers;
        }
        let reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        let now = now_ms();
        let mut lite_ids = HashSet::new();
        for (_addr, p) in reg.live(xmbl_consensus::gossip::PRESENCE_TTL_MS, now) {
            let is_lite_peer = p.resource_caps.is_none()
                && p.roles.get("relay") == Some(&json!(true))
                && p.roles.get("storage") != Some(&json!(true))
                && p.roles.get("validate") != Some(&json!(true))
                && p.roles.get("lead") != Some(&json!(true));
            if is_lite_peer {
                if let Some(pid) = &p.peer_id {
                    lite_ids.insert(pid.clone());
                }
            }
        }
        drop(reg);
        let mut full = Vec::new();
        let mut other = Vec::new();
        for p in peers {
            if lite_ids.contains(&p.to_string()) {
                other.push(p);
            } else {
                full.push(p);
            }
        }
        full.extend(other);
        full
    }

    fn rpc(&self, peer: PeerId, req: Value) -> Result<Value, String> {
        let node = self.node.clone();
        let target = peer.to_string();
        futures::executor::block_on(self.node.runtime().spawn(async move {
            tokio::time::timeout(RPC_TIMEOUT, async move {
                let (mut stream, _) = node
                    .open_stream(&target, STATE_PROTOCOL)
                    .await
                    .map_err(|e| format!("open {STATE_PROTOCOL} to {peer}: {e}"))?;
                write_json(&mut stream, &req).await?;
                let _ = stream.close().await;
                read_json(&mut stream).await
            })
            .await
            .map_err(|_| format!("state rpc to {peer} timed out"))?
        }))
        .map_err(|e| e.to_string())?
    }

    fn fetch_head(&self) -> Result<HeadCommitment, String> {
        if self.trusted_validators.is_empty() {
            return Err("no trusted validator set configured for head verification".into());
        }
        let peers = self.candidate_peers();
        if peers.is_empty() {
            return Err("no connected full peers to fetch head commitment from".into());
        }
        let mut last_err = "no full peer returned a valid signed head commitment".to_string();
        for peer in peers {
            match self.rpc(peer, json!({ "op": "head" })) {
                Ok(resp) if resp.get("ok") == Some(&Value::Bool(true)) => {
                    match serde_json::from_value::<HeadCommitment>(resp["head"].clone()) {
                        Ok(head) => match head.verify(&self.trusted_validators) {
                            Ok(()) => {
                                let mut st = self.lock();
                                let take = st
                                    .head
                                    .as_ref()
                                    .map_or(true, |cur| cur.is_superseded_by(&head));
                                if take {
                                    st.head = Some(head.clone());
                                    st.persist();
                                }
                                return Ok(st.head.clone().unwrap_or(head));
                            }
                            Err(reason) => {
                                self.lock().rejected_heads += 1;
                                eprintln!("[xmbl-lite] REJECT head from {peer}: {reason}");
                                last_err = reason;
                            }
                        },
                        Err(e) => {
                            self.lock().rejected_heads += 1;
                            last_err = format!("peer {peer} returned malformed head: {e}");
                        }
                    }
                }
                Ok(resp) => {
                    last_err = resp
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("peer refused head request")
                        .to_string();
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn refresh_key_at_head(
        &self,
        key: &str,
        head: &HeadCommitment,
    ) -> Result<Option<WatchedEntry>, String> {
        let peers = self.candidate_peers();
        if peers.is_empty() {
            return Err("no connected full peers to fetch state from".into());
        }
        let mut last_err = "no full peer served a valid state proof".to_string();
        for peer in peers {
            let resp = match self.rpc(peer, json!({ "op": "get_state", "key": key })) {
                Ok(r) => r,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            match verify_state_response(key, &head.state_root, &resp) {
                Ok(Some((value, proof))) => {
                    let entry = WatchedEntry {
                        key: key.to_string(),
                        value,
                        proof,
                        state_root: head.state_root.clone(),
                        verified_at: now_ms(),
                        bytes: 0,
                        gen: 0,
                    };
                    self.lock().insert_verified(entry.clone());
                    return Ok(Some(entry));
                }
                Ok(None) => {
                    let mut st = self.lock();
                    if st.remove_entry(key) {
                        st.persist();
                    }
                    return Ok(None);
                }
                Err(reason) => {
                    self.lock().rejected_proofs += 1;
                    eprintln!("[xmbl-lite] REJECT state for {key} from {peer}: {reason}");
                    last_err = reason;
                }
            }
        }
        Err(last_err)
    }

    /// Answer a client's `get_state { key }` request: returns a fresh cached entry if verified against the
    /// current authenticated head, otherwise fetches `(value, proof)` from a full node and verifies against
    /// `head.state_root`.
    pub fn get_state(&self, key: &str) -> Value {
        if key.is_empty() {
            return json!({ "ok": false, "error": "get_state requires a non-empty key" });
        }
        let head = match self.head() {
            Some(h) => h,
            None => match self.fetch_head() {
                Ok(h) => h,
                Err(e) => return json!({ "ok": false, "error": e }),
            },
        };
        // Fast path: verified cache hit for current authenticated head.
        {
            let mut st = self.lock();
            if let Some(entry) = st.entries.get(key).cloned() {
                if entry.state_root == head.state_root {
                    st.touch(key);
                    return json!({
                        "ok": true,
                        "found": true,
                        "key": entry.key,
                        "value": entry.value,
                        "state_root": entry.state_root,
                        "proof": entry.proof,
                        "verified": true,
                        "cached": true,
                        "head": head,
                    });
                }
            }
        }
        match self.refresh_key_at_head(key, &head) {
            Ok(Some(entry)) => json!({
                "ok": true,
                "found": true,
                "key": entry.key,
                "value": entry.value,
                "state_root": entry.state_root,
                "proof": entry.proof,
                "verified": true,
                "cached": false,
                "head": head,
            }),
            Ok(None) => json!({
                "ok": true,
                "found": false,
                "key": key,
                "state_root": head.state_root,
                "verified": true,
                "head": head,
            }),
            Err(e) => json!({ "ok": false, "error": e }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmbl_state_machine::verkle_tree::VerkleStateTree;

    fn b64_encode(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn test_keypair() -> (String, String, String) {
        let (pk, sk) = mayo::keypair().unwrap();
        let pk_b64 = b64_encode(&pk);
        let sk_b64 = b64_encode(&sk);
        let addr = address_of(&pk_b64).unwrap().0;
        (addr, pk_b64, sk_b64)
    }

    #[test]
    fn head_commitment_verifies_trusted_signature_and_rejects_forgeries() {
        let (val_addr, val_pk, val_sk) = test_keypair();
        let (rogue_addr, rogue_pk, rogue_sk) = test_keypair();
        let trusted: HashSet<String> = HashSet::from([val_addr.clone()]);
        let root = "ab".repeat(32);

        let good = HeadCommitment::sign(
            root.clone(),
            5,
            1,
            1_700_000_000_000,
            val_addr.clone(),
            val_pk.clone(),
            &val_sk,
        )
        .unwrap();
        assert!(good.verify(&trusted).is_ok());

        // Empty trusted set fails closed.
        assert!(good.verify(&HashSet::new()).is_err());

        // Non-validator signing with its own key (even at height u64::MAX) is rejected.
        let rogue_head = HeadCommitment::sign(
            root.clone(),
            u64::MAX,
            999,
            1_700_000_000_001,
            rogue_addr,
            rogue_pk,
            &rogue_sk,
        )
        .unwrap();
        assert!(rogue_head.verify(&trusted).is_err());

        // Tampering signed height invalidates the MAYO signature.
        let mut tampered_height = good.clone();
        tampered_height.height = u64::MAX;
        assert!(tampered_height.verify(&trusted).is_err());

        // Tampering state_root invalidates the MAYO signature.
        let mut tampered_root = good.clone();
        tampered_root.state_root = "cd".repeat(32);
        assert!(tampered_root.verify(&trusted).is_err());

        // Ordering is strictly by signed height.
        let higher = HeadCommitment::sign(
            "cd".repeat(32),
            6,
            1,
            1_600_000_000_000, // earlier ts still supersedes because height is higher
            val_addr,
            val_pk,
            &val_sk,
        )
        .unwrap();
        assert!(good.is_superseded_by(&higher));
        assert!(!higher.is_superseded_by(&good));
    }

    #[test]
    fn verify_state_response_accepts_valid_and_rejects_tampered() {
        let mut tree = VerkleStateTree::new();
        tree.insert("k1", json!({ "ts": 100 }));
        tree.insert("k2", json!({ "ts": 200 }));
        let root = tree.get_root();
        let proof = serde_json::to_value(tree.generate_proof("k1").unwrap()).unwrap();

        let good = json!({
            "ok": true,
            "found": true,
            "key": "k1",
            "value": { "ts": 100 },
            "state_root": root,
            "proof": proof,
        });
        assert!(verify_state_response("k1", &root, &good).unwrap().is_some());

        // Tampered value
        let mut bad_val = good.clone();
        bad_val["value"] = json!({ "ts": 999 });
        assert!(verify_state_response("k1", &root, &bad_val).is_err());

        // Tampered proof sibling
        let mut bad_proof = good.clone();
        bad_proof["proof"]["path"][0]["siblings"][0]["hash"] = json!("00".repeat(32));
        assert!(verify_state_response("k1", &root, &bad_proof).is_err());

        // Wrong expected head root
        let other_root = "ff".repeat(32);
        assert!(verify_state_response("k1", &other_root, &good).is_err());
    }

    #[test]
    fn lru_cache_evicts_oldest_entries_and_never_evicts_head() {
        let dir = std::env::temp_dir().join(format!("xmbl-lite-lru-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("lite-state.json");
        let _ = std::fs::remove_file(&path);

        let (val_addr, val_pk, val_sk) = test_keypair();
        let trusted: HashSet<String> = HashSet::from([val_addr.clone()]);

        let mut tree = VerkleStateTree::new();
        for i in 0..5 {
            tree.insert(&format!("k{i}"), json!({ "v": "a".repeat(256), "i": i }));
        }
        let root = tree.get_root();
        let head = HeadCommitment::sign(
            root.clone(),
            1,
            0,
            1_700_000_000_001,
            val_addr,
            val_pk,
            &val_sk,
        )
        .unwrap();
        let entry_of = |k: &str, t: &mut VerkleStateTree| WatchedEntry {
            key: k.to_string(),
            value: t.get(k).unwrap().clone(),
            proof: serde_json::to_value(t.generate_proof(k).unwrap()).unwrap(),
            state_root: root.clone(),
            verified_at: 1,
            bytes: 0,
            gen: 0,
        };
        let one_sz = Inner::entry_bytes(&entry_of("k0", &mut tree));
        let cap = one_sz * 2 + 64;
        let mut inner = Inner::load(path.clone(), cap, &trusted);
        inner.head = Some(head);

        assert!(inner.insert_verified(entry_of("k0", &mut tree)));
        assert!(inner.insert_verified(entry_of("k1", &mut tree)));
        inner.touch("k0");
        assert!(inner.insert_verified(entry_of("k2", &mut tree)));

        assert!(inner.head.is_some(), "head must never be evicted");
        assert!(inner.total_bytes <= cap);
        assert!(inner.entries.contains_key("k0"), "touched k0 stays");
        assert!(inner.entries.contains_key("k2"), "new k2 stays");
        assert!(!inner.entries.contains_key("k1"), "LRU k1 was evicted");
        assert!(inner.evictions >= 1);

        // Reloading with the same trusted validator set preserves head and entries within cap.
        let reloaded = Inner::load(path.clone(), cap, &trusted);
        assert_eq!(reloaded.head.as_ref().unwrap().state_root, root);
        assert!(reloaded.total_bytes <= cap);
        assert_eq!(reloaded.entries.len(), 2);

        // Reloading with an empty/different trusted validator set rejects the persisted head.
        let untrusted = Inner::load(path.clone(), cap, &HashSet::new());
        assert!(untrusted.head.is_none());
        assert!(untrusted.entries.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
