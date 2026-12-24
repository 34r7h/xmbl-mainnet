//! Lite node state: sealed head commitment tracking, Verkle-proof-verified state fetches from full nodes,
//! bounded LRU cache (capped by `resource_caps`), and full-node state-proof serving over `/xmbl/state/1.0.0`.
//!
//! A lite node holds NO cube store and NO full ledger history. It stores only:
//! - the latest sealed [`HeadCommitment`] (never evicted), and
//! - the watched state entries requested by clients, verified against `head.state_root` using
//!   [`xmbl_state_machine::verkle_tree::verify_proof`] and bounded in RAM and on disk by `resource_caps`.
//!
//! Full nodes serve `/xmbl/state/1.0.0` (`head`, `get_state`) and publish head updates on [`HEAD_TOPIC`].
//! Lite nodes follow [`HEAD_TOPIC`] and refresh watched entries from full nodes whenever a new head lands,
//! re-verifying every value and proof against the new head commitment.
use crate::ledger_ops::LedgerOps;
use futures::{AsyncWriteExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::gossip::PeerRegistry;
use xmbl_networking::net::{NetNode, PeerId, StreamProtocol};
use xmbl_state_machine::verkle_tree::verify_proof;
use xmbl_storage_compute::frames::{read_json, write_json};
use xmbl_storage_compute::net::{now_ms, SHARD_PROTOCOL};

/// Peer-to-peer libp2p stream protocol for head & Verkle-verified state queries.
pub const STATE_PROTOCOL: &str = "/xmbl/state/1.0.0";
/// Pubsub topic on which full nodes announce new sealed head commitments.
pub const HEAD_TOPIC: &str = "xmbl:head";

const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);

/// A full node's sealed head commitment: the Verkle state root plus monotonic counters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeadCommitment {
    pub state_root: String,
    pub height: u64,
    pub cubes: u64,
    pub seq: u64,
    pub ts: u64,
    pub peer_id: String,
}

impl HeadCommitment {
    pub fn is_valid(&self) -> bool {
        is_hex64(&self.state_root)
    }

    /// True when `other` is strictly newer than `self`, or has a different root at `>= seq`.
    pub fn is_superseded_by(&self, other: &HeadCommitment) -> bool {
        if other.seq > self.seq {
            return true;
        }
        if other.seq == self.seq && other.height > self.height {
            return true;
        }
        if other.seq == self.seq && other.height == self.height && other.ts > self.ts {
            return other.state_root != self.state_root;
        }
        false
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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

/// Verify a `/xmbl/state/1.0.0` `get_state` reply against `expected_key` and `expected_root`.
/// Returns `Ok(Some((value, proof)))` when found and cryptographically verified, `Ok(None)` when the full node
/// reports the key absent under `expected_root`, or `Err(reason)` on malformed response, root mismatch, or
/// tampered value/proof.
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

/// Serve `/xmbl/state/1.0.0` on a **full** node: answers `head` and `get_state` (value + Verkle proof).
pub fn serve_full_state(
    node: &NetNode,
    ledger: Arc<LedgerOps>,
    peer_id: String,
) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(STATE_PROTOCOL))
        .map_err(|e| format!("{STATE_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((_peer, mut stream)) = incoming.next().await {
            let ledger = ledger.clone();
            let peer_id = peer_id.clone();
            rt.spawn(async move {
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let reply = match read_json(&mut stream).await {
                        Err(e) => json!({ "ok": false, "error": e }),
                        Ok(req) => match req["op"].as_str().unwrap_or("") {
                            "head" => match ledger.head_commitment(&peer_id) {
                                Ok(head) => json!({ "ok": true, "head": head }),
                                Err(e) => json!({ "ok": false, "error": e }),
                            },
                            "get_state" => match req["key"].as_str().filter(|k| !k.is_empty()) {
                                Some(key) => {
                                    let k = key.to_string();
                                    let pid = peer_id.clone();
                                    let led = ledger.clone();
                                    tokio::task::spawn_blocking(move || {
                                        led.state_with_proof(&k, &pid)
                                    })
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

/// Publish a [`HeadCommitment`] onto [`HEAD_TOPIC`].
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

    fn load(path: PathBuf, max_bytes: usize) -> Self {
        let mut inner = Inner {
            head: None,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 0,
            total_bytes: 0,
            max_bytes,
            evictions: 0,
            rejected_proofs: 0,
            path: path.clone(),
        };
        let Ok(raw) = std::fs::read(&path) else {
            return inner;
        };
        let Ok(saved) = serde_json::from_slice::<PersistedLiteState>(&raw) else {
            return inner;
        };
        if let Some(h) = saved.head.filter(HeadCommitment::is_valid) {
            inner.head = Some(h);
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

/// Lite node state manager: tracks the sealed head commitment, caches Verkle-verified watched entries under
/// `resource_caps`, and fetches/refreshes entries from full peers.
pub struct LiteState {
    node: NetNode,
    registry: Arc<Mutex<PeerRegistry>>,
    inner: Mutex<Inner>,
}

impl LiteState {
    pub fn open(
        dir: &Path,
        max_bytes: usize,
        node: NetNode,
        registry: Arc<Mutex<PeerRegistry>>,
    ) -> Arc<Self> {
        let path = dir.join("lite-state.json");
        Arc::new(LiteState {
            node,
            registry,
            inner: Mutex::new(Inner::load(path, max_bytes)),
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
        json!({
            "ok": true,
            "mode": "lite",
            "head": st.head,
            "watched": watched,
            "entries": st.entries.len(),
            "bytes": st.total_bytes,
            "cap_bytes": st.max_bytes,
            "evictions": st.evictions,
            "rejected_proofs": st.rejected_proofs,
            "cubes": 0,
        })
    }

    /// Subscribe to [`HEAD_TOPIC`] and refresh watched entries whenever a newer head commitment arrives.
    pub fn start_head_follower(self: &Arc<Self>) -> Result<(), String> {
        let mut rx = self.node.messages();
        let _ = futures::executor::block_on(self.node.subscribe(HEAD_TOPIC));
        let me = self.clone();
        std::thread::Builder::new()
            .name("xmbl-lite-head".into())
            .spawn(move || loop {
                use tokio::sync::broadcast::error::RecvError;
                match futures::executor::block_on(rx.recv()) {
                    Ok(m) if m.topic == HEAD_TOPIC => {
                        let Ok(head) = serde_json::from_slice::<HeadCommitment>(&m.data) else {
                            continue;
                        };
                        me.on_head_gossip(head);
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Apply a head update heard over gossip and refresh every watched entry against the new head.
    pub fn on_head_gossip(&self, head: HeadCommitment) {
        if !head.is_valid() {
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
        let mut lite_ids = std::collections::HashSet::new();
        for (_addr, p) in reg.live(xmbl_consensus::gossip::PRESENCE_TTL_MS, now) {
            // A lite node advertises relay=true and no resource_caps (and no storage/validate/lead).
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
        let peers = self.candidate_peers();
        if peers.is_empty() {
            return Err("no connected full peers to fetch head commitment from".into());
        }
        let mut last_err = "no full peer returned a valid head commitment".to_string();
        for peer in peers {
            match self.rpc(peer, json!({ "op": "head" })) {
                Ok(resp) if resp.get("ok") == Some(&Value::Bool(true)) => {
                    if let Ok(head) = serde_json::from_value::<HeadCommitment>(resp["head"].clone())
                    {
                        if head.is_valid() {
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
                    }
                    last_err = format!("peer {peer} returned an invalid head commitment");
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
    /// current head, otherwise fetches `(value, proof)` from a full node and verifies against `head.state_root`.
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
        // Fast path: verified cache hit for current head.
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

    fn sample_head(root: &str, seq: u64) -> HeadCommitment {
        HeadCommitment {
            state_root: root.to_string(),
            height: seq,
            cubes: 0,
            seq,
            ts: 1_700_000_000_000 + seq,
            peer_id: "12D3KooWTest".into(),
        }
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

        let mut tree = VerkleStateTree::new();
        for i in 0..5 {
            tree.insert(&format!("k{i}"), json!({ "v": "a".repeat(256), "i": i }));
        }
        let root = tree.get_root();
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
        // Cap fits at most 2 entries.
        let cap = one_sz * 2 + 64;
        let mut inner = Inner::load(path.clone(), cap);
        inner.head = Some(sample_head(&root, 1));

        assert!(inner.insert_verified(entry_of("k0", &mut tree)));
        assert!(inner.insert_verified(entry_of("k1", &mut tree)));
        // Touch k0 so k1 becomes least-recently-used.
        inner.touch("k0");
        assert!(inner.insert_verified(entry_of("k2", &mut tree)));

        assert!(inner.head.is_some(), "head must never be evicted");
        assert!(inner.total_bytes <= cap);
        assert!(inner.entries.contains_key("k0"), "touched k0 stays");
        assert!(inner.entries.contains_key("k2"), "new k2 stays");
        assert!(!inner.entries.contains_key("k1"), "LRU k1 was evicted");
        assert!(inner.evictions >= 1);

        // Reloading from disk preserves head and entries within cap.
        let reloaded = Inner::load(path.clone(), cap);
        assert_eq!(reloaded.head.as_ref().unwrap().state_root, root);
        assert!(reloaded.total_bytes <= cap);
        assert_eq!(reloaded.entries.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
