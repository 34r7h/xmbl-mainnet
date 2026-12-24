//! Cube sync between peers (`packages/cubic-ledger/src/cube-sync-manager.js`): how a node that missed a seal round
//! gets the cube from the nodes that sealed it, with no coordinator, broker or trusted peer in the path.
//!
//! Three pubsub topics, plain JSON, byte-compatible with the JS manager:
//!
//! - `sync:digest` `{nodeId, count, digest}`: each node's cube-set digest, every `XCS_SYNC_DIGEST_MS` (30 s).
//!   A node whose own digest differs asks that node for its list.
//! - `sync:list` `{req, to}` / `{nodeId, cubes:[{id, merkleRoot}]}`: any node asked serves its list. The asker
//!   requests up to `XCS_SYNC_MAX_INFLIGHT` (4) cubes it does not hold, never-tried ids first.
//! - `sync:cube` `{req, id}` / `{nodeId, id, faces}`: a node that can name all 27 members serves them. The asker
//!   keeps the cube only when it recomputes to the id it asked for and every placement claim checks
//!   ([`xmbl_cubic_ledger::cube_sync::verify_cube`]), then adopts it on the ledger thread.
//!
//! A request nobody answers expires after `XCS_SYNC_PENDING_TTL_MS` (90 s) and counts against that id, so an
//! unservable cube cannot hold the in-flight slots; past `XCS_SYNC_MAX_ATTEMPTS` (3) it is no longer asked for
//! while anything fresh is missing. `XCS_SYNC=0` turns sync off.
use crate::ledger_ops::LedgerOps;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::js::truthy;
use xmbl_cubic_ledger::cube_sync::{verify_cube, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};
use xmbl_cubic_ledger::tx_validator::js_string;
use xmbl_identity::jsjson;
use xmbl_networking::net::NetNode;
use xmbl_storage_compute::net::now_ms;

/// Default page size for paginated `sync:list` replies (`XCS_SYNC_LIST_PAGE_SIZE`).
/// Keeps every `sync:list` payload under ~40 KiB instead of publishing the full cube catalog.
pub const DEFAULT_SYNC_LIST_PAGE_SIZE: usize = 256;

/// Typed `sync:list` payload avoiding a 2,500+ element `serde_json::Value` tree allocation per message.
#[derive(Deserialize)]
struct ListCubeIn {
    id: Option<String>,
}

#[derive(Deserialize)]
struct ListMsgIn {
    #[serde(rename = "nodeId")]
    node_id: Option<String>,
    req: Option<Value>,
    to: Option<String>,
    cursor: Option<String>,
    #[serde(rename = "nextCursor")]
    next_cursor: Option<String>,
    cubes: Option<Vec<ListCubeIn>>,
}

#[derive(Serialize)]
struct ListCubeOut<'a> {
    id: &'a str,
    #[serde(rename = "merkleRoot")]
    merkle_root: &'a str,
}

#[derive(Serialize)]
struct ListMsgOut<'a> {
    #[serde(rename = "nodeId")]
    node_id: &'a str,
    cubes: Vec<ListCubeOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a str>,
    #[serde(rename = "nextCursor", skip_serializing_if = "Option::is_none")]
    next_cursor: Option<&'a str>,
    total: usize,
}

/// The manager's settings, read from the environment as the JS reads them (`Number(v) || default`).
#[derive(Debug, Clone, PartialEq)]
pub struct SyncConfig {
    pub enabled: bool,
    pub interval_ms: f64,
    pub max_in_flight: f64,
    pub pending_ttl_ms: f64,
    pub max_attempts: f64,
    pub serve_cooldown_ms: f64,
    pub req_cooldown_ms: f64,
    pub page_size: usize,
}

/// `Number(v) || dflt`: an unset, empty, non-numeric or zero value is the default.
fn js_number_or(v: Option<String>, dflt: f64) -> f64 {
    let n = v.map(|s| {
        let t = s.trim();
        if t.is_empty() {
            0.0
        } else {
            t.parse::<f64>().unwrap_or(f64::NAN)
        }
    });
    match n {
        Some(n) if n != 0.0 && !n.is_nan() => n,
        _ => dflt,
    }
}

fn nonneg_number_or(v: Option<String>, dflt: f64) -> f64 {
    match v.and_then(|s| s.trim().parse::<f64>().ok()) {
        Some(n) if n >= 0.0 && !n.is_nan() => n,
        _ => dflt,
    }
}

impl SyncConfig {
    pub fn from_env() -> SyncConfig {
        let e = |k: &str| std::env::var(k).ok();
        let interval_ms = js_number_or(e("XCS_SYNC_DIGEST_MS"), 30000.0);
        let default_serve_cd = (interval_ms / 2.0).clamp(100.0, 5000.0);
        let default_req_cd = interval_ms.clamp(200.0, 15000.0);
        let page_size = (js_number_or(
            e("XCS_SYNC_LIST_PAGE_SIZE"),
            DEFAULT_SYNC_LIST_PAGE_SIZE as f64,
        ) as usize)
            .clamp(1, 512);
        SyncConfig {
            enabled: e("XCS_SYNC").as_deref() != Some("0"),
            interval_ms,
            max_in_flight: js_number_or(e("XCS_SYNC_MAX_INFLIGHT"), 4.0),
            pending_ttl_ms: js_number_or(e("XCS_SYNC_PENDING_TTL_MS"), 90000.0),
            max_attempts: js_number_or(e("XCS_SYNC_MAX_ATTEMPTS"), 3.0),
            serve_cooldown_ms: nonneg_number_or(e("XCS_SYNC_SERVE_COOLDOWN_MS"), default_serve_cd),
            req_cooldown_ms: nonneg_number_or(e("XCS_SYNC_REQ_COOLDOWN_MS"), default_req_cd),
            page_size,
        }
    }
}

/// The JS manager's `stats`.
#[derive(Debug, Default, Clone)]
pub struct SyncStats {
    pub advertised: u64,
    pub lists_served: u64,
    pub cubes_served: u64,
    pub cubes_fetched: u64,
    pub adopted: u64,
    pub rejected: u64,
}

impl SyncStats {
    pub fn to_json(&self) -> Value {
        json!({
            "advertised": self.advertised,
            "listsServed": self.lists_served,
            "cubesServed": self.cubes_served,
            "cubesFetched": self.cubes_fetched,
            "adopted": self.adopted,
            "rejected": self.rejected,
        })
    }
}

#[derive(Default)]
struct State {
    /// id → when it was requested
    pending: HashMap<String, u64>,
    /// id → requests that went unanswered
    unservable: HashMap<String, u64>,
    /// Digest for which `last_list_served` timestamps apply.
    last_served_digest: String,
    /// cursor → timestamp_ms of the last `sync:list` page we served for `last_served_digest`.
    last_list_served: HashMap<String, u64>,
    /// peer_id → (peer_digest, timestamp_ms) of our last `sync:list {req}` to that peer.
    last_list_req: HashMap<String, (String, u64)>,
    /// peer_id → saved pagination cursor to resume from on next digest or page advance.
    peer_cursors: HashMap<String, String>,
    stats: SyncStats,
}

pub struct CubeSync {
    node: NetNode,
    ledger: Arc<LedgerOps>,
    node_id: String,
    pub cfg: SyncConfig,
    state: Mutex<State>,
}

impl CubeSync {
    pub fn new(
        node: NetNode,
        ledger: Arc<LedgerOps>,
        node_id: String,
        cfg: SyncConfig,
    ) -> Arc<CubeSync> {
        Arc::new(CubeSync {
            node,
            ledger,
            node_id,
            cfg,
            state: Mutex::new(State::default()),
        })
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn stats(&self) -> SyncStats {
        self.st().stats.clone()
    }

    /// Sizes of every in-memory cube-sync structure for `debug.mem`.
    pub fn mem_stats(&self) -> Value {
        let st = self.st();
        json!({
            "pending": st.pending.len(),
            "unservable": st.unservable.len(),
            "last_list_req": st.last_list_req.len(),
            "last_list_served": st.last_list_served.len(),
            "peer_cursors": st.peer_cursors.len(),
            "page_size": self.cfg.page_size,
            "stats": st.stats.to_json(),
        })
    }

    /// Subscribe, answer the three topics, and advertise now and every `interval_ms`. `false` when sync is off.
    pub fn start(self: &Arc<Self>) -> Result<bool, String> {
        if !self.cfg.enabled {
            return Ok(false);
        }
        let mut rx = self
            .node
            .messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
        for t in [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE] {
            // the mesh not ready yet is not fatal: gossipsub keeps the subscription for later peers
            let _ = futures::executor::block_on(self.node.subscribe(t));
        }
        let me = self.clone();
        std::thread::Builder::new()
            .name("xmbl-sync-in".into())
            .spawn(move || loop {
                use tokio::sync::broadcast::error::RecvError;
                match futures::executor::block_on(rx.recv()) {
                    Ok(m) if [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE].contains(&m.topic.as_str()) => {
                        match m.topic.as_str() {
                            TOPIC_LIST => me.on_list_bytes(&m.data),
                            TOPIC_DIGEST => {
                                if let Ok(msg) = serde_json::from_slice::<Value>(&m.data) {
                                    me.on_digest(&msg);
                                }
                            }
                            _ => {
                                if let Ok(msg) = serde_json::from_slice::<Value>(&m.data) {
                                    me.on_cube_owned(msg);
                                }
                            }
                        }
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return,
                }
            })
            .map_err(|e| e.to_string())?;
        let me = self.clone();
        let every = Duration::from_secs_f64((self.cfg.interval_ms / 1000.0).max(0.001));
        std::thread::Builder::new()
            .name("xmbl-sync-out".into())
            .spawn(move || loop {
                me.advertise();
                std::thread::sleep(every);
            })
            .map_err(|e| e.to_string())?;
        eprintln!(
            "[XCS-SYNC] started — advertising every {}ms, max {} cubes in flight",
            js_string(&json!(self.cfg.interval_ms)),
            js_string(&json!(self.cfg.max_in_flight))
        );
        Ok(true)
    }

    fn publish_bytes(&self, topic: &str, bytes: Vec<u8>) {
        let _ = futures::executor::block_on(self.node.publish(topic, bytes));
    }

    fn publish(&self, topic: &str, msg: Value) {
        // no subscribed peer yet is transient, as the JS `_pub` treats it
        self.publish_bytes(topic, jsjson::stringify(&msg).into_bytes());
    }

    fn cube_digest(&self) -> (usize, String) {
        self.ledger
            .cube_digest()
            .unwrap_or_else(|_| (0, String::new()))
    }

    /// Free the slots of requests never answered and count each against its id.
    fn expire_pending(&self) {
        const MAX_UNSERVABLE: usize = 2048;
        let now = now_ms();
        let ttl = self.cfg.pending_ttl_ms;
        let max = self.cfg.max_attempts;
        let mut st = self.st();
        let expired: Vec<String> = st
            .pending
            .iter()
            .filter(|(_, &at)| (now.saturating_sub(at) as f64) >= ttl)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            st.pending.remove(&id);
            let n = st.unservable.get(&id).copied().unwrap_or(0) + 1;
            if st.unservable.len() >= MAX_UNSERVABLE && !st.unservable.contains_key(&id) {
                if let Some(evict_k) = st.unservable.keys().next().cloned() {
                    st.unservable.remove(&evict_k);
                }
            }
            st.unservable.insert(id.clone(), n);
            if n as f64 == max {
                eprintln!("[XCS-SYNC] {id} unanswered after {n} attempts — deprioritising");
            }
        }
    }

    pub fn advertise(&self) {
        self.expire_pending();
        let (count, digest) = self.cube_digest();
        self.st().stats.advertised += 1;
        self.publish(
            TOPIC_DIGEST,
            json!({ "nodeId": self.node_id, "count": count, "digest": digest }),
        );
    }

    fn mine(&self, m: &Value) -> bool {
        !truthy(Some(m)) || m.get("nodeId").and_then(Value::as_str) == Some(self.node_id.as_str())
    }

    fn asked_by_other(&self, m: &Value) -> bool {
        truthy(m.get("req")) && m.get("req").and_then(Value::as_str) != Some(self.node_id.as_str())
    }

    pub fn on_digest(&self, m: &Value) {
        if self.mine(m) {
            return;
        }
        let (_, digest) = self.cube_digest();
        let peer_digest = m.get("digest").and_then(Value::as_str).unwrap_or("");
        if peer_digest == digest.as_str() {
            return;
        }
        self.expire_pending();
        const MAX_LIST_REQ_PEERS: usize = 512;
        let saved_cursor = {
            let mut st = self.st();
            if (st.pending.len() as f64) >= self.cfg.max_in_flight {
                return;
            }
            let key = m
                .get("nodeId")
                .and_then(Value::as_str)
                .unwrap_or("_")
                .to_string();
            if self.cfg.req_cooldown_ms > 0.0 {
                let now = now_ms();
                if let Some((last_dig, at)) = st.last_list_req.get(&key) {
                    if last_dig == peer_digest
                        && (now.saturating_sub(*at) as f64) < self.cfg.req_cooldown_ms
                    {
                        return;
                    }
                }
                if st.last_list_req.len() >= MAX_LIST_REQ_PEERS
                    && !st.last_list_req.contains_key(&key)
                {
                    if let Some(evict_k) = st.last_list_req.keys().next().cloned() {
                        st.last_list_req.remove(&evict_k);
                    }
                }
                st.last_list_req
                    .insert(key.clone(), (peer_digest.to_string(), now));
            }
            st.peer_cursors.get(&key).cloned()
        };
        let mut req = json!({ "req": self.node_id });
        if let Some(to) = m.get("nodeId") {
            req["to"] = to.clone();
        }
        if let Some(cursor) = saved_cursor {
            req["cursor"] = json!(cursor);
        }
        self.publish(TOPIC_LIST, req);
    }

    fn serve_list_if_allowed(&self, cursor: Option<&str>) {
        const MAX_SERVED_CURSORS: usize = 64;
        let (_, digest) = self.cube_digest();
        let now = now_ms();
        let cursor_norm = cursor.filter(|s| !s.is_empty());
        let cursor_key = cursor_norm.unwrap_or("").to_string();
        {
            let mut st = self.st();
            if st.last_served_digest != digest {
                st.last_served_digest = digest;
                st.last_list_served.clear();
            }
            if self.cfg.serve_cooldown_ms > 0.0 {
                if let Some(&at) = st.last_list_served.get(&cursor_key) {
                    if (now.saturating_sub(at) as f64) < self.cfg.serve_cooldown_ms {
                        return;
                    }
                }
            }
            if st.last_list_served.len() >= MAX_SERVED_CURSORS
                && !st.last_list_served.contains_key(&cursor_key)
            {
                if let Some(evict_k) = st.last_list_served.keys().next().cloned() {
                    st.last_list_served.remove(&evict_k);
                }
            }
            st.last_list_served.insert(cursor_key, now);
            st.stats.lists_served += 1;
        }
        let Ok((page, next_cursor, total)) = self
            .ledger
            .local_cubes_page(cursor_norm.map(str::to_string), self.cfg.page_size)
        else {
            return;
        };
        let out = ListMsgOut {
            node_id: &self.node_id,
            cubes: page
                .iter()
                .map(|(id, root)| ListCubeOut {
                    id: id.as_str(),
                    merkle_root: root.as_str(),
                })
                .collect(),
            cursor: cursor_norm,
            next_cursor: next_cursor.as_deref(),
            total,
        };
        if let Ok(bytes) = serde_json::to_vec(&out) {
            self.publish_bytes(TOPIC_LIST, bytes);
        }
    }

    /// Request missing cubes from a `sync:list` page and return `(more_missing_on_page, remaining_slots)`.
    fn request_wanted_ids<'a>(&self, ids: impl Iterator<Item = &'a str>) -> (bool, usize) {
        self.expire_pending();
        let slots = (self.cfg.max_in_flight - self.st().pending.len() as f64).max(0.0) as usize;
        if slots == 0 {
            return (true, 0);
        }
        let candidate_ids: Vec<String> = ids.map(str::to_string).collect();
        if candidate_ids.is_empty() {
            return (false, slots);
        }
        let missing = self
            .ledger
            .filter_missing_cubes(candidate_ids)
            .unwrap_or_default();
        let (wanted, more_missing) = {
            let st = self.st();
            let mut fresh: Vec<&str> = Vec::new();
            let mut retryable: Vec<&str> = Vec::new();
            for id in &missing {
                if st.pending.contains_key(id.as_str()) {
                    continue;
                }
                match st.unservable.get(id.as_str()).copied() {
                    None => fresh.push(id.as_str()),
                    Some(n) if (n as f64) < self.cfg.max_attempts => retryable.push(id.as_str()),
                    Some(_) => {}
                }
            }
            let total_eligible = fresh.len() + retryable.len();
            let pool = if fresh.is_empty() {
                &mut retryable
            } else {
                &mut fresh
            };
            pool.sort_unstable();
            pool.dedup();
            let more_missing = total_eligible > slots;
            pool.truncate(slots);
            (
                pool.iter().map(|id| (*id).to_string()).collect::<Vec<_>>(),
                more_missing,
            )
        };
        let mut issued = 0usize;
        for id in wanted {
            {
                let mut st = self.st();
                if (st.pending.len() as f64) >= self.cfg.max_in_flight
                    || st.pending.contains_key(&id)
                {
                    continue;
                }
                st.pending.insert(id.clone(), now_ms());
            }
            issued += 1;
            self.publish(TOPIC_CUBE, json!({ "req": self.node_id, "id": id }));
        }
        (more_missing, slots.saturating_sub(issued))
    }

    fn advance_pagination(
        &self,
        peer_id: Option<&str>,
        next_cursor: Option<&str>,
        more_missing_on_page: bool,
        remaining_slots: usize,
    ) {
        const MAX_PEER_CURSORS: usize = 512;
        let Some(peer) = peer_id.filter(|s| !s.is_empty()) else {
            return;
        };
        if more_missing_on_page {
            // Stay at the current cursor until every missing cube on this page has been requested.
            return;
        }
        match next_cursor.filter(|s| !s.is_empty()) {
            Some(next) => {
                {
                    let mut st = self.st();
                    if st.peer_cursors.len() >= MAX_PEER_CURSORS
                        && !st.peer_cursors.contains_key(peer)
                    {
                        if let Some(evict_k) = st.peer_cursors.keys().next().cloned() {
                            st.peer_cursors.remove(&evict_k);
                        }
                    }
                    st.peer_cursors.insert(peer.to_string(), next.to_string());
                }
                if remaining_slots > 0 {
                    self.publish(
                        TOPIC_LIST,
                        json!({ "req": self.node_id, "to": peer, "cursor": next }),
                    );
                }
            }
            None => {
                self.st().peer_cursors.remove(peer);
            }
        }
    }

    /// Fast typed path for `sync:list` arriving over pubsub (avoids constructing a `serde_json::Value`
    /// tree of thousands of objects per message).
    pub fn on_list_bytes(&self, data: &[u8]) {
        let Ok(m) = serde_json::from_slice::<ListMsgIn>(data) else {
            return;
        };
        if m.node_id.as_deref() == Some(self.node_id.as_str()) {
            return;
        }
        let asked_by_other = m
            .req
            .as_ref()
            .is_some_and(|r| truthy(Some(r)) && r.as_str() != Some(self.node_id.as_str()));
        if asked_by_other {
            if let Some(to) = m.to.as_deref().filter(|s| !s.is_empty()) {
                if to != self.node_id {
                    return;
                }
            }
            self.serve_list_if_allowed(m.cursor.as_deref());
            return;
        }
        let Some(cubes) = m.cubes else {
            return;
        };
        let (more_missing, remaining_slots) =
            self.request_wanted_ids(cubes.iter().filter_map(|c| c.id.as_deref()));
        self.advance_pagination(
            m.node_id.as_deref(),
            m.next_cursor.as_deref(),
            more_missing,
            remaining_slots,
        );
    }

    pub fn on_list(&self, m: &Value) {
        if self.mine(m) {
            return;
        }
        if self.asked_by_other(m) {
            if let Some(to) = m
                .get("to")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if to != self.node_id {
                    return;
                }
            }
            let cursor = m.get("cursor").and_then(Value::as_str);
            self.serve_list_if_allowed(cursor);
            return;
        }
        let Some(cubes) = m.get("cubes").and_then(Value::as_array) else {
            return;
        };
        let (more_missing, remaining_slots) = self.request_wanted_ids(
            cubes
                .iter()
                .filter_map(|c| c.get("id").and_then(Value::as_str)),
        );
        self.advance_pagination(
            m.get("nodeId").and_then(Value::as_str),
            m.get("nextCursor").and_then(Value::as_str),
            more_missing,
            remaining_slots,
        );
    }

    pub fn on_cube(&self, m: &Value) {
        self.on_cube_owned(m.clone());
    }

    fn on_cube_owned(&self, m: Value) {
        if self.mine(&m) {
            return;
        }
        if self.asked_by_other(&m) && truthy(m.get("id")) {
            // only a string id can match a member's `location.cubeIndex`
            let Some(id) = m["id"].as_str() else {
                return;
            };
            let Ok(Some(payload)) = self.ledger.cube_payload(id.to_string()) else {
                return;
            };
            self.st().stats.cubes_served += 1;
            self.publish(
                TOPIC_CUBE,
                json!({ "nodeId": self.node_id, "id": id, "faces": payload["faces"] }),
            );
            return;
        }
        if !truthy(m.get("id")) || !m.get("faces").is_some_and(Value::is_array) {
            return;
        }
        {
            let mut st = self.st();
            if let Some(id) = m["id"].as_str() {
                st.pending.remove(id);
                st.unservable.remove(id);
            }
            st.stats.cubes_fetched += 1;
        }
        if let Some(id) = m["id"].as_str() {
            if self.ledger.has_cube(id.to_string()).unwrap_or(false) {
                return;
            }
        }
        let label = js_string(&m["id"]);
        let verified = match m["id"].as_str() {
            Some(id) => verify_cube(&m, Some(id)),
            // JS compares the computed id to whatever was sent, so a non-string id never matches
            None => verify_cube(&m, None).and_then(|v| {
                Err(format!(
                    "cube id mismatch: computed {}, asked for {label}",
                    v.id
                ))
            }),
        };
        let verified = match verified {
            Ok(v) => v,
            Err(reason) => {
                self.st().stats.rejected += 1;
                eprintln!("[XCS-SYNC] REJECT {label}: {reason}");
                return;
            }
        };
        let id = verified.id.clone();
        match self.ledger.adopt_cube(verified, m) {
            Ok(Some((blocks, evicted))) => {
                self.st().stats.adopted += 1;
                eprintln!(
                    "[XCS-SYNC] ADOPTED cube {id} ({blocks} blocks, {evicted} evicted from pool)"
                );
            }
            Ok(None) => {}
            Err(e) => eprintln!("[XCS-SYNC] adopt failed for {id}: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_numbers_read_as_js_number_or_default() {
        assert_eq!(js_number_or(None, 4.0), 4.0);
        assert_eq!(js_number_or(Some("".into()), 4.0), 4.0);
        assert_eq!(js_number_or(Some("0".into()), 4.0), 4.0);
        assert_eq!(js_number_or(Some("abc".into()), 4.0), 4.0);
        assert_eq!(js_number_or(Some(" 8 ".into()), 4.0), 8.0);
        assert_eq!(js_number_or(Some("1.5".into()), 4.0), 1.5);
    }
}
