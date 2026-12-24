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
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::js::truthy;
use xmbl_cubic_ledger::cube_sync::{verify_cube, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};
use xmbl_cubic_ledger::tx_validator::js_string;
use xmbl_identity::jsjson;
use xmbl_networking::net::NetNode;
use xmbl_storage_compute::net::now_ms;

/// The manager's settings, read from the environment as the JS reads them (`Number(v) || default`).
#[derive(Debug, Clone, PartialEq)]
pub struct SyncConfig {
    pub enabled: bool,
    pub interval_ms: f64,
    pub max_in_flight: f64,
    pub pending_ttl_ms: f64,
    pub max_attempts: f64,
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

impl SyncConfig {
    pub fn from_env() -> SyncConfig {
        let e = |k: &str| std::env::var(k).ok();
        SyncConfig {
            enabled: e("XCS_SYNC").as_deref() != Some("0"),
            interval_ms: js_number_or(e("XCS_SYNC_DIGEST_MS"), 30000.0),
            max_in_flight: js_number_or(e("XCS_SYNC_MAX_INFLIGHT"), 4.0),
            pending_ttl_ms: js_number_or(e("XCS_SYNC_PENDING_TTL_MS"), 90000.0),
            max_attempts: js_number_or(e("XCS_SYNC_MAX_ATTEMPTS"), 3.0),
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
                        let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                            continue;
                        };
                        match m.topic.as_str() {
                            TOPIC_DIGEST => me.on_digest(&msg),
                            TOPIC_LIST => me.on_list(&msg),
                            _ => me.on_cube(&msg),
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

    fn publish(&self, topic: &str, msg: Value) {
        // no subscribed peer yet is transient, as the JS `_pub` treats it
        let _ = futures::executor::block_on(
            self.node
                .publish(topic, jsjson::stringify(&msg).into_bytes()),
        );
    }

    fn local_cubes(&self) -> Vec<(String, String)> {
        self.ledger.local_cubes().unwrap_or_default()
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
        if m.get("digest").and_then(Value::as_str) == Some(digest.as_str()) {
            return;
        }
        self.expire_pending();
        if (self.st().pending.len() as f64) >= self.cfg.max_in_flight {
            return;
        }
        let mut req = json!({ "req": self.node_id });
        if let Some(to) = m.get("nodeId") {
            req["to"] = to.clone();
        }
        self.publish(TOPIC_LIST, req);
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
            self.st().stats.lists_served += 1;
            let cubes: Vec<Value> = self
                .local_cubes()
                .into_iter()
                .map(|(id, root)| json!({ "id": id, "merkleRoot": root }))
                .collect();
            self.publish(
                TOPIC_LIST,
                json!({ "nodeId": self.node_id, "cubes": cubes }),
            );
            return;
        }
        let Some(cubes) = m.get("cubes").and_then(Value::as_array) else {
            return;
        };
        self.expire_pending();
        let slots = (self.cfg.max_in_flight - self.st().pending.len() as f64).max(0.0) as usize;
        if slots == 0 {
            return;
        }
        let mine: HashSet<String> = self.local_cubes().into_iter().map(|(id, _)| id).collect();
        let wanted: Vec<String> = {
            let st = self.st();
            let mut fresh: Vec<&str> = Vec::new();
            let mut retryable: Vec<&str> = Vec::new();
            for c in cubes {
                let Some(id) = c.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if mine.contains(id) || st.pending.contains_key(id) {
                    continue;
                }
                match st.unservable.get(id).copied() {
                    None => fresh.push(id),
                    Some(n) if (n as f64) < self.cfg.max_attempts => retryable.push(id),
                    Some(_) => {}
                }
            }
            let pool = if fresh.is_empty() {
                &mut retryable
            } else {
                &mut fresh
            };
            pool.sort_unstable();
            pool.dedup();
            pool.truncate(slots);
            pool.iter().map(|id| (*id).to_string()).collect()
        };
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
            self.publish(TOPIC_CUBE, json!({ "req": self.node_id, "id": id }));
        }
    }

    pub fn on_cube(&self, m: &Value) {
        if self.mine(m) {
            return;
        }
        if self.asked_by_other(m) && truthy(m.get("id")) {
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
            Some(id) => verify_cube(m, Some(id)),
            // JS compares the computed id to whatever was sent, so a non-string id never matches
            None => verify_cube(m, None).and_then(|v| {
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
        match self.ledger.adopt_cube(verified, m.clone()) {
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
