//! Cube sync between peers (`packages/cubic-ledger/src/cube-sync-manager.js` + direct stream catch-up):
//! how a node that missed seal rounds catches up from peers holding the cubes, with no coordinator, broker,
//! or trusted peer in the path.
//!
//! Two complementary transports:
//!
//! 1. **Direct request-response stream protocol (`/xmbl/cube-sync/1.0.0`)**:
//!    When a peer advertises a differing `sync:digest`, the catching-up node opens a persistent
//!    length-prefixed JSON stream directly to that peer and walks paginated cube lists (`op: "list"`,
//!    256 IDs/page) and batched cube fetches (`op: "cubes"` / `op: "cube"`) back-to-back with an
//!    adaptive AIMD in-flight window (`XCS_SYNC_MAX_INFLIGHT` base -> `XCS_SYNC_MAX_INFLIGHT_MAX` cap).
//!    No gossip fanout, natural TCP/yamux backpressure, and bounded RAM (~400 KiB in flight at once).
//!
//! 2. **Gossip compatibility fallback (`sync:digest` / `sync:list` / `sync:cube`)**:
//!    Interoperates with older Rust nodes and JS peers that do not speak `/xmbl/cube-sync/1.0.0`.
//!    Maintains a bounded per-page wanted queue, adapts `in_flight` upward on timely responses (and halves
//!    on timeout), refills immediately upon each cube adoption, and chains directly to the next `sync:list`
//!    page as soon as the current page completes instead of waiting for the next 30 s `sync:digest`.
//!
//! Every cube is cryptographically verified ([`xmbl_cubic_ledger::cube_sync::verify_cube`]) before
//! adoption on the ledger thread. `XCS_SYNC=0` turns sync off.
use crate::daemon::sample_rss_kib;
use crate::ledger_ops::LedgerOps;
use futures::{AsyncWriteExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::js::truthy;
use xmbl_cubic_ledger::cube_sync::{verify_cube, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};
use xmbl_cubic_ledger::tx_validator::js_string;
use xmbl_identity::jsjson;
use xmbl_networking::net::{NetNode, PeerId, StreamProtocol};
use xmbl_storage_compute::frames::{read_frame_max, write_frame};
use xmbl_storage_compute::net::now_ms;

/// Direct peer-to-peer libp2p stream protocol for paginated cube-list and cube-payload catch-up.
pub const CUBE_SYNC_PROTOCOL: &str = "/xmbl/cube-sync/1.0.0";

/// Default page size for paginated `sync:list` replies (`XCS_SYNC_LIST_PAGE_SIZE`).
/// Keeps every `sync:list` payload under ~40 KiB instead of publishing the full cube catalog.
pub const DEFAULT_SYNC_LIST_PAGE_SIZE: usize = 256;

/// Default ceiling for adaptive `in_flight` catch-up concurrency (`XCS_SYNC_MAX_INFLIGHT_MAX`).
pub const DEFAULT_MAX_INFLIGHT_CAP: f64 = 32.0;

const MAX_SYNC_REQ_FRAME: usize = 64 * 1024;
const MAX_SYNC_RESP_FRAME: usize = 2 * 1024 * 1024;
const MAX_BATCH_RESP_BYTES: usize = 1024 * 1024;
const MAX_CUBES_PER_BATCH: usize = 16;
const MAX_CONCURRENT_SYNC_SERVERS: usize = 8;
const MAX_CONCURRENT_STREAMS_PER_PEER: usize = 2;
const MAX_REQS_PER_STREAM: usize = 512;
const MAX_STREAM_RECONNECTS: usize = 64;
const STREAM_REQ_TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_SERVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_STREAM_WRITE_TIMEOUT_MS: u64 = 20_000;
const DEFAULT_STREAM_MAX_DURATION_MS: u64 = 5 * 60 * 1000;
const STREAM_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_UNSUPPORTED_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_STREAM_UNSUPPORTED_PEERS: usize = 256;

fn stream_serve_timeouts() -> (Duration, Duration) {
    let write_ms = std::env::var("XCS_SYNC_STREAM_WRITE_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|n| n.clamp(200, 120_000))
        .unwrap_or(DEFAULT_STREAM_WRITE_TIMEOUT_MS);
    let max_ms = std::env::var("XCS_SYNC_STREAM_MAX_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|n| n.clamp(500, 3_600_000))
        .unwrap_or(DEFAULT_STREAM_MAX_DURATION_MS);
    (
        Duration::from_millis(write_ms),
        Duration::from_millis(max_ms),
    )
}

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

#[derive(Deserialize)]
struct StreamReq {
    op: String,
    cursor: Option<String>,
    limit: Option<usize>,
    id: Option<String>,
    ids: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct StreamListResp {
    ok: bool,
    #[serde(default)]
    cubes: Vec<ListCubeIn>,
    #[serde(rename = "nextCursor")]
    next_cursor: Option<String>,
}

/// The manager's settings, read from the environment as the JS reads them (`Number(v) || default`).
#[derive(Debug, Clone, PartialEq)]
pub struct SyncConfig {
    pub enabled: bool,
    pub interval_ms: f64,
    pub max_in_flight: f64,
    pub max_in_flight_cap: f64,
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
        let max_in_flight = js_number_or(e("XCS_SYNC_MAX_INFLIGHT"), 4.0).max(1.0);
        let max_in_flight_cap = js_number_or(
            e("XCS_SYNC_MAX_INFLIGHT_MAX"),
            DEFAULT_MAX_INFLIGHT_CAP.max(max_in_flight),
        )
        .clamp(max_in_flight, 64.0);
        let page_size = (js_number_or(
            e("XCS_SYNC_LIST_PAGE_SIZE"),
            DEFAULT_SYNC_LIST_PAGE_SIZE as f64,
        ) as usize)
            .clamp(1, 512);
        SyncConfig {
            enabled: e("XCS_SYNC").as_deref() != Some("0"),
            interval_ms,
            max_in_flight,
            max_in_flight_cap,
            pending_ttl_ms: js_number_or(e("XCS_SYNC_PENDING_TTL_MS"), 90000.0),
            max_attempts: js_number_or(e("XCS_SYNC_MAX_ATTEMPTS"), 3.0),
            serve_cooldown_ms: nonneg_number_or(e("XCS_SYNC_SERVE_COOLDOWN_MS"), default_serve_cd),
            req_cooldown_ms: nonneg_number_or(e("XCS_SYNC_REQ_COOLDOWN_MS"), default_req_cd),
            page_size,
        }
    }
}

/// The JS manager's `stats`, extended with direct-stream catch-up counters.
#[derive(Debug, Default, Clone)]
pub struct SyncStats {
    pub advertised: u64,
    pub lists_served: u64,
    pub cubes_served: u64,
    pub cubes_fetched: u64,
    pub adopted: u64,
    pub rejected: u64,
    pub stream_lists_fetched: u64,
    pub stream_cubes_fetched: u64,
    pub stream_cubes_served: u64,
    pub gossip_cubes_fetched: u64,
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
            "streamListsFetched": self.stream_lists_fetched,
            "streamCubesFetched": self.stream_cubes_fetched,
            "streamCubesServed": self.stream_cubes_served,
            "gossipCubesFetched": self.gossip_cubes_fetched,
        })
    }
}

struct State {
    /// id → when it was requested (gossip path)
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
    /// Adaptive AIMD concurrency window (`base_in_flight..=max_in_flight_cap`).
    adaptive_in_flight: usize,
    /// Bounded queue of wanted cube IDs from the active gossip page, refilled on every adoption.
    wanted_queue: VecDeque<String>,
    wanted_set: HashSet<String>,
    /// Active gossip pagination peer + its `nextCursor`, chained immediately when `wanted_queue` drains.
    active_page_peer: Option<String>,
    active_page_next_cursor: Option<String>,
    /// Whether a direct `/xmbl/cube-sync/1.0.0` stream catch-up worker is currently active.
    stream_sync_active: bool,
    /// Remote peers that did not negotiate `/xmbl/cube-sync/1.0.0` (peer -> expires_at_ms).
    stream_unsupported: HashMap<PeerId, u64>,
    /// Peak RSS (KiB) observed while adopting cubes during catch-up.
    catchup_peak_rss_kib: u64,
    stats: SyncStats,
}

impl State {
    fn new(base_in_flight: usize) -> Self {
        Self {
            pending: HashMap::new(),
            unservable: HashMap::new(),
            last_served_digest: String::new(),
            last_list_served: HashMap::new(),
            last_list_req: HashMap::new(),
            peer_cursors: HashMap::new(),
            adaptive_in_flight: base_in_flight.max(1),
            wanted_queue: VecDeque::new(),
            wanted_set: HashSet::new(),
            active_page_peer: None,
            active_page_next_cursor: None,
            stream_sync_active: false,
            stream_unsupported: HashMap::new(),
            catchup_peak_rss_kib: 0,
            stats: SyncStats::default(),
        }
    }

    fn note_response_ok(&mut self, cap: usize) {
        if self.adaptive_in_flight < cap {
            self.adaptive_in_flight = (self.adaptive_in_flight + 1).min(cap);
        }
    }

    fn note_response_timeout(&mut self, floor: usize) {
        self.adaptive_in_flight = (self.adaptive_in_flight / 2).max(floor.max(1));
    }

    fn record_unservable(&mut self, id: &str, max_attempts: f64) {
        const MAX_UNSERVABLE: usize = 2048;
        let n = self.unservable.get(id).copied().unwrap_or(0) + 1;
        if self.unservable.len() >= MAX_UNSERVABLE && !self.unservable.contains_key(id) {
            if let Some(evict_k) = self.unservable.keys().next().cloned() {
                self.unservable.remove(&evict_k);
            }
        }
        self.unservable.insert(id.to_string(), n);
        if n as f64 == max_attempts {
            eprintln!("[XCS-SYNC] {id} unanswered after {n} attempts — deprioritising");
        }
    }

    fn set_peer_cursor(&mut self, peer: &str, cursor: String) {
        const MAX_PEER_CURSORS: usize = 512;
        if self.peer_cursors.len() >= MAX_PEER_CURSORS && !self.peer_cursors.contains_key(peer) {
            if let Some(evict_k) = self.peer_cursors.keys().next().cloned() {
                self.peer_cursors.remove(&evict_k);
            }
        }
        self.peer_cursors.insert(peer.to_string(), cursor);
    }

    fn mark_stream_unsupported(&mut self, peer: PeerId, now: u64) {
        if self.stream_unsupported.len() >= MAX_STREAM_UNSUPPORTED_PEERS
            && !self.stream_unsupported.contains_key(&peer)
        {
            if let Some(evict_k) = self.stream_unsupported.keys().next().copied() {
                self.stream_unsupported.remove(&evict_k);
            }
        }
        self.stream_unsupported
            .insert(peer, now.saturating_add(STREAM_UNSUPPORTED_TTL_MS));
    }

    fn is_stream_unsupported(&mut self, peer: &PeerId, now: u64) -> bool {
        match self.stream_unsupported.get(peer).copied() {
            Some(until) if now < until => true,
            Some(_) => {
                self.stream_unsupported.remove(peer);
                false
            }
            None => false,
        }
    }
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
        let base = (cfg.max_in_flight as usize).max(1);
        Arc::new(CubeSync {
            node,
            ledger,
            node_id,
            cfg,
            state: Mutex::new(State::new(base)),
        })
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn base_in_flight(&self) -> usize {
        (self.cfg.max_in_flight as usize).max(1)
    }

    fn max_in_flight_cap(&self) -> usize {
        (self.cfg.max_in_flight_cap as usize).max(self.base_in_flight())
    }

    pub fn stats(&self) -> SyncStats {
        self.st().stats.clone()
    }

    /// Sizes and throughput telemetry of every in-memory cube-sync structure for `debug.mem`.
    pub fn mem_stats(&self) -> Value {
        let st = self.st();
        json!({
            "pending": st.pending.len(),
            "unservable": st.unservable.len(),
            "last_list_req": st.last_list_req.len(),
            "last_list_served": st.last_list_served.len(),
            "peer_cursors": st.peer_cursors.len(),
            "wanted_queue": st.wanted_queue.len(),
            "page_size": self.cfg.page_size,
            "base_in_flight": self.base_in_flight(),
            "adaptive_in_flight": st.adaptive_in_flight,
            "max_in_flight_cap": self.max_in_flight_cap(),
            "stream_sync_active": st.stream_sync_active,
            "stream_unsupported_peers": st.stream_unsupported.len(),
            "catchup_peak_rss_kib": st.catchup_peak_rss_kib,
            "stats": st.stats.to_json(),
        })
    }

    fn record_catchup_rss(&self, adopted_total: u64) {
        // Sample on the first adoption and every 8 adoptions to capture peak RSS with negligible overhead.
        if adopted_total == 1 || adopted_total % 8 == 0 {
            let (cur, peak) = sample_rss_kib();
            if let Some(rss) = cur.or(peak) {
                let mut st = self.st();
                if rss > st.catchup_peak_rss_kib {
                    st.catchup_peak_rss_kib = rss;
                }
            }
        }
    }

    /// Serve `/xmbl/cube-sync/1.0.0` for point-to-point paginated list and cube-payload requests.
    /// Bounds total concurrent streams (`MAX_CONCURRENT_SYNC_SERVERS`), per-peer streams
    /// (`MAX_CONCURRENT_STREAMS_PER_PEER`), per-frame write time, and total stream lifetime so a
    /// peer that sends requests and never reads cannot hold server permits indefinitely.
    fn serve_stream_sync(self: &Arc<Self>) -> Result<(), String> {
        let mut incoming = self
            .node
            .control()
            .accept(StreamProtocol::new(CUBE_SYNC_PROTOCOL))
            .map_err(|e| format!("{CUBE_SYNC_PROTOCOL}: {e}"))?;
        let me = self.clone();
        let rt = self.node.runtime().clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SYNC_SERVERS));
        let per_peer: Arc<Mutex<HashMap<PeerId, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let (write_timeout, max_stream_dur) = stream_serve_timeouts();
        self.node.runtime().spawn(async move {
            struct PeerSlotGuard {
                peer: PeerId,
                map: Arc<Mutex<HashMap<PeerId, usize>>>,
            }
            impl Drop for PeerSlotGuard {
                fn drop(&mut self) {
                    let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(n) = m.get_mut(&self.peer) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            m.remove(&self.peer);
                        }
                    }
                }
            }

            while let Some((peer, mut stream)) = incoming.next().await {
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    let _ = tokio::time::timeout(STREAM_CLOSE_TIMEOUT, stream.close()).await;
                    continue;
                };
                let peer_ok = {
                    let mut m = per_peer.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = m.entry(peer).or_insert(0);
                    if *entry >= MAX_CONCURRENT_STREAMS_PER_PEER {
                        false
                    } else {
                        *entry += 1;
                        true
                    }
                };
                if !peer_ok {
                    drop(permit);
                    let _ = tokio::time::timeout(STREAM_CLOSE_TIMEOUT, stream.close()).await;
                    continue;
                }
                let peer_guard = PeerSlotGuard {
                    peer,
                    map: per_peer.clone(),
                };
                let me = me.clone();
                rt.spawn(async move {
                    let _permit = permit;
                    let _peer_guard = peer_guard;
                    let _ = tokio::time::timeout(max_stream_dur, async {
                        for _ in 0..MAX_REQS_PER_STREAM {
                            let frame = match tokio::time::timeout(
                                STREAM_SERVE_IDLE_TIMEOUT,
                                read_frame_max(&mut stream, MAX_SYNC_REQ_FRAME),
                            )
                            .await
                            {
                                Ok(Ok(bytes)) => bytes,
                                _ => break,
                            };
                            let Ok(req) = serde_json::from_slice::<StreamReq>(&frame) else {
                                let err = br#"{"ok":false,"error":"invalid json request"}"#;
                                let _ = tokio::time::timeout(
                                    write_timeout,
                                    write_frame(&mut stream, err),
                                )
                                .await;
                                break;
                            };
                            let me_req = me.clone();
                            let reply =
                                tokio::task::spawn_blocking(move || me_req.handle_stream_req(req))
                                    .await
                                    .unwrap_or_else(|_| {
                                        br#"{"ok":false,"error":"internal error"}"#.to_vec()
                                    });
                            match tokio::time::timeout(
                                write_timeout,
                                write_frame(&mut stream, &reply),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                    })
                    .await;
                    let _ = tokio::time::timeout(STREAM_CLOSE_TIMEOUT, stream.close()).await;
                });
            }
        });
        Ok(())
    }

    fn handle_stream_req(&self, req: StreamReq) -> Vec<u8> {
        match req.op.as_str() {
            "list" => {
                let limit = req
                    .limit
                    .unwrap_or(self.cfg.page_size)
                    .clamp(1, self.cfg.page_size.max(1));
                let cursor_norm = req.cursor.as_deref().filter(|s| !s.is_empty());
                match self
                    .ledger
                    .local_cubes_page(cursor_norm.map(str::to_string), limit)
                {
                    Ok((page, next_cursor, total)) => {
                        self.st().stats.lists_served += 1;
                        let cubes: Vec<Value> = page
                            .iter()
                            .map(|(id, root)| json!({ "id": id, "merkleRoot": root }))
                            .collect();
                        let mut resp = json!({
                            "ok": true,
                            "nodeId": self.node_id,
                            "cubes": cubes,
                            "total": total,
                        });
                        if let Some(c) = cursor_norm {
                            resp["cursor"] = json!(c);
                        }
                        if let Some(nc) = next_cursor {
                            resp["nextCursor"] = json!(nc);
                        }
                        serde_json::to_vec(&resp).unwrap_or_default()
                    }
                    Err(e) => {
                        serde_json::to_vec(&json!({ "ok": false, "error": e })).unwrap_or_default()
                    }
                }
            }
            "cube" => {
                let Some(id) = req.id.as_deref().filter(|s| !s.is_empty()) else {
                    return br#"{"ok":false,"error":"missing id"}"#.to_vec();
                };
                match self.ledger.cube_payload(id.to_string()) {
                    Ok(Some(payload)) => {
                        let mut st = self.st();
                        st.stats.cubes_served += 1;
                        st.stats.stream_cubes_served += 1;
                        drop(st);
                        serde_json::to_vec(&json!({
                            "ok": true,
                            "nodeId": self.node_id,
                            "id": id,
                            "faces": payload["faces"],
                        }))
                        .unwrap_or_default()
                    }
                    _ => br#"{"ok":false,"error":"not_found"}"#.to_vec(),
                }
            }
            "cubes" => {
                let ids = req.ids.unwrap_or_default();
                let mut out_cubes = Vec::with_capacity(ids.len().min(MAX_CUBES_PER_BATCH));
                let mut approx_bytes = 64usize;
                let mut served = 0u64;
                for id in ids.into_iter().take(MAX_CUBES_PER_BATCH) {
                    if id.is_empty() {
                        continue;
                    }
                    let Ok(Some(payload)) = self.ledger.cube_payload(id.clone()) else {
                        continue;
                    };
                    let item = json!({ "id": id, "faces": payload["faces"] });
                    let est = serde_json::to_vec(&item).map_or(0, |b| b.len());
                    if !out_cubes.is_empty()
                        && approx_bytes.saturating_add(est) > MAX_BATCH_RESP_BYTES
                    {
                        break;
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
                    out_cubes.push(item);
                    served += 1;
                }
                if served > 0 {
                    let mut st = self.st();
                    st.stats.cubes_served += served;
                    st.stats.stream_cubes_served += served;
                }
                serde_json::to_vec(&json!({
                    "ok": true,
                    "nodeId": self.node_id,
                    "cubes": out_cubes,
                }))
                .unwrap_or_default()
            }
            _ => br#"{"ok":false,"error":"unknown op"}"#.to_vec(),
        }
    }

    /// Subscribe, serve `/xmbl/cube-sync/1.0.0`, answer the three gossip topics, and advertise now and every
    /// `interval_ms`. `false` when sync is off.
    pub fn start(self: &Arc<Self>) -> Result<bool, String> {
        if !self.cfg.enabled {
            return Ok(false);
        }
        self.serve_stream_sync()?;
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
                                    me.on_digest_from(&msg, Some(m.from.unwrap_or(m.via)));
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
        let every_ms = (self.cfg.interval_ms.max(1.0)) as u64;
        std::thread::Builder::new()
            .name("xmbl-sync-out".into())
            .spawn(move || {
                let mut known_peers: HashSet<PeerId> = HashSet::new();
                let mut last_adv_ms: u64 = 0;
                let poll = Duration::from_millis(every_ms.clamp(50, 1000));
                loop {
                    let peers = futures::executor::block_on(me.node.topic_peers(TOPIC_DIGEST))
                        .unwrap_or_default();
                    let new_peer = peers.iter().any(|p| !known_peers.contains(p));
                    known_peers = peers.into_iter().collect();
                    let now = now_ms();
                    let due = last_adv_ms == 0 || now.saturating_sub(last_adv_ms) >= every_ms;
                    let greet = new_peer && now.saturating_sub(last_adv_ms) >= 1000;
                    if due || greet {
                        me.advertise();
                        last_adv_ms = now;
                    }
                    std::thread::sleep(poll);
                }
            })
            .map_err(|e| e.to_string())?;
        eprintln!(
            "[XCS-SYNC] started — advertising every {}ms, max {}..={} cubes in flight (stream {CUBE_SYNC_PROTOCOL})",
            js_string(&json!(self.cfg.interval_ms)),
            self.base_in_flight(),
            self.max_in_flight_cap(),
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

    /// Free the slots of requests never answered, back off adaptive window, and count each against its id.
    fn expire_pending(&self) {
        let now = now_ms();
        let ttl = self.cfg.pending_ttl_ms;
        let max = self.cfg.max_attempts;
        let floor = self.base_in_flight();
        let mut st = self.st();
        let expired: Vec<String> = st
            .pending
            .iter()
            .filter(|(_, &at)| (now.saturating_sub(at) as f64) >= ttl)
            .map(|(id, _)| id.clone())
            .collect();
        if !expired.is_empty() {
            st.note_response_timeout(floor);
        }
        for id in expired {
            st.pending.remove(&id);
            st.record_unservable(&id, max);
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
        self.on_digest_gossip(m);
    }

    fn on_digest_from(self: &Arc<Self>, m: &Value, peer: Option<PeerId>) {
        if self.mine(m) {
            return;
        }
        let (_, digest) = self.cube_digest();
        let peer_digest = m.get("digest").and_then(Value::as_str).unwrap_or("");
        if peer_digest == digest.as_str() {
            return;
        }
        if let Some(peer_id) = peer {
            let now = now_ms();
            let try_stream = {
                let mut st = self.st();
                if st.stream_sync_active {
                    return;
                }
                if !st.is_stream_unsupported(&peer_id, now) {
                    st.stream_sync_active = true;
                    true
                } else {
                    false
                }
            };
            if try_stream {
                let me = self.clone();
                let peer_node_id = m
                    .get("nodeId")
                    .and_then(Value::as_str)
                    .unwrap_or("_")
                    .to_string();
                let peer_digest = peer_digest.to_string();
                let fallback_msg = m.clone();
                let _ = std::thread::Builder::new()
                    .name("xmbl-sync-pull".into())
                    .spawn(move || {
                        struct ActiveGuard(Arc<CubeSync>);
                        impl Drop for ActiveGuard {
                            fn drop(&mut self) {
                                self.0.st().stream_sync_active = false;
                            }
                        }
                        let _guard = ActiveGuard(me.clone());
                        let fallback =
                            me.pull_from_peer_stream(peer_id, &peer_node_id, &peer_digest);
                        drop(_guard);
                        if fallback {
                            me.on_digest_gossip(&fallback_msg);
                        }
                    });
                return;
            }
        }
        self.on_digest_gossip(m);
    }

    /// Pull missing cubes from `peer_id` directly over `/xmbl/cube-sync/1.0.0`, chaining pages back-to-back
    /// with an adaptive batch window. Returns `true` if the peer does not support the stream protocol and
    /// the caller should immediately fall back to gossip `sync:list`.
    fn pull_from_peer_stream(
        &self,
        peer_id: PeerId,
        peer_node_id: &str,
        peer_digest: &str,
    ) -> bool {
        let target = peer_id.to_string();
        let mut cursor = self.st().peer_cursors.get(peer_node_id).cloned();
        let mut reconnects = 0usize;

        loop {
            let open_res = futures::executor::block_on(self.node.runtime().spawn({
                let node = self.node.clone();
                let target = target.clone();
                async move {
                    tokio::time::timeout(
                        STREAM_REQ_TIMEOUT,
                        node.open_stream(&target, CUBE_SYNC_PROTOCOL),
                    )
                    .await
                    .map_err(|_| "open stream timed out".to_string())?
                }
            }));
            let mut stream = match open_res {
                Ok(Ok((s, _))) => s,
                Ok(Err(e)) => {
                    let is_unsupported = e.contains("does not support")
                        || e.contains("UnsupportedProtocol")
                        || e.contains("NegotiationFailed")
                        || e.contains("protocol not supported");
                    if is_unsupported {
                        self.st().mark_stream_unsupported(peer_id, now_ms());
                        return true;
                    }
                    self.st().note_response_timeout(self.base_in_flight());
                    // If the initial stream open failed before adopting anything, fall back to gossip
                    // so transient stream/relay errors never block sync progress.
                    return reconnects == 0;
                }
                Err(_) => return reconnects == 0,
            };

            let mut adopted_on_stream = 0u64;
            let mut stream_err = false;
            let mut finished_catalog = false;
            let mut reqs_on_stream = 0usize;

            while reqs_on_stream < MAX_REQS_PER_STREAM {
                let mut list_req = json!({ "op": "list", "limit": self.cfg.page_size });
                if let Some(ref c) = cursor {
                    list_req["cursor"] = json!(c);
                }
                reqs_on_stream += 1;
                let list_bytes = match self.stream_rpc(&mut stream, &list_req) {
                    Ok(b) => b,
                    Err(_) => {
                        stream_err = true;
                        break;
                    }
                };
                let Ok(page) = serde_json::from_slice::<StreamListResp>(&list_bytes) else {
                    stream_err = true;
                    break;
                };
                if !page.ok {
                    stream_err = true;
                    break;
                }
                self.st().stats.stream_lists_fetched += 1;

                let page_ids: Vec<String> = page
                    .cubes
                    .into_iter()
                    .filter_map(|c| c.id.filter(|s| !s.is_empty()))
                    .collect();
                let missing = if page_ids.is_empty() {
                    Vec::new()
                } else {
                    self.ledger
                        .filter_missing_cubes(page_ids)
                        .unwrap_or_default()
                };

                // Order eligible IDs: fresh first, then retryable (< max_attempts).
                let mut eligible: VecDeque<String> = {
                    let st = self.st();
                    let mut fresh = Vec::new();
                    let mut retryable = Vec::new();
                    for id in missing {
                        match st.unservable.get(&id).copied() {
                            None => fresh.push(id),
                            Some(n) if (n as f64) < self.cfg.max_attempts => retryable.push(id),
                            Some(_) => {}
                        }
                    }
                    let mut chosen = if fresh.is_empty() { retryable } else { fresh };
                    chosen.sort_unstable();
                    chosen.dedup();
                    VecDeque::from(chosen)
                };

                while !eligible.is_empty() && reqs_on_stream < MAX_REQS_PER_STREAM {
                    let batch_sz = self
                        .st()
                        .adaptive_in_flight
                        .clamp(1, MAX_CUBES_PER_BATCH)
                        .min(eligible.len());
                    let mut batch = Vec::with_capacity(batch_sz);
                    for _ in 0..batch_sz {
                        if let Some(id) = eligible.pop_front() {
                            batch.push(id);
                        }
                    }
                    reqs_on_stream += 1;
                    let req = json!({ "op": "cubes", "ids": batch });
                    let resp_bytes = match self.stream_rpc(&mut stream, &req) {
                        Ok(b) => b,
                        Err(_) => {
                            self.st().note_response_timeout(self.base_in_flight());
                            stream_err = true;
                            break;
                        }
                    };
                    let Ok(mut resp) = serde_json::from_slice::<Value>(&resp_bytes) else {
                        stream_err = true;
                        break;
                    };
                    if resp.get("ok") != Some(&Value::Bool(true)) {
                        stream_err = true;
                        break;
                    }
                    let returned = resp
                        .get_mut("cubes")
                        .and_then(Value::as_array_mut)
                        .map(std::mem::take)
                        .unwrap_or_default();
                    let mut got_ids = HashSet::with_capacity(returned.len());
                    for item in returned {
                        if let Some(id) = item.get("id").and_then(Value::as_str) {
                            got_ids.insert(id.to_string());
                        }
                        if self.adopt_fetched_cube(item, true) {
                            adopted_on_stream += 1;
                        }
                    }
                    if got_ids.is_empty() {
                        // Peer could not serve any cube in this batch; record attempts so we don't spin.
                        let max = self.cfg.max_attempts;
                        let mut st = self.st();
                        for id in &batch {
                            st.record_unservable(id, max);
                        }
                    } else if got_ids.len() < batch.len() {
                        // Server capped batch response at 1 MiB or missed a few IDs: re-queue the
                        // remaining ones at the front so we fetch them in the next frame.
                        for id in batch.into_iter().rev() {
                            if !got_ids.contains(&id) {
                                eligible.push_front(id);
                            }
                        }
                    }
                }

                if stream_err {
                    break;
                }
                if !eligible.is_empty() {
                    // Reached MAX_REQS_PER_STREAM mid-page; reconnect cleanly on the same cursor.
                    break;
                }
                match page.next_cursor.filter(|s| !s.is_empty()) {
                    Some(next) => {
                        self.st().set_peer_cursor(peer_node_id, next.clone());
                        cursor = Some(next);
                    }
                    None => {
                        self.st().peer_cursors.remove(peer_node_id);
                        cursor = None;
                        finished_catalog = true;
                        break;
                    }
                }
            }

            let _ = self.node.runtime().block_on(stream.close());

            if finished_catalog {
                let (_, my_digest) = self.cube_digest();
                if my_digest == peer_digest || adopted_on_stream == 0 {
                    break;
                }
                // New cubes may have arrived while catching up; loop once more if we made progress.
            }
            if adopted_on_stream == 0 || reconnects >= MAX_STREAM_RECONNECTS {
                break;
            }
            reconnects += 1;
            if stream_err {
                // Brief pause before re-opening (e.g. after a circuit-relay byte-limit reset).
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        false
    }

    fn stream_rpc(
        &self,
        stream: &mut xmbl_networking::net::Stream,
        req: &Value,
    ) -> Result<Vec<u8>, String> {
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        self.node.runtime().block_on(async {
            tokio::time::timeout(STREAM_REQ_TIMEOUT, async {
                write_frame(stream, &payload).await?;
                read_frame_max(stream, MAX_SYNC_RESP_FRAME).await
            })
            .await
            .map_err(|_| "cube-sync stream rpc timed out".to_string())?
        })
    }

    fn on_digest_gossip(&self, m: &Value) {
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
            if st.pending.len() >= st.adaptive_in_flight {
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

    /// Enqueue missing IDs from an incoming `sync:list` page into the bounded `wanted_queue`,
    /// immediately dispatch up to `adaptive_in_flight` cube requests, and chain to `nextCursor`
    /// as soon as the page is exhausted without waiting for the next `sync:digest`.
    fn enqueue_page_and_pump<'a>(
        &self,
        peer_id: Option<&str>,
        next_cursor: Option<&str>,
        ids: impl Iterator<Item = &'a str>,
    ) {
        self.expire_pending();
        let candidate_ids: Vec<String> = ids.map(str::to_string).collect();
        let missing = if candidate_ids.is_empty() {
            Vec::new()
        } else {
            self.ledger
                .filter_missing_cubes(candidate_ids)
                .unwrap_or_default()
        };
        {
            let mut st = self.st();
            let mut fresh: Vec<String> = Vec::new();
            let mut retryable: Vec<String> = Vec::new();
            for id in missing {
                if st.pending.contains_key(&id) || st.wanted_set.contains(&id) {
                    continue;
                }
                match st.unservable.get(&id).copied() {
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
            let max_queue = self.cfg.page_size.max(self.max_in_flight_cap());
            for id in pool.drain(..) {
                if st.wanted_queue.len() >= max_queue {
                    break;
                }
                if st.wanted_set.insert(id.clone()) {
                    st.wanted_queue.push_back(id);
                }
            }
            if let Some(peer) = peer_id.filter(|s| !s.is_empty()) {
                st.active_page_peer = Some(peer.to_string());
                st.active_page_next_cursor =
                    next_cursor.filter(|s| !s.is_empty()).map(str::to_string);
                if st.active_page_next_cursor.is_none() {
                    st.peer_cursors.remove(peer);
                }
            }
        }
        self.pump_gossip_requests();
    }

    /// Fill `pending` up to `adaptive_in_flight` from `wanted_queue`; once `wanted_queue` is empty and
    /// a `nextCursor` is known, advance the cursor and request the next `sync:list` page immediately.
    fn pump_gossip_requests(&self) {
        let mut to_request = Vec::new();
        let mut next_page_req: Option<(String, String)> = None;
        {
            let mut st = self.st();
            let limit = st.adaptive_in_flight.max(1);
            let now = now_ms();
            while st.pending.len() < limit {
                let Some(id) = st.wanted_queue.pop_front() else {
                    break;
                };
                st.wanted_set.remove(&id);
                if st.pending.contains_key(&id) {
                    continue;
                }
                st.pending.insert(id.clone(), now);
                to_request.push(id);
            }
            if st.wanted_queue.is_empty() && st.pending.len() < limit {
                if let (Some(peer), Some(next)) = (
                    st.active_page_peer.clone(),
                    st.active_page_next_cursor.take(),
                ) {
                    st.set_peer_cursor(&peer, next.clone());
                    next_page_req = Some((peer, next));
                }
            }
        }
        for id in to_request {
            self.publish(TOPIC_CUBE, json!({ "req": self.node_id, "id": id }));
        }
        if let Some((peer, next)) = next_page_req {
            self.publish(
                TOPIC_LIST,
                json!({ "req": self.node_id, "to": peer, "cursor": next }),
            );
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
        self.enqueue_page_and_pump(
            m.node_id.as_deref(),
            m.next_cursor.as_deref(),
            cubes.iter().filter_map(|c| c.id.as_deref()),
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
        self.enqueue_page_and_pump(
            m.get("nodeId").and_then(Value::as_str),
            m.get("nextCursor").and_then(Value::as_str),
            cubes
                .iter()
                .filter_map(|c| c.get("id").and_then(Value::as_str)),
        );
    }

    pub fn on_cube(&self, m: &Value) {
        self.on_cube_owned(m.clone());
    }

    fn adopt_fetched_cube(&self, m: Value, via_stream: bool) -> bool {
        if !truthy(m.get("id")) || !m.get("faces").is_some_and(Value::is_array) {
            return false;
        }
        let cap = self.max_in_flight_cap();
        let floor = self.base_in_flight();
        {
            let mut st = self.st();
            if let Some(id) = m["id"].as_str() {
                st.pending.remove(id);
                st.unservable.remove(id);
                if st.wanted_set.remove(id) {
                    st.wanted_queue.retain(|x| x != id);
                }
            }
            st.stats.cubes_fetched += 1;
            if via_stream {
                st.stats.stream_cubes_fetched += 1;
            } else {
                st.stats.gossip_cubes_fetched += 1;
            }
        }
        if let Some(id) = m["id"].as_str() {
            if self.ledger.has_cube(id.to_string()).unwrap_or(false) {
                return false;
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
            Ok(v) => {
                // Only grow the adaptive window after a cube passes cryptographic verification.
                self.st().note_response_ok(cap);
                v
            }
            Err(reason) => {
                // Treat invalid/tampered cubes as a timeout backoff so a malicious peer cannot inflate the window.
                let mut st = self.st();
                st.stats.rejected += 1;
                st.note_response_timeout(floor);
                drop(st);
                eprintln!("[XCS-SYNC] REJECT {label}: {reason}");
                return false;
            }
        };
        let id = verified.id.clone();
        match self.ledger.adopt_cube(verified, m) {
            Ok(Some((blocks, evicted))) => {
                let adopted_total = {
                    let mut st = self.st();
                    st.stats.adopted += 1;
                    st.stats.adopted
                };
                self.record_catchup_rss(adopted_total);
                eprintln!(
                    "[XCS-SYNC] ADOPTED cube {id} ({blocks} blocks, {evicted} evicted from pool)"
                );
                true
            }
            Ok(None) => false,
            Err(e) => {
                eprintln!("[XCS-SYNC] adopt failed for {id}: {e}");
                false
            }
        }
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
        self.adopt_fetched_cube(m, false);
        // Immediately refill the adaptive gossip window or chain to the next page without waiting for digest.
        self.pump_gossip_requests();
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

    #[test]
    fn adaptive_window_ramps_up_on_ok_and_halves_on_timeout() {
        let mut st = State::new(4);
        assert_eq!(st.adaptive_in_flight, 4);
        for _ in 0..40 {
            st.note_response_ok(32);
        }
        assert_eq!(st.adaptive_in_flight, 32);
        st.note_response_timeout(4);
        assert_eq!(st.adaptive_in_flight, 16);
        st.note_response_timeout(4);
        assert_eq!(st.adaptive_in_flight, 8);
        st.note_response_timeout(4);
        assert_eq!(st.adaptive_in_flight, 4);
        st.note_response_timeout(4);
        assert_eq!(st.adaptive_in_flight, 4, "never drops below base floor");
    }

    #[test]
    fn rejected_cube_backs_off_adaptive_window_instead_of_growing() {
        use crate::ledger_ops::Signer;
        use xmbl_networking::net::{Keypair, NodeOptions};

        let dir = std::env::temp_dir().join(format!(
            "xmbl-sync-reject-backoff-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let ledger = Arc::new(
            LedgerOps::open(
                &dir,
                Signer {
                    address: None,
                    public_key: None,
                    secret_key: None,
                },
            )
            .unwrap(),
        );
        let node = NetNode::start(
            Keypair::generate_ed25519(),
            NodeOptions {
                listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
                mdns: false,
                ..NodeOptions::default()
            },
        )
        .unwrap();
        let cfg = SyncConfig {
            enabled: true,
            interval_ms: 30_000.0,
            max_in_flight: 4.0,
            max_in_flight_cap: 32.0,
            pending_ttl_ms: 90_000.0,
            max_attempts: 3.0,
            serve_cooldown_ms: 100.0,
            req_cooldown_ms: 100.0,
            page_size: 256,
        };
        let sync = CubeSync::new(node.clone(), ledger, "test-node".into(), cfg);
        // Pretend the window previously ramped to 16 on good cubes.
        sync.st().adaptive_in_flight = 16;

        // An invalid/tampered cube must be rejected AND halve the window (16 -> 8), never grow it.
        let bad = json!({
            "nodeId": "evil-peer",
            "id": "deadbeef00000000",
            "faces": [],
        });
        assert!(!sync.adopt_fetched_cube(bad, true));
        assert_eq!(sync.stats().rejected, 1);
        assert_eq!(
            sync.st().adaptive_in_flight,
            8,
            "REJECT must back off adaptive_in_flight like a timeout"
        );

        node.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
