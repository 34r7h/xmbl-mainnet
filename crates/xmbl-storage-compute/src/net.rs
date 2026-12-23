//! The shard and compute protocols on the mesh (feature `net`) — port of the stream halves of
//! `packages/storage-compute/src/storage-node.js` (`/xmbl/shard/1.0.0`), `compute-slots.js` (`/xmbl/compute/1.0.0`) and
//! `placement.js` (erasure-coded placement, get and repair across peers).
//!
//! Both protocols put one request on one stream: the caller writes a JSON frame (a shard put adds the bytes as a second
//! frame) and closes its write side; the server writes a JSON reply (a shard get adds the bytes) and closes. A JS node
//! and a Rust node are interchangeable at either end. The writer or lessee a request acts for is the peer id the
//! connection authenticated, never a field of the request.
//!
//! - [`serve_shards`] and [`serve_compute`] answer the two protocols from a [`ShardStore`] and a [`ComputeSlots`].
//! - [`ShardClient`] calls a peer's shard protocol (get, put, unref, list, stat, has, probe) with a deadline per call
//!   and the peer circuit breaker; [`ComputeClient`] finds capacity and leases, renews and releases slots.
//! - [`Placement`] spreads an object over `k + m` peers in distinct failure domains, reads it back from any `k`, and
//!   repairs lost shards onto new peers; [`BlockingPlacement`] is the same as an
//!   [`object_store::ChunkBackend`](crate::object_store::ChunkBackend), so `ObjectStore::put_stream` / `get_stream`
//!   run over the mesh.
//!
//! The async calls run on the node's runtime and can be awaited from any executor.
use crate::compute_slots::ComputeSlots;
use crate::frames::{read_frame, read_json, write_frame, write_json};
use crate::host_memory::{HostProbe, LiveHost};
use crate::object_store::{ChunkBackend, StoredObject};
use crate::placement::{choose_preferring, Candidate};
use crate::shard_index::{shard_id, PeerBreaker};
use crate::shard_store::ShardStore;
use crate::{js, ReedSolomon};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
pub use xmbl_networking::net::NetNode;
use xmbl_networking::net::{PeerId, StreamProtocol};

pub const SHARD_PROTOCOL: &str = "/xmbl/shard/1.0.0";
pub const COMPUTE_PROTOCOL: &str = "/xmbl/compute/1.0.0";

/// A store shared between the server and its owner. Never held across an await.
pub type SharedStore = Arc<Mutex<ShardStore>>;
/// Slots shared between the server and its owner. Never held across an await.
pub type SharedSlots<H = LiveHost> = Arc<Mutex<ComputeSlots<H>>>;

/// How long a server waits for one request before it drops the stream.
pub const SERVE_TIMEOUT: Duration = Duration::from_secs(120);

/// Milliseconds since the epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Run `fut` on the node's runtime and wait for it from wherever the caller is.
async fn on_node<T: Send + 'static>(
    node: &NetNode,
    fut: impl Future<Output = T> + Send + 'static,
) -> T {
    node.runtime()
        .spawn(fut)
        .await
        .expect("network task panicked")
}

/// Answer `/xmbl/shard/1.0.0` from `store` until the node stops.
pub fn serve_shards(node: &NetNode, store: SharedStore) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(SHARD_PROTOCOL))
        .map_err(|e| format!("{SHARD_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((peer, mut stream)) = incoming.next().await {
            let store = store.clone();
            rt.spawn(async move {
                let peer = peer.to_string();
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let (reply, bytes) = match read_json(&mut stream).await {
                        Err(e) => (json!({ "ok": false, "error": e }), None),
                        Ok(req) => {
                            let wants = lock(&store).wants_data(&peer, &req);
                            let data = if wants {
                                Some(read_frame(&mut stream).await)
                            } else {
                                None
                            };
                            lock(&store).serve(&peer, &req, data)
                        }
                    };
                    if write_json(&mut stream, &reply).await.is_ok() {
                        if let Some(b) = bytes {
                            let _ = write_frame(&mut stream, &b).await;
                        }
                    }
                    let _ = stream.close().await;
                })
                .await;
            });
        }
    });
    Ok(())
}

/// Answer `/xmbl/compute/1.0.0` from `slots` until the node stops.
pub fn serve_compute<H: HostProbe + Send + 'static>(
    node: &NetNode,
    slots: SharedSlots<H>,
) -> Result<(), String> {
    let mut incoming = node
        .control()
        .accept(StreamProtocol::new(COMPUTE_PROTOCOL))
        .map_err(|e| format!("{COMPUTE_PROTOCOL}: {e}"))?;
    let rt = node.runtime().clone();
    node.runtime().spawn(async move {
        while let Some((peer, mut stream)) = incoming.next().await {
            let slots = slots.clone();
            rt.spawn(async move {
                let peer = peer.to_string();
                let _ = tokio::time::timeout(SERVE_TIMEOUT, async {
                    let reply = match read_json(&mut stream).await {
                        Err(e) => json!({ "ok": false, "error": e }),
                        Ok(req) => lock(&slots).serve(&peer, &req, now_ms()),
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

/// A failed call. `code` is the JS one: `PEER_DOWN`, `SHARD_TIMEOUT`, `COMPUTE_TIMEOUT`, `PEER_REFUSED` (the peer
/// answered no), the code a compute refusal carried, or `NET` (no answer: dial, negotiation or stream failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallError {
    pub code: String,
    pub message: String,
    pub peer: String,
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for CallError {}

fn call_err(code: &str, peer: &str, message: String) -> CallError {
    CallError {
        code: code.into(),
        message,
        peer: peer.into(),
    }
}

/// One request on a fresh stream: write `req` (and `payload`), close the write side, read the reply (and, when
/// `want_bytes`, the bytes after it). `answered` is set once the reply arrived.
async fn exchange(
    node: NetNode,
    peer: String,
    protocol: &'static str,
    req: Value,
    payload: Option<Vec<u8>>,
    want_bytes: bool,
    answered: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(Value, Option<Vec<u8>>), CallError> {
    let net = |e: String| call_err("NET", &peer, format!("peer {peer}: {e}"));
    let (stream, _) = node.open_stream(&peer, protocol).await.map_err(net)?;
    // The reply is read WHILE the request is written. A holder refuses a writer without reading the shard frame, so
    // a shard past the stream's flow-control window would otherwise block this write until the call's deadline, and
    // the refusal it already sent would surface as a timeout (then be retried, per shard, per chunk).
    let (mut rd, mut wr) = stream.split();
    let reply = {
        let send = async {
            write_json(&mut wr, &req).await?;
            if let Some(p) = payload {
                write_frame(&mut wr, &p).await?;
            }
            wr.close().await.map_err(|e| e.to_string())
        };
        let recv = read_json(&mut rd);
        futures::pin_mut!(send, recv);
        match futures::future::select(send, recv).await {
            // Sent: the reply follows.
            futures::future::Either::Left((Ok(()), recv)) => recv.await.map_err(net)?,
            // The write failed, likely because the peer answered and closed without reading it: its answer, if any,
            // is still readable; with none, the write's error is the cause.
            futures::future::Either::Left((Err(e), recv)) => match recv.await {
                Ok(r) => r,
                Err(_) => return Err(net(e)),
            },
            // Answered before the request was all written: a refusal ends the call now; an acceptance cannot come
            // before the peer read the whole request, but finish the write rather than assume it.
            futures::future::Either::Right((reply, send)) => {
                let reply = reply.map_err(net)?;
                if reply.get("ok") == Some(&Value::Bool(true)) {
                    send.await.map_err(net)?;
                }
                reply
            }
        }
    };
    answered.store(true, std::sync::atomic::Ordering::SeqCst);
    if reply.get("ok") != Some(&Value::Bool(true)) {
        let code = reply
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("PEER_REFUSED");
        return Err(call_err(
            code,
            &peer,
            format!("peer {peer}: {}", js::string(reply.get("error"))),
        ));
    }
    let bytes = if want_bytes {
        Some(read_frame(&mut rd).await.map_err(net)?)
    } else {
        None
    };
    Ok((reply, bytes))
}

/// The shard-protocol client: deadlines per call and the peer circuit breaker, as `StorageNode._shardCall`.
#[derive(Clone)]
pub struct ShardClient {
    node: NetNode,
    breaker: Arc<Mutex<PeerBreaker>>,
    /// The deadline of one call (dial, request and reply).
    pub call_timeout: Duration,
    /// This node's own store: a call to this node's own peer id is answered from it (libp2p cannot dial itself).
    local: Option<SharedStore>,
    /// The writer grant attached to `put`, `unref` and `list` (shared by every clone, so a renewal reaches them all).
    grant: Arc<Mutex<Option<Value>>>,
}

impl ShardClient {
    pub fn new(node: NetNode) -> Self {
        ShardClient {
            node,
            breaker: Arc::new(Mutex::new(PeerBreaker::new(10_000))),
            call_timeout: Duration::from_millis(30_000),
            local: None,
            grant: Arc::new(Mutex::new(None)),
        }
    }

    /// Attach `grant` to every `put`, `unref` and `list` this client (and every clone of it) sends: holders whose
    /// writer allowlist does not name this node admit it when the grant's authority is one of theirs. See
    /// [`crate::writer_grant`].
    pub fn with_grant(self, grant: crate::writer_grant::WriterGrant) -> Self {
        self.set_grant(Some(grant));
        self
    }

    /// Replace (or with `None` drop) the attached grant, e.g. to renew it before it expires. Clones see the change.
    pub fn set_grant(&self, grant: Option<crate::writer_grant::WriterGrant>) {
        *lock(&self.grant) = grant.map(|g| g.to_json());
    }

    /// Answer calls to this node's own peer id from `store` (the store this node serves), as itself: its own writer
    /// rules apply. A [`Placement`] over such a client places on this node too.
    pub fn with_local(mut self, store: SharedStore) -> Self {
        self.local = Some(store);
        self
    }

    /// Whether calls to this node's own peer id are answered from its own store.
    pub fn serves_locally(&self) -> bool {
        self.local.is_some()
    }

    /// Hold a failed peer down for `ms` (default 10 s).
    pub fn with_down_for(self, ms: u64) -> Self {
        lock(&self.breaker).down_for_ms = ms;
        self
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.call_timeout = t;
        self
    }

    pub fn node(&self) -> &NetNode {
        &self.node
    }

    /// Peers held down now: `(peer, until ms, error)`.
    pub fn down_peers(&self) -> Vec<(String, u64, String)> {
        lock(&self.breaker)
            .down_peers(now_ms())
            .into_iter()
            .map(|(p, d)| (p, d.until, d.error))
            .collect()
    }

    /// Forget a peer's down mark.
    pub fn mark_up(&self, peer: &str) {
        lock(&self.breaker).mark_up(peer);
    }

    async fn call(
        &self,
        peer: &str,
        mut req: Value,
        payload: Option<Vec<u8>>,
    ) -> Result<(Value, Option<Vec<u8>>), CallError> {
        let key = peer.to_string();
        if matches!(
            req.get("op").and_then(Value::as_str),
            Some("put" | "unref" | "list")
        ) {
            if let Some(g) = lock(&self.grant).clone() {
                req["grant"] = g;
            }
        }
        if let Some(store) = self
            .local
            .as_ref()
            .filter(|_| key == self.node.peer_id().to_string())
        {
            let mut st = lock(store);
            let data = st
                .wants_data(&key, &req)
                .then(|| payload.ok_or_else(|| "put without data".to_string()));
            let (reply, bytes) = st.serve(&key, &req, data);
            if reply.get("ok") != Some(&Value::Bool(true)) {
                let code = reply
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("PEER_REFUSED");
                return Err(call_err(
                    code,
                    &key,
                    format!("peer {key}: {}", js::string(reply.get("error"))),
                ));
            }
            let want_bytes = js::string(req.get("op")) == "get";
            return Ok((
                reply,
                if want_bytes {
                    Some(bytes.unwrap_or_default())
                } else {
                    None
                },
            ));
        }
        if let Err(d) = lock(&self.breaker).check(&key, now_ms()) {
            return Err(call_err("PEER_DOWN", &key, d.to_string()));
        }
        let op = js::string(req.get("op"));
        let want_bytes = op == "get";
        let ms = self.call_timeout.as_millis() as u64;
        let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let work = exchange(
            self.node.clone(),
            key.clone(),
            SHARD_PROTOCOL,
            req,
            payload,
            want_bytes,
            answered.clone(),
        );
        let timeout = self.call_timeout;
        let out = on_node(&self.node, async move {
            tokio::time::timeout(timeout, work).await
        })
        .await;
        let out = match out {
            Ok(r) => r,
            Err(_) => Err(call_err(
                "SHARD_TIMEOUT",
                &key,
                format!("peer {key}: shard {op} did not finish within {ms} ms"),
            )),
        };
        let mut br = lock(&self.breaker);
        match &out {
            Ok(_) => br.record_success(&key),
            Err(e) => br.record_failure(
                &key,
                now_ms(),
                &e.message,
                answered.load(std::sync::atomic::Ordering::SeqCst),
                false,
            ),
        }
        out
    }

    /// Fetch a shard and check it hashes to its id. Returns its index and bytes.
    pub async fn fetch_shard(&self, peer: &str, id: &str) -> Result<(Value, Vec<u8>), CallError> {
        let (reply, data) = self
            .call(peer, json!({ "op": "get", "shardId": id }), None)
            .await?;
        let data = data.unwrap_or_default();
        let index = reply.get("index").cloned().unwrap_or(Value::Null);
        let ok = js::to_string(Some(&index))
            .map(|i| shard_id(i, &data) == id)
            .unwrap_or(false);
        if !ok {
            return Err(call_err(
                "INTEGRITY",
                peer,
                format!("integrity: shard {id} from {peer} does not hash to its id"),
            ));
        }
        Ok((index, data))
    }

    /// Put a shard on `peer` under `ref_name`; `meta` rides along (e.g. `objectId`). Returns the id the peer stored it
    /// under, checked against the bytes.
    pub async fn push_shard(
        &self,
        peer: &str,
        index: Value,
        data: Vec<u8>,
        meta: Map<String, Value>,
        ref_name: Option<&str>,
    ) -> Result<String, CallError> {
        let expect = shard_id(
            js::to_string(Some(&index)).map_err(|e| call_err("BAD_SHARD", peer, e))?,
            &data,
        );
        let mut req = json!({ "op": "put", "index": index, "meta": meta });
        if let Some(r) = ref_name {
            req["ref"] = json!(r);
        }
        let (reply, _) = self.call(peer, req, Some(data)).await?;
        let got = reply
            .get("shardId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if got != expect {
            return Err(call_err(
                "INTEGRITY",
                peer,
                format!("integrity: peer {peer} stored {got}, expected {expect}"),
            ));
        }
        Ok(got)
    }

    /// Drop this node's ref (all of its refs when `ref_name` is `None`) on a peer's shard. The reply: `{ ok, shardId,
    /// deleted, refs, missing? }`.
    pub async fn unref_shard(
        &self,
        peer: &str,
        id: &str,
        ref_name: Option<&str>,
    ) -> Result<Value, CallError> {
        let mut req = json!({ "op": "unref", "shardId": id });
        if let Some(r) = ref_name {
            req["ref"] = json!(r);
        }
        Ok(self.call(peer, req, None).await?.0)
    }

    /// The shards this node holds refs on at `peer`: `{ shards: [{ shardId, size, refs }], next }`.
    pub async fn list_peer_shards(
        &self,
        peer: &str,
        ref_name: Option<&str>,
        after: Option<&str>,
        limit: Option<u64>,
    ) -> Result<Value, CallError> {
        let mut req = json!({ "op": "list" });
        if let Some(r) = ref_name {
            req["ref"] = json!(r);
        }
        if let Some(a) = after {
            req["after"] = json!(a);
        }
        if let Some(l) = limit {
            req["limit"] = json!(l);
        }
        let (reply, _) = self.call(peer, req, None).await?;
        Ok(
            json!({ "shards": reply.get("shards").cloned().unwrap_or(json!([])), "next": reply.get("next").cloned().unwrap_or(Value::Null) }),
        )
    }

    /// A peer's `stat`: capacity, used, free, failureDomain, acceptPeerPuts, durable.
    pub async fn peer_stat(&self, peer: &str) -> Result<Value, CallError> {
        Ok(self.call(peer, json!({ "op": "stat" }), None).await?.0)
    }

    pub async fn peer_has_shard(&self, peer: &str, id: &str) -> Result<bool, CallError> {
        Ok(self
            .call(peer, json!({ "op": "has", "shardId": id }), None)
            .await?
            .0
            .get("has")
            == Some(&json!(true)))
    }

    /// Probe a peer with a fresh nonce: true when it proves it holds `expected`.
    pub async fn probe_peer(
        &self,
        peer: &str,
        id: &str,
        expected: &[u8],
    ) -> Result<bool, CallError> {
        let mut n = [0u8; 16];
        crate::object_store::os_random(&mut n);
        let nonce = hex::encode(n);
        let (reply, _) = self
            .call(
                peer,
                json!({ "op": "probe", "shardId": id, "nonce": nonce }),
                None,
            )
            .await?;
        Ok(reply.get("held") == Some(&json!(true))
            && reply.get("proof").and_then(Value::as_str)
                == Some(&crate::probe_proof(nonce.as_bytes(), expected)))
    }
}

/// The compute-protocol client, as `ComputeSlots`' `peerCapacity`, `leaseOn`, `renewOn`, `releaseOn`, `findCapacity`.
#[derive(Clone)]
pub struct ComputeClient {
    node: NetNode,
    pub call_timeout: Duration,
}

impl ComputeClient {
    pub fn new(node: NetNode) -> Self {
        ComputeClient {
            node,
            call_timeout: Duration::from_millis(15_000),
        }
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.call_timeout = t;
        self
    }

    async fn call(&self, peer: &str, req: Value) -> Result<Value, CallError> {
        let key = peer.to_string();
        let op = js::string(req.get("op"));
        let ms = self.call_timeout.as_millis() as u64;
        let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let work = exchange(
            self.node.clone(),
            key.clone(),
            COMPUTE_PROTOCOL,
            req,
            None,
            false,
            answered,
        );
        let timeout = self.call_timeout;
        match on_node(&self.node, async move {
            tokio::time::timeout(timeout, work).await
        })
        .await
        {
            Ok(r) => r.map(|(v, _)| v),
            Err(_) => Err(call_err(
                "COMPUTE_TIMEOUT",
                &key,
                format!("peer {key}: compute {op} did not finish within {ms} ms"),
            )),
        }
    }

    /// A peer's capacity (the `cap` reply without `ok`), with `lessee`: whether it admits this node.
    pub async fn peer_capacity(&self, peer: &str) -> Result<Value, CallError> {
        let mut v = self.call(peer, json!({ "op": "cap" })).await?;
        if let Some(o) = v.as_object_mut() {
            o.remove("ok");
        }
        Ok(v)
    }

    fn with_peer(mut lease: Value, peer: &str) -> Value {
        if let Some(o) = lease.as_object_mut() {
            o.insert("peer".into(), json!(peer));
        }
        lease
    }

    /// Lease `slots` slots on `peer` for `ttl_ms` (`None` = the peer's default). Returns the lease with `peer`.
    pub async fn lease_on(
        &self,
        peer: &str,
        slots: u64,
        ttl_ms: Option<u64>,
        meta: Value,
    ) -> Result<Value, CallError> {
        let mut req = json!({ "op": "lease", "slots": slots, "meta": meta });
        if let Some(t) = ttl_ms {
            req["ttlMs"] = json!(t);
        }
        let v = self.call(peer, req).await?;
        Ok(Self::with_peer(
            v.get("lease").cloned().unwrap_or(Value::Null),
            peer,
        ))
    }

    /// Renew `lease` (its `leaseId` and `epoch`) on `peer`.
    pub async fn renew_on(
        &self,
        peer: &str,
        lease: &Value,
        ttl_ms: Option<u64>,
    ) -> Result<Value, CallError> {
        let mut req =
            json!({ "op": "renew", "leaseId": lease.get("leaseId"), "epoch": lease.get("epoch") });
        if let Some(t) = ttl_ms {
            req["ttlMs"] = json!(t);
        }
        let v = self.call(peer, req).await?;
        Ok(Self::with_peer(
            v.get("lease").cloned().unwrap_or(Value::Null),
            peer,
        ))
    }

    /// Release `lease` on `peer`: `{ released, leaseId, epoch }`.
    pub async fn release_on(&self, peer: &str, lease: &Value) -> Result<Value, CallError> {
        let mut v = self
            .call(peer, json!({ "op": "release", "leaseId": lease.get("leaseId"), "epoch": lease.get("epoch") }))
            .await?;
        if let Some(o) = v.as_object_mut() {
            o.remove("ok");
        }
        Ok(v)
    }

    /// Ask every peer for capacity at once; keep those that admit this node and have `slots` free, most free first
    /// (ties in the order given). A peer that fails to answer is left out.
    pub async fn find_capacity(&self, peers: &[String], slots: u64) -> Vec<Value> {
        let mut seen = HashSet::new();
        let uniq: Vec<String> = peers
            .iter()
            .filter(|p| seen.insert(p.to_string()))
            .cloned()
            .collect();
        let res = futures::future::join_all(uniq.iter().map(|p| self.peer_capacity(p))).await;
        let mut out: Vec<Value> = uniq
            .iter()
            .zip(res)
            .filter_map(|(p, r)| {
                let mut c = r.ok()?;
                let free = c.get("freeSlots").and_then(Value::as_f64).unwrap_or(0.0);
                if c.get("lessee") != Some(&json!(true)) || free < slots as f64 {
                    return None;
                }
                let mut o = Map::new();
                o.insert("peer".into(), json!(p));
                o.append(c.as_object_mut()?);
                Some(Value::Object(o))
            })
            .collect();
        out.sort_by(|a, b| {
            let f = |v: &Value| v.get("freeSlots").and_then(Value::as_f64).unwrap_or(0.0);
            f(b).total_cmp(&f(a))
        });
        out
    }
}

/// How a [`Placement`] spreads objects.
#[derive(Clone)]
pub struct PlacementOptions {
    pub k: usize,
    pub m: usize,
    /// A shard missing this long is rebuilt elsewhere by `repair`.
    pub repair_after_ms: u64,
    /// How long a peer's `stat` is trusted.
    pub stat_cache_ms: u64,
    /// Peers to place on before any other, in this order (they skip the failure-domain spread).
    pub prefer: Vec<String>,
    /// Spares a shard moves to when its put fails.
    pub put_retries: usize,
    /// The peers to place on; `None` = every connected peer.
    pub peers: Option<Vec<String>>,
}

impl Default for PlacementOptions {
    fn default() -> Self {
        PlacementOptions {
            k: 4,
            m: 2,
            repair_after_ms: 600_000,
            stat_cache_ms: 5_000,
            prefer: Vec::new(),
            put_retries: 3,
            peers: None,
        }
    }
}

/// Erasure-coded placement over the mesh — port of `PlacementService`. A placement record is the JS one:
/// `{ v: 1, objectId, k, m, length, shardSize, epoch, ref, shards: [{ i, shardId, peer, domain, lastSeen, missingSince }] }`.
pub struct Placement {
    pub shards: ShardClient,
    opts: PlacementOptions,
    rs: ReedSolomon,
    stats: Mutex<HashMap<String, (Instant, Option<Value>)>>,
    records: Mutex<HashMap<String, Value>>,
}

struct Cand {
    c: Candidate,
}

impl Placement {
    pub fn new(shards: ShardClient, opts: PlacementOptions) -> Result<Self, String> {
        let rs = ReedSolomon::new(opts.k, opts.m).map_err(|e| e.to_string())?;
        Ok(Placement {
            shards,
            opts,
            rs,
            stats: Mutex::new(HashMap::new()),
            records: Mutex::new(HashMap::new()),
        })
    }

    /// Replace the preferred peers.
    pub fn set_prefer(&mut self, prefer: Vec<String>) {
        self.opts.prefer = prefer;
    }

    /// Forget cached stats (of one peer, or all).
    pub fn invalidate_stats(&self, peer: Option<&str>) {
        match peer {
            Some(p) => {
                lock(&self.stats).remove(p);
            }
            None => lock(&self.stats).clear(),
        }
    }

    /// A record kept from an earlier put in this process.
    pub fn record(&self, object_id: &str) -> Option<Value> {
        lock(&self.records).get(object_id).cloned()
    }

    async fn peers(&self) -> Vec<String> {
        match &self.opts.peers {
            Some(p) => p.clone(),
            None => {
                let mut v: Vec<String> = self
                    .shards
                    .node()
                    .peers()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .map(PeerId::to_string)
                    .collect();
                if self.shards.serves_locally() {
                    v.push(self.shards.node().peer_id().to_string());
                }
                v
            }
        }
    }

    async fn stat(&self, peer: &str) -> Option<Value> {
        if let Some((at, s)) = lock(&self.stats).get(peer) {
            if at.elapsed() < Duration::from_millis(self.opts.stat_cache_ms) {
                return s.clone();
            }
        }
        let s = self.shards.peer_stat(peer).await.ok();
        lock(&self.stats).insert(peer.to_string(), (Instant::now(), s.clone()));
        s
    }

    /// Candidates for at least `n` shards of `need` bytes. A peer whose stat failed (a failure cached for
    /// `stat_cache_ms`, or a stat refused while the breaker holds the peer down after one slow or failed shard call)
    /// is asked once more, past the breaker, before the placement settles for fewer than `n`: a stat that answers
    /// proves the peer up, so one missed call no longer drops a live peer from every placement for the window.
    async fn candidates_for(&self, need: u64, exclude: &HashSet<String>, n: usize) -> Vec<Cand> {
        let (first, failed) = self.candidates_with_failed(need, exclude).await;
        if first.len() >= n || failed.is_empty() {
            return first;
        }
        for p in &failed {
            self.restat(p).await;
        }
        self.candidates_with_failed(need, exclude).await.0
    }

    /// Ask `peer` for its stat now, past the cache and the breaker, under a deadline of at most 10 s.
    async fn restat(&self, peer: &str) -> Option<Value> {
        self.shards.mark_up(peer);
        let client = self
            .shards
            .clone()
            .with_timeout(self.shards.call_timeout.min(Duration::from_secs(10)));
        let s = client.peer_stat(peer).await.ok();
        lock(&self.stats).insert(peer.to_string(), (Instant::now(), s.clone()));
        s
    }

    fn has_room(s: &Value, need: u64) -> bool {
        let free = s.get("free").and_then(Value::as_f64).unwrap_or(0.0);
        s.get("acceptPeerPuts") == Some(&json!(true))
            && s.get("durable") != Some(&json!(false))
            && free >= need as f64
    }

    async fn candidates_with_failed(
        &self,
        need: u64,
        exclude: &HashSet<String>,
    ) -> (Vec<Cand>, Vec<String>) {
        let me = self.shards.node().peer_id().to_string();
        let mut seen = HashSet::new();
        let ids: Vec<String> = self
            .peers()
            .await
            .into_iter()
            .filter(|p| {
                !exclude.contains(p)
                    && (*p != me || self.shards.serves_locally())
                    && seen.insert(p.clone())
            })
            .collect();
        let stats = futures::future::join_all(ids.iter().map(|p| self.stat(p))).await;
        let failed: Vec<String> = ids
            .iter()
            .zip(&stats)
            .filter(|(_, s)| s.is_none())
            .map(|(p, _)| p.clone())
            .collect();
        let cands = ids
            .into_iter()
            .zip(stats)
            .filter_map(|(peer, s)| {
                let s = s?;
                let free = s.get("free").and_then(Value::as_f64).unwrap_or(0.0);
                let ok = Self::has_room(&s, need);
                let domain = match s.get("failureDomain") {
                    Some(d) if js::truthy(Some(d)) => js::string(Some(d)),
                    _ => format!("peer:{peer}"),
                };
                ok.then(|| Cand {
                    c: Candidate {
                        peer,
                        free: free.max(0.0) as u64,
                        domain,
                    },
                })
            })
            .collect();
        (cands, failed)
    }

    fn rank(&self) -> impl Fn(&Candidate) -> Option<f64> + '_ {
        move |c| {
            self.opts
                .prefer
                .iter()
                .position(|p| *p == c.peer)
                .map(|i| i as f64)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn place_one(
        &self,
        i: usize,
        bytes: Vec<u8>,
        object_id: &str,
        ref_name: &str,
        first: Option<Candidate>,
        spares: &[Candidate],
        taken: &Mutex<HashSet<String>>,
    ) -> Result<Value, String> {
        let mut target = first;
        let mut last = String::from("no peer");
        let mut attempt = 0;
        let mut same_again = false;
        while let Some(t) = target.take() {
            if attempt > self.opts.put_retries {
                break;
            }
            attempt += 1;
            let meta: Map<String, Value> = [("objectId".to_string(), json!(object_id))]
                .into_iter()
                .collect();
            match self
                .shards
                .push_shard(&t.peer, json!(i), bytes.clone(), meta, Some(ref_name))
                .await
            {
                Ok(id) => {
                    return Ok(json!({ "i": i, "shardId": id, "peer": t.peer, "domain": t.domain }))
                }
                Err(e) => {
                    last = e.message;
                    lock(&self.stats).remove(&t.peer);
                    let spare = {
                        let mut tk = lock(taken);
                        let c = spares.iter().find(|c| !tk.contains(&c.peer)).cloned();
                        if let Some(c) = &c {
                            tk.insert(c.peer.clone());
                        }
                        c
                    };
                    target = match spare {
                        Some(c) => Some(c),
                        // No spare left (a pool of exactly k + m peers): one more try on the same peer when it still
                        // answers its stat with room, so one slow call does not fail the whole object. A shard is
                        // content addressed, so a put that did land the first time is simply held again.
                        None if !same_again => {
                            same_again = true;
                            let need = bytes.len() as u64;
                            match self.restat(&t.peer).await {
                                Some(s) if Self::has_room(&s, need) => Some(t),
                                _ => None,
                            }
                        }
                        None => None,
                    };
                }
            }
        }
        Err(format!(
            "placement: shard {i} of {object_id} could not be placed: {last}"
        ))
    }

    /// Erasure-code `data` into `k + m` shards and put each on its own peer, one per failure domain while domains last.
    /// The ref the peers hold the shards under is `ref_name` (default: the object id).
    pub async fn put(
        &self,
        object_id: &str,
        data: &[u8],
        ref_name: Option<&str>,
    ) -> Result<Value, String> {
        let enc = self.rs.encode(data);
        let n = self.opts.k + self.opts.m;
        let cands = self
            .candidates_for(enc.shard_size as u64, &HashSet::new(), n)
            .await;
        let list: Vec<Candidate> = cands.into_iter().map(|c| c.c).collect();
        let choice = choose_preferring(&list, n, &[], self.rank())?;
        let picked: Vec<Candidate> = choice.picked.into_iter().cloned().collect();
        let spares: Vec<Candidate> = choice.spares.into_iter().cloned().collect();
        let taken = Mutex::new(
            picked
                .iter()
                .map(|c| c.peer.clone())
                .collect::<HashSet<_>>(),
        );
        let r = ref_name.unwrap_or(object_id).to_string();
        let now = now_ms();
        let placed =
            futures::future::join_all(enc.shards.into_iter().enumerate().map(|(i, bytes)| {
                self.place_one(
                    i,
                    bytes,
                    object_id,
                    &r,
                    picked.get(i).cloned(),
                    &spares,
                    &taken,
                )
            }))
            .await;
        let mut shards = Vec::new();
        for p in placed {
            let mut p = p?;
            p["lastSeen"] = json!(now);
            p["missingSince"] = Value::Null;
            shards.push(p);
        }
        let record = json!({ "v": 1, "objectId": object_id, "k": self.opts.k, "m": self.opts.m, "length": enc.length,
            "shardSize": enc.shard_size, "epoch": 1, "ref": r, "shards": shards });
        lock(&self.records).insert(object_id.to_string(), record.clone());
        Ok(record)
    }

    fn shard_list(record: &Value) -> Vec<(usize, String, String)> {
        record["shards"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| {
                        Some((
                            s["i"].as_u64()? as usize,
                            s["shardId"].as_str()?.to_string(),
                            s["peer"].as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Read an object back from any `k` of its shards, asking the fewest peers first.
    pub async fn get(&self, record: &Value) -> Result<Vec<u8>, String> {
        let k = record["k"].as_u64().ok_or("record: k")? as usize;
        let m = record["m"].as_u64().ok_or("record: m")? as usize;
        let length = record["length"].as_u64().ok_or("record: length")? as usize;
        let mut order = Self::shard_list(record);
        order.sort_by_key(|s| s.0);
        let mut got: Vec<Option<Vec<u8>>> = vec![None; k + m];
        let mut errs: Vec<String> = Vec::new();
        let (mut have, mut next) = (0, 0);
        while have < k && next < order.len() {
            let batch = &order[next..(next + (k - have)).min(order.len())];
            next += batch.len();
            let res = futures::future::join_all(
                batch
                    .iter()
                    .map(|(_, id, peer)| self.shards.fetch_shard(peer, id)),
            )
            .await;
            for ((i, _, peer), r) in batch.iter().zip(res) {
                match r {
                    Ok((_, data)) if *i < k + m => {
                        got[*i] = Some(data);
                        have += 1;
                    }
                    Ok(_) => errs.push(format!("shard {i} ({peer}): index out of range")),
                    Err(e) => errs.push(format!("shard {i} ({peer}) [{}]: {}", e.code, e.message)),
                }
            }
        }
        if have < k {
            let detail = if errs.is_empty() {
                String::new()
            } else {
                format!(" ({})", errs.join("; "))
            };
            return Err(format!(
                "unrecoverable: only {have} of the needed {k} shards are reachable{detail}"
            ));
        }
        ReedSolomon::new(k, m)
            .map_err(|e| e.to_string())?
            .decode(&got, length)
            .map_err(|e| e.to_string())
    }

    /// Drop the object's ref on every shard. `{ objectId, deleted, kept, failed: [{ i, peer, error }] }`.
    pub async fn delete(&self, record: &Value, ref_name: Option<&str>) -> Value {
        let object_id = record["objectId"].as_str().unwrap_or("").to_string();
        let r = ref_name
            .map(String::from)
            .or_else(|| record["ref"].as_str().map(String::from))
            .unwrap_or(object_id.clone());
        let list = Self::shard_list(record);
        let res = futures::future::join_all(
            list.iter()
                .map(|(_, id, peer)| self.shards.unref_shard(peer, id, Some(&r))),
        )
        .await;
        let (mut deleted, mut kept, mut failed) = (0, 0, Vec::new());
        for ((i, _, peer), x) in list.iter().zip(res) {
            match x {
                Err(e) => failed.push(json!({ "i": i, "peer": peer, "error": e.message })),
                Ok(v) if v.get("deleted") == Some(&json!(true)) => deleted += 1,
                Ok(_) => kept += 1,
            }
        }
        if failed.is_empty() {
            lock(&self.records).remove(&object_id);
        }
        json!({ "objectId": object_id, "deleted": deleted, "kept": kept, "failed": failed })
    }

    /// Check who still holds each shard; rebuild every shard missing for `after_ms` (default `repair_after_ms`) and put
    /// it on a fresh peer in an unused failure domain. When too few fresh peers qualify, a shard goes back onto the
    /// holder that lost it, if that holder answers and has room (`inPlace: true` in the report); an unreachable holder
    /// is never used. Updates `record` in place (epoch + 1 when anything moved) and
    /// returns the report `{ objectId, checked, missing, repaired: [{ i, from, to, inPlace }], failed: [{ i, peer, error }] }`.
    pub async fn repair(&self, record: &mut Value, after_ms: Option<u64>) -> Result<Value, String> {
        let after = after_ms.unwrap_or(self.opts.repair_after_ms);
        let now = now_ms();
        let k = record["k"].as_u64().ok_or("record: k")? as usize;
        let m = record["m"].as_u64().ok_or("record: m")? as usize;
        let object_id = record["objectId"].as_str().unwrap_or("").to_string();
        let list = Self::shard_list(record);
        let held = futures::future::join_all(
            list.iter()
                .map(|(_, id, peer)| self.shards.peer_has_shard(peer, id)),
        )
        .await;
        // A holder that answered "not held" is up but lost the shard (a wiped store, a moved data dir); one that did
        // not answer is unreachable. Only the first kind may take its own shard back.
        let answered: HashSet<String> = list
            .iter()
            .zip(&held)
            .filter(|(_, h)| matches!(h, Ok(false)))
            .map(|((_, _, peer), _)| peer.clone())
            .collect();
        let shards = record["shards"].as_array_mut().ok_or("record: shards")?;
        for (s, h) in shards.iter_mut().zip(held) {
            if h.unwrap_or(false) {
                s["lastSeen"] = json!(now);
                s["missingSince"] = Value::Null;
            } else if s["missingSince"].is_null() {
                s["missingSince"] = json!(now);
            }
        }
        let missing_since = |s: &Value| s["missingSince"].as_u64();
        let due: Vec<usize> = (0..shards.len())
            .filter(|&j| missing_since(&shards[j]).is_some_and(|t| now.saturating_sub(t) >= after))
            .collect();
        let missing = shards
            .iter()
            .filter(|s| !s["missingSince"].is_null())
            .count();
        let mut report = json!({ "objectId": object_id, "checked": shards.len(), "missing": missing, "repaired": [], "failed": [] });
        if due.is_empty() {
            return Ok(report);
        }
        let mut full: Vec<Option<Vec<u8>>> = vec![None; k + m];
        let mut have = 0;
        for s in shards.iter_mut() {
            if have >= k {
                break;
            }
            if !s["missingSince"].is_null() {
                continue;
            }
            let (i, id, peer) = (
                s["i"].as_u64().unwrap_or(0) as usize,
                js::string(s.get("shardId")),
                js::string(s.get("peer")),
            );
            match self.shards.fetch_shard(&peer, &id).await {
                Ok((_, d)) if i < k + m => {
                    full[i] = Some(d);
                    have += 1;
                }
                _ => s["missingSince"] = json!(now),
            }
        }
        if have < k {
            return Err(format!(
                "unrecoverable: only {have} healthy shards, {k} needed"
            ));
        }
        let rebuilt = ReedSolomon::new(k, m)
            .map_err(|e| e.to_string())?
            .reconstruct(&full)
            .map_err(|e| e.to_string())?;
        let healthy: Vec<&Value> = shards
            .iter()
            .filter(|s| s["missingSince"].is_null())
            .collect();
        let used_domains: Vec<String> = healthy
            .iter()
            .map(|s| js::string(s.get("domain")))
            .collect();
        let holders: HashSet<String> = healthy.iter().map(|s| js::string(s.get("peer"))).collect();
        let due_peers: Vec<String> = due
            .iter()
            .map(|&j| js::string(shards[j].get("peer")))
            .collect();
        // Every peer with room except the healthy holders and the unreachable lost ones: fresh peers, plus each lost
        // holder that answered and still has room.
        let mut exclude = holders.clone();
        exclude.extend(due_peers.iter().filter(|p| !answered.contains(*p)).cloned());
        let shard_size = record["shardSize"].as_u64().unwrap_or(0);
        let pool: Vec<Candidate> = self
            .candidates_for(shard_size, &exclude, due.len())
            .await
            .into_iter()
            .map(|c| c.c)
            .collect();
        let fresh_pool: Vec<Candidate> = pool
            .iter()
            .filter(|c| !due_peers.contains(&c.peer))
            .cloned()
            .collect();
        // A fresh peer in an unused failure domain first, as before. When there are too few fresh peers, a lost shard
        // goes back onto the holder that lost it, under the same shard id, so a pool of exactly k + m peers heals.
        let doms: Vec<&str> = used_domains.iter().map(String::as_str).collect();
        let (fresh, spares, short_err) =
            match choose_preferring(&fresh_pool, due.len(), &doms, self.rank()) {
                Ok(c) => (
                    c.picked.into_iter().cloned().collect::<Vec<_>>(),
                    c.spares.into_iter().cloned().collect::<Vec<_>>(),
                    None,
                ),
                Err(e) => {
                    let n = fresh_pool.len().min(due.len());
                    let c = choose_preferring(&fresh_pool, n, &doms, self.rank())?;
                    (c.picked.into_iter().cloned().collect(), Vec::new(), Some(e))
                }
            };
        let mut shortage = due.len() - fresh.len();
        let mut targets: Vec<Option<(Candidate, bool)>> = vec![None; due.len()];
        for (n, peer) in due_peers.iter().enumerate() {
            if shortage == 0 {
                break;
            }
            if let Some(c) = pool.iter().find(|c| c.peer == *peer) {
                targets[n] = Some((c.clone(), true));
                shortage -= 1;
            }
        }
        let mut next_fresh = fresh.iter();
        for t in targets.iter_mut().filter(|t| t.is_none()) {
            *t = next_fresh.next().map(|c| (c.clone(), false));
        }
        if let Some(e) = &short_err {
            if targets.iter().all(Option::is_none) {
                return Err(e.clone());
            }
        }
        let taken = Mutex::new(
            exclude
                .iter()
                .cloned()
                .chain(due_peers.iter().cloned())
                .chain(fresh.iter().map(|c| c.peer.clone()))
                .collect::<HashSet<_>>(),
        );
        let r = record["ref"]
            .as_str()
            .map(String::from)
            .unwrap_or(object_id.clone());
        let shards_now = record["shards"].as_array().cloned().unwrap_or_default();
        let jobs = due.iter().zip(&targets).map(|(&j, t)| {
            let i = shards_now[j]["i"].as_u64().unwrap_or(0) as usize;
            let first = t.as_ref().map(|(c, _)| c.clone());
            let spares = &spares;
            let taken = &taken;
            let object_id = &object_id;
            let r = &r;
            let short_err = &short_err;
            let bytes = rebuilt[i].clone();
            async move {
                if first.is_none() {
                    return Err(short_err.clone().unwrap_or_else(|| "no peer".into()));
                }
                self.place_one(i, bytes, object_id, r, first, spares, taken)
                    .await
            }
        });
        let res = futures::future::join_all(jobs).await;
        let shards = record["shards"].as_array_mut().ok_or("record: shards")?;
        let (mut repaired, mut failed) = (Vec::new(), Vec::new());
        for (&j, x) in due.iter().zip(res) {
            let s = &mut shards[j];
            match x {
                Ok(p) => {
                    let in_place = p["peer"] == s["peer"];
                    repaired.push(json!({ "i": s["i"], "from": s["peer"], "to": p["peer"], "inPlace": in_place }));
                    s["shardId"] = p["shardId"].clone();
                    s["peer"] = p["peer"].clone();
                    s["domain"] = p["domain"].clone();
                    s["lastSeen"] = json!(now);
                    s["missingSince"] = Value::Null;
                }
                Err(e) => failed.push(json!({ "i": s["i"], "peer": s["peer"], "error": e })),
            }
        }
        if !repaired.is_empty() {
            record["epoch"] = json!(record["epoch"].as_u64().unwrap_or(1) + 1);
        }
        report["missing"] = json!(record["shards"].as_array().map_or(0, |a| a
            .iter()
            .filter(|s| !s["missingSince"].is_null())
            .count()));
        report["repaired"] = json!(repaired);
        report["failed"] = json!(failed);
        if let Some(id) = record["objectId"].as_str() {
            lock(&self.records).insert(id.to_string(), record.clone());
        }
        Ok(report)
    }

    /// Drop the refs this writer still holds on shards a repair moved away: the copy left on a holder that was
    /// unreachable when its shard was re-placed and has come back. A repair cannot drop that ref itself (the holder
    /// does not answer), and node repair cannot drop it at all (the ref is the client's, not the node's), so without
    /// a sweep a returning holder keeps one replica's worth of bytes for good.
    ///
    /// `records` must be every live record held under each ref they carry (`ref`, else `objectId`); `peers` the
    /// holders to look on. On each peer, for each ref, the shards this writer holds under that ref are listed, and
    /// the ref is dropped from each one whose id a record lists on another peer but not on this one. A shard id no
    /// record lists is never touched (a put in flight, another object's shard), so a sweep is safe alongside puts.
    /// Run it after a repair under the same ref, not during one. A shard a [`Placement::delete`] could not drop (its
    /// holder was down) is not a sweep's to find: keep that record while the delete reports the shard in `failed`,
    /// and delete it again later (a ref already gone is not a failure). Returns
    /// `{ checked, dropped: [{ peer, shardId, ref }], failed: [{ peer, ref, error }] }`.
    pub async fn sweep(&self, records: &[Value], peers: &[String]) -> Value {
        // Per ref: the shard ids its records list, and each (shard id, peer) they list it on.
        type Live = (HashSet<String>, HashSet<(String, String)>);
        let mut live: BTreeMap<String, Live> = BTreeMap::new();
        for rec in records {
            let r = rec["ref"]
                .as_str()
                .or_else(|| rec["objectId"].as_str())
                .unwrap_or("")
                .to_string();
            let e = live.entry(r).or_default();
            for (_, id, peer) in Self::shard_list(rec) {
                e.0.insert(id.clone());
                e.1.insert((id, peer));
            }
        }
        let (mut checked, mut dropped, mut failed) = (0u64, Vec::new(), Vec::new());
        for peer in peers {
            for (r, (ids, at)) in &live {
                let mut after: Option<String> = None;
                let mut stale = Vec::new();
                loop {
                    match self
                        .shards
                        .list_peer_shards(peer, Some(r), after.as_deref(), Some(1000))
                        .await
                    {
                        Ok(v) => {
                            for s in v["shards"].as_array().into_iter().flatten() {
                                let Some(id) = s["shardId"].as_str() else {
                                    continue;
                                };
                                checked += 1;
                                if ids.contains(id) && !at.contains(&(id.to_string(), peer.clone()))
                                {
                                    stale.push(id.to_string());
                                }
                            }
                            match v["next"].as_str() {
                                Some(n) => after = Some(n.to_string()),
                                None => break,
                            }
                        }
                        Err(e) => {
                            failed.push(json!({ "peer": peer, "ref": r, "error": e.message }));
                            break;
                        }
                    }
                }
                for id in stale {
                    match self.shards.unref_shard(peer, &id, Some(r)).await {
                        Ok(_) => dropped.push(json!({ "peer": peer, "shardId": id, "ref": r })),
                        Err(e) => failed.push(
                            json!({ "peer": peer, "ref": r, "shardId": id, "error": e.message }),
                        ),
                    }
                }
            }
        }
        json!({ "checked": checked, "dropped": dropped, "failed": failed })
    }

    /// [`Placement::repair`] every chunk of a stored object, writing the updated records back into its placements.
    /// Returns one report per chunk (an `{ objectId, error }` for a chunk that could not be repaired).
    pub async fn repair_object(&self, obj: &mut StoredObject, after_ms: Option<u64>) -> Vec<Value> {
        let mut out = Vec::new();
        for (id, rec) in obj.placements.iter_mut() {
            match self.repair(rec, after_ms).await {
                Ok(r) => out.push(r),
                Err(e) => out.push(json!({ "objectId": id, "error": e })),
            }
        }
        out
    }
}

/// A [`Placement`] as an object-store chunk backend: `ObjectStore::new(BlockingPlacement::new(p), cdc)` stores and
/// reads objects across the mesh. Its calls block until the network answers, so run the object store on a blocking
/// thread (e.g. `tokio::task::spawn_blocking`), never on an async worker.
#[derive(Clone)]
pub struct BlockingPlacement(pub Arc<Placement>);

impl BlockingPlacement {
    pub fn new(p: Placement) -> Self {
        BlockingPlacement(Arc::new(p))
    }

    fn block<T: Send + 'static>(&self, fut: impl Future<Output = T> + Send + 'static) -> T {
        futures::executor::block_on(self.0.shards.node().runtime().spawn(fut))
            .expect("placement task panicked")
    }
}

impl ChunkBackend for BlockingPlacement {
    fn put(
        &mut self,
        id: &str,
        blob: &[u8],
        ref_name: Option<&str>,
    ) -> Result<Option<Value>, String> {
        let (p, id, blob, r) = (
            self.0.clone(),
            id.to_string(),
            blob.to_vec(),
            ref_name.map(String::from),
        );
        self.block(async move { p.put(&id, &blob, Some(r.as_deref().unwrap_or(&id))).await })
            .map(Some)
    }

    fn get(&mut self, id: &str, placement: Option<&Value>) -> Result<Option<Vec<u8>>, String> {
        let record = placement
            .cloned()
            .or_else(|| self.0.record(id))
            .ok_or("unknown object")?;
        let p = self.0.clone();
        self.block(async move { p.get(&record).await }).map(Some)
    }

    fn delete(
        &mut self,
        id: &str,
        placement: Option<&Value>,
        ref_name: Option<&str>,
    ) -> Result<Value, String> {
        let record = placement
            .cloned()
            .or_else(|| self.0.record(id))
            .ok_or("unknown object")?;
        let (p, r) = (self.0.clone(), ref_name.map(String::from));
        Ok(self.block(async move { p.delete(&record, r.as_deref()).await }))
    }
}
