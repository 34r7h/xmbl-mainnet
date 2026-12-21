//! Node-side repair of placement records.
//!
//! A client that placed an object hands the node its placement records (`placement_track`); from then on the node
//! repairs them and the client reads them back (`placement_get`) instead of calling `Placement::repair` itself — two
//! repairers on one record would re-place the same shard twice. Every `interval_ms` (env `XMBL_REPAIR_INTERVAL_MS`,
//! default 60 000; 0 = only on request) the node runs [`Placement::repair`] on each tracked record in turn: a holder
//! that has not answered for the record's `afterMs` (default 600 000) has its shard rebuilt from the others and put
//! on a fresh peer — the record's `peers` when it names them, otherwise any peer the node is connected to that takes
//! shards durably and has room (every live presence peer with `roles.storage` is dialled first, at the addresses its
//! presence entry lists). The record's `epoch` goes up by one when a
//! shard moves. A newer record replaces a tracked one; an older one is refused.
//!
//! The node is a holder and a candidate like any other peer: a shard on it is checked, read and put in its own store
//! (libp2p cannot dial itself). The node puts a rebuilt shard as itself: a holder with a `storage_writers` list must name the node's peer id, and
//! the node holds the ref, not the client. Each shard the node placed is marked `placedBy: <its peer id>` in the
//! record, and `placement_untrack` with `delete: true` drops the node's refs on those shards (the client drops its
//! own with `Placement::delete`, as before). Records live in `<data_dir>/placements`, one file per object, written
//! atomically, and are repaired again after a restart.
//!
//! A ref the node holds on a shard it no longer lists (a shard it placed that moved again, a holder that was down
//! when `placement_untrack` with `delete` ran, a shard it placed for a record replaced while the pass ran) is an
//! orphan: it is kept in `<data_dir>/placements/orphans.list`, and every pass tries to drop it again until the holder
//! answers or [`ORPHAN_TTL_MS`] has gone by. One that a tracked record lists again is dropped from the list, not
//! unref'd.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use xmbl_consensus::gossip::{PeerRegistry, PRESENCE_TTL_MS};
use xmbl_networking::net::{Multiaddr, NetNode, PeerId};
use xmbl_storage_compute::net::{now_ms, Placement, PlacementOptions, ShardClient, SharedStore};

/// How long a holder may be gone before its shard is rebuilt elsewhere, unless the track says otherwise.
pub const DEFAULT_AFTER_MS: u64 = 600_000;
/// How often the node repairs every tracked record, unless `XMBL_REPAIR_INTERVAL_MS` says otherwise.
pub const DEFAULT_INTERVAL_MS: u64 = 60_000;
/// The most shards (k + m) a record may have.
pub const MAX_SHARDS: u64 = 256;
/// How long the node keeps trying to drop an orphan ref on a holder that does not answer.
pub const ORPHAN_TTL_MS: u64 = 30 * 24 * 3_600_000;
const ORPHANS: &str = "orphans.list";

/// One tracked record and how to repair it.
#[derive(Debug, Clone)]
pub struct Tracked {
    pub record: Value,
    pub after_ms: u64,
    /// The peers it may be re-placed on; `None` = every live storage peer presence names.
    pub peers: Option<Vec<String>>,
    pub last: Option<Value>,
    pub last_at: Option<u64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn epoch(r: &Value) -> u64 {
    r["epoch"].as_u64().unwrap_or(0)
}

fn missing_set(r: &Value) -> Vec<bool> {
    r["shards"]
        .as_array()
        .map(|a| a.iter().map(|s| !s["missingSince"].is_null()).collect())
        .unwrap_or_default()
}

/// Check a placement record is one this node can repair: an `objectId`, `k` and `m` of at least 1 (k + m at most
/// [`MAX_SHARDS`]), and k + m shards, each with its index, a `shardId` and the peer id holding it.
pub fn check_record(r: &Value) -> Result<String, String> {
    let id = r["objectId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("record has no objectId")?;
    let k = r["k"]
        .as_u64()
        .filter(|k| *k >= 1)
        .ok_or("record k must be a whole number >= 1")?;
    let m = r["m"]
        .as_u64()
        .filter(|m| *m >= 1)
        .ok_or("record m must be a whole number >= 1")?;
    if k + m > MAX_SHARDS {
        return Err(format!(
            "record has k + m = {}, more than {MAX_SHARDS}",
            k + m
        ));
    }
    let shards = r["shards"].as_array().ok_or("record has no shards")?;
    if shards.len() as u64 != k + m {
        return Err(format!(
            "record has {} shards, not k + m = {}",
            shards.len(),
            k + m
        ));
    }
    let mut seen = HashSet::new();
    for s in shards {
        let i = s["i"]
            .as_u64()
            .filter(|i| *i < k + m)
            .ok_or("a shard has no index i below k + m")?;
        if !seen.insert(i) {
            return Err(format!("shard index {i} appears twice"));
        }
        if s["shardId"].as_str().map_or(true, str::is_empty) {
            return Err(format!("shard {i} has no shardId"));
        }
        s["peer"]
            .as_str()
            .and_then(|p| p.parse::<PeerId>().ok())
            .ok_or(format!("shard {i} has no peer id"))?;
    }
    Ok(id.to_string())
}

/// The records a node repairs, and their files.
pub struct Tracker {
    dir: PathBuf,
    pub records: BTreeMap<String, Tracked>,
    pub last_pass: Option<Value>,
    /// Refs this node holds on shards no tracked record lists: `{ peer, shardId, ref, objectId, since }`.
    pub orphans: Vec<Value>,
}

impl Tracker {
    /// Open `dir`, creating it, and read every record file in it. A file that does not parse or check is skipped.
    pub fn open(dir: &Path) -> Result<Tracker, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut records = BTreeMap::new();
        for e in std::fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let Some(v) = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            else {
                continue;
            };
            let Ok(id) = check_record(&v["record"]) else {
                continue;
            };
            records.insert(
                id,
                Tracked {
                    record: v["record"].clone(),
                    after_ms: v["afterMs"].as_u64().unwrap_or(DEFAULT_AFTER_MS),
                    peers: v["peers"].as_array().map(|a| {
                        a.iter()
                            .filter_map(|p| p.as_str().map(String::from))
                            .collect()
                    }),
                    last: None,
                    last_at: None,
                },
            );
        }
        let orphans = std::fs::read(dir.join(ORPHANS))
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Value>>(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|o| o["peer"].is_string() && o["shardId"].is_string())
            .collect();
        Ok(Tracker {
            dir: dir.to_path_buf(),
            records,
            last_pass: None,
            orphans,
        })
    }

    fn save_orphans(&self) -> Result<(), String> {
        let path = self.dir.join(ORPHANS);
        let tmp = path.with_extension("list.tmp");
        std::fs::write(&tmp, json!(self.orphans).to_string()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }

    /// Add refs to the orphan list (one per holder and shard) and save it.
    pub fn orphan(&mut self, add: Vec<Value>) {
        if add.is_empty() {
            return;
        }
        for o in add {
            if !self
                .orphans
                .iter()
                .any(|x| x["peer"] == o["peer"] && x["shardId"] == o["shardId"])
            {
                self.orphans.push(o);
            }
        }
        if let Err(e) = self.save_orphans() {
            eprintln!("xmbl-node: could not save the orphan ref list: {e}");
        }
    }

    /// Every (holder, shard id) a tracked record lists.
    fn listed(&self) -> HashSet<(String, String)> {
        self.records
            .values()
            .flat_map(|t| t.record["shards"].as_array().cloned().unwrap_or_default())
            .filter_map(|s| {
                Some((
                    s["peer"].as_str()?.to_string(),
                    s["shardId"].as_str()?.to_string(),
                ))
            })
            .collect()
    }

    fn file(&self, id: &str) -> PathBuf {
        let h = Sha256::digest(id.as_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{hex}.json"))
    }

    fn save(&self, id: &str) -> Result<(), String> {
        let t = &self.records[id];
        let body = json!({ "record": t.record, "afterMs": t.after_ms, "peers": t.peers });
        let path = self.file(id);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body.to_string()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }

    /// Track `record`. `Ok(true)` when it is new or newer than the one tracked, `Ok(false)` when it has the tracked
    /// epoch (the tracked one, with this node's marks, is kept; `after_ms` and `peers` are updated). Refused when
    /// the tracked record is newer.
    pub fn track(
        &mut self,
        record: &Value,
        after_ms: u64,
        peers: Option<Vec<String>>,
    ) -> Result<bool, String> {
        let id = check_record(record)?;
        let fresh = match self.records.get_mut(&id) {
            Some(t) if epoch(&t.record) > epoch(record) => {
                return Err(format!(
                    "tracked epoch {} is newer than {}",
                    epoch(&t.record),
                    epoch(record)
                ))
            }
            Some(t) if epoch(&t.record) == epoch(record) => {
                t.after_ms = after_ms;
                t.peers = peers;
                false
            }
            _ => {
                self.records.insert(
                    id.clone(),
                    Tracked {
                        record: record.clone(),
                        after_ms,
                        peers,
                        last: None,
                        last_at: None,
                    },
                );
                true
            }
        };
        self.save(&id)?;
        Ok(fresh)
    }

    /// Stop tracking `id`; its file goes too.
    pub fn untrack(&mut self, id: &str) -> Option<Tracked> {
        let t = self.records.remove(id)?;
        let _ = std::fs::remove_file(self.file(id));
        Some(t)
    }
}

/// The repair side of a node: its tracked records, and the one pass at a time it runs over them.
pub struct Repairer {
    pub tracker: Mutex<Tracker>,
    pass: Mutex<()>,
    node: NetNode,
    /// This node's own shard store: it holds and takes shards like any peer.
    store: SharedStore,
    registry: Arc<Mutex<PeerRegistry>>,
    pub interval_ms: u64,
}

impl Repairer {
    pub fn new(
        dir: &Path,
        node: NetNode,
        store: SharedStore,
        registry: Arc<Mutex<PeerRegistry>>,
        interval_ms: u64,
    ) -> Result<Arc<Repairer>, String> {
        Ok(Arc::new(Repairer {
            tracker: Mutex::new(Tracker::open(dir)?),
            pass: Mutex::new(()),
            node,
            store,
            registry,
            interval_ms,
        }))
    }

    /// Repair every tracked record every `interval_ms` on a thread of its own (none when it is 0).
    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        if self.interval_ms == 0 {
            return Ok(());
        }
        let me = self.clone();
        std::thread::Builder::new()
            .name("xmbl-repair".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(me.interval_ms));
                let idle = {
                    let t = lock(&me.tracker);
                    t.records.is_empty() && t.orphans.is_empty()
                };
                if !idle {
                    me.pass(None, None);
                }
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The live presence peers with `roles.storage` and a peer id, and the addresses their entries list.
    fn storage_peers(&self) -> Vec<(String, Vec<String>)> {
        let reg = lock(&self.registry);
        reg.live(PRESENCE_TTL_MS, now_ms())
            .filter(|(_, e)| e.roles.get("storage") == Some(&json!(true)))
            .filter_map(|(_, e)| Some((e.peer_id.clone()?, e.multiaddrs.clone())))
            .collect()
    }

    /// Dial each of `peers` this node has no connection to, at the addresses presence lists for it.
    fn reach(&self, peers: &[String]) {
        let connected: HashSet<String> = futures::executor::block_on(self.node.peers())
            .unwrap_or_default()
            .iter()
            .map(PeerId::to_string)
            .collect();
        let known: BTreeMap<String, Vec<String>> = {
            let reg = lock(&self.registry);
            reg.peers
                .values()
                .filter_map(|e| Some((e.peer_id.clone()?, e.multiaddrs.clone())))
                .collect()
        };
        let me = self.node.peer_id().to_string();
        for p in peers
            .iter()
            .filter(|p| !connected.contains(*p) && **p != me)
        {
            let Ok(id) = p.parse::<PeerId>() else {
                continue;
            };
            if futures::executor::block_on(self.node.connect(id)).is_ok() {
                continue;
            }
            for a in known.get(p).into_iter().flatten() {
                let Ok(addr) = a.parse::<Multiaddr>() else {
                    continue;
                };
                if futures::executor::block_on(self.node.dial(addr)).is_ok() {
                    break;
                }
            }
        }
    }

    fn placement(
        &self,
        record: &Value,
        peers: Option<Vec<String>>,
        after_ms: u64,
    ) -> Result<Placement, String> {
        Placement::new(
            ShardClient::new(self.node.clone()).with_local(self.store.clone()),
            PlacementOptions {
                k: record["k"].as_u64().unwrap_or(1) as usize,
                m: record["m"].as_u64().unwrap_or(1) as usize,
                repair_after_ms: after_ms,
                peers,
                ..PlacementOptions::default()
            },
        )
    }

    /// Repair the tracked records (those in `only`, when given), one at a time, holders missing for `after_ms`
    /// (each record's own when `None`). Returns `{ at, records, repaired, failed, errors, reports }`.
    pub fn pass(&self, only: Option<&[String]>, after_ms: Option<u64>) -> Value {
        let _one = lock(&self.pass);
        let me = self.node.peer_id().to_string();
        let todo: Vec<(String, Tracked)> = lock(&self.tracker)
            .records
            .iter()
            .filter(|(id, _)| only.map_or(true, |o| o.contains(id)))
            .map(|(id, t)| (id.clone(), t.clone()))
            .collect();
        let storage = if todo.iter().any(|(_, t)| t.peers.is_none()) {
            self.storage_peers()
        } else {
            Vec::new()
        };
        let (mut repaired, mut failed, mut errors, mut reports) = (0, 0, 0, Vec::new());
        for (id, t) in todo {
            // Without the record's own peers: dial the storage peers presence names, then place on every peer this
            // node is connected to (the stat filter keeps those that take shards durably and have room).
            let peers = t.peers.clone();
            let dial = peers
                .clone()
                .unwrap_or_else(|| storage.iter().map(|(p, _)| p.clone()).collect());
            let holders: Vec<String> = t.record["shards"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s["peer"].as_str().map(String::from))
                .collect();
            let reach: Vec<String> = dial
                .iter()
                .chain(&holders)
                .cloned()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            self.reach(&reach);
            let after = after_ms.unwrap_or(t.after_ms);
            let (record, result) = match self.placement(&t.record, peers, after) {
                Err(e) => (t.record.clone(), Err(e)),
                Ok(p) => {
                    let mut rec = t.record.clone();
                    let job = async move {
                        let r = p.repair(&mut rec, Some(after)).await;
                        (rec, r)
                    };
                    match futures::executor::block_on(self.node.runtime().spawn(job)) {
                        Ok(x) => x,
                        Err(e) => (t.record.clone(), Err(format!("repair task: {e}"))),
                    }
                }
            };
            let mut record = record;
            let reference = t.record["ref"].as_str().unwrap_or(&id).to_string();
            let orphan = |s: &Value| json!({ "peer": s["peer"], "shardId": s["shardId"], "ref": reference, "objectId": id, "since": now_ms() });
            // The node's refs on the shards it placed that moved: the old holder keeps them otherwise.
            let mut moved: Vec<Value> = Vec::new();
            // The shards this pass placed, should the record they went into not be written back.
            let mut placed: Vec<Value> = Vec::new();
            let report = match result {
                Ok(r) => {
                    let shard = |rec: &Value, i: &Value| {
                        rec["shards"]
                            .as_array()
                            .and_then(|a| a.iter().find(|s| s["i"] == *i))
                            .cloned()
                    };
                    for x in r["repaired"].as_array().into_iter().flatten() {
                        if let (Some(old), Some(new)) =
                            (shard(&t.record, &x["i"]), shard(&record, &x["i"]))
                        {
                            if old["placedBy"] == json!(me)
                                && (old["peer"] != new["peer"] || old["shardId"] != new["shardId"])
                            {
                                moved.push(orphan(&old));
                            }
                            placed.push(orphan(&new));
                        }
                        if let Some(s) = record["shards"]
                            .as_array_mut()
                            .and_then(|a| a.iter_mut().find(|s| s["i"] == x["i"]))
                        {
                            s["placedBy"] = json!(me);
                        }
                    }
                    repaired += r["repaired"].as_array().map_or(0, Vec::len);
                    failed += r["failed"].as_array().map_or(0, Vec::len);
                    r
                }
                Err(e) => {
                    errors += 1;
                    json!({ "objectId": id, "error": e })
                }
            };
            let now = now_ms();
            let mut tr = lock(&self.tracker);
            // A newer record tracked while this one was out is kept as it is.
            if let Some(cur) = tr
                .records
                .get_mut(&id)
                .filter(|c| epoch(&c.record) == epoch(&t.record))
            {
                let changed = epoch(&record) != epoch(&cur.record)
                    || missing_set(&record) != missing_set(&cur.record);
                cur.record = record;
                cur.last = Some(report.clone());
                cur.last_at = Some(now);
                if changed {
                    if let Err(e) = tr.save(&id) {
                        eprintln!("xmbl-node: could not save the placement record of {id}: {e}");
                    }
                }
            } else {
                moved.extend(placed);
            }
            tr.orphan(moved);
            reports.push(report);
        }
        let (unrefd, orphans) = self.sweep();
        let summary = json!({ "at": now_ms(), "records": reports.len(), "repaired": repaired, "failed": failed,
            "errors": errors, "unrefd": unrefd, "orphans": orphans });
        lock(&self.tracker).last_pass = Some(summary.clone());
        let mut out = summary;
        out["reports"] = json!(reports);
        out
    }

    /// Try to drop each orphan ref again; returns how many went and how many are left. One a tracked record lists
    /// again leaves the list without an unref; one whose holder has not answered for [`ORPHAN_TTL_MS`] is given up.
    fn sweep(&self) -> (usize, usize) {
        let (todo, listed) = {
            let t = lock(&self.tracker);
            if t.orphans.is_empty() {
                return (0, 0);
            }
            (t.orphans.clone(), t.listed())
        };
        let (relisted, todo): (Vec<Value>, Vec<Value>) = todo.into_iter().partition(|o| {
            listed.contains(&(
                o["peer"].as_str().unwrap_or("").to_string(),
                o["shardId"].as_str().unwrap_or("").to_string(),
            ))
        });
        let peers: Vec<String> = todo
            .iter()
            .filter_map(|o| o["peer"].as_str().map(String::from))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        self.reach(&peers);
        let client = ShardClient::new(self.node.clone()).with_local(self.store.clone());
        let calls = todo.clone();
        let job = async move {
            futures::future::join_all(calls.iter().map(|o| {
                client.unref_shard(
                    o["peer"].as_str().unwrap_or(""),
                    o["shardId"].as_str().unwrap_or(""),
                    o["ref"].as_str(),
                )
            }))
            .await
            .into_iter()
            .map(|r| r.is_ok())
            .collect::<Vec<bool>>()
        };
        let done = futures::executor::block_on(self.node.runtime().spawn(job))
            .unwrap_or_else(|_| vec![false; todo.len()]);
        let now = now_ms();
        let gone: Vec<&Value> = todo
            .iter()
            .zip(&done)
            .filter(|(o, ok)| {
                **ok || now.saturating_sub(o["since"].as_u64().unwrap_or(now)) >= ORPHAN_TTL_MS
            })
            .map(|(o, _)| o)
            .chain(&relisted)
            .collect();
        let unrefd = done.iter().filter(|ok| **ok).count();
        let mut t = lock(&self.tracker);
        let before = t.orphans.len();
        t.orphans.retain(|o| {
            !gone
                .iter()
                .any(|g| g["peer"] == o["peer"] && g["shardId"] == o["shardId"])
        });
        if t.orphans.len() != before {
            if let Err(e) = t.save_orphans() {
                eprintln!("xmbl-node: could not save the orphan ref list: {e}");
            }
        }
        (unrefd, t.orphans.len())
    }

    /// Stop tracking `id`; with `delete`, first drop this node's refs on the shards it placed (a holder that does not
    /// answer keeps the ref on the orphan list). Waits for a running pass, so nothing is re-placed after. `None` when
    /// `id` is not tracked.
    pub fn untrack(&self, id: &str, delete: bool) -> Option<Value> {
        let _one = lock(&self.pass);
        let t = lock(&self.tracker).untrack(id)?;
        if !delete {
            return Some(json!({ "objectId": id }));
        }
        let me = self.node.peer_id().to_string();
        let mut rec = t.record.clone();
        let mine: Vec<Value> = rec["shards"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["placedBy"] == json!(me))
            .cloned()
            .collect();
        if mine.is_empty() {
            return Some(json!({ "objectId": id, "deleted": 0, "kept": 0, "failed": [] }));
        }
        let holders: Vec<String> = mine
            .iter()
            .filter_map(|s| s["peer"].as_str().map(String::from))
            .collect();
        self.reach(&holders);
        rec["shards"] = json!(mine);
        let reference = t.record["ref"].as_str().unwrap_or(id).to_string();
        let orphan = |s: &Value| json!({ "peer": s["peer"], "shardId": s["shardId"], "ref": reference, "objectId": id, "since": now_ms() });
        let p = match self.placement(&t.record, Some(holders), t.after_ms) {
            Ok(p) => p,
            Err(e) => {
                lock(&self.tracker).orphan(mine.iter().map(orphan).collect());
                return Some(json!({ "objectId": id, "error": e }));
            }
        };
        let job = async move { p.delete(&rec, None).await };
        let out = futures::executor::block_on(self.node.runtime().spawn(job))
            .unwrap_or_else(|e| json!({ "objectId": id, "error": format!("delete task: {e}") }));
        // The shards whose unref failed, or all of them when the delete did not run.
        let left: Vec<Value> = match out["failed"].as_array() {
            Some(f) => f
                .iter()
                .filter_map(|f| mine.iter().find(|s| s["i"] == f["i"]))
                .map(orphan)
                .collect(),
            None => mine.iter().map(orphan).collect(),
        };
        lock(&self.tracker).orphan(left);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(epoch: u64) -> Value {
        let peer = PeerId::random().to_string();
        let shards: Vec<Value> = (0..3)
            .map(|i| json!({ "i": i, "shardId": format!("s{i}"), "peer": peer, "domain": "d", "lastSeen": 0, "missingSince": null }))
            .collect();
        json!({ "v": 1, "objectId": "obj", "k": 2, "m": 1, "length": 3, "shardSize": 2, "epoch": epoch, "ref": "obj", "shards": shards })
    }

    #[test]
    fn records_are_checked_tracked_by_epoch_and_kept_across_a_reopen() {
        let dir =
            std::env::temp_dir().join(format!("xmbl-repair-{}-{}", std::process::id(), now_ms()));
        let mut t = Tracker::open(&dir).unwrap();
        assert!(t.track(&rec(2), 50, None).unwrap());
        assert!(!t.track(&rec(2), 70, Some(vec!["p".into()])).unwrap());
        assert!(t.track(&rec(1), 50, None).unwrap_err().contains("newer"));
        assert!(t.track(&rec(3), 50, None).unwrap());
        let t2 = Tracker::open(&dir).unwrap();
        assert_eq!(epoch(&t2.records["obj"].record), 3);
        assert_eq!(t2.records["obj"].after_ms, 50);
        for bad in [
            json!({}),
            json!({ "objectId": "o", "k": 0, "m": 1, "shards": [] }),
            {
                let mut r = rec(1);
                r["shards"].as_array_mut().unwrap().pop();
                r
            },
            {
                let mut r = rec(1);
                r["shards"][1]["i"] = json!(0);
                r
            },
            {
                let mut r = rec(1);
                r["shards"][0]["peer"] = json!("not a peer");
                r
            },
        ] {
            assert!(check_record(&bad).is_err(), "{bad}");
        }
        let mut t3 = Tracker::open(&dir).unwrap();
        assert!(t3.untrack("obj").is_some());
        assert!(Tracker::open(&dir).unwrap().records.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphans_are_kept_once_each_across_a_reopen_and_listed_shards_are_known() {
        let dir =
            std::env::temp_dir().join(format!("xmbl-orphans-{}-{}", std::process::id(), now_ms()));
        let mut t = Tracker::open(&dir).unwrap();
        let r = rec(1);
        t.track(&r, 50, None).unwrap();
        let o = |peer: &Value, id: &Value| json!({ "peer": peer, "shardId": id, "ref": "obj", "since": 1 });
        t.orphan(vec![
            o(&json!("p1"), &json!("s1")),
            o(&json!("p1"), &json!("s1")),
        ]);
        t.orphan(vec![o(&json!("p2"), &json!("s1"))]);
        let t2 = Tracker::open(&dir).unwrap();
        assert_eq!(t2.orphans.len(), 2);
        assert_eq!(t2.records.len(), 1, "orphans.list is not read as a record");
        let s0 = &r["shards"][0];
        assert!(t2.listed().contains(&(
            s0["peer"].as_str().unwrap().to_string(),
            s0["shardId"].as_str().unwrap().to_string()
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
