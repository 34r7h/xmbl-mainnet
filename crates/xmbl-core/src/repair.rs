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
        Ok(Tracker {
            dir: dir.to_path_buf(),
            records,
            last_pass: None,
        })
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
                if !lock(&me.tracker).records.is_empty() {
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
            let report = match result {
                Ok(r) => {
                    for x in r["repaired"].as_array().into_iter().flatten() {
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
            }
            reports.push(report);
        }
        let summary = json!({ "at": now_ms(), "records": reports.len(), "repaired": repaired, "failed": failed, "errors": errors });
        lock(&self.tracker).last_pass = Some(summary.clone());
        let mut out = summary;
        out["reports"] = json!(reports);
        out
    }

    /// Stop tracking `id`; with `delete`, first drop this node's refs on the shards it placed. Waits for a running
    /// pass, so nothing is re-placed after. `None` when `id` is not tracked.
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
        let p = match self.placement(&t.record, Some(holders), t.after_ms) {
            Ok(p) => p,
            Err(e) => return Some(json!({ "objectId": id, "error": e })),
        };
        let job = async move { p.delete(&rec, None).await };
        Some(
            futures::executor::block_on(self.node.runtime().spawn(job)).unwrap_or_else(
                |e| json!({ "objectId": id, "error": format!("delete task: {e}") }),
            ),
        )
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
}
