//! `packages/consensus/src/mempool.js`: the five-stage mempool over a byte-ordered KV store (LevelDB in JS).
//!
//! Rows, as JS writes them: `rawTx:<leader>:<rawTxId>` (the raw entry), `tx:<hash>` (a finalized tx),
//! `validationTasks:<leader>:<rawTxId>` (that leader's tasks for one tx), `lockedUtxo` (the locked set, as an array).
//! `processingTx:<hash>` rows are read at boot but never written: JS stores a BigInt in them, so its put always throws.
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Value};
use std::sync::Arc;
use xmbl_cubic_ledger::ledger::{Kv, KvOp};
use xmbl_identity::jsjson;

use crate::js::{hash_tx, num, string_to_number};

/// The clock (`Date.now()`), shared by the mempool and the workflow.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

/// A BigInt held in a JSON value: `{ BIGINT: "<digits>" }`. JS `JSON.stringify` throws on one, so a row that holds
/// one is never written.
pub const BIGINT: &str = "\u{0}bigint";

/// Whether `v` holds a BigInt anywhere.
pub fn has_bigint(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.contains_key(BIGINT) || m.values().any(has_bigint),
        Value::Array(a) => a.iter().any(has_bigint),
        _ => false,
    }
}

/// `Number(process.env[name]) || fallback`: unset, empty, zero and NaN all take the fallback.
pub fn env_num(name: &str) -> Option<f64> {
    let n = string_to_number(&std::env::var(name).ok()?);
    (n != 0.0 && !n.is_nan()).then_some(n)
}

/// The bounds JS reads from the environment.
#[derive(Debug, Clone, PartialEq)]
pub struct MempoolConfig {
    /// `XPC_MEMPOOL_MAX` (100 floor; 5000, or 1000 with `XMBL_LITE=1`).
    pub max: usize,
    /// `XPC_PEER_MAX` (50 floor; a quarter of `max`).
    pub peer_max: usize,
    /// `XPC_TX_TTL_MS` (1000 floor; 60000).
    pub ttl_ms: f64,
    /// `XPC_BOUND_SWEEP_MS` (1000).
    pub bound_sweep_ms: f64,
    /// `XPC_RETRY_MAX_AGE_MS` (1000 floor; 300000).
    pub abandon_ms: f64,
    /// `XPC_TOMBSTONE_MAX` (1000 floor; 50000).
    pub tomb_max: usize,
}

impl MempoolConfig {
    /// As JS reads it.
    pub fn from_env() -> Self {
        let lite = std::env::var("XMBL_LITE").as_deref() == Ok("1");
        let max = env_num("XPC_MEMPOOL_MAX")
            .unwrap_or(if lite { 1000.0 } else { 5000.0 })
            .max(100.0) as usize;
        MempoolConfig {
            max,
            peer_max: env_num("XPC_PEER_MAX")
                .unwrap_or((max / 4) as f64)
                .max(50.0) as usize,
            ttl_ms: env_num("XPC_TX_TTL_MS").unwrap_or(60000.0).max(1000.0),
            bound_sweep_ms: env_num("XPC_BOUND_SWEEP_MS").unwrap_or(1000.0).max(0.0),
            abandon_ms: env_num("XPC_RETRY_MAX_AGE_MS")
                .unwrap_or(300000.0)
                .max(1000.0),
            tomb_max: env_num("XPC_TOMBSTONE_MAX").unwrap_or(50000.0).max(1000.0) as usize,
        }
    }
}

/// What a sweep of the finalized tier did.
#[derive(Debug, Clone, PartialEq)]
pub struct Swept {
    pub dropped: usize,
    pub remaining: usize,
    pub oldest_ms: f64,
}

impl Swept {
    /// `{dropped, remaining, oldest_ms}`.
    pub fn to_json(&self) -> Value {
        json!({ "dropped": self.dropped, "remaining": self.remaining, "oldest_ms": num(self.oldest_ms) })
    }
}

/// The mempool. Raw entries are JSON objects `{txData, validationTimestamps, validationTasks, txTimestamp}`
/// (plus `validationLeaders` once recorded), kept as JS keeps them so they serialize as JS writes them.
pub struct Mempool<K: Kv> {
    pub kv: K,
    pub cfg: MempoolConfig,
    /// leader → rawTxId → entry, in insertion order.
    pub raw: IndexMap<String, IndexMap<String, Value>>,
    /// The task rows read at boot, leader → tasks, until the task manager hydrates from them.
    pub validation_tasks: IndexMap<String, Vec<Value>>,
    /// The locked UTXO set, in insertion order.
    pub locked: Vec<Value>,
    /// validatedHash → processing entry.
    pub processing: IndexMap<String, Value>,
    /// validatedHash → finalized txData.
    pub tx: IndexMap<String, Value>,
    /// validatedHash → when it was finalized (or first seen by a sweep).
    pub tx_at: IndexMap<String, f64>,
    tombs: IndexSet<String>,
    last_bound_sweep: f64,
    now: Clock,
}

impl<K: Kv> Mempool<K> {
    /// `new Mempool()` then `ready`: load every tier from the store.
    pub fn open(kv: K, cfg: MempoolConfig, now: Clock) -> Self {
        let mut m = Mempool {
            kv,
            cfg,
            raw: IndexMap::new(),
            validation_tasks: IndexMap::new(),
            locked: Vec::new(),
            processing: IndexMap::new(),
            tx: IndexMap::new(),
            tx_at: IndexMap::new(),
            tombs: IndexSet::new(),
            last_bound_sweep: 0.0,
            now,
        };
        let mut restored: Vec<(String, String, f64)> = Vec::new();
        let _ = m.load(&mut restored);
        if restored.len() > m.cfg.max {
            // newest first (a stable sort, as V8's)
            restored.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
            for (leader, id) in restored
                .split_off(m.cfg.max)
                .into_iter()
                .map(|(l, i, _)| (l, i))
            {
                if let Some(pool) = m.raw.get_mut(&leader) {
                    pool.shift_remove(&id);
                }
                m.del(format!("rawTx:{leader}:{id}"));
            }
        }
        m
    }

    fn load(&mut self, restored: &mut Vec<(String, String, f64)>) -> Result<(), String> {
        for (k, v) in self.kv.scan("rawTx:", "rawTx:\u{ff}")? {
            let data = jsjson::parse(&v)?;
            let mut parts = k[6..].split(':');
            let leader = parts.next().unwrap_or("").to_string();
            let Some(id) = parts.next().map(str::to_string) else {
                continue;
            };
            let ts = data
                .get("txTimestamp")
                .and_then(Value::as_f64)
                .filter(|x| *x != 0.0)
                .unwrap_or(0.0);
            self.raw
                .entry(leader.clone())
                .or_default()
                .insert(id.clone(), data);
            restored.push((leader, id, ts));
        }
        for (k, v) in self.kv.scan("processingTx:", "processingTx:\u{ff}")? {
            self.processing
                .insert(k[13..].to_string(), jsjson::parse(&v)?);
        }
        for (k, v) in self.kv.scan("tx:", "tx:\u{ff}")? {
            let id = k[3..].to_string();
            self.tx.insert(id.clone(), jsjson::parse(&v)?);
            self.tx_at.insert(id, (self.now)());
        }
        let rows = self.kv.scan("validationTasks:", "validationTasks:\u{ff}")?;
        for (k, v) in &rows {
            let rest = &k[16..];
            let Some(i) = rest.find(':') else { continue };
            let list = self
                .validation_tasks
                .entry(rest[..i].to_string())
                .or_default();
            if let Ok(Value::Array(a)) = jsjson::parse(v) {
                list.extend(a);
            }
        }
        for (k, _) in &rows {
            if !k[16..].contains(':') {
                self.del(k.clone());
            }
        }
        if let Some(text) = self.kv.get("lockedUtxo")? {
            match jsjson::parse(&text)? {
                Value::Array(a) => {
                    self.locked.clear();
                    for u in a {
                        set_add(&mut self.locked, u);
                    }
                }
                Value::String(s) => {
                    self.locked.clear();
                    for c in s.chars() {
                        set_add(&mut self.locked, Value::String(c.to_string()));
                    }
                }
                Value::Null => self.locked.clear(),
                _ => return Err("lockedUtxo is not iterable".into()),
            }
        }
        Ok(())
    }

    fn put(&mut self, k: String, v: String) {
        let _ = self.kv.batch(vec![KvOp::Put(k, v)]);
    }

    fn del(&mut self, k: String) {
        let _ = self.kv.batch(vec![KvOp::Del(k)]);
    }

    /// `_saveRawTx`: skipped, as JS's throw is, when the entry holds a BigInt.
    pub fn save_raw(&mut self, leader: &str, id: &str) {
        let Some(e) = self.raw.get(leader).and_then(|p| p.get(id)) else {
            return;
        };
        if has_bigint(e) {
            return;
        }
        let text = jsjson::stringify(e);
        self.put(format!("rawTx:{leader}:{id}"), text);
    }

    /// The store half of `_deleteRawTx` (the workflow runs `onRawTxRemoved` first).
    pub fn delete_raw_row(&mut self, leader: &str, id: &str) {
        self.del(format!("rawTx:{leader}:{id}"));
    }

    /// `db.del('processingTx:<hash>')`.
    pub fn delete_processing_row(&mut self, hash: &str) {
        self.del(format!("processingTx:{hash}"));
    }

    /// `_saveTx`.
    pub fn save_tx(&mut self, hash: &str) {
        let Some(t) = self.tx.get(hash) else { return };
        if has_bigint(t) {
            return;
        }
        let text = jsjson::stringify(t);
        self.put(format!("tx:{hash}"), text);
    }

    /// `sweepFinalizedTx(now)`: drop finalized txs older than the TTL, then start the clock on any that has none.
    pub fn sweep_finalized(&mut self, now: f64) -> Swept {
        let (mut dropped, mut oldest) = (0, 0.0f64);
        let due: Vec<(String, f64)> = self
            .tx_at
            .iter()
            .filter(|(_, at)| now - **at > self.cfg.ttl_ms)
            .map(|(k, at)| (k.clone(), now - at))
            .collect();
        for (id, age) in due {
            oldest = oldest.max(age);
            self.tx.shift_remove(&id);
            self.tx_at.shift_remove(&id);
            self.del(format!("tx:{id}"));
            dropped += 1;
        }
        let fresh: Vec<String> = self
            .tx
            .keys()
            .filter(|k| !self.tx_at.contains_key(*k))
            .cloned()
            .collect();
        for id in fresh {
            self.tx_at.insert(id, now);
        }
        Swept {
            dropped,
            remaining: self.tx.len(),
            oldest_ms: oldest,
        }
    }

    /// `setValidationTasksFor(leader, rawTxId, tasks)`: the row, or its delete when empty.
    pub fn set_validation_tasks_for(&mut self, leader: &str, id: &str, tasks: &[Value]) {
        let k = format!("validationTasks:{leader}:{id}");
        if tasks.is_empty() {
            self.del(k);
        } else {
            self.put(k, jsjson::stringify(&Value::Array(tasks.to_vec())));
        }
    }

    /// `clearValidationTasks(leader)`.
    pub fn clear_validation_tasks(&mut self, leader: &str) {
        self.validation_tasks.shift_remove(leader);
        self.del(format!("validationTasks:{leader}"));
    }

    /// `clearValidationTasksFor(leader, rawTxId)`.
    pub fn clear_validation_tasks_for(&mut self, leader: &str, id: &str) {
        self.del(format!("validationTasks:{leader}:{id}"));
    }

    fn save_locked(&mut self) {
        let text = jsjson::stringify(&Value::Array(self.locked.clone()));
        self.put("lockedUtxo".into(), text);
    }

    /// `lockUtxos`.
    pub fn lock_utxos(&mut self, utxos: &[Value]) {
        for u in utxos {
            set_add(&mut self.locked, u.clone());
        }
        self.save_locked();
    }

    /// `unlockUtxos`.
    pub fn unlock_utxos(&mut self, utxos: &[Value]) {
        for u in utxos {
            if let Some(i) = self.locked.iter().position(|x| x == u) {
                self.locked.remove(i);
            }
        }
        self.save_locked();
    }

    /// The raw entry count.
    pub fn raw_count(&self) -> usize {
        self.raw.values().map(IndexMap::len).sum()
    }

    /// `_tombstone(rawTxId)`: a re-gossip of an evicted tx is refused while it is remembered.
    pub fn tombstone(&mut self, id: &str) {
        if self.tombs.insert(id.to_string()) {
            while self.tombs.len() > self.cfg.tomb_max {
                self.tombs.shift_remove_index(0);
            }
        }
    }

    /// `isTombstoned(rawTxId)`.
    pub fn is_tombstoned(&self, id: &str) -> bool {
        self.tombs.contains(id)
    }

    fn evictable(&self, over: usize, now: f64) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (leader, pool) in &self.raw {
            for (id, e) in pool {
                let Some(ts) = e.get("txTimestamp").and_then(Value::as_f64) else {
                    continue;
                };
                if now - ts <= self.cfg.abandon_ms {
                    continue;
                }
                out.push((leader.clone(), id.clone()));
                if out.len() >= over {
                    return out;
                }
            }
        }
        out
    }

    /// `addRawTransaction(leader, tx)`: the id, and the entries the bound sweep took out of memory. The caller
    /// finishes `_deleteRawTx` for each: `onRawTxRemoved`, then [`Mempool::delete_raw_row`].
    pub fn add_raw_transaction(
        &mut self,
        leader: &str,
        tx: &Value,
    ) -> (String, Vec<(String, String)>) {
        let id = hash_tx(tx);
        let held = self.raw.get(leader).is_some_and(|p| p.contains_key(&id));
        if self.is_tombstoned(&id) && !held {
            return (id, Vec::new());
        }
        let pool = self.raw.entry(leader.to_string()).or_default();
        if pool.len() >= self.cfg.peer_max && !pool.contains_key(&id) {
            return (id, Vec::new());
        }
        let now = (self.now)();
        let ts = pool
            .get(&id)
            .and_then(|e| e.get("txTimestamp"))
            .filter(|t| t.is_number())
            .cloned()
            .unwrap_or_else(|| num(now));
        pool.insert(
            id.clone(),
            json!({ "txData": tx, "validationTimestamps": [], "validationTasks": [], "txTimestamp": ts }),
        );
        self.save_raw(leader, &id);
        let mut evicted = Vec::new();
        let now = (self.now)();
        if self.raw_count() > self.cfg.max && now - self.last_bound_sweep >= self.cfg.bound_sweep_ms
        {
            self.last_bound_sweep = now;
            let over = self.raw_count() - self.cfg.max;
            for (l, victim) in self.evictable(over, now) {
                if victim == id {
                    continue;
                }
                if let Some(p) = self.raw.get_mut(&l) {
                    p.shift_remove(&victim);
                }
                evicted.push((l, victim));
            }
        }
        (id, evicted)
    }

    /// Number of tombstoned tx ids held in memory.
    pub fn tombstones_len(&self) -> usize {
        self.tombs.len()
    }
}

/// `Set.prototype.add` for JSON values.
fn set_add(set: &mut Vec<Value>, v: Value) {
    if !set.contains(&v) {
        set.push(v);
    }
}
