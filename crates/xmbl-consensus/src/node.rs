//! A consensus node: the [`Workflow`] with what `core/index.js` hangs on it — the validation worker
//! (`validation-worker.js`), the lead worker (`core/lead-worker.js`: `tx:processing` → finalize, `tx:finalized` →
//! seal), and the two gossip handlers (`raw_tx`, `validation_report`) with their dedup sets and the report buffer
//! for a report that beats its tx.
//!
//! JS runs the listeners as promise jobs; here the events an operation emits are drained after it returns, in
//! order, each listener run to completion. The one place where JS interleaves two validations of the same tx —
//! the worker's own check of a just-ingested tx and a buffered peer report for it — is run as JS runs it: both
//! record their validation before either counts.
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::collections::VecDeque;
use xmbl_cubic_ledger::ledger::Kv;
use xmbl_identity::jsjson;

use crate::js::{to_string, truthy};
use crate::workflow::{Event, Workflow};

/// The ledger seal behind `tx:finalized` (`LeadWorker.handleFinalizedTx` → `addSealedBatch([tx])`). Returns the
/// faces sealed; `Err` is the batch's throw, which seals nothing as far as the count is concerned.
pub trait Sealer {
    fn seal(&mut self, tx: &Value, validation_timestamp: Option<&Value>) -> Result<usize, String>;
}

/// A sealer that seals nothing (a node without the lead role finalizes nothing, so it is never called).
pub struct NoSeal;
impl Sealer for NoSeal {
    fn seal(&mut self, _: &Value, _: Option<&Value>) -> Result<usize, String> {
        Ok(0)
    }
}

/// A buffered peer report.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub task_id: Value,
    pub timestamp: Value,
    pub validator_id: String,
}

enum Job {
    Worker(String, Value),
    Finalize(String),
    Seal(Value, Value),
}

/// A consensus node.
pub struct Node<K: Kv> {
    pub wf: Workflow<K>,
    /// This node's identity address.
    pub address: String,
    /// This node's public key, sent as `signerKey` beside a signed tx it gossips.
    pub public_key: Option<String>,
    /// Whether this node runs the validation worker (role validate).
    pub validates: bool,
    /// Whether this node finalizes and seals (role lead).
    pub leads: bool,
    /// Gossip queued to send: `raw_tx` and `validation_report` messages.
    pub outbox: Vec<Value>,
    /// Every event, as `JSON.stringify([name, summary])`.
    pub events: Vec<String>,
    /// `${rawTxId}:${validatorId}` already applied.
    pub applied: IndexSet<String>,
    /// rawTxId → reports that arrived before their tx.
    pub pending: IndexMap<String, Vec<Pending>>,
    /// `${leaderId}:${xid||sig}` already ingested.
    pub ingested: IndexSet<String>,
    /// The worker's completed validations, `{rawTxId, taskId, count, required}`.
    pub validations: Vec<Value>,
    /// Faces this node's seals sealed.
    pub sealed: usize,
    claimed: BTreeSet<String>,
    jobs: VecDeque<Job>,
    now: crate::mempool::Clock,
}

fn summary(e: &Event) -> Value {
    match e.name {
        "raw_tx:added" => {
            json!({ "leaderId": e.data.get("leaderId"), "rawTxId": e.data.get("rawTxId") })
        }
        "tx:finalized" => {
            json!({ "txId": e.data.get("txId"), "validationTimestamp": e.data.get("validationTimestamp") })
        }
        _ => e.data.clone(),
    }
}

impl<K: Kv> Node<K> {
    /// Wrap an opened workflow: record what its boot emitted, then start the worker, which runs the tasks
    /// restored from disk that have no creation event to react to.
    pub fn new(
        wf: Workflow<K>,
        address: &str,
        public_key: Option<String>,
        validates: bool,
        leads: bool,
        now: crate::mempool::Clock,
        sealer: &mut dyn Sealer,
    ) -> Self {
        let mut n = Node {
            wf,
            address: address.to_string(),
            public_key,
            validates,
            leads,
            outbox: Vec::new(),
            events: Vec::new(),
            applied: IndexSet::new(),
            pending: IndexMap::new(),
            ingested: IndexSet::new(),
            validations: Vec::new(),
            sealed: 0,
            claimed: BTreeSet::new(),
            jobs: VecDeque::new(),
            now,
        };
        // the worker is not listening yet: boot's events reach only the lead worker
        n.take_events(false);
        n.run(sealer);
        if n.validates {
            n.drain_existing_tasks(sealer);
        }
        n
    }

    /// `drainExistingTasks()`: the worker's restored tasks, one at a time.
    pub fn drain_existing_tasks(&mut self, sealer: &mut dyn Sealer) -> usize {
        let mut ran = 0;
        for task in self.wf.tasks.tasks_for_leader(&self.address) {
            if truthy(task.get("complete")) {
                continue;
            }
            let tid = task.get("task").map(to_string).unwrap_or_default();
            if self.claimed.contains(&tid) {
                continue;
            }
            let raw = tid.split(':').next().unwrap_or("").to_string();
            if raw.is_empty() {
                continue;
            }
            self.claimed.insert(tid);
            self.jobs.push_back(Job::Worker(raw, task));
            self.run(sealer);
            ran += 1;
        }
        ran
    }

    fn now(&self) -> f64 {
        (self.now)()
    }

    /// Record the workflow's new events and queue their listeners.
    fn take_events(&mut self, worker: bool) {
        for e in std::mem::take(&mut self.wf.events) {
            self.events
                .push(jsjson::stringify(&json!([e.name, summary(&e)])));
            match e.name {
                "validation_tasks:created" if worker && self.validates => {
                    let raw = e.data.get("rawTxId").map(to_string).unwrap_or_default();
                    if let Some(Value::Array(tasks)) = e.data.get("tasks") {
                        for t in tasks {
                            if t.get("leaderId").and_then(Value::as_str)
                                != Some(self.address.as_str())
                            {
                                continue;
                            }
                            let tid = t.get("task").map(to_string).unwrap_or_default();
                            if !self.claimed.insert(tid) {
                                continue;
                            }
                            self.jobs.push_back(Job::Worker(raw.clone(), t.clone()));
                        }
                    }
                }
                "tx:processing" if self.leads => {
                    if let Some(id) = e.data.get("txId").and_then(Value::as_str) {
                        self.jobs.push_back(Job::Finalize(id.to_string()));
                    }
                }
                "tx:finalized" if self.leads => {
                    let tx = e.data.get("txData").cloned().unwrap_or(Value::Null);
                    let vt = e
                        .data
                        .get("validationTimestamp")
                        .cloned()
                        .unwrap_or(Value::Null);
                    self.jobs.push_back(Job::Seal(tx, vt));
                }
                _ => {}
            }
        }
    }

    /// Run every queued listener, and the ones they queue.
    fn run(&mut self, sealer: &mut dyn Sealer) {
        while let Some(job) = self.jobs.pop_front() {
            match job {
                Job::Worker(raw, task) => {
                    let ts = self.worker_begin(&raw, &task);
                    if let Some(ts) = ts {
                        let _ = self.wf.settle_validation(&raw);
                        self.take_events(true);
                        self.worker_end(&raw, &task, ts);
                    } else {
                        self.take_events(true);
                    }
                }
                Job::Finalize(id) => {
                    self.wf.finalize_transaction(&id);
                    self.take_events(true);
                }
                Job::Seal(tx, vt) => {
                    let vt = (!vt.is_null()).then_some(vt);
                    if let Ok(k) = sealer.seal(&tx, vt.as_ref()) {
                        self.sealed += k;
                    }
                    self.take_events(true);
                }
            }
        }
    }

    /// The worker's check, up to its validation being recorded. `Some(timestamp)` when it passed; a failure
    /// emits `validation:rejected` here.
    fn worker_begin(&mut self, raw: &str, task: &Value) -> Option<f64> {
        let ts = self.now();
        let tid = task.get("task").map(to_string).unwrap_or_default();
        let passed = self
            .wf
            .begin_validation(
                raw,
                &tid,
                Some(&crate::js::num(ts)),
                Some(&self.address.clone()),
            )
            .unwrap_or(false);
        if !passed {
            self.events
                .push(jsjson::stringify(&json!(["validation:rejected",
                { "rawTxId": raw, "taskId": tid, "leaderId": self.address }])));
            return None;
        }
        Some(ts)
    }

    /// The worker's report, once its validation has counted.
    fn worker_end(&mut self, raw: &str, task: &Value, ts: f64) {
        let tid = task.get("task").map(to_string).unwrap_or_default();
        self.validations.push(json!({ "rawTxId": raw, "taskId": tid,
            "count": self.wf.validation_count(raw), "required": self.wf.required_for(raw) }));
        let t = crate::js::num(ts);
        self.events
            .push(jsjson::stringify(&json!(["validation:reported",
            { "rawTxId": raw, "taskId": tid, "validatorId": self.address, "timestamp": t }])));
        self.applied.insert(format!("{raw}:{}", self.address));
        let now = crate::js::num(self.now());
        self.outbox.push(
            json!({ "type": "validation_report", "rawTxId": raw, "taskId": tid,
            "validatorId": self.address, "timestamp": t, "ts": now }),
        );
    }

    /// `core.submitTransaction`: admit a local tx, then gossip it with the leaders it recorded. `{id, error}`.
    pub fn submit(&mut self, tx: &Value, sealer: &mut dyn Sealer) -> Value {
        let addr = self.address.clone();
        let id = self.wf.submit_transaction(&addr, tx);
        let leaders = id
            .as_ref()
            .and_then(|i| self.wf.raw_tx_leaders.get(i))
            .map_or(Value::Null, |l| json!(l));
        let mut m = json!({ "type": "raw_tx", "leaderId": addr, "tx": tx, "leaders": leaders,
                            "timestamp": crate::js::num(self.now()) });
        if truthy(tx.get("sig")) {
            if let Some(pk) = &self.public_key {
                m["signerKey"] = json!(pk);
            }
        }
        self.outbox.push(m);
        self.take_events(true);
        self.run(sealer);
        json!({ "id": id, "error": null })
    }

    /// Caps on in-memory dedupe/buffer maps so long-running nodes under continuous gossip stay bounded.
    const MAX_INGESTED_IDS: usize = 20_000;
    const MAX_APPLIED_REPORTS: usize = 50_000;
    const MAX_PENDING_TXS: usize = 2_000;
    const MAX_PENDING_PER_TX: usize = 64;

    /// Apply a peer's validation report once per (tx, validator).
    fn apply_report(
        &mut self,
        raw: &str,
        task_id: &Value,
        ts: &Value,
        validator: &str,
    ) -> Option<bool> {
        let key = format!("{raw}:{validator}");
        if !self.applied.insert(key.clone()) {
            return None;
        }
        while self.applied.len() > Self::MAX_APPLIED_REPORTS {
            self.applied.shift_remove_index(0);
        }
        let tid = to_string(task_id);
        let ts = (!ts.is_null()).then_some(ts);
        match self.wf.begin_validation(raw, &tid, ts, Some(validator)) {
            Ok(b) => Some(b),
            Err(_) => {
                self.applied.shift_remove(&key);
                None
            }
        }
    }

    /// A gossip message from a peer.
    pub fn recv(&mut self, m: &Value, sealer: &mut dyn Sealer) {
        match m.get("type").and_then(Value::as_str) {
            Some("raw_tx") => self.recv_raw_tx(m, sealer),
            Some("validation_report") => self.recv_report(m, sealer),
            _ => {}
        }
    }

    fn recv_raw_tx(&mut self, m: &Value, sealer: &mut dyn Sealer) {
        let Some(tx) = m.get("tx").filter(|t| truthy(Some(t))) else {
            return;
        };
        let leader = m
            .get("leaderId")
            .map_or_else(|| "undefined".to_string(), to_string);
        if leader == self.address {
            return;
        }
        let tag = [tx.get("xid"), tx.get("sig")]
            .into_iter()
            .flatten()
            .find(|v| truthy(Some(v)))
            .map(to_string)
            .unwrap_or_default();
        if !self.ingested.insert(format!("{leader}:{tag}")) {
            return;
        }
        while self.ingested.len() > Self::MAX_INGESTED_IDS {
            self.ingested.shift_remove_index(0);
        }
        let leaders = m.get("leaders").filter(|l| !l.is_null());
        let id = match self.wf.ingest_remote_transaction(&leader, tx, leaders) {
            Ok(Some(id)) => id,
            _ => {
                self.take_events(true);
                self.run(sealer);
                return;
            }
        };
        // the worker's check of this tx and every buffered report for it run side by side: each records its
        // validation before any of them counts
        self.take_events(true);
        let workers: Vec<(String, Value)> = self
            .jobs
            .iter()
            .filter_map(|j| match j {
                Job::Worker(r, t) if *r == id => Some((r.clone(), t.clone())),
                _ => None,
            })
            .collect();
        self.jobs
            .retain(|j| !matches!(j, Job::Worker(r, _) if *r == id));
        let q = self.pending.shift_remove(&id).unwrap_or_default();
        let mut passed_workers = Vec::new();
        for (r, t) in &workers {
            if let Some(ts) = self.worker_begin(r, t) {
                passed_workers.push((r.clone(), t.clone(), ts));
            }
        }
        let mut passed_reports = 0;
        for p in &q {
            if self.apply_report(&id, &p.task_id, &p.timestamp, &p.validator_id) == Some(true) {
                passed_reports += 1;
            }
        }
        for _ in 0..passed_workers.len() + passed_reports {
            if self.wf.settle_validation(&id).is_err() {
                break;
            }
        }
        self.take_events(true);
        for (r, t, ts) in passed_workers {
            self.worker_end(&r, &t, ts);
        }
        self.run(sealer);
    }

    fn recv_report(&mut self, m: &Value, sealer: &mut dyn Sealer) {
        let raw = m.get("rawTxId").filter(|v| truthy(Some(v))).map(to_string);
        let validator = m
            .get("validatorId")
            .filter(|v| truthy(Some(v)))
            .map(to_string);
        let (Some(raw), Some(validator)) = (raw, validator) else {
            return;
        };
        if validator == self.address || self.applied.contains(&format!("{raw}:{validator}")) {
            return;
        }
        let task_id = m.get("taskId").cloned().unwrap_or(Value::Null);
        let ts = m.get("timestamp").cloned().unwrap_or(Value::Null);
        if let Some(leaders) = self.wf.raw_tx_leaders.get(&raw) {
            if !leaders.contains(&validator) {
                return;
            }
            if self.apply_report(&raw, &task_id, &ts, &validator) == Some(true)
                && self.wf.settle_validation(&raw).is_err()
            {
                self.applied.shift_remove(&format!("{raw}:{validator}"));
            }
            self.take_events(true);
            self.run(sealer);
        } else {
            if !self.pending.contains_key(&raw) {
                while self.pending.len() >= Self::MAX_PENDING_TXS {
                    self.pending.shift_remove_index(0);
                }
            }
            let list = self.pending.entry(raw).or_default();
            if list.len() < Self::MAX_PENDING_PER_TX {
                list.push(Pending {
                    task_id,
                    timestamp: ts,
                    validator_id: validator,
                });
            }
        }
    }

    /// The `pending_reports` view: `[[rawTxId, [{taskId, timestamp, validatorId}]]]`.
    pub fn pending_json(&self) -> Value {
        Value::Array(
            self.pending
                .iter()
                .map(|(id, q)| {
                    json!([
                        id,
                        q.iter()
                            .map(|p| json!({ "taskId": p.task_id, "timestamp": p.timestamp,
                                                         "validatorId": p.validator_id }))
                            .collect::<Vec<_>>()
                    ])
                })
                .collect(),
        )
    }

    /// Any queued listener left over (a timer's work: recovery, promotion), run now.
    pub fn settle(&mut self, sealer: &mut dyn Sealer) {
        self.take_events(true);
        self.run(sealer);
    }

    /// Sizes of every in-memory consensus structure for `debug.mem`.
    pub fn mem_stats(&self) -> Value {
        let pending_reports: usize = self.pending.values().map(Vec::len).sum();
        json!({
            "ingested": self.ingested.len(),
            "applied": self.applied.len(),
            "pending_txs": self.pending.len(),
            "pending_reports": pending_reports,
            "claimed": self.claimed.len(),
            "jobs": self.jobs.len(),
            "outbox": self.outbox.len(),
            "processed": self.wf.processed.len(),
            "raw_tx_leaders": self.wf.raw_tx_leaders.len(),
            "mempool_raw": self.wf.mempool.raw_count(),
            "mempool_processing": self.wf.mempool.processing.len(),
            "mempool_tx": self.wf.mempool.tx.len(),
            "mempool_tombstones": self.wf.mempool.tombstones_len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::MempoolConfig;
    use crate::workflow::{Hooks, Options};
    use std::sync::Arc;
    use xmbl_cubic_ledger::ledger::{KvOp, MemKv};

    #[test]
    fn evicted_dedupe_entries_replay_idempotently() {
        let clock: crate::mempool::Clock = Arc::new(|| 1_700_000_000_000.0);
        let hooks = Hooks {
            resolve: None,
            verify: Box::new(|_, _| true),
            live: Box::new(|| vec!["v1".into(), "v2".into(), "v3".into()]),
        };
        let opts = Options {
            finalizes: true,
            required: 3,
            has_xid: false,
            validation_leaders: Some(vec!["v1".into(), "v2".into(), "v3".into()]),
        };
        let wf = Workflow::open(
            MemKv::default(),
            MempoolConfig::from_env(),
            opts,
            hooks,
            clock.clone(),
        );
        let mut sealer = NoSeal;
        // Node observes as a non-validator (`validates=false`) so we control every report explicitly.
        let mut node = Node::new(wf, "observer", None, false, true, clock, &mut sealer);

        let mut tx = xmbl_cubic_ledger::tx_validator::micromine_tx(&json!({
            "type": "anchor",
            "event": "task.created",
            "hash": "a".repeat(64),
            "ts": 1,
            "from": "sender1"
        }))
        .unwrap();
        tx["sig"] = json!("sig-tx-1");
        let tag = tx["xid"].as_str().unwrap().to_string();
        let raw_msg = json!({
            "type": "raw_tx",
            "leaderId": "v1",
            "tx": tx,
            "leaders": ["v1", "v2", "v3"],
        });
        node.recv(&raw_msg, &mut sealer);
        let raw_id = node
            .wf
            .raw_tx_to_id
            .keys()
            .next()
            .cloned()
            .expect("tx admitted to raw mempool");
        assert_eq!(node.wf.validation_count(&raw_id), 0);

        // Apply v1's validation report -> tally becomes 1.
        let v1_task = format!("{raw_id}:v1:validate");
        let rep_v1 = json!({
            "type": "validation_report",
            "rawTxId": raw_id,
            "taskId": v1_task,
            "validatorId": "v1",
            "timestamp": 1_700_000_000_001u64,
        });
        node.recv(&rep_v1, &mut sealer);
        assert_eq!(node.wf.validation_count(&raw_id), 1);

        // Simulate FIFO eviction of the oldest dedupe entries from `applied` and `ingested`.
        assert!(node.applied.shift_remove(&format!("{raw_id}:v1")));
        assert!(node.ingested.shift_remove(&format!("v1:{tag}")));
        node.events.clear();

        // Replay v1's report after eviction -> tally MUST stay 1 and no duplicate event is emitted.
        node.recv(&rep_v1, &mut sealer);
        assert_eq!(
            node.wf.validation_count(&raw_id),
            1,
            "replayed evicted validation report must not alter tally"
        );
        assert!(
            !node
                .events
                .iter()
                .any(|e| e.contains("validation:complete")),
            "replayed evicted report must not re-emit validation:complete: {:?}",
            node.events
        );

        // Replay the raw_tx after eviction from `ingested` -> must not reset timestamps or re-emit raw_tx:added.
        node.recv(&raw_msg, &mut sealer);
        assert_eq!(
            node.wf.validation_count(&raw_id),
            1,
            "replayed raw_tx must preserve existing validation timestamps"
        );
        assert!(
            !node.events.iter().any(|e| e.contains("raw_tx:added")),
            "replayed raw_tx must not re-emit raw_tx:added: {:?}",
            node.events
        );

        // Complete quorum with v2 and v3 -> tx moves to processing and finalizes.
        for v in ["v2", "v3"] {
            node.recv(
                &json!({
                    "type": "validation_report",
                    "rawTxId": raw_id,
                    "taskId": format!("{raw_id}:{v}:validate"),
                    "validatorId": v,
                    "timestamp": 1_700_000_000_002u64,
                }),
                &mut sealer,
            );
        }
        assert!(node.wf.is_processed(&raw_id));
        assert!(node.wf.raw_tx_to_id.is_empty());

        // Simulate eviction of `raw_id` from in-memory `workflow.processed` into KV (`proc:<id>`),
        // plus eviction from `node.ingested` and `node.applied`.
        node.wf.processed.remove(&raw_id);
        node.wf
            .mempool
            .kv
            .batch(vec![KvOp::Put(format!("proc:{raw_id}"), "1".into())])
            .unwrap();
        node.ingested.clear();
        node.applied.clear();
        node.events.clear();

        // Replay both raw_tx and v1's report after processed eviction -> must be ignored completely.
        node.recv(&raw_msg, &mut sealer);
        node.recv(&rep_v1, &mut sealer);
        assert!(
            node.wf.is_processed(&raw_id),
            "processed marker must persist in KV after RAM eviction"
        );
        assert!(
            node.wf.raw_tx_to_id.is_empty(),
            "replayed raw_tx for KV-spilled processed id must not re-enter mempool"
        );
        assert_eq!(node.wf.validation_count(&raw_id), 0);
        assert!(
            !node.events.iter().any(|e| e.contains("raw_tx:added")),
            "replayed processed raw_tx must not emit raw_tx:added: {:?}",
            node.events
        );
    }
}
