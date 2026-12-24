//! `packages/consensus/src/workflow.js`: user-as-validator consensus over the mempool. A tx is admitted raw, each
//! of its assigned leaders validates it, and once its recorded set has reported it moves to processing, then (on
//! a lead) to finalized, where the ledger seals it.
//!
//! JS runs this on an event emitter whose listeners start inside `emit`. Here every emit is queued on
//! [`Workflow::events`] and the owner ([`crate::node::Node`]) runs the listeners after the operation returns; the
//! listeners' synchronous prefixes change nothing the emitting operation reads afterwards, so the outcome is the
//! same.
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, VecDeque};
use xmbl_cubic_ledger::ledger::{Kv, KvOp};
use xmbl_cubic_ledger::micromine::verify_micromine;
use xmbl_cubic_ledger::tx_validator::{authority_of, micromine_body, validate_xid};
use xmbl_identity::jsjson;

use crate::js::{hash_tx, number, string_to_number, to_string, truthy};
use crate::mempool::{env_num, Clock, Mempool, MempoolConfig, BIGINT};
use crate::validate::validate_for_consensus;
use crate::validation_tasks::TaskManager;

/// An emitted event: its name and payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub name: &'static str,
    pub data: Value,
}

/// `getPublicKeyByAddress(address)`.
pub type Resolve = Box<dyn Fn(&str) -> Option<String> + Send>;
/// `Identity.verifyTransaction(tx, publicKey)`.
pub type Verify = Box<dyn Fn(&Value, &str) -> bool + Send>;

/// What the workflow asks of its node: the address → public key resolver, the signature check, and the live
/// lead set.
pub struct Hooks {
    /// `getPublicKeyByAddress`; `None` when the node has no resolver (every user is then validatable).
    pub resolve: Option<Resolve>,
    /// `Identity.verifyTransaction(tx, publicKey)`.
    pub verify: Verify,
    /// `getLiveLeaders()`.
    pub live: Box<dyn Fn() -> Vec<String> + Send>,
}

/// The constructor options that are not hooks.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// A lead finalizes; a node that does not drops the processing tier at boot.
    pub finalizes: bool,
    /// `requiredValidations` (`XPC_VALIDATIONS`, else 3; at least 1).
    pub required: usize,
    /// Whether the node has an identity (`xid`): only then does `completeValidation` re-check signatures.
    pub has_xid: bool,
    /// A fixed validation lead set, in place of the live one.
    pub validation_leaders: Option<Vec<String>>,
}

impl Options {
    /// As JS reads them, for a node that has an identity.
    pub fn from_env(finalizes: bool) -> Self {
        Options {
            finalizes,
            required: env_num("XPC_VALIDATIONS").unwrap_or(3.0).max(1.0) as usize,
            has_xid: true,
            validation_leaders: None,
        }
    }
}

/// What `ready` resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ready {
    pub tasks: usize,
    pub submitters: usize,
    pub recovered: usize,
    pub dropped: usize,
}

impl Ready {
    /// `{tasks, submitters, recovered, dropped}`.
    pub fn to_json(&self) -> Value {
        json!({ "tasks": self.tasks, "submitters": self.submitters, "recovered": self.recovered, "dropped": self.dropped })
    }
}

#[derive(Debug, Clone)]
struct Flood {
    start: f64,
    count: u64,
    told: bool,
}

/// A BigInt as the JSON value the workflow keeps it in.
pub fn bigint(digits: impl Into<String>) -> Value {
    let mut m = Map::new();
    m.insert(BIGINT.into(), Value::String(digits.into()));
    Value::Object(m)
}

/// The digits of a BigInt value.
pub fn bigint_digits(v: &Value) -> Option<&str> {
    v.get(BIGINT).and_then(Value::as_str)
}

/// `String(x)`, BigInts included.
pub fn ts_text(v: &Value) -> String {
    bigint_digits(v).map_or_else(|| to_string(v), str::to_string)
}

/// JS truthiness, BigInts included (`0n` is falsy).
pub fn ts_truthy(v: &Value) -> bool {
    bigint_digits(v).map_or_else(|| truthy(Some(v)), |d| d != "0")
}

fn is_placeholder(id: &str) -> bool {
    id.strip_prefix("leader")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Caps on workflow history maps so long-running nodes stay bounded in RAM.
const MAX_PROCESSED_IDS: usize = 20_000;
const MAX_RAW_TX_LEADERS: usize = 20_000;
/// KV key prefix for `processed` tx ids spilled to disk once `MAX_PROCESSED_IDS` is exceeded.
const PROCESSED_KV_PREFIX: &str = "proc:";

/// The consensus workflow.
pub struct Workflow<K: Kv> {
    pub mempool: Mempool<K>,
    pub tasks: TaskManager,
    /// rawTxId → the submitter it was admitted under.
    pub raw_tx_to_id: IndexMap<String, String>,
    /// rawTxId → the leaders recorded to validate it.
    pub raw_tx_leaders: IndexMap<String, Vec<String>>,
    /// Raw txs moved to processing.
    pub processed: BTreeSet<String>,
    processed_order: VecDeque<String>,
    /// Emitted, not yet handled.
    pub events: Vec<Event>,
    pub opts: Options,
    hooks: Hooks,
    now: Clock,
    flood: IndexMap<String, Flood>,
    ready: Ready,
}

impl<K: Kv> Workflow<K> {
    /// `new ConsensusWorkflow(...)` and its `ready`: load the mempool, restore submitters and recorded leaders,
    /// hydrate tasks, and re-assign stranded raw txs.
    pub fn open(kv: K, cfg: MempoolConfig, opts: Options, hooks: Hooks, now: Clock) -> Self {
        let mempool = Mempool::open(kv, cfg, now.clone());
        let mut w = Workflow {
            mempool,
            tasks: TaskManager::default(),
            raw_tx_to_id: IndexMap::new(),
            raw_tx_leaders: IndexMap::new(),
            processed: BTreeSet::new(),
            processed_order: VecDeque::new(),
            events: Vec::new(),
            opts,
            hooks,
            now,
            flood: IndexMap::new(),
            ready: Ready::default(),
        };
        let dropped = if w.opts.finalizes {
            0
        } else {
            w.drop_processing_tier()
        };
        let submitters = w.rehydrate_submitters();
        let keep = &w.raw_tx_to_id;
        let tasks = w.tasks.hydrate(&mut w.mempool, |id| keep.contains_key(id));
        let max = env_num("XPC_RECOVERY_MAX_PER_PASS").unwrap_or(2000.0) as usize;
        let recovered = w.recover_stranded(max);
        w.ready = Ready {
            tasks,
            submitters,
            recovered,
            dropped,
        };
        w
    }

    /// Whether `id` has already moved to processing (either in the bounded in-memory set or spilled to KV).
    pub fn is_processed(&self, id: &str) -> bool {
        self.processed.contains(id)
            || self
                .mempool
                .kv
                .get(&format!("{PROCESSED_KV_PREFIX}{id}"))
                .ok()
                .flatten()
                .is_some()
    }

    /// Record `id` as processed, spilling the oldest in-memory entry to KV (`proc:<id>`) if the
    /// bounded RAM cache exceeds `cap`. Zero KV rows are written while `processed.len() <= cap`.
    fn mark_processed_with_cap(&mut self, id: &str, cap: usize) {
        if self.processed.insert(id.to_string()) {
            self.processed_order.push_back(id.to_string());
            let mut spill = Vec::new();
            while self.processed.len() > cap {
                if let Some(old) = self.processed_order.pop_front() {
                    self.processed.remove(&old);
                    spill.push(KvOp::Put(format!("{PROCESSED_KV_PREFIX}{old}"), "1".into()));
                } else {
                    break;
                }
            }
            if !spill.is_empty() {
                let _ = self.mempool.kv.batch(spill);
            }
        }
    }

    /// Close: hand back the store.
    pub fn into_kv(self) -> K {
        self.mempool.kv
    }

    /// What boot found.
    pub fn ready(&self) -> Ready {
        self.ready
    }

    fn emit(&mut self, name: &'static str, data: Value) {
        self.events.push(Event { name, data });
    }

    fn now(&self) -> f64 {
        (self.now)()
    }

    /// `process.hrtime.bigint()`, read as the clock in nanoseconds.
    fn hrtime(&self) -> String {
        format!("{}", (self.now() as i128) * 1_000_000)
    }

    fn resolve(&self, from: &Value) -> Option<String> {
        let r = self.hooks.resolve.as_ref()?;
        from.as_str().and_then(r)
    }

    /// `_isContentAddressed(tx)`: a micromined type-6 payment, or a content-addressed type whose xid verifies.
    pub fn is_content_addressed(&self, tx: &Value) -> bool {
        if tx.get("type").and_then(Value::as_str) == Some("tx") {
            if let (Some(xid), Some(nonce)) = (
                tx.get("xid").and_then(Value::as_str),
                tx.get("nonce").and_then(Value::as_f64),
            ) {
                if xid.starts_with("06")
                    && nonce >= 0.0
                    && nonce.fract() == 0.0
                    && nonce < 9.007_199_254_740_992e15
                {
                    if let Ok(body) = micromine_body(tx) {
                        if verify_micromine(&jsjson::stringify(&body), nonce as u64, xid, 6) {
                            return true;
                        }
                    }
                }
            }
        }
        let Some(ty) = tx.get("type").and_then(Value::as_str) else {
            return false;
        };
        authority_of(ty) == "content-addressed" && validate_xid(tx).is_ok()
    }

    fn admit_to_pool(&mut self, submitter: &str, tx: &Value, local: bool) -> bool {
        if std::env::var("XPC_INGRESS_GUARD").as_deref() == Ok("0") {
            return true;
        }
        if !tx.is_object() || validate_for_consensus(tx).is_err() {
            return false;
        }
        if local {
            return true;
        }
        let pick = |a: &str, b: &str| {
            let v = std::env::var(a)
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var(b).ok());
            v.map(|s| string_to_number(&s))
                .filter(|n| *n != 0.0 && !n.is_nan())
        };
        let window = pick("XPC_FLOOD_WINDOW_MS", "XPC_JUNK_WINDOW_MS")
            .unwrap_or(1000.0)
            .max(100.0);
        let max = pick("XPC_FLOOD_MAX", "XPC_JUNK_BAN_MAX")
            .unwrap_or(20000.0)
            .max(1.0);
        let now = self.now();
        let e = self.flood.entry(submitter.to_string()).or_insert(Flood {
            start: now,
            count: 0,
            told: false,
        });
        if now - e.start > window {
            *e = Flood {
                start: now,
                count: 0,
                told: false,
            };
        }
        e.count += 1;
        if e.count as f64 > max {
            if !e.told {
                e.told = true;
                self.emit(
                    "submitter:throttled",
                    json!({ "submitterId": submitter, "reason": "flood", "max": crate::js::num(max), "windowMs": crate::js::num(window) }),
                );
            }
            return false;
        }
        true
    }

    fn user_can_validate(&self, tx: &Value) -> bool {
        if std::env::var("XPC_REQUIRE_RESOLVABLE_USER").as_deref() == Ok("0")
            || self.hooks.resolve.is_none()
        {
            return true;
        }
        if self.is_content_addressed(tx) {
            return true;
        }
        match tx.get("from") {
            Some(f) if truthy(Some(f)) => self.resolve(f).is_some(),
            _ => true,
        }
    }

    /// `_isPositivelyInvalid(tx)`: signed, its sender resolves, and the signature does not verify.
    pub fn is_positively_invalid(&self, tx: &Value) -> bool {
        if !(truthy(tx.get("sig")) && truthy(tx.get("from"))) {
            return false;
        }
        match self.resolve(&tx["from"]) {
            Some(pk) => !(self.hooks.verify)(tx, &pk),
            None => false,
        }
    }

    /// `_extractUtxos(tx)`.
    pub fn extract_utxos(tx: &Value) -> Vec<Value> {
        match tx.get("from") {
            Some(Value::Array(a)) if truthy(tx.get("from")) => a.clone(),
            Some(f) if truthy(Some(f)) => vec![f.clone()],
            _ => Vec::new(),
        }
    }

    /// `_deleteRawTx(leader, id)` with its `onRawTxRemoved` hook.
    pub fn delete_raw_tx(&mut self, leader: &str, id: &str) {
        if self.raw_tx_to_id.get(id).map(String::as_str) == Some(leader) {
            self.raw_tx_to_id.shift_remove(id);
            self.tasks.clear_tasks_for_raw_tx(&mut self.mempool, id);
        }
        self.mempool.delete_raw_row(leader, id);
    }

    fn add_raw(&mut self, leader: &str, tx: &Value) -> String {
        let (id, evicted) = self.mempool.add_raw_transaction(leader, tx);
        for (l, victim) in evicted {
            self.delete_raw_tx(&l, &victim);
        }
        id
    }

    /// `submitTransaction(leader, tx)`: admit a local tx and assign its validation; `None` when refused.
    pub fn submit_transaction(&mut self, leader: &str, tx: &Value) -> Option<String> {
        if !self.admit_to_pool(leader, tx, true)
            || self.is_positively_invalid(tx)
            || !self.user_can_validate(tx)
        {
            return None;
        }
        self.mempool.lock_utxos(&Self::extract_utxos(tx));
        let id = self.add_raw(leader, tx);
        self.raw_tx_to_id.insert(id.clone(), leader.to_string());
        self.emit(
            "raw_tx:added",
            json!({ "leaderId": leader, "rawTxId": id, "txData": tx }),
        );
        let _ = self.create_validation_tasks(&id, None);
        Some(id)
    }

    /// `createValidationTasks(rawTxId, leaders)`: the override when it names anyone, else the lead set.
    pub fn create_validation_tasks(
        &mut self,
        id: &str,
        over: Option<&Value>,
    ) -> Result<Vec<String>, String> {
        let leaders: Vec<String> = match over {
            Some(Value::Array(a)) if !a.is_empty() => a.iter().map(to_string).collect(),
            Some(Value::String(s)) if !s.is_empty() => {
                return Err("leadersOverride is a string: createTasks cannot map it".into())
            }
            _ => {
                let sub = self.raw_tx_to_id.get(id).cloned();
                self.validation_leaders(sub.as_deref())
            }
        };
        self.record_leaders(id, &leaders);
        let tasks = TaskManager::create_tasks(id, &leaders);
        self.tasks.assign_tasks(&mut self.mempool, id, &tasks);
        self.emit(
            "validation_tasks:created",
            json!({ "rawTxId": id, "tasks": tasks }),
        );
        Ok(leaders)
    }

    /// `ingestRemoteTransaction(submitter, tx, leaders)`: a peer's raw tx; `Ok(None)` when refused. `Err` is
    /// JS's throw (a malformed leader set), after the tx was pooled.
    pub fn ingest_remote_transaction(
        &mut self,
        submitter: &str,
        tx: &Value,
        leaders: Option<&Value>,
    ) -> Result<Option<String>, String> {
        if !self.admit_to_pool(submitter, tx, false) || self.is_positively_invalid(tx) {
            return Ok(None);
        }
        let id = hash_tx(tx);
        if self.is_processed(&id) || self.raw_tx_to_id.contains_key(&id) {
            return Ok(Some(id));
        }
        self.mempool.lock_utxos(&Self::extract_utxos(tx));
        self.add_raw(submitter, tx);
        self.raw_tx_to_id.insert(id.clone(), submitter.to_string());
        self.emit(
            "raw_tx:added",
            json!({ "leaderId": submitter, "rawTxId": id, "txData": tx }),
        );
        self.create_validation_tasks(&id, leaders)?;
        Ok(Some(id))
    }

    /// `_recordLeaders(rawTxId, leaders)`: remember the set, in memory and on the raw entry.
    pub fn record_leaders(&mut self, id: &str, leaders: &[String]) {
        if leaders.is_empty() {
            return;
        }
        self.raw_tx_leaders.insert(id.to_string(), leaders.to_vec());
        while self.raw_tx_leaders.len() > MAX_RAW_TX_LEADERS {
            self.raw_tx_leaders.shift_remove_index(0);
        }
        let Some(leader) = self.raw_tx_to_id.get(id).filter(|l| !l.is_empty()).cloned() else {
            return;
        };
        let Some(Value::Object(e)) = self
            .mempool
            .raw
            .get_mut(&leader)
            .and_then(|p| p.get_mut(id))
        else {
            return;
        };
        e.insert("validationLeaders".into(), json!(leaders));
        self.mempool.save_raw(&leader, id);
    }

    /// `rehydrateSubmitters()`: the submitter and recorded set of every raw entry the mempool loaded.
    pub fn rehydrate_submitters(&mut self) -> usize {
        let mut n = 0;
        for (leader, pool) in &self.mempool.raw {
            for (id, e) in pool {
                if !self.raw_tx_to_id.contains_key(id) {
                    self.raw_tx_to_id.insert(id.clone(), leader.clone());
                    n += 1;
                }
                if let Some(Value::Array(p)) = e.get("validationLeaders") {
                    if !p.is_empty() && !self.raw_tx_leaders.contains_key(id) {
                        self.raw_tx_leaders
                            .insert(id.clone(), p.iter().map(to_string).collect());
                    }
                }
            }
        }
        n
    }

    fn raw_ids(&self) -> Vec<(String, String)> {
        self.mempool
            .raw
            .iter()
            .flat_map(|(l, p)| p.keys().map(move |id| (l.clone(), id.clone())))
            .collect()
    }

    /// `recoverStrandedRawTxs()`: re-assign every raw tx that fewer live leaders hold than it needs.
    pub fn recover_stranded(&mut self, max_per_pass: usize) -> usize {
        let mut recovered = 0;
        for (leader, id) in self.raw_ids() {
            if self.mempool.processing.contains_key(&id) {
                continue;
            }
            let live = (self.hooks.live)();
            let live_set: Option<IndexSet<String>> =
                (!live.is_empty()).then(|| live.into_iter().collect());
            let real = self
                .tasks
                .leaders_holding(&id)
                .into_iter()
                .filter(|l| !is_placeholder(l))
                .filter(|l| live_set.as_ref().map_or(true, |s| s.contains(l)))
                .count();
            if real >= self.required_for(&id) {
                continue;
            }
            if !self.raw_tx_to_id.contains_key(&id) {
                self.raw_tx_to_id.insert(id.clone(), leader.clone());
            }
            let sub = self.raw_tx_to_id.get(&id).cloned();
            let leaders = self.validation_leaders(sub.as_deref());
            if !leaders.is_empty() {
                self.record_leaders(&id, &leaders);
            }
            let tasks = TaskManager::create_tasks(&id, &leaders);
            self.tasks.assign_tasks(&mut self.mempool, &id, &tasks);
            self.emit(
                "validation_tasks:created",
                json!({ "rawTxId": id, "tasks": tasks }),
            );
            recovered += 1;
            if recovered >= max_per_pass {
                return recovered;
            }
        }
        recovered
    }

    /// `promoteSatisfiedRawTxs()`: move every raw tx whose recorded set has reported.
    pub fn promote_satisfied(&mut self) -> usize {
        let mut promoted = 0;
        for (_, id) in self.raw_ids() {
            if self.is_processed(&id) || self.mempool.processing.contains_key(&id) {
                continue;
            }
            if !self.raw_tx_leaders.contains_key(&id) && (self.hooks.live)().len() > 1 {
                continue;
            }
            if self.validation_count(&id) < self.required_for(&id) {
                continue;
            }
            if self.move_to_processing(&id).is_ok() {
                promoted += 1;
            }
        }
        promoted
    }

    /// `drainInvalidMempool()`: evict every raw tx whose signature positively fails. (scanned, evicted).
    pub fn drain_invalid(&mut self) -> (usize, usize) {
        let (mut scanned, mut evicted) = (0, 0);
        for (leader, id) in self.raw_ids() {
            let Some(e) = self.mempool.raw.get(&leader).and_then(|p| p.get(&id)) else {
                continue;
            };
            scanned += 1;
            let bad = e
                .get("txData")
                .is_some_and(|t| self.is_positively_invalid(t));
            if bad {
                if let Some(p) = self.mempool.raw.get_mut(&leader) {
                    p.shift_remove(&id);
                }
                self.delete_raw_tx(&leader, &id);
                self.raw_tx_to_id.shift_remove(&id);
                self.tasks.clear_tasks_for_raw_tx(&mut self.mempool, &id);
                evicted += 1;
            }
        }
        (scanned, evicted)
    }

    /// `reapAbandonedRawTxs(maxAge)`: drop raw txs older than `max_age_ms` that never moved.
    pub fn reap_abandoned(&mut self, max_age_ms: f64) -> usize {
        let now = self.now();
        let mut evicted = 0;
        for (leader, id) in self.raw_ids() {
            let Some(ts) = self
                .mempool
                .raw
                .get(&leader)
                .and_then(|p| p.get(&id))
                .and_then(|e| e.get("txTimestamp"))
                .and_then(Value::as_f64)
            else {
                continue;
            };
            if self.is_processed(&id) || now - ts <= max_age_ms {
                continue;
            }
            if let Some(p) = self.mempool.raw.get_mut(&leader) {
                p.shift_remove(&id);
            }
            self.delete_raw_tx(&leader, &id);
            self.raw_tx_to_id.shift_remove(&id);
            evicted += 1;
        }
        evicted
    }

    fn find_task(&self, task_id: &str) -> Option<Value> {
        self.tasks
            .tasks
            .values()
            .find_map(|m| m.get(task_id))
            .cloned()
    }

    fn raw_entry(&self, id: &str) -> Option<&Value> {
        let leader = self.raw_tx_to_id.get(id)?;
        self.mempool.raw.get(leader)?.get(id)
    }

    /// The first half of `completeValidation`: re-check the signature, complete the task, record the
    /// validator's timestamp and emit `validation:complete`. `Ok(false)` is JS's `return false`; `Err` its throw.
    pub fn begin_validation(
        &mut self,
        id: &str,
        task_id: &str,
        timestamp: Option<&Value>,
        validator: Option<&str>,
    ) -> Result<bool, String> {
        if self.is_processed(id) {
            return Ok(false);
        }
        let ts = match timestamp {
            Some(t) if ts_truthy(t) => t.clone(),
            _ => bigint(self.hrtime()),
        };
        let Some(task) = self.find_task(task_id) else {
            return Ok(false);
        };
        let who = validator
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .or_else(|| {
                task.get("validatorId")
                    .filter(|v| truthy(Some(v)))
                    .map(to_string)
            })
            .unwrap_or_else(|| "unknown".into());
        // Strict idempotency per (tx, validator): if this validator already recorded a timestamp
        // on the raw entry (e.g. after `Node::applied` evicted an old entry), do not re-apply or
        // re-emit `validation:complete`.
        if self.has_validator_timestamp(id, &who) {
            return Ok(false);
        }
        if self.opts.has_xid {
            if let Some(tx) = self.raw_entry(id).and_then(|e| e.get("txData")).cloned() {
                if truthy(tx.get("sig")) && truthy(tx.get("from")) {
                    if let Some(pk) = self.resolve(&tx["from"]) {
                        if !(self.hooks.verify)(&tx, &pk) {
                            self.evict_raw_tx(id);
                            return Ok(false);
                        }
                    }
                }
            }
        }
        let task_leader = task
            .get("leaderId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        self.tasks
            .complete_task(&mut self.mempool, &task_leader, task_id);
        self.add_validation_timestamp(id, ts.clone(), &who);
        self.emit(
            "validation:complete",
            json!({ "rawTxId": id, "taskId": task_id, "validatorId": who, "timestamp": ts_text(&ts) }),
        );
        Ok(true)
    }

    /// The second half of `completeValidation`: move the tx once its recorded set has reported.
    pub fn settle_validation(&mut self, id: &str) -> Result<(), String> {
        if self.validation_count(id) >= self.required_for(id) {
            self.move_to_processing(id)?;
        }
        Ok(())
    }

    /// `completeValidation(rawTxId, taskId, timestamp, null, validatorId)`.
    pub fn complete_validation(
        &mut self,
        id: &str,
        task_id: &str,
        timestamp: Option<&Value>,
        validator: Option<&str>,
    ) -> Result<bool, String> {
        if !self.begin_validation(id, task_id, timestamp, validator)? {
            return Ok(false);
        }
        self.settle_validation(id)?;
        Ok(true)
    }

    /// `_evictRawTx(rawTxId)`.
    pub fn evict_raw_tx(&mut self, id: &str) {
        if let Some(leader) = self.raw_tx_to_id.get(id).cloned() {
            if let Some(p) = self.mempool.raw.get_mut(&leader) {
                p.shift_remove(id);
            }
            self.delete_raw_tx(&leader, id);
        }
        self.raw_tx_to_id.shift_remove(id);
        self.tasks.clear_tasks_for_raw_tx(&mut self.mempool, id);
    }

    fn has_validator_timestamp(&self, id: &str, node: &str) -> bool {
        let Some(Value::Array(list)) = self
            .raw_entry(id)
            .and_then(|e| e.get("validationTimestamps"))
        else {
            return false;
        };
        list.iter()
            .any(|v| v.get("nodeId").and_then(Value::as_str) == Some(node))
    }

    fn add_validation_timestamp(&mut self, id: &str, ts: Value, node: &str) {
        let Some(leader) = self.raw_tx_to_id.get(id).filter(|l| !l.is_empty()).cloned() else {
            return;
        };
        let Some(Value::Object(e)) = self
            .mempool
            .raw
            .get_mut(&leader)
            .and_then(|p| p.get_mut(id))
        else {
            return;
        };
        if !e
            .get("validationTimestamps")
            .is_some_and(|v| truthy(Some(v)))
        {
            e.insert("validationTimestamps".into(), json!([]));
        }
        let Some(Value::Array(list)) = e.get_mut("validationTimestamps") else {
            return;
        };
        if list
            .iter()
            .any(|v| v.get("nodeId").and_then(Value::as_str) == Some(node))
        {
            return;
        }
        list.push(json!({ "nodeId": node, "timestamp": ts }));
        self.mempool.save_raw(&leader, id);
    }

    /// `_getValidationCount(rawTxId)`: distinct validators recorded on the raw entry.
    pub fn validation_count(&self, id: &str) -> usize {
        let Some(Value::Array(list)) = self
            .raw_entry(id)
            .and_then(|e| e.get("validationTimestamps"))
        else {
            return 0;
        };
        list.iter()
            .map(|v| v.get("nodeId").map(jsjson::stringify).unwrap_or_default())
            .collect::<IndexSet<_>>()
            .len()
    }

    /// `_requiredFor(rawTxId)`: this tx's recorded set, capped by `requiredValidations`.
    pub fn required_for(&self, id: &str) -> usize {
        let real = self.raw_tx_leaders.get(id).map_or(0, Vec::len);
        self.opts
            .required
            .min(if real == 0 { 1 } else { real })
            .max(1)
    }

    /// `_getValidationLeaders(submitter)`: the submitter first, then the others sorted, capped by the requirement.
    pub fn validation_leaders(&self, submitter: Option<&str>) -> Vec<String> {
        let base: Vec<String> = match &self.opts.validation_leaders {
            Some(v) if !v.is_empty() => v.clone(),
            _ => {
                let mut seen = IndexSet::new();
                for l in (self.hooks.live)() {
                    if !l.is_empty() {
                        seen.insert(l);
                    }
                }
                seen.into_iter().collect()
            }
        };
        let sub = submitter.filter(|s| !s.is_empty());
        let mut others: Vec<String> = base
            .into_iter()
            .filter(|a| Some(a.as_str()) != submitter)
            .collect();
        others.sort();
        let mut leaders = Vec::new();
        if let Some(s) = sub {
            leaders.push(s.to_string());
        }
        leaders.extend(others);
        let n = self.opts.required.min(leaders.len()).max(1);
        leaders.truncate(n);
        leaders
    }

    /// `_averageTimestamps(list)`: the mean, in nanoseconds, of the validators' millisecond timestamps.
    fn average_timestamps(&self, list: &[Value]) -> Result<i128, String> {
        if list.is_empty() {
            return Ok((self.now() as i128) * 1_000_000);
        }
        let mut sum: i128 = 0;
        for ts in list {
            let t = match ts.get("timestamp") {
                Some(t) if ts.is_object() && ts_truthy(t) => t,
                _ => ts,
            };
            sum += match bigint_digits(t) {
                Some(d) => d.parse::<i128>().map_err(|e| e.to_string())?,
                None => {
                    let x = number(t) * 1_000_000.0;
                    if !x.is_finite() || x.fract() != 0.0 {
                        return Err(format!(
                            "RangeError: The number {x} cannot be converted to a BigInt"
                        ));
                    }
                    x as i128
                }
            };
        }
        Ok(sum / list.len() as i128)
    }

    /// `moveToProcessing(rawTxId)`.
    pub fn move_to_processing(&mut self, id: &str) -> Result<(), String> {
        let Some(entry) = self.raw_entry(id).cloned() else {
            return Ok(());
        };
        let tx = entry.get("txData").cloned().unwrap_or(Value::Null);
        self.mark_processed_with_cap(id, MAX_PROCESSED_IDS);
        let tx_id = tx
            .get("id")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| json!(id));
        self.emit(
            "tx:moved_to_processing",
            json!({ "rawTxId": id, "txId": tx_id }),
        );
        let stamps = match entry.get("validationTimestamps") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let avg = self.average_timestamps(&stamps)?.to_string();
        let mut body = match &tx {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        body.insert("validationTimestamp".into(), Value::String(avg.clone()));
        let validated = hash_tx(&Value::Object(body));
        let leader = self.raw_tx_to_id.get(id).cloned();
        if self.opts.finalizes {
            let sig = tx
                .get("sig")
                .filter(|v| truthy(Some(v)))
                .cloned()
                .unwrap_or(Value::Null);
            self.mempool.processing.insert(
                validated.clone(),
                json!({ "rawTxId": id, "timestamp": bigint(avg.clone()), "validationTimestamp": bigint(avg.clone()),
                        "txData": tx, "sig": sig, "leader": leader, "validatorTimestamps": stamps }),
            );
        } else {
            self.mempool.unlock_utxos(&Self::extract_utxos(&tx));
        }
        self.remove_raw_transaction(id);
        let vt = if avg == "0" {
            Value::Null
        } else {
            Value::String(avg)
        };
        self.emit(
            "tx:processing",
            json!({ "txId": validated, "rawTxId": id, "validationTimestamp": vt }),
        );
        Ok(())
    }

    fn remove_raw_transaction(&mut self, id: &str) {
        let Some(leader) = self.raw_tx_to_id.get(id).cloned() else {
            return;
        };
        if let Some(p) = self.mempool.raw.get_mut(&leader) {
            p.shift_remove(id);
            self.delete_raw_tx(&leader, id);
        }
        self.raw_tx_to_id.shift_remove(id);
        self.tasks.clear_tasks_for_raw_tx(&mut self.mempool, id);
    }

    /// `dropProcessing(hash)`.
    pub fn drop_processing(&mut self, hash: &str) -> bool {
        let Some(e) = self.mempool.processing.shift_remove(hash) else {
            return false;
        };
        self.mempool.delete_processing_row(hash);
        let tx = e.get("txData").cloned().unwrap_or_else(|| json!({}));
        self.mempool.unlock_utxos(&Self::extract_utxos(&tx));
        true
    }

    /// `dropProcessingTier()`.
    pub fn drop_processing_tier(&mut self) -> usize {
        let keys: Vec<String> = self.mempool.processing.keys().cloned().collect();
        keys.iter().filter(|k| self.drop_processing(k)).count()
    }

    /// `finalizeTransaction(hash)`: processing → finalized; emits `tx:finalized`, which the lead seals.
    pub fn finalize_transaction(&mut self, hash: &str) -> bool {
        let Some(p) = self.mempool.processing.get(hash).cloned() else {
            return false;
        };
        let tx = p.get("txData").cloned().unwrap_or(Value::Null);
        self.mempool.tx.insert(hash.to_string(), tx.clone());
        let now = self.now();
        self.mempool.tx_at.insert(hash.to_string(), now);
        self.mempool.save_tx(hash);
        self.mempool.processing.shift_remove(hash);
        self.mempool.delete_processing_row(hash);
        self.mempool.unlock_utxos(&Self::extract_utxos(&tx));
        let vt = p
            .get("validationTimestamp")
            .filter(|v| ts_truthy(v))
            .map_or(Value::Null, |v| Value::String(ts_text(v)));
        self.emit(
            "tx:finalized",
            json!({ "txId": hash, "txData": tx, "validationTimestamp": vt }),
        );
        true
    }

    /// `getMempoolStats()`.
    pub fn stats(&self) -> Value {
        json!({ "raw": self.mempool.raw_count(), "processing": self.mempool.processing.len(),
                "final": self.mempool.tx.len(), "lockedUtxos": self.mempool.locked.len() })
    }

    /// `getStuckRawTxs(minAge, maxAge, now)`: raw txs short of `requiredValidations`, aged within the window.
    pub fn stuck_raw_txs(&self, min_age_ms: f64, max_age_ms: f64, now: f64) -> Vec<Value> {
        let mut out = Vec::new();
        for (leader, pool) in &self.mempool.raw {
            for (id, e) in pool {
                if self.is_processed(id) {
                    continue;
                }
                let distinct = match e.get("validationTimestamps") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .map(|v| v.get("nodeId").map(jsjson::stringify).unwrap_or_default())
                        .collect::<IndexSet<_>>()
                        .len(),
                    _ => 0,
                };
                if distinct >= self.opts.required {
                    continue;
                }
                let age = match e.get("txTimestamp") {
                    Some(t) if truthy(Some(t)) => now - number(t),
                    _ => f64::INFINITY,
                };
                if age < min_age_ms || age > max_age_ms {
                    continue;
                }
                out.push(json!({ "rawTxId": id, "submitterId": leader, "txData": e.get("txData"),
                                 "leaders": self.raw_tx_leaders.get(id), "distinctValidations": distinct,
                                 "required": self.opts.required }));
            }
        }
        out
    }
}
