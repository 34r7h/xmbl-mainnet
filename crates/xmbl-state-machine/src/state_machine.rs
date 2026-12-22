//! The state machine over a [`VerkleStateTree`]: `packages/state-machine/src/state-machine.js` with
//! `state-diff.js`, `sharding.js` and `state-assembly.js`, held in memory.
//!
//! What it does, as the JS does it:
//! - [`StateMachine::state_changes_for`] maps a finalized block of any type to the keys it writes
//!   (`anchor:`, `tx:`, `utxo:`, `identity:`, `token:`, `contract:`, or a state_diff's admitted writes), with
//!   JS truthiness, `??` and template-literal coercion of whatever the fields hold.
//! - [`StateMachine::apply_block`] and [`StateMachine::backfill`] apply blocks; every applied change set is a
//!   [`StateDiff`], upserted by its content identity ([`StateDiff::identity`]), never by the submitting tx id.
//! - [`StateMachine::rebuild_from_canonical`], [`StateMachine::append_canonical`] and [`StateMachine::forget`]
//!   make the tree exactly the canonical anchor set, extend it by a delta, or drop named keys.
//! - [`StateMachine::handle_cube_complete`] commits the root into a cube, whether it gets the ledger's
//!   `{ cube, cubeId, … }` envelope or the cube itself.
//!
//! Every function that creates a diff takes `now` (the JS reads `Date.now()`), so a replay is deterministic.
//!
//! The store is [`crate::persist::PersistentStateMachine`], which drains the writes each mutation records here.
//! Not ported: the ledger event wiring; a node drives these methods from its own events.
//! Ledger rows given to [`StateMachine::backfill`] are read with [`jsjson::parse`], which refuses the rare text
//! JS reads but serde_json does not (a lone surrogate escape, a number past f64): such a row counts as failed.
use crate::verkle_tree::{Proof, VerkleStateTree};
use indexmap::{IndexMap, IndexSet};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use xmbl_cubic_ledger::tx_validator::{js_string, state_diff_writes};
use xmbl_identity::jsjson;

// ── JS semantics ──

/// JS truthiness of a property read (`None` is `undefined`).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// `v ?? null`.
fn or_null(v: Option<&Value>) -> Value {
    v.cloned().unwrap_or(Value::Null)
}

/// `` `${v}` `` of a property read: `undefined` when absent.
pub(crate) fn template(v: Option<&Value>) -> String {
    v.map_or_else(|| "undefined".into(), js_string)
}

/// `Object.keys(m)`: canonical array-index keys ascending, then the rest in insertion order.
pub(crate) fn js_keys(m: &Map<String, Value>) -> Vec<&String> {
    let mut index: Vec<(u32, &String)> = m
        .keys()
        .filter_map(|k| jsjson::array_index(k).map(|i| (i, k)))
        .collect();
    index.sort_by_key(|(i, _)| *i);
    let mut out: Vec<&String> = index.into_iter().map(|(_, k)| k).collect();
    out.extend(m.keys().filter(|k| jsjson::array_index(k).is_none()));
    out
}

fn number(x: f64) -> Value {
    serde_json::Number::from_f64(x).map_or(Value::Null, Value::Number)
}

/// A diff identity as a JS `Map` key. Primitives are equal by value; an object or array identity is equal only to
/// itself (a JS `Map` compares those by reference), so it never matches another diff and gets `None`.
fn map_key(id: Option<&Value>) -> Option<String> {
    match id {
        None => Some("undefined".into()),
        Some(Value::Object(_)) | Some(Value::Array(_)) => None,
        Some(v) => Some(jsjson::stringify(v)),
    }
}

// ── StateDiff ──

/// One applied change set: key → new value (`state-diff.js`). `tx_id` is `None` where the JS holds `undefined`.
#[derive(Debug, Clone, PartialEq)]
pub struct StateDiff {
    pub tx_id: Option<Value>,
    pub timestamp: f64,
    pub changes: Map<String, Value>,
}

impl StateDiff {
    pub fn new(tx_id: Option<Value>, changes: Map<String, Value>, now: f64) -> Self {
        Self {
            tx_id,
            timestamp: now,
            changes,
        }
    }

    /// The key it writes when it writes one key (so a re-submission under a fresh tx id is the same diff);
    /// the tx id otherwise.
    pub fn identity(&self) -> Option<Value> {
        if self.changes.len() == 1 {
            self.changes.keys().next().cloned().map(Value::String)
        } else {
            self.tx_id.clone()
        }
    }

    /// `state` with this diff's changes set on it.
    pub fn apply(&self, state: &Map<String, Value>) -> Map<String, Value> {
        let mut out = state.clone();
        for k in js_keys(&self.changes) {
            out.insert(k.clone(), self.changes[k.as_str()].clone());
        }
        out
    }

    /// One diff of every change in order, later writes winning, tx id `"merged"`.
    pub fn merge(diffs: &[StateDiff], now: f64) -> StateDiff {
        let mut merged = Map::new();
        for d in diffs {
            for k in js_keys(&d.changes) {
                merged.insert(k.clone(), d.changes[k.as_str()].clone());
            }
        }
        StateDiff::new(Some("merged".into()), merged, now)
    }

    /// `JSON.stringify({ txId, timestamp, changes })`, an undefined tx id left out.
    pub fn serialize(&self) -> String {
        let mut o = Map::new();
        if let Some(t) = &self.tx_id {
            o.insert("txId".into(), t.clone());
        }
        o.insert("timestamp".into(), number(self.timestamp));
        o.insert("changes".into(), Value::Object(self.changes.clone()));
        jsjson::stringify(&Value::Object(o))
    }

    /// The inverse of [`serialize`](Self::serialize), stamped `now` as the JS restamps it. Refuses text that is not
    /// JSON or whose `changes` is not an object.
    pub fn deserialize(data: &str, now: f64) -> Result<StateDiff, String> {
        let v = jsjson::parse(data)?;
        let o = v.as_object().ok_or("a state diff is a JSON object")?;
        let changes = match o.get("changes") {
            Some(Value::Object(c)) => c.clone(),
            _ => return Err("a state diff's changes are an object".into()),
        };
        Ok(StateDiff::new(o.get("txId").cloned(), changes, now))
    }
}

// ── sharding ──

/// The shard a key belongs to: the first four bytes of sha256(key), big-endian, mod `total`.
pub fn shard_for_key(key: &str, total: usize) -> usize {
    let h = Sha256::digest(key.as_bytes());
    (u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize) % total.max(1)
}

/// One shard's key → value map (`sharding.js`).
#[derive(Debug, Clone, Default)]
pub struct StateShard {
    pub index: usize,
    pub total_shards: usize,
    state: IndexMap<String, Value>,
}

impl StateShard {
    pub fn new(index: usize, total_shards: usize) -> Self {
        Self {
            index,
            total_shards,
            state: IndexMap::new(),
        }
    }
    pub fn set(&mut self, key: &str, value: Value) {
        self.state.insert(key.into(), value);
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.state.get(key)
    }
    pub fn delete(&mut self, key: &str) {
        self.state.shift_remove(key);
    }
    pub fn all_keys(&self) -> Vec<&String> {
        self.state.keys().collect()
    }
}

// ── assembly ──

/// Current state from a base and diffs applied in timestamp order (`state-assembly.js`).
#[derive(Debug, Clone, Default)]
pub struct StateAssembler {
    pub base_state: Map<String, Value>,
}

impl StateAssembler {
    /// The base with every diff applied, oldest first; diffs with equal timestamps keep their order. The diffs
    /// themselves are not reordered.
    pub fn assemble(&self, diffs: &[StateDiff]) -> Map<String, Value> {
        let mut sorted: Vec<&StateDiff> = diffs.iter().collect();
        sorted.sort_by(|a, b| {
            a.timestamp
                .partial_cmp(&b.timestamp)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut state = self.base_state.clone();
        for d in sorted {
            state = d.apply(&state);
        }
        state
    }

    /// The state from the diffs stamped at or before `timestamp`.
    pub fn state_at(&self, diffs: &[StateDiff], timestamp: f64) -> Map<String, Value> {
        let relevant: Vec<StateDiff> = diffs
            .iter()
            .filter(|d| d.timestamp <= timestamp)
            .cloned()
            .collect();
        self.assemble(&relevant)
    }
}

// ── reports ──

/// What [`StateMachine::backfill`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackfillReport {
    pub scanned: usize,
    pub applied: usize,
    pub skipped: usize,
    pub failed: usize,
    pub state_root: Option<String>,
    pub started: bool,
}

/// What [`StateMachine::rebuild_from_canonical`] or [`StateMachine::append_canonical`] did. `forgot` is the
/// append's alone; `error` is set when an append is refused (`started: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalReport {
    pub requested: usize,
    pub applied: usize,
    pub skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forgot: Option<usize>,
    pub state_root: Option<String>,
    pub started: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One key's outcome in [`ForgetReport`]. `was_present` is read before the delete; `None` for a non-key.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Forgotten {
    pub key: Value,
    pub was_present: Option<bool>,
    pub removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What [`StateMachine::forget`] removed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ForgetReport {
    pub requested: usize,
    pub removed: usize,
    pub absent: usize,
    pub keys: Vec<Forgotten>,
    pub state_root: Option<String>,
}

/// The `state:committed` event: the cube a root was committed to, and the root.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Committed {
    #[serde(rename = "cubeId")]
    pub cube_id: Value,
    #[serde(rename = "stateRoot")]
    pub state_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShardCount {
    pub index: usize,
    #[serde(rename = "keyCount")]
    pub key_count: usize,
}

/// `getStatistics()`: `totalTransactions` is the legacy log plus the applied diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Statistics {
    pub total_transactions: usize,
    pub applied_diffs: usize,
    pub total_diffs: usize,
    pub state_root: String,
    pub shards: Vec<ShardCount>,
}

// ── the write journal ──

/// A store write a mutation makes, in the order the JS makes it; [`crate::persist`] turns these into rows.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Write {
    /// `state:<key>` = the value's `JSON.stringify` text.
    StatePut(String, String),
    StateDel(String),
    /// The tree's `clear()`: every row from `state:` up to `state:\u{ff}`.
    StateClear,
    /// A diff row by its full key (`diff:<identity>`) and its `serialize()` text.
    DiffPut(String, String),
    DiffDel(String),
    /// Every row from `diff:` up to `diff:\u{ff}`.
    DiffClear,
    /// `canon:n` deleted, then every `canon:k:` row.
    CanonReset,
    /// `canon:k:<key>` rows for these keys, then `canon:n` = the count.
    CanonSet(Vec<String>, usize),
}

/// The row a diff is persisted under: `` `diff:${identity}` ``, so ids that differ in memory (1 and "1", two
/// objects) share one row.
pub(crate) fn diff_key(d: &StateDiff) -> String {
    format!("diff:{}", template(d.identity().as_ref()))
}

// ── the state machine ──

/// The state tree, the applied diffs indexed by identity, and the canonical key set the tree was last rebuilt to.
#[derive(Debug)]
pub struct StateMachine {
    pub state_tree: VerkleStateTree,
    pub assembler: StateAssembler,
    pub shards: Vec<StateShard>,
    /// Entries of the legacy persisted transaction log, counted in `totalTransactions`; nothing adds to it.
    pub legacy_transactions: usize,
    diffs: Vec<StateDiff>,
    diff_index: HashMap<String, usize>,
    canon_keys: Option<IndexSet<String>>,
    journal: Option<Vec<Write>>,
}

impl Default for StateMachine {
    fn default() -> Self {
        Self::new(4)
    }
}

impl StateMachine {
    /// An empty machine with `total_shards` shards (0 means 4, as `options.totalShards || 4`).
    pub fn new(total_shards: usize) -> Self {
        let n = if total_shards == 0 { 4 } else { total_shards };
        Self {
            state_tree: VerkleStateTree::new(),
            assembler: StateAssembler::default(),
            shards: (0..n).map(|i| StateShard::new(i, n)).collect(),
            legacy_transactions: 0,
            diffs: Vec::new(),
            diff_index: HashMap::new(),
            canon_keys: None,
            journal: None,
        }
    }

    /// The applied diffs, one per identity, in first-applied order.
    pub fn diffs(&self) -> &[StateDiff] {
        &self.diffs
    }

    /// The canonical key set the tree was rebuilt to and extended since; `None` before a rebuild.
    pub fn canon_keys(&self) -> Option<&IndexSet<String>> {
        self.canon_keys.as_ref()
    }

    /// Restore a persisted canonical key set (the JS `_loadCanonKeys`).
    pub fn set_canon_keys(&mut self, keys: Option<IndexSet<String>>) {
        self.canon_keys = keys;
    }

    /// Start recording the store writes each mutation makes (persistence drains them).
    pub(crate) fn start_journal(&mut self) {
        self.journal.get_or_insert_with(Vec::new);
    }

    /// The writes recorded since the last call.
    pub(crate) fn take_journal(&mut self) -> Vec<Write> {
        self.journal
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn log(&mut self, w: Write) {
        if let Some(j) = &mut self.journal {
            j.push(w);
        }
    }

    fn log_diff(&mut self, d: &StateDiff) {
        if self.journal.is_some() {
            self.log(Write::DiffPut(diff_key(d), d.serialize()));
        }
    }

    /// Set one tree key directly, journaled like every other state write: the write a contract host applies
    /// (`ContractHost` calls the JS `VerkleStateTree.insert`, which persists the same `state:` row).
    pub fn tree_insert(&mut self, key: &str, value: Value) {
        self.log_state_put(key, &value);
        self.state_tree.insert(key, value);
    }

    fn log_state_put(&mut self, key: &str, value: &Value) {
        if self.journal.is_some() {
            self.log(Write::StatePut(key.to_string(), jsjson::stringify(value)));
        }
    }

    /// Upsert a diff by identity: a new identity is appended (true), a known one replaced in place (false).
    pub fn record_diff(&mut self, diff: StateDiff) -> bool {
        let Some(id) = map_key(diff.identity().as_ref()) else {
            self.diffs.push(diff);
            return true;
        };
        match self.diff_index.get(&id) {
            Some(&at) => {
                self.diffs[at] = diff;
                false
            }
            None => {
                self.diff_index.insert(id, self.diffs.len());
                self.diffs.push(diff);
                true
            }
        }
    }

    fn reindex(&mut self) {
        self.diff_index.clear();
        for (i, d) in self.diffs.iter().enumerate() {
            if let Some(id) = map_key(d.identity().as_ref()) {
                self.diff_index.insert(id, i);
            }
        }
    }

    /// The state changes a finalized block makes, keyed by type so no two kinds collide; `None` for a block that
    /// writes nothing (`_stateChangesFor`). Values carry only consensus-derived fields.
    pub fn state_changes_for(block: &Value) -> Option<Map<String, Value>> {
        let tx_value = block.as_object()?.get("tx")?;
        let tx = tx_value.as_object()?;
        let f = |k: &str| tx.get(k);
        let id = || template(block.get("id"));
        let one = |key: String, fields: &[(&str, Value)]| {
            let mut v = Map::new();
            for (k, x) in fields {
                v.insert((*k).into(), x.clone());
            }
            let mut m = Map::new();
            m.insert(key, Value::Object(v));
            Some(m)
        };
        match f("type")?.as_str()? {
            "state_diff" => state_diff_writes(tx_value).ok(),
            "anchor" => {
                if !truthy(f("event")) || !truthy(f("hash")) {
                    return None;
                }
                let key = format!("anchor:{}:{}", template(f("event")), template(f("hash")));
                one(key, &[("ts", or_null(f("ts")))])
            }
            "tx" => {
                if !truthy(f("xid")) {
                    return None;
                }
                let fields: Vec<(&str, Value)> =
                    ["chain", "from", "to", "asset", "amount", "unspent"]
                        .into_iter()
                        .map(|k| (k, or_null(f(k))))
                        .collect();
                one(format!("tx:{}", template(f("xid"))), &fields)
            }
            "utxo" => {
                if !truthy(f("from")) || !truthy(f("to")) {
                    return None;
                }
                one(
                    format!("utxo:{}", id()),
                    &[
                        ("from", or_null(f("from"))),
                        ("to", or_null(f("to"))),
                        ("amount", or_null(f("amount"))),
                    ],
                )
            }
            "identity" => {
                if !truthy(f("publicKey")) {
                    return None;
                }
                let who = match f("from") {
                    None | Some(Value::Null) => id(),
                    Some(v) => js_string(v),
                };
                one(
                    format!("identity:{who}"),
                    &[("publicKey", or_null(f("publicKey")))],
                )
            }
            "token_creation" => {
                if !truthy(f("tokenId")) {
                    return None;
                }
                one(
                    format!("token:{}", template(f("tokenId"))),
                    &[("creator", or_null(f("creator")))],
                )
            }
            "contract" => {
                if !truthy(f("contractHash")) {
                    return None;
                }
                one(
                    format!("contract:{}", template(f("contractHash"))),
                    &[("abi", or_null(f("abi")))],
                )
            }
            _ => None,
        }
    }

    /// Record the diff and write its changes into the tree.
    fn apply_changes(&mut self, block: &Value, changes: Map<String, Value>, now: f64) {
        let order: Vec<String> = js_keys(&changes).into_iter().cloned().collect();
        let diff = StateDiff::new(block.get("id").cloned(), changes, now);
        for k in &order {
            self.state_tree.insert(k, diff.changes[k.as_str()].clone());
            self.log_state_put(k, &diff.changes[k.as_str()]);
        }
        self.log_diff(&diff);
        self.record_diff(diff);
    }

    /// Apply one finalized block (`_handleLedgerBlock`): true when it wrote anything.
    pub fn apply_block(&mut self, block: &Value, now: f64) -> bool {
        match Self::state_changes_for(block) {
            Some(changes) if !changes.is_empty() => {
                self.apply_changes(block, changes, now);
                true
            }
            _ => false,
        }
    }

    /// Apply every block row a ledger holds, each the row's JSON text (`backfillFromLedger`). Idempotent: the
    /// root is a function of the final key set and diffs upsert by identity.
    pub fn backfill<'a, I: IntoIterator<Item = &'a str>>(
        &mut self,
        rows: I,
        now: f64,
    ) -> BackfillReport {
        let mut out = BackfillReport {
            scanned: 0,
            applied: 0,
            skipped: 0,
            failed: 0,
            state_root: None,
            started: true,
        };
        for row in rows {
            out.scanned += 1;
            let Ok(block) = jsjson::parse(row) else {
                out.failed += 1;
                continue;
            };
            match Self::state_changes_for(&block) {
                Some(changes) if !changes.is_empty() => {
                    self.apply_changes(&block, changes, now);
                    out.applied += 1;
                }
                _ => out.skipped += 1,
            }
        }
        out.state_root = Some(self.state_tree.get_root());
        out
    }

    /// The anchor's key if it is one (`a && a.event && a.hash`).
    fn anchor_key(a: &Value) -> Option<String> {
        let o = a.as_object()?;
        (truthy(o.get("event")) && truthy(o.get("hash"))).then(|| {
            format!(
                "anchor:{}:{}",
                template(o.get("event")),
                template(o.get("hash"))
            )
        })
    }

    fn insert_canonical(&mut self, key: String, a: &Value, now: f64) {
        let mut v = Map::new();
        v.insert("ts".into(), or_null(a.get("ts")));
        let value = Value::Object(v);
        self.state_tree.insert(&key, value.clone());
        self.log_state_put(&key, &value);
        let mut changes = Map::new();
        changes.insert(key.clone(), value);
        let diff = StateDiff::new(Some(Value::String(key)), changes, now);
        self.log_diff(&diff);
        self.record_diff(diff);
    }

    /// Make the tree exactly the canonical anchor set `[{event, hash, ts}]` (`rebuildFromCanonical`): clear the
    /// tree and the diffs, insert one key per anchor, and keep the key set for [`append_canonical`](Self::append_canonical).
    pub fn rebuild_from_canonical(&mut self, anchors: &Value, now: f64) -> CanonicalReport {
        let list: &[Value] = anchors.as_array().map_or(&[], Vec::as_slice);
        let mut out = CanonicalReport {
            requested: list.len(),
            applied: 0,
            skipped: 0,
            forgot: None,
            state_root: None,
            started: true,
            error: None,
        };
        self.canon_keys = None;
        self.log(Write::CanonReset);
        self.state_tree.clear();
        self.log(Write::StateClear);
        self.diffs.clear();
        self.diff_index.clear();
        self.log(Write::DiffClear);
        let mut keys = IndexSet::new();
        for a in list {
            match Self::anchor_key(a) {
                Some(key) => {
                    self.insert_canonical(key.clone(), a, now);
                    keys.insert(key);
                    out.applied += 1;
                }
                None => out.skipped += 1,
            }
        }
        if self.journal.is_some() {
            self.log(Write::CanonSet(keys.iter().cloned().collect(), keys.len()));
        }
        self.canon_keys = Some(keys);
        out.state_root = Some(self.state_tree.get_root());
        out
    }

    /// Extend the canonical tree by a delta, leaving what a rebuild of the extended set would
    /// (`appendCanonical`): every key outside the set is forgotten, with its diff, then the delta inserted.
    /// Refused (`started: false`) before any rebuild.
    pub fn append_canonical(&mut self, anchors: &Value, now: f64) -> CanonicalReport {
        let list: &[Value] = anchors.as_array().map_or(&[], Vec::as_slice);
        let mut out = CanonicalReport {
            requested: list.len(),
            applied: 0,
            skipped: 0,
            forgot: Some(0),
            state_root: None,
            started: true,
            error: None,
        };
        let Some(mut canon) = self.canon_keys.take() else {
            out.started = false;
            out.error = Some("no canonical rebuild in this process to append to".into());
            return out;
        };
        let incoming: IndexSet<String> = list.iter().filter_map(Self::anchor_key).collect();
        let keep = |k: &str| canon.contains(k) || incoming.contains(k);
        let stray: Vec<String> = self
            .state_tree
            .state()
            .keys()
            .filter(|k| !keep(k))
            .cloned()
            .collect();
        for k in &stray {
            self.state_tree.delete(k);
            self.log(Write::StateDel(k.clone()));
        }
        out.forgot = Some(stray.len());
        if !stray.is_empty() || self.diffs.len() > canon.len() {
            let (kept, gone): (Vec<StateDiff>, Vec<StateDiff>) = std::mem::take(&mut self.diffs)
                .into_iter()
                .partition(|d| matches!(d.identity(), Some(Value::String(s)) if keep(&s)));
            self.diffs = kept;
            if !gone.is_empty() {
                self.reindex();
                for d in &gone {
                    self.log(Write::DiffDel(diff_key(d)));
                }
            }
        }
        let mut added = Vec::new();
        for a in list {
            match Self::anchor_key(a) {
                Some(key) => {
                    self.insert_canonical(key.clone(), a, now);
                    if canon.insert(key.clone()) {
                        added.push(key);
                    }
                    out.applied += 1;
                }
                None => out.skipped += 1,
            }
        }
        // the new keys and the new count in one batch; an append that adds no key writes nothing here
        if !added.is_empty() {
            self.log(Write::CanonSet(added, canon.len()));
        }
        self.canon_keys = Some(canon);
        out.state_root = Some(self.state_tree.get_root());
        out
    }

    /// Remove named keys and their single-key diffs, and nothing else (`forget`). `keys` is a list, or one key.
    pub fn forget(&mut self, keys: &Value) -> ForgetReport {
        let single = [keys.clone()];
        let list: &[Value] = keys.as_array().map_or(&single, Vec::as_slice);
        let mut out = ForgetReport {
            requested: list.len(),
            removed: 0,
            absent: 0,
            keys: Vec::new(),
            state_root: None,
        };
        for key in list {
            let k = match key.as_str() {
                Some(k) if !k.is_empty() => k,
                _ => {
                    out.keys.push(Forgotten {
                        key: key.clone(),
                        was_present: None,
                        removed: false,
                        error: Some("not a key".into()),
                    });
                    continue;
                }
            };
            let was = self.state_tree.state().contains_key(k);
            self.state_tree.delete(k);
            self.log(Write::StateDel(k.to_string()));
            // a single-key diff's row is `diff:<key>`, deleted whether or not this process holds it
            self.log(Write::DiffDel(format!("diff:{k}")));
            if let Some(at) = map_key(Some(key)).and_then(|id| self.diff_index.get(&id).copied()) {
                self.diffs.remove(at);
                self.reindex();
            }
            if was {
                out.removed += 1;
            } else {
                out.absent += 1;
            }
            out.keys.push(Forgotten {
                key: key.clone(),
                was_present: Some(was),
                removed: true,
                error: None,
            });
        }
        out.state_root = Some(self.state_tree.get_root());
        out
    }

    /// Commit the state root into the completed cube (`_handleCubeComplete`): `evt` is the ledger's
    /// `{ cube, cubeId, … }` envelope or the cube itself; the cube gets `stateRoot`. Returns the root and the
    /// `state:committed` event, `None` when there is no cube object to commit to.
    pub fn handle_cube_complete(&mut self, evt: &mut Value) -> (String, Option<Committed>) {
        let root = self.state_tree.get_root();
        let envelope = matches!(evt, Value::Object(m)
            if matches!(m.get("cube"), Some(Value::Object(_)) | Some(Value::Array(_))));
        let evt_cube_id = match &*evt {
            Value::Object(m) => m.get("cubeId").filter(|v| !v.is_null()).cloned(),
            _ => None,
        };
        let cube = if envelope {
            evt.get_mut("cube").expect("checked above")
        } else {
            evt
        };
        let cube_id = match cube {
            Value::Object(m) => {
                let id = m.get("id").filter(|v| !v.is_null()).cloned();
                m.insert("stateRoot".into(), Value::String(root.clone()));
                id.or(evt_cube_id)
            }
            // a JS array takes the property but JSON never shows it, and it has no `id`
            Value::Array(_) => evt_cube_id,
            _ => return (root, None),
        };
        let committed = Committed {
            cube_id: cube_id.unwrap_or(Value::Null),
            state_root: root.clone(),
        };
        (root, Some(committed))
    }

    /// `getState(key, timestamp)`: the state assembled from the diffs stamped at or before a truthy `timestamp`;
    /// otherwise the key's shard value when it holds a truthy one, else the whole assembled state.
    pub fn get_state(&self, key: &str, timestamp: Option<f64>) -> Value {
        if let Some(t) = timestamp.filter(|t| *t != 0.0 && !t.is_nan()) {
            return Value::Object(self.assembler.state_at(&self.diffs, t));
        }
        let shard = &self.shards[shard_for_key(key, self.shards.len())];
        match shard.get(key) {
            Some(v) if truthy(Some(v)) => v.clone(),
            _ => Value::Object(self.assembler.assemble(&self.diffs)),
        }
    }

    /// A proof for a present key; `Key <key> not found in state tree` otherwise.
    pub fn generate_proof(&mut self, key: &str) -> Result<Proof, String> {
        self.state_tree.generate_proof(key)
    }

    pub fn get_state_root(&mut self) -> String {
        self.state_tree.get_root()
    }

    pub fn get_statistics(&mut self) -> Statistics {
        Statistics {
            total_transactions: self.legacy_transactions + self.diffs.len(),
            applied_diffs: self.diffs.len(),
            total_diffs: self.diffs.len(),
            state_root: self.state_tree.get_root(),
            shards: self
                .shards
                .iter()
                .map(|s| ShardCount {
                    index: s.index,
                    key_count: s.all_keys().len(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn anchor(id: &str, hash: &str) -> Value {
        json!({ "id": id, "tx": { "type": "anchor", "event": "e", "hash": hash, "ts": 1 } })
    }

    #[test]
    fn get_state_leaves_the_diffs_and_their_index_alone() {
        let mut sm = StateMachine::default();
        sm.apply_block(&anchor("b1", "a"), 30.0);
        sm.apply_block(&anchor("b2", "b"), 10.0);
        sm.apply_block(&anchor("b3", "c"), 20.0);
        let keys = |v: Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(
            keys(sm.get_state("x", None)),
            ["anchor:e:b", "anchor:e:c", "anchor:e:a"]
        );
        sm.forget(&json!(["anchor:e:a"]));
        let left: Vec<_> = sm.diffs().iter().map(|d| d.identity().unwrap()).collect();
        assert_eq!(left, [json!("anchor:e:b"), json!("anchor:e:c")]);
    }

    #[test]
    fn an_object_identity_never_matches_another() {
        let mut sm = StateMachine::default();
        let mut c = Map::new();
        c.insert("a".into(), json!(1));
        c.insert("b".into(), json!(2));
        assert!(sm.record_diff(StateDiff::new(Some(json!({})), c.clone(), 1.0)));
        assert!(sm.record_diff(StateDiff::new(Some(json!({})), c.clone(), 1.0)));
        assert!(sm.record_diff(StateDiff::new(Some(json!(1)), c.clone(), 1.0)));
        assert!(!sm.record_diff(StateDiff::new(Some(json!(1.0)), c.clone(), 2.0)));
        assert!(sm.record_diff(StateDiff::new(Some(json!("1")), c, 1.0)));
        assert_eq!(sm.diffs().len(), 4);
    }

    #[test]
    fn serialize_round_trips() {
        let mut c = Map::new();
        c.insert("k".into(), json!({ "ts": null }));
        let d = StateDiff::new(Some(json!("t")), c, 5.0);
        assert_eq!(
            d.serialize(),
            r#"{"txId":"t","timestamp":5,"changes":{"k":{"ts":null}}}"#
        );
        let back = StateDiff::deserialize(&d.serialize(), 9.0).unwrap();
        assert_eq!(
            (back.tx_id, back.timestamp, back.changes),
            (d.tx_id, 9.0, d.changes)
        );
    }

    #[test]
    fn shard_for_key_is_the_first_word_mod_n() {
        let h = Sha256::digest(b"abc");
        let w = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize;
        assert_eq!(shard_for_key("abc", 4), w % 4);
        assert_eq!(shard_for_key("abc", 7), w % 7);
    }
}
