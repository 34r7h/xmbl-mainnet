//! A [`StateMachine`] kept in a LevelDB store, in the rows the JS node writes (`state-machine.js` and
//! `verkle-tree.js` over the `level` package), so a Rust node opens a JS node's store and the other way round.
//!
//! The rows:
//! - `state:<key>` → the value's `JSON.stringify` text: the tree's key → value map.
//! - `diff:<identity>` → a diff's `serialize()` text, keyed by template-literal coercion of its identity, so ids
//!   that differ in memory (`1` and `"1"`, two objects) share one row and come back as one diff.
//! - `canon:k:<key>` → `""`, one per key of the canonical set, and `canon:n` → its size, written last.
//! - `transactionLog` → the legacy log, read and never written.
//!
//! Boot ([`PersistentStateMachine::open`]) does what the JS `_initDb` does, in its order:
//! 1. the `state:` rows (from just past `state:` up to `state:\u{ff}`, the bound JS encodes as UTF-8 `C3 BF`)
//!    become the tree, the trie rebuilt from them;
//! 2. the `diff:` rows are swept: a row not under its content identity is put under it (the original bytes) and
//!    its old key deleted, every row recorded, and only when the `state:` keyspace was empty are the diffs
//!    replayed into the tree (oldest first), as recovery. A row that is not JSON, or is JSON `null`, stops the
//!    sweep where it is and skips the replay, as the JS `try` around the whole loop does;
//! 3. the canonical set is restored only when the `canon:k:` rows found number `Number(canon:n)`;
//! 4. `transactionLog`'s length is the legacy transaction count.
//!
//! Every mutation then writes what the JS writes, gathered into one batch per call (a range clear commits what
//! precedes it first, so the clear sees it); the JS writes the same rows one at a time. A write that fails leaves
//! the in-memory result in place, as the JS does, and is counted in [`PersistentStateMachine::write_failures`].
//!
//! Gaps against the JS, each on a row no version of either writer produces:
//! - the replay breaks timestamp ties by byte order of `String(txId)`, where the JS uses `localeCompare`;
//! - a diff row whose `timestamp` is not a number loads as 0, and one whose `changes` is not an object loads with
//!   none (the JS keeps `undefined`, or a string's or array's indices);
//! - a `transactionLog` that is neither an array nor a string counts 0 (the JS `length` is `undefined`).
//!
//! `rusty_leveldb::DB` is not `Send`: a node keeps this on one thread, or wraps it in the crate's async handle.
use crate::state_machine::{
    diff_key, js_keys, template, BackfillReport, CanonicalReport, Committed, ForgetReport,
    StateDiff, StateMachine, Statistics, Write,
};
use crate::verkle_tree::{Proof, VerkleStateTree};
use indexmap::IndexSet;
use rusty_leveldb::{LdbIterator, Options, WriteBatch, DB};
use serde_json::{Map, Value};
use std::path::Path;
use xmbl_cubic_ledger::cube_geometry::js_str_to_number;
use xmbl_identity::jsjson;

/// `'state:'` and `'state:\xFF'` as JS encodes them: U+00FF is UTF-8 `C3 BF`, not the byte `FF`.
const STATE: &[u8] = b"state:";
const STATE_END: &[u8] = b"state:\xC3\xBF";
const DIFF: &[u8] = b"diff:";
const DIFF_END: &[u8] = b"diff:\xC3\xBF";
const CANON_K: &[u8] = b"canon:k:";
const CANON_K_END: &[u8] = b"canon:k;";
const CANON_N: &[u8] = b"canon:n";
const TX_LOG: &[u8] = b"transactionLog";
/// Store rows, key and value bytes.
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;

const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// What [`PersistentStateMachine::open`] found and did.
#[derive(Debug, Clone, PartialEq)]
pub struct BootReport {
    /// `state:` rows loaded into the tree.
    pub state_rows: usize,
    /// `diff:` rows read by the sweep.
    pub diff_rows: usize,
    /// Rows moved under their content identity.
    pub rekeyed: usize,
    /// Why the sweep stopped early, if it did (the replay is then skipped).
    pub sweep_error: Option<String>,
    /// Changes replayed into an empty tree from the diffs.
    pub replayed: usize,
    /// The canonical set's size when it was restored.
    pub canon_restored: Option<usize>,
    /// `(rows found, Number(canon:n))` when a count was written but the rows do not match it.
    pub canon_mismatch: Option<(usize, f64)>,
    /// `transactionLog`'s length.
    pub legacy_transactions: usize,
}

/// A [`StateMachine`] and the store it persists into.
pub struct PersistentStateMachine {
    sm: StateMachine,
    db: DB,
    write_failures: u64,
}

impl std::fmt::Debug for PersistentStateMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentStateMachine")
            .field("sm", &self.sm)
            .field("write_failures", &self.write_failures)
            .finish_non_exhaustive()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Rows from `lo` (exclusive when `after`) up to `hi` (exclusive), in byte order, read from one snapshot.
fn range(db: &mut DB, lo: &[u8], hi: &[u8], after: bool) -> Result<Rows, String> {
    let mut it = db.new_iter().map_err(|e| e.to_string())?;
    it.seek(lo);
    let mut out = Vec::new();
    while let Some((k, v)) = it.current() {
        if k.as_ref() >= hi {
            break;
        }
        if !(after && k.as_ref() == lo) {
            out.push((k.to_vec(), v.to_vec()));
        }
        if !it.advance() {
            break;
        }
    }
    Ok(out)
}

/// `Number.isSafeInteger(n) && n >= 0`.
fn safe_count(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER && n >= 0.0
}

impl PersistentStateMachine {
    /// Open (creating if missing) the store at `path` and boot from it. `total_shards` as [`StateMachine::new`].
    /// Tables are written snappy-compressed, as the JS node's classic-level writes them.
    pub fn open<P: AsRef<Path>>(
        path: P,
        total_shards: usize,
    ) -> Result<(Self, BootReport), String> {
        // tables snappy-compressed, as classic-level writes them (either reads both); cap open SSTables,
        // write buffer, and block cache so LevelDB stays bounded in RAM across large histories.
        let dflt = Options::default();
        let opts = Options {
            compressor: 1,
            max_open_files: 64,
            write_buffer_size: 1024 * 1024,
            block_cache_capacity_bytes: 64 * dflt.block_size,
            ..dflt
        };
        Self::open_with(path, opts, total_shards)
    }

    /// [`open`](Self::open) with the store's options given (an in-memory env, a different cache).
    pub fn open_with<P: AsRef<Path>>(
        path: P,
        opts: Options,
        total_shards: usize,
    ) -> Result<(Self, BootReport), String> {
        let db = DB::open(path.as_ref(), opts).map_err(|e| e.to_string())?;
        let mut me = Self {
            sm: StateMachine::new(total_shards),
            db,
            write_failures: 0,
        };
        let report = me.boot()?;
        me.sm.start_journal();
        Ok((me, report))
    }

    fn boot(&mut self) -> Result<BootReport, String> {
        let mut report = BootReport {
            state_rows: 0,
            diff_rows: 0,
            rekeyed: 0,
            sweep_error: None,
            replayed: 0,
            canon_restored: None,
            canon_mismatch: None,
            legacy_transactions: 0,
        };

        // 1. the tree, from `state:`; an unreadable row ends the load where it is
        let mut entries = Vec::new();
        for (k, v) in range(&mut self.db, STATE, STATE_END, true)? {
            match jsjson::parse(&text(&v)) {
                Ok(value) => entries.push((text(&k[STATE.len()..]), value)),
                Err(_) => break,
            }
        }
        report.state_rows = entries.len();
        self.sm.state_tree = VerkleStateTree::from_entries(entries);

        // 2. the diff sweep: re-key, record, and replay only into an empty tree
        let mut loaded: Vec<StateDiff> = Vec::new();
        let rows = range(&mut self.db, DIFF, DIFF_END, true)?;
        for (k, v) in rows {
            report.diff_rows += 1;
            let data = match jsjson::parse(&text(&v)) {
                Ok(Value::Null) => {
                    report.sweep_error = Some(format!("diff row {} is null", text(&k)));
                    break;
                }
                Ok(d) => d,
                Err(e) => {
                    report.sweep_error = Some(format!("diff row {}: {e}", text(&k)));
                    break;
                }
            };
            let o = data.as_object();
            let tx_id = o.and_then(|o| o.get("txId")).cloned();
            let changes = match o.and_then(|o| o.get("changes")) {
                Some(Value::Object(c)) => c.clone(),
                _ => Map::new(),
            };
            let ts = o
                .and_then(|o| o.get("timestamp"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let diff = StateDiff::new(tx_id, changes, ts);
            let want = diff_key(&diff);
            let have = text(&k);
            if have != want
                && self.db.put(want.as_bytes(), &v).is_ok()
                && self.db.delete(have.as_bytes()).is_ok()
            {
                report.rekeyed += 1;
            }
            if self.sm.record_diff(diff.clone()) {
                loaded.push(diff);
            }
        }
        if report.sweep_error.is_none() && self.sm.state_tree.is_empty() && !loaded.is_empty() {
            loaded.sort_by(|a, b| {
                a.timestamp
                    .partial_cmp(&b.timestamp)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| template(a.tx_id.as_ref()).cmp(&template(b.tx_id.as_ref())))
            });
            let mut batch = WriteBatch::default();
            for diff in &loaded {
                for k in js_keys(&diff.changes) {
                    let v = &diff.changes[k.as_str()];
                    let row = [STATE, k.as_bytes()].concat();
                    if v.is_null() {
                        self.sm.state_tree.delete(k);
                        batch.delete(&row);
                        continue;
                    }
                    self.sm.state_tree.insert(k, v.clone());
                    batch.put(&row, jsjson::stringify(v).as_bytes());
                    report.replayed += 1;
                }
            }
            if self.db.write(batch, false).is_err() {
                self.write_failures += 1;
            }
        }

        // 3. the canonical set, only when it is whole
        if let Some(raw) = self.db.get(CANON_N) {
            let n = js_str_to_number(&text(&raw));
            if safe_count(n) {
                let keys: IndexSet<String> = range(&mut self.db, CANON_K, CANON_K_END, false)?
                    .into_iter()
                    .map(|(k, _)| text(&k[CANON_K.len()..]))
                    .collect();
                if keys.len() as f64 == n {
                    report.canon_restored = Some(keys.len());
                    self.sm.set_canon_keys(Some(keys));
                } else {
                    report.canon_mismatch = Some((keys.len(), n));
                }
            }
        }

        // 4. the legacy transaction log's length
        if let Some(raw) = self.db.get(TX_LOG).filter(|r| !r.is_empty()) {
            report.legacy_transactions = match jsjson::parse(&text(&raw)) {
                Ok(Value::Array(a)) => a.len(),
                Ok(Value::String(s)) => s.encode_utf16().count(),
                _ => 0,
            };
        }
        self.sm.legacy_transactions = report.legacy_transactions;
        Ok(report)
    }

    /// Commit the writes the last mutation recorded.
    fn persist(&mut self) {
        let writes = self.sm.take_journal();
        if writes.is_empty() {
            return;
        }
        let mut batch = WriteBatch::default();
        let mut canon_written = false;
        for w in writes {
            match w {
                Write::StatePut(k, v) => batch.put(&[STATE, k.as_bytes()].concat(), v.as_bytes()),
                Write::StateDel(k) => batch.delete(&[STATE, k.as_bytes()].concat()),
                Write::DiffPut(k, v) => batch.put(k.as_bytes(), v.as_bytes()),
                Write::DiffDel(k) => batch.delete(k.as_bytes()),
                Write::StateClear => self.clear(&mut batch, &[], STATE, STATE_END),
                Write::DiffClear => self.clear(&mut batch, &[], DIFF, DIFF_END),
                Write::CanonReset => self.clear(&mut batch, CANON_N, CANON_K, CANON_K_END),
                Write::CanonSet(keys, n) => {
                    for k in keys {
                        batch.put(&[CANON_K, k.as_bytes()].concat(), b"");
                    }
                    batch.put(CANON_N, n.to_string().as_bytes());
                    canon_written = true;
                }
            }
        }
        if self.db.write(batch, false).is_err() {
            self.write_failures += 1;
            // a count that no longer matches its rows is never restored; one that is gone cannot mislead
            if canon_written && self.db.delete(CANON_N).is_err() {
                self.write_failures += 1;
            }
        }
    }

    /// Delete `single` (when given) and every row from `lo` up to `hi`, after committing what came before.
    fn clear(&mut self, batch: &mut WriteBatch, single: &[u8], lo: &[u8], hi: &[u8]) {
        let pending = std::mem::take(batch);
        if pending.count() > 0 && self.db.write(pending, false).is_err() {
            self.write_failures += 1;
        }
        let mut wipe = WriteBatch::default();
        if !single.is_empty() {
            wipe.delete(single);
        }
        match range(&mut self.db, lo, hi, false) {
            Ok(rows) => rows.iter().for_each(|(k, _)| wipe.delete(k)),
            Err(_) => self.write_failures += 1,
        }
        if wipe.count() > 0 && self.db.write(wipe, false).is_err() {
            self.write_failures += 1;
        }
    }

    /// The machine (read-only: every mutation goes through this wrapper so it reaches the store).
    pub fn machine(&self) -> &StateMachine {
        &self.sm
    }

    /// Writes that failed since open; the in-memory result stands regardless.
    pub fn write_failures(&self) -> u64 {
        self.write_failures
    }

    /// [`StateMachine::tree_insert`], persisted.
    pub fn tree_insert(&mut self, key: &str, value: Value) {
        self.sm.tree_insert(key, value);
        self.persist();
    }

    /// Several [`StateMachine::tree_insert`]s, in order, persisted as one batch (a contract call's write set).
    pub fn tree_insert_all(&mut self, entries: Vec<(String, Value)>) {
        for (k, v) in entries {
            self.sm.tree_insert(&k, v);
        }
        self.persist();
    }

    /// One tree key's value (`VerkleStateTree.get`).
    pub fn tree_get(&self, key: &str) -> Option<&Value> {
        self.sm.state_tree.get(key)
    }

    /// [`StateMachine::apply_block`], persisted.
    pub fn apply_block(&mut self, block: &Value, now: f64) -> bool {
        let wrote = self.sm.apply_block(block, now);
        self.persist();
        wrote
    }

    /// [`StateMachine::backfill`], persisted.
    pub fn backfill<'a, I: IntoIterator<Item = &'a str>>(
        &mut self,
        rows: I,
        now: f64,
    ) -> BackfillReport {
        let out = self.sm.backfill(rows, now);
        self.persist();
        out
    }

    /// [`StateMachine::rebuild_from_canonical`], persisted: the canonical rows, the tree and the diff rows are
    /// cleared first, then the anchors' rows written and the key set with its count last.
    pub fn rebuild_from_canonical(&mut self, anchors: &Value, now: f64) -> CanonicalReport {
        let out = self.sm.rebuild_from_canonical(anchors, now);
        self.persist();
        out
    }

    /// [`StateMachine::append_canonical`], persisted; the new keys and the new count in one batch.
    pub fn append_canonical(&mut self, anchors: &Value, now: f64) -> CanonicalReport {
        let out = self.sm.append_canonical(anchors, now);
        self.persist();
        out
    }

    /// [`StateMachine::forget`], persisted: each key's `state:` and `diff:` rows go.
    pub fn forget(&mut self, keys: &Value) -> ForgetReport {
        let out = self.sm.forget(keys);
        self.persist();
        out
    }

    /// [`StateMachine::handle_cube_complete`] (writes nothing).
    pub fn handle_cube_complete(&mut self, evt: &mut Value) -> (String, Option<Committed>) {
        self.sm.handle_cube_complete(evt)
    }

    pub fn get_state(&self, key: &str, timestamp: Option<f64>) -> Value {
        self.sm.get_state(key, timestamp)
    }

    pub fn generate_proof(&mut self, key: &str) -> Result<Proof, String> {
        self.sm.generate_proof(key)
    }

    pub fn get_state_root(&mut self) -> String {
        self.sm.get_state_root()
    }

    pub fn get_statistics(&mut self) -> Statistics {
        self.sm.get_statistics()
    }

    /// The canonical key set's size (`_canonKeys.size`), `None` when no set is held.
    pub fn canon_count(&self) -> Option<usize> {
        self.sm.canon_keys().map(|k| k.len())
    }

    /// [`VerkleStateTree::key_path`](crate::verkle_tree::VerkleStateTree::key_path), a read.
    pub fn key_path(&mut self, key: &str) -> crate::verkle_tree::KeyPath {
        self.sm.state_tree.key_path(key)
    }

    /// [`VerkleStateTree::get_tree_shape`](crate::verkle_tree::VerkleStateTree::get_tree_shape), a read.
    pub fn tree_shape(
        &mut self,
        max_depth: usize,
        max_nodes: usize,
        at: &[f64],
    ) -> Result<crate::verkle_tree::TreeShape, crate::verkle_tree::ShapeError> {
        self.sm.state_tree.get_tree_shape(max_depth, max_nodes, at)
    }

    /// Every row in the store, in byte order.
    pub fn rows(&mut self) -> Result<Rows, String> {
        let mut it = self.db.new_iter().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(kv) = it.next() {
            out.push(kv);
        }
        Ok(out)
    }

    /// Flush the store to disk.
    pub fn flush(&mut self) -> Result<(), String> {
        self.db.flush().map_err(|e| e.to_string())
    }

    /// Flush and release the store's lock.
    pub fn close(mut self) -> Result<(), String> {
        self.db.close().map_err(|e| e.to_string())
    }
}
