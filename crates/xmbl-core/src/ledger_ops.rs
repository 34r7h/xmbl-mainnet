//! The node's ledger and state stores, and the control-socket ops over them (`packages/core/control-socket.js`).
//!
//! One thread owns both LevelDB stores, in the JS node's formats and places: the cubic ledger at
//! `<data_dir>/ledger` and the verkle state machine at `<data_dir>/xvsm`
//! ([`PersistentStateMachine`]). Neither store is `Send`-safe to share, so every op runs on that thread and the
//! control-socket threads wait for its answer.
//!
//! Ledger writes take one lock, as the JS `runLedgerWrite` does: a second write with the same key joins the
//! running one, a different write is refused `busy`, and a repeat of the last applied set over an unchanged
//! ledger answers `unchanged`. `chain` read while a write runs answers with the last settled, signed reading
//! marked `during_write`.
//!
//! Not yet here: the cubic ledger's block and cube writes (`rebuild_ledger`, `append_canonical`, `evict`), so
//! `ledger_capabilities` says `rescues_non_anchor_blocks: false` and `appends_canonical: false`, and a
//! coordinator converges this node with `apply_canonical`, which never touches the block store.

use rusty_leveldb::{LdbIterator, Options, DB};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::Instant;
use xmbl_identity::{jsjson, mayo};
use xmbl_state_machine::persist::PersistentStateMachine;
use xmbl_storage_compute::net::now_ms;
use xmbl_storage_compute::shard_index::iso8601_ms;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The row holding the canonical cursor (`CANON_CURSOR_KEY`).
const CANON_CURSOR: &[u8] = b"canon:cursor";
/// The total shards the JS node gives its state machine (`toCoreConfig`).
const TOTAL_SHARDS: usize = 4;

/// The ops this module answers.
pub const OPS: [&str; 6] = [
    "chain",
    "ledger_capabilities",
    "apply_canonical",
    "apply_backfill",
    "state_tree",
    "evict",
];
/// The ops that write either store, one at a time (`LEDGER_WRITES`, less those not ported yet).
const WRITES: [&str; 3] = ["apply_canonical", "apply_backfill", "evict"];
/// The most keys one `evict` takes (`EVICT_MAX`).
const EVICT_MAX: usize = 500;

/// The versions this process runs, under the JS node's names (`RUNNING_VERSIONS`).
pub fn running_versions() -> Value {
    json!({
        "core": VERSION,
        "identity": VERSION,
        "networking": VERSION,
        "cubic-ledger": VERSION,
        "state-machine": VERSION,
        "consensus": VERSION,
        "storage-compute": VERSION,
        "zero-knowledge": VERSION,
    })
}

/// The running binary's sha256, the build proof `chain` signs (`RUNNING_BUILD.digest`).
pub fn build_digest() -> Option<String> {
    static DIGEST: OnceLock<Option<String>> = OnceLock::new();
    DIGEST
        .get_or_init(|| {
            let bytes = std::fs::read(std::env::current_exe().ok()?).ok()?;
            Some(hex(&Sha256::digest(&bytes)))
        })
        .clone()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Key and value rows of a store.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// Rows from `lo` up to `hi` (exclusive), in byte order.
fn range(db: &mut DB, lo: &[u8], hi: &[u8]) -> Result<Rows, String> {
    let mut it = db.new_iter().map_err(|e| e.to_string())?;
    it.seek(lo);
    let mut out = Vec::new();
    while let Some((k, v)) = it.current() {
        if k.as_ref() >= hi {
            break;
        }
        out.push((k.to_vec(), v.to_vec()));
        if !it.advance() {
            break;
        }
    }
    Ok(out)
}

/// How many keys lie from `lo` up to `hi` (exclusive), without copying their values.
fn count(db: &mut DB, lo: &[u8], hi: &[u8]) -> Result<u64, String> {
    let mut it = db.new_iter().map_err(|e| e.to_string())?;
    it.seek(lo);
    let mut n = 0;
    while let Some((k, _)) = it.current() {
        if k.as_ref() >= hi {
            break;
        }
        n += 1;
        if !it.advance() {
            break;
        }
    }
    Ok(n)
}

/// JS truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// A value in a JS template literal (`${v}`).
fn template(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => jsjson::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                x => template(x),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

/// `Number(v)` for the bounds `state_tree` reads; `None` for NaN.
fn number(v: &Value) -> Option<f64> {
    let x = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) if s.trim().is_empty() => 0.0,
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Null => 0.0,
        _ => return None,
    };
    (!x.is_nan()).then_some(x)
}

/// What the ledger thread owns.
pub struct Stores {
    pub xvsm: PersistentStateMachine,
    pub ledger: DB,
    /// The durable `evicted:` set's keys, read without the ledger thread (a write's key is computed while
    /// another write runs).
    pub evicted: Arc<RwLock<HashSet<String>>>,
    /// `(at ms, block rows, cube rows)`: the persisted counts `chain` reports, rescanned when stale.
    counts: Option<(u64, u64, u64)>,
}

impl Stores {
    fn open(dir: &Path) -> Result<(Stores, Value), String> {
        let opts = Options {
            compressor: 1,
            ..Options::default()
        };
        let lpath = dir.join("ledger");
        std::fs::create_dir_all(&lpath).map_err(|e| format!("{}: {e}", lpath.display()))?;
        let mut ledger =
            DB::open(&lpath, opts).map_err(|e| format!("ledger {}: {e}", lpath.display()))?;
        let (xvsm, report) = PersistentStateMachine::open(dir.join("xvsm"), TOTAL_SHARDS)
            .map_err(|e| format!("state machine {}: {e}", dir.join("xvsm").display()))?;
        let evicted = range(&mut ledger, b"evicted:", b"evicted;")?
            .into_iter()
            .map(|(k, _)| String::from_utf8_lossy(&k[b"evicted:".len()..]).into_owned())
            .collect::<HashSet<_>>();
        // A cursor is restored only over a ledger whose seal log replayed (restoreCanonCursor); this node does
        // not replay it yet, so a stored cursor is dropped and the next set is a full one.
        let cursor = if ledger.get(CANON_CURSOR).is_some() {
            match ledger.delete(CANON_CURSOR) {
                Ok(()) => {
                    json!({ "restored": false, "reason": "the ledger's seal log is not replayed by this node; the stored cursor was deleted" })
                }
                Err(e) => {
                    json!({ "restored": false, "reason": format!("the stored cursor could not be deleted ({e})") })
                }
            }
        } else {
            json!({ "restored": false, "reason": "no cursor stored" })
        };
        let boot = json!({
            "state_rows": report.state_rows,
            "diff_rows": report.diff_rows,
            "canon_restored": report.canon_restored,
            "sweep_error": report.sweep_error,
            "evicted": evicted.len(),
            "cursor": cursor,
        });
        Ok((
            Stores {
                xvsm,
                ledger,
                evicted: Arc::new(RwLock::new(evicted)),
                counts: None,
            },
            boot,
        ))
    }

    fn drop_evicted(&self, anchors: &[Value]) -> (Vec<Value>, usize) {
        drop_evicted(
            &self.evicted.read().unwrap_or_else(|p| p.into_inner()),
            anchors,
        )
    }

    /// The ledger half of `evict` (`XCLT.evict`): the durable `evicted:` row first, then every `block:` row whose
    /// content key is `key`, with its `pool:m:` row. Answers the block rows deleted.
    fn evict_rows(&mut self, key: &str, reason: &str) -> Result<u64, String> {
        let at = iso8601_ms(now_ms());
        let row = json!({ "reason": reason, "at": at }).to_string();
        self.ledger
            .put(format!("evicted:{key}").as_bytes(), row.as_bytes())
            .map_err(|e| format!("the evicted row could not be written: {e}"))?;
        self.evicted
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.to_string());
        let mut doomed = Vec::new();
        for (k, v) in range(&mut self.ledger, b"block:", b"block;")? {
            let Ok(raw) = jsjson::parse(&String::from_utf8_lossy(&v)) else {
                continue;
            };
            if content_key(&raw["tx"]).as_deref() == Some(key) {
                doomed.push(k[b"block:".len()..].to_vec());
            }
        }
        let mut rows = 0;
        for id in doomed {
            if self
                .ledger
                .delete(&[b"block:".as_slice(), &id].concat())
                .is_ok()
            {
                rows += 1;
            }
            let _ = self.ledger.delete(&[b"pool:m:".as_slice(), &id].concat());
        }
        Ok(rows)
    }

    /// `clearStoredCursor`: an error stops the write before it starts.
    fn clear_cursor(&mut self) -> Result<(), String> {
        if self.ledger.get(CANON_CURSOR).is_none() {
            return Ok(());
        }
        self.ledger
            .delete(CANON_CURSOR)
            .map_err(|e| format!("the canonical cursor row could not be deleted: {e}"))
    }

    /// Persisted block and cube rows, rescanned once `CHAIN_COUNT_RESCAN_MS` (default an hour) has passed.
    fn counts(&mut self) -> (Option<u64>, Option<u64>) {
        let rescan: u64 = std::env::var("CHAIN_COUNT_RESCAN_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(3_600_000);
        let now = now_ms();
        let stale = match self.counts {
            None => true,
            Some((at, _, _)) => rescan > 0 && now.saturating_sub(at) > rescan,
        };
        if stale {
            let b = count(&mut self.ledger, b"block:", b"block;");
            let c = count(&mut self.ledger, b"cube:", b"cube;");
            match (b, c) {
                (Ok(b), Ok(c)) => self.counts = Some((now, b, c)),
                _ => return (None, None),
            }
        }
        self.counts
            .map_or((None, None), |(_, b, c)| (Some(b), Some(c)))
    }

    fn held(&mut self) -> u64 {
        self.counts().0.unwrap_or(0)
    }

    fn flush(&mut self) {
        let _ = self.xvsm.flush();
        let _ = self.ledger.flush();
    }
}

/// `contentKey(tx)`: an anchor's `event:hash`, any other typed tx's `xid:<xid>`.
fn content_key(tx: &Value) -> Option<String> {
    if tx["type"] == json!("anchor") && truthy(tx.get("event")) && truthy(tx.get("hash")) {
        return Some(format!(
            "{}:{}",
            template(&tx["event"]),
            template(&tx["hash"])
        ));
    }
    match tx.get("xid") {
        Some(Value::String(x)) if xmbl_cubic_ledger::tx_validator::is_xid(x) => {
            Some(format!("xid:{x}"))
        }
        _ => None,
    }
}

/// `isEvicted(key)`.
fn is_evicted(evicted: &HashSet<String>, key: &str) -> bool {
    evicted.contains(key)
        || key
            .strip_prefix("anchor:")
            .is_some_and(|k| evicted.contains(k))
}

/// `isEvictedRow(a)`: by its content key and by its xid.
pub fn is_evicted_row(evicted: &HashSet<String>, a: &Value) -> bool {
    if !truthy(Some(a)) {
        return false;
    }
    if truthy(a.get("event"))
        && truthy(a.get("hash"))
        && is_evicted(
            evicted,
            &format!("{}:{}", template(&a["event"]), template(&a["hash"])),
        )
    {
        return true;
    }
    matches!(a.get("xid"), Some(Value::String(x)) if !x.is_empty() && evicted.contains(&format!("xid:{x}")))
}

/// `dropEvicted(core, anchors)`: the rows kept and how many were dropped.
fn drop_evicted(evicted: &HashSet<String>, anchors: &[Value]) -> (Vec<Value>, usize) {
    let mut kept = Vec::with_capacity(anchors.len());
    let mut dropped = 0;
    for a in anchors {
        if is_evicted_row(evicted, a) {
            dropped += 1;
        } else {
            kept.push(a.clone());
        }
    }
    (kept, dropped)
}

type Job = Box<dyn FnOnce(&mut Stores) + Send>;

/// Who signs `chain`: the node's address, its public key and its secret key, when it can sign.
#[derive(Clone, Default)]
pub struct Signer {
    pub address: Option<String>,
    pub public_key: Option<String>,
    pub secret_key: Option<String>,
}

struct Slot {
    v: Mutex<Option<Value>>,
    cv: Condvar,
}

struct Writing {
    key: String,
    op: String,
    since: Instant,
    slot: Arc<Slot>,
}

struct LastApplied {
    key: String,
    held: u64,
    root: String,
    result: Value,
}

#[derive(Default)]
struct WriteState {
    writing: Option<Writing>,
    last_applied: Option<LastApplied>,
    /// Ledger writes started: a `chain` read that spans one is not a settled reading.
    writes: u64,
    /// The last signed `chain` reply read with no write in flight, or as a write's last step.
    settled: Option<Value>,
    /// The last `chain` reply of any kind, answered unsigned while a write runs and nothing is settled.
    last: Option<Value>,
    /// `{gen, seq, root, at}`: where this ledger stands in the broker's journal. Only a full `rebuild_ledger`
    /// sets one, so it stays `None` here.
    cursor: Option<Value>,
    /// Faces sealed since boot (`leadBatchesSealed`).
    faces_sealed: u64,
}

/// The ledger thread, its write lock and the readings `chain` hands out.
pub struct LedgerOps {
    jobs: mpsc::Sender<Job>,
    state: Mutex<WriteState>,
    signer: Signer,
    evicted: Arc<RwLock<HashSet<String>>>,
    /// What opening the stores found.
    pub boot: Value,
}

impl LedgerOps {
    /// Open both stores under `dir` on their own thread.
    pub fn open(dir: &Path, signer: Signer) -> Result<LedgerOps, String> {
        let (jobs, rx) = mpsc::channel::<Job>();
        let (otx, orx) = mpsc::channel::<Result<(Value, Arc<RwLock<HashSet<String>>>), String>>();
        let dir: PathBuf = dir.to_path_buf();
        std::thread::Builder::new()
            .name("xmbl-ledger".into())
            .spawn(move || {
                let mut stores = match Stores::open(&dir) {
                    Ok((s, boot)) => {
                        let _ = otx.send(Ok((boot, s.evicted.clone())));
                        s
                    }
                    Err(e) => {
                        let _ = otx.send(Err(e));
                        return;
                    }
                };
                while let Ok(job) = rx.recv() {
                    let _ = catch_unwind(AssertUnwindSafe(|| job(&mut stores)));
                }
                stores.flush();
            })
            .map_err(|e| e.to_string())?;
        let (boot, evicted) = orx
            .recv()
            .map_err(|_| "the ledger thread stopped while opening".to_string())??;
        let ops = LedgerOps {
            jobs,
            state: Mutex::new(WriteState::default()),
            signer,
            evicted,
            boot,
        };
        // the first settled reading, so a write that lands before any `chain` read still answers signed
        let first = ops.chain();
        let mut st = ops.lock();
        if first["ok"] == json!(true) && first.get("stmt").is_some() {
            st.settled = Some(first.clone());
        }
        st.last = Some(first);
        drop(st);
        Ok(ops)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WriteState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run `f` on the ledger thread and wait for its answer.
    pub fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Stores) -> R + Send + 'static,
    ) -> Result<R, String> {
        let (tx, rx) = mpsc::channel();
        self.jobs
            .send(Box::new(move |s| {
                let _ = tx.send(f(s));
            }))
            .map_err(|_| "the ledger thread is gone".to_string())?;
        rx.recv()
            .map_err(|_| "the ledger op failed (panicked on the ledger thread)".to_string())
    }

    /// Flush both stores to disk.
    pub fn flush(&self) {
        let _ = self.run(|s| s.flush());
    }

    /// Answer one of [`OPS`].
    pub fn handle(&self, req: &Value) -> Value {
        let op = req["op"].as_str().unwrap_or("");
        if WRITES.contains(&op) {
            return self.write(req);
        }
        match op {
            "chain" => self.read_chain(),
            "ledger_capabilities" => self.capabilities(),
            "state_tree" => self.state_tree(req),
            _ => json!({ "ok": false, "error": "unknown op" }),
        }
    }

    fn capabilities(&self) -> Value {
        let st = self.lock();
        json!({
            "ok": true,
            "version": VERSION,
            "versions": running_versions(),
            "implementation": "rust",
            "capabilities": {
                // a VETO: this node does not rebuild its block store, so a coordinator converges it with
                // apply_canonical, which leaves the blocks alone
                "rescues_non_anchor_blocks": false,
                "reports_wiped_count": false,
                // the `evict` op writes a durable `evicted:` row, loaded at boot
                "evicts_invalid_for_good": true,
                "evict_op": true,
                // apply_canonical, this node's only rebuild, drops every evicted row from the set it is fed
                "eviction_survives_rebuild": true,
                "content_addressed_block_ids": false,
                "rekeys_legacy_rows_on_boot": false,
                "requires_typed_anchors": false,
                "rebuild_counts_untyped": false,
                "rebuild_is_content_addressed": false,
                "apply_canonical_accepts_untyped": true,
                "appends_canonical": false,
                "canon_digest": "v1",
            },
            "canon_cursor": cursor_view(st.cursor.as_ref()),
            "writing": st.writing.as_ref().map(|w| json!({ "op": w.op, "running_for_s": w.since.elapsed().as_secs_f64().round() as u64 })),
        })
    }

    fn state_tree(&self, req: &Value) -> Value {
        let req = req.clone();
        self.run(move |s| {
            if truthy(req.get("key")) {
                let key = template(&req["key"]);
                let mut out = Map::new();
                out.insert("ok".into(), json!(true));
                out.insert("mode".into(), json!("key"));
                if let Value::Object(m) =
                    serde_json::to_value(s.xvsm.key_path(&key)).unwrap_or(Value::Null)
                {
                    out.extend(m);
                }
                return Value::Object(out);
            }
            let bound = |v: &Value, d: f64, lo: f64, hi: f64| {
                let x = number(v).filter(|x| *x != 0.0).unwrap_or(d);
                x.max(lo).min(hi)
            };
            let depth = bound(&req["max_depth"], 4.0, 1.0, 8.0);
            let nodes = bound(&req["max_nodes"], 600.0, 16.0, 4000.0);
            let at: Vec<f64> = req["at"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(number)
                        .filter(|x| x.is_finite())
                        .collect()
                })
                .unwrap_or_default();
            match s.xvsm.tree_shape(depth as usize, nodes as usize, &at) {
                Ok(t) => serde_json::to_value(t).unwrap_or(Value::Null),
                Err(e) => serde_json::to_value(e).unwrap_or(Value::Null),
            }
        })
        .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
    }

    /// `writeKey(req)`.
    fn write_key(&self, req: &Value) -> Result<String, String> {
        let op = req["op"].as_str().unwrap_or("").to_string();
        if op == "apply_backfill" {
            return Ok(op);
        }
        if op == "evict" {
            let body = match &req["keys"] {
                Value::Array(a) => Value::Array(a.clone()),
                _ => json!([req.get("key").cloned().unwrap_or(Value::Null)]),
            };
            let body = serde_json::to_string(&body).unwrap_or_default();
            return Ok(format!("{op}:{}", hex(&Sha256::digest(body.as_bytes()))));
        }
        let anchors = req["anchors"].as_array().map_or(&[][..], Vec::as_slice);
        let kept = drop_evicted(
            &self.evicted.read().unwrap_or_else(|p| p.into_inner()),
            anchors,
        )
        .0;
        let body = serde_json::to_string(&kept).unwrap_or_default();
        Ok(format!("{op}:{}", hex(&Sha256::digest(body.as_bytes()))))
    }

    /// `runLedgerWrite(req)`.
    fn write(&self, req: &Value) -> Value {
        let op = req["op"].as_str().unwrap_or("").to_string();
        let key = match self.write_key(req) {
            Ok(k) => k,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let slot = {
            let mut st = self.lock();
            if let Some(w) = &st.writing {
                if w.key == key {
                    let slot = w.slot.clone();
                    drop(st);
                    return wait(&slot);
                }
                let running_for_s = w.since.elapsed().as_secs_f64().round() as u64;
                return json!({
                    "ok": false, "busy": true, "op": op, "running": w.op, "running_for_s": running_for_s,
                    "error": format!("busy: {} is already running on this node — one ledger write at a time; retry when it returns", w.op),
                });
            }
            if let Some(la) = &st.last_applied {
                if la.key == key {
                    let (held, root) = self
                        .run(|s| (s.held(), s.xvsm.get_state_root()))
                        .unwrap_or((u64::MAX, String::new()));
                    if la.held == held && la.root == root {
                        let mut r = la.result.clone();
                        r["unchanged"] = json!(true);
                        return r;
                    }
                }
            }
            st.last_applied = None;
            st.writes += 1;
            let slot = Arc::new(Slot {
                v: Mutex::new(None),
                cv: Condvar::new(),
            });
            st.writing = Some(Writing {
                key: key.clone(),
                op: op.clone(),
                since: Instant::now(),
                slot: slot.clone(),
            });
            slot
        };
        // Tests hold the lock this long first, so a second write deterministically meets a running one.
        if let Some(ms) = std::env::var("XMBL_LEDGER_WRITE_HOLD_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        let r = match op.as_str() {
            "apply_canonical" => self.apply_canonical(req),
            "apply_backfill" => self.apply_backfill(),
            "evict" => self.evict(req),
            _ => json!({ "ok": false, "error": "unknown op" }),
        };
        // the write's last step: the reading of what it left, taken while it still holds the lock
        let settled = self.chain();
        let applied = r["ok"] == json!(true) && op == "apply_canonical";
        let last = if applied {
            self.run(|s| (s.held(), s.xvsm.get_state_root())).ok()
        } else {
            None
        };
        {
            let mut st = self.lock();
            if settled["ok"] == json!(true) && settled.get("stmt").is_some() {
                st.settled = Some(settled.clone());
            }
            st.last = Some(settled);
            if st
                .writing
                .as_ref()
                .is_some_and(|w| Arc::ptr_eq(&w.slot, &slot))
            {
                st.writing = None;
            }
            if let Some((held, root)) = last {
                st.last_applied = Some(LastApplied {
                    key,
                    held,
                    root,
                    result: r.clone(),
                });
            }
        }
        *slot.v.lock().unwrap_or_else(|p| p.into_inner()) = Some(r.clone());
        slot.cv.notify_all();
        r
    }

    /// `apply_canonical {anchors}`: make the tree exactly the canonical set, less the evicted rows.
    fn apply_canonical(&self, req: &Value) -> Value {
        let anchors = req["anchors"].as_array().cloned().unwrap_or_default();
        if anchors.is_empty() {
            return json!({ "ok": false, "error": "apply_canonical requires anchors[]" });
        }
        let r = self.run(move |s| -> Result<Value, String> {
            let before = s.xvsm.get_state_root();
            let (kept, dropped) = s.drop_evicted(&anchors);
            s.clear_cursor()?;
            let r = s
                .xvsm
                .rebuild_from_canonical(&Value::Array(kept), now_ms() as f64);
            let mut out = Map::new();
            out.insert("ok".into(), json!(r.started));
            out.insert("state_root_before".into(), json!(before));
            out.insert("evicted_skipped".into(), json!(dropped));
            if let Value::Object(m) = serde_json::to_value(&r).unwrap_or(Value::Null) {
                out.extend(m);
            }
            Ok(Value::Object(out))
        });
        // the tree moved and the ledger did not: there is no single set both hold
        self.lock().cursor = None;
        match r {
            Ok(Ok(v)) => v,
            Ok(Err(e)) | Err(e) => json!({ "ok": false, "error": e }),
        }
    }

    /// `evict {keys, reason}`: remove named anchors from the ledger (the block rows, their pool rows, and a durable
    /// `evicted:` row every later canonical set is filtered by) and from the tree (the key and its diff).
    fn evict(&self, req: &Value) -> Value {
        let raw: Vec<Value> = match (&req["keys"], req.get("key")) {
            (Value::Array(a), _) => a.clone(),
            (_, Some(k)) if truthy(Some(k)) => vec![k.clone()],
            _ => Vec::new(),
        };
        if raw.is_empty() {
            return json!({ "ok": false, "error": "evict requires keys[] (anchor:<event>:<hash> or <event>:<hash>)" });
        }
        if raw.len() > EVICT_MAX {
            return json!({ "ok": false, "error": format!("evict capped at {EVICT_MAX} keys per call (got {})", raw.len()) });
        }
        let reason = match req.get("reason") {
            Some(r) if truthy(Some(r)) => template(r),
            _ => "operator eviction".to_string(),
        };
        self.run(move |s| {
            let before = s.xvsm.get_state_root();
            let mut results = Vec::new();
            let (mut evicted, mut blocks_deleted, mut present) = (0u64, 0u64, 0u64);
            for k in &raw {
                let Some(k) = k.as_str().filter(|k| !k.is_empty()) else {
                    results.push(json!({ "key": k, "evicted": false, "block_deleted": 0, "was_present": null, "error": "not a key" }));
                    continue;
                };
                let content = k.strip_prefix("anchor:").unwrap_or(k).to_string();
                let state_key = if k.starts_with("anchor:") {
                    Some(k.to_string())
                } else if k.starts_with("xid:") {
                    None
                } else {
                    Some(format!("anchor:{k}"))
                };
                let mut entry = json!({ "key": k, "content_key": content, "state_key": state_key });
                match s.evict_rows(&content, &reason) {
                    Ok(rows) => {
                        entry["evicted"] = json!(true);
                        entry["block_deleted"] = json!(rows);
                        evicted += 1;
                        blocks_deleted += rows;
                    }
                    Err(e) => {
                        entry["evicted"] = json!(false);
                        entry["block_deleted"] = json!(0);
                        entry["error"] = json!(e);
                    }
                }
                match &state_key {
                    Some(sk) => {
                        let f = s.xvsm.forget(&json!([sk]));
                        let was = f.keys.first().and_then(|x| x.was_present);
                        entry["was_present"] = json!(was);
                        if was == Some(true) {
                            present += 1;
                        }
                    }
                    None => entry["was_present"] = Value::Null,
                }
                results.push(entry);
            }
            s.counts = None;
            let after = s.xvsm.get_state_root();
            json!({
                "ok": true, "requested": raw.len(), "evicted": evicted, "blocks_deleted": blocks_deleted,
                "state_keys_present": present, "state_root_before": before, "state_root": after,
                "root_moved": before != after, "keys": results,
            })
        })
        .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
    }

    /// `apply_backfill`: apply every block row the ledger holds into the tree.
    fn apply_backfill(&self) -> Value {
        self.run(|s| -> Value {
            let before = s.xvsm.get_state_root();
            let rows = match range(&mut s.ledger, b"block:", b"block;") {
                Ok(r) => r,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let texts: Vec<String> = rows
                .into_iter()
                .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
                .collect();
            let r = s
                .xvsm
                .backfill(texts.iter().map(String::as_str), now_ms() as f64);
            let mut out = Map::new();
            out.insert("ok".into(), json!(r.started));
            out.insert("state_root_before".into(), json!(before));
            if let Value::Object(m) = serde_json::to_value(&r).unwrap_or(Value::Null) {
                out.extend(m);
            }
            Value::Object(out)
        })
        .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
    }

    /// `readChain`: while a write runs, the last settled reading marked `during_write`.
    fn read_chain(&self) -> Value {
        let at = {
            let st = self.lock();
            if let Some(w) = &st.writing {
                let dw = json!({ "op": w.op, "running_for_s": w.since.elapsed().as_secs_f64().round() as u64 });
                let mut r = match (&st.settled, &st.last) {
                    (Some(s), _) => s.clone(),
                    (None, Some(l)) => unsigned(l.clone()),
                    (None, None) => json!({ "ok": true }),
                };
                r["during_write"] = dw;
                return r;
            }
            st.writes
        };
        let r = self.chain();
        let mut st = self.lock();
        if st.writes != at {
            return unsigned(r);
        }
        if r["ok"] == json!(true) && r.get("stmt").is_some() {
            st.settled = Some(r.clone());
        }
        st.last = Some(r.clone());
        r
    }

    /// `chain`: this node's reading of its own chain, signed with its MAYO key when it holds one.
    fn chain(&self) -> Value {
        let read = self.run(|s| {
            let root = s.xvsm.get_state_root();
            let stats = s.xvsm.get_statistics();
            let (blocks, cubes) = s.counts();
            (
                root,
                stats.total_transactions,
                stats.total_diffs,
                blocks,
                cubes,
            )
        });
        let (state_root, applied, diffs, blocks, cubes) = match read {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let (faces_sealed, cursor) = {
            let st = self.lock();
            (st.faces_sealed, st.cursor.clone())
        };
        // this node keeps no mempool and no in-memory ledger: nothing pooled, nothing pending
        let tx_count = 0u64;
        let cube_curve = json!({
            "blocks_in_memory": 0,
            "cubes_in_memory": 0,
            "faces_in_memory": 0,
            "pooled_blocks": 0,
            "blocks_persisted": blocks,
            "cubes_persisted": cubes,
            "faces_sealed_since_boot": faces_sealed,
            "validations_completed": 0,
        });
        let canon = cursor
            .as_ref()
            .map(|c| json!({ "gen": c["gen"], "seq": c["seq"], "root": c["root"] }));
        let stmt_obj = json!({
            "v": 1,
            "node_address": self.signer.address,
            "height": blocks,
            "state_root": state_root,
            "tx_count": tx_count,
            "applied_tx_count": applied,
            "cubes_persisted": cubes,
            "faces_sealed": faces_sealed,
            "blocks_persisted": blocks,
            "mempool": Value::Null,
            "versions": running_versions(),
            "build": build_digest(),
            "suspended": Value::Null,
            "canon": canon,
            "ts": iso8601_ms(now_ms()),
        });
        let mut out = json!({
            "ok": true,
            "state_root": state_root,
            "tx_count": tx_count,
            "mempool": Value::Null,
            "applied_tx_count": applied,
            "state_diffs": diffs,
            "cube_curve": cube_curve,
            "recent_tx": [],
            "versions": running_versions(),
            "build": build_digest(),
            "suspended": Value::Null,
            "canon_cursor": cursor_view(cursor.as_ref()),
            "perf": { "cpu_ms": cpu_ms() },
            "implementation": "rust",
        });
        if let (Some(_), Some(pk), Some(sk)) = (
            &self.signer.address,
            &self.signer.public_key,
            &self.signer.secret_key,
        ) {
            let stmt = serde_json::to_string(&stmt_obj).unwrap_or_default();
            if let Ok(sig) = mayo::sign_b64(stmt.as_bytes(), sk) {
                out["stmt"] = json!(stmt);
                out["sig"] = json!(sig);
                out["pk"] = json!(pk);
            }
        }
        out
    }
}

fn wait(slot: &Slot) -> Value {
    let mut v = slot.v.lock().unwrap_or_else(|p| p.into_inner());
    while v.is_none() {
        v = slot.cv.wait(v).unwrap_or_else(|p| p.into_inner());
    }
    v.clone().unwrap_or(Value::Null)
}

fn unsigned(mut r: Value) -> Value {
    if let Value::Object(m) = &mut r {
        m.remove("stmt");
        m.remove("sig");
        m.remove("pk");
    }
    r
}

fn cursor_view(c: Option<&Value>) -> Value {
    c.map_or(
        Value::Null,
        |c| json!({ "gen": c["gen"], "seq": c["seq"], "root": c["root"], "at": c["at"] }),
    )
}

fn cpu_ms() -> u64 {
    // SAFETY: getrusage fills the struct it is handed.
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) } != 0 {
        return 0;
    }
    let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
    ms(u.ru_utime) + ms(u.ru_stime)
}
