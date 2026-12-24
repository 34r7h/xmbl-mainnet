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
//! The cubic ledger is [`xmbl_cubic_ledger::ledger::Ledger`] over the LevelDB store: `rebuild_ledger` rebuilds
//! the block rows, faces and cubes from the canonical set and keeps the rows that are not anchors,
//! `append_canonical` extends both stores by a journal delta from the canonical cursor, and `evict` removes a
//! content key from every row. The cursor is stored with the key-set size it was written over and comes back at
//! boot only when the ledger replayed its seal log and the state machine holds that many canonical keys
//! (`restoreCanonCursor`). What the engine leaves out is listed in its module doc.

use rusty_leveldb::{LdbIterator, Options, WriteBatch, DB};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::Instant;
use xmbl_cubic_ledger::ledger::{
    canon_d0, verify_canon_run, Added, Kv, KvOp, Ledger, DEFAULT_ADOPTED_CACHE_CUBES,
};
use xmbl_identity::{jsjson, mayo};
use xmbl_state_machine::persist::PersistentStateMachine;
use xmbl_storage_compute::net::now_ms;
use xmbl_storage_compute::shard_index::iso8601_ms;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The total shards the JS node gives its state machine (`toCoreConfig`).
const TOTAL_SHARDS: usize = 4;

/// The ops this module answers.
pub const OPS: [&str; 8] = [
    "chain",
    "ledger_capabilities",
    "rebuild_ledger",
    "apply_canonical",
    "append_canonical",
    "apply_backfill",
    "state_tree",
    "evict",
];
/// The ops that write either store, one at a time (`LEDGER_WRITES`).
const WRITES: [&str; 5] = [
    "rebuild_ledger",
    "apply_canonical",
    "append_canonical",
    "apply_backfill",
    "evict",
];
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
/// Streams the binary in 64 KiB chunks rather than reading the whole executable into RAM.
pub fn build_digest() -> Option<String> {
    static DIGEST: OnceLock<Option<String>> = OnceLock::new();
    DIGEST
        .get_or_init(|| {
            use std::io::Read;
            let mut f = std::fs::File::open(std::env::current_exe().ok()?).ok()?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Some(hex(&hasher.finalize()))
        })
        .clone()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Key and value rows of a store.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// A paginated slice of `(cube_id, merkle_root)`, optional `next_cursor`, and total cube count.
pub type CubePage = (Vec<(String, String)>, Option<String>, usize);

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

/// The ledger's LevelDB store, as the engine's [`Kv`].
pub struct LdbKv(pub RefCell<DB>);

impl Kv for LdbKv {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self
            .0
            .borrow_mut()
            .get(key.as_bytes())
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }
    fn scan(&self, lo: &str, hi: &str) -> Result<Vec<(String, String)>, String> {
        Ok(
            range(&mut self.0.borrow_mut(), lo.as_bytes(), hi.as_bytes())?
                .into_iter()
                .map(|(k, v)| {
                    (
                        String::from_utf8_lossy(&k).into_owned(),
                        String::from_utf8_lossy(&v).into_owned(),
                    )
                })
                .collect(),
        )
    }
    fn for_each(
        &self,
        lo: &str,
        hi: &str,
        f: &mut dyn FnMut(&str, &str) -> bool,
    ) -> Result<(), String> {
        let mut db = self.0.borrow_mut();
        let mut it = db.new_iter().map_err(|e| e.to_string())?;
        it.seek(lo.as_bytes());
        let hi_b = hi.as_bytes();
        while let Some((k, v)) = it.current() {
            if k.as_ref() >= hi_b {
                break;
            }
            let ks = String::from_utf8_lossy(k.as_ref());
            let vs = String::from_utf8_lossy(v.as_ref());
            if !f(&ks, &vs) {
                break;
            }
            if !it.advance() {
                break;
            }
        }
        Ok(())
    }
    fn batch(&mut self, ops: Vec<KvOp>) -> Result<(), String> {
        let mut b = WriteBatch::default();
        for op in ops {
            match op {
                KvOp::Put(k, v) => b.put(k.as_bytes(), v.as_bytes()),
                KvOp::Del(k) => b.delete(k.as_bytes()),
            }
        }
        self.0.get_mut().write(b, false).map_err(|e| e.to_string())
    }
}

/// What the ledger thread owns.
pub struct Stores {
    pub xvsm: PersistentStateMachine,
    pub ledger: Ledger<LdbKv>,
    /// The durable `evicted:` set's keys, read without the ledger thread (a write's key is computed while
    /// another write runs).
    pub evicted: Arc<RwLock<HashSet<String>>>,
    /// `(at ms, block rows, cube rows)`: the persisted counts `chain` reports, rescanned when stale.
    counts: Option<(u64, u64, u64)>,
    /// Monotonic signed head height incremented whenever `xvsm.get_state_root()` advances.
    head_height: u64,
    last_root: String,
    signer: Signer,
}

impl Stores {
    fn open(dir: &Path, signer: Signer) -> Result<(Stores, Value), String> {
        let dflt = Options::default();
        let opts = Options {
            compressor: 1,
            // Cap SSTable table cache (default 1024 open tables holds hundreds of index+filter blocks),
            // write buffer (default 4 MiB -> 8 MiB across active+imm memtables), and block cache (default 1024
            // entries * ~10-40 KiB block rows = ~32+ MiB) so LevelDB stays within a few MiB at thousands of cubes.
            max_open_files: 64,
            write_buffer_size: 1024 * 1024,
            block_cache_capacity_bytes: 64 * dflt.block_size,
            ..dflt
        };
        let lpath = dir.join("ledger");
        std::fs::create_dir_all(&lpath).map_err(|e| format!("{}: {e}", lpath.display()))?;
        let db = DB::open(&lpath, opts).map_err(|e| format!("ledger {}: {e}", lpath.display()))?;
        let (xvsm, report) = PersistentStateMachine::open(dir.join("xvsm"), TOTAL_SHARDS)
            .map_err(|e| format!("state machine {}: {e}", dir.join("xvsm").display()))?;
        let cache_cubes = std::env::var("XCS_SYNC_CACHE_CUBES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_ADOPTED_CACHE_CUBES);
        let mut ledger = Ledger::open_with_cache(
            LdbKv(RefCell::new(db)),
            Box::new(|| now_ms() as f64),
            cache_cubes,
        );
        // `XPC_CONSENSUS_V2=1`: a local count seals nothing; the seal rounds agree each face and cube
        ledger.set_consensus_v2(std::env::var("XPC_CONSENSUS_V2").as_deref() == Ok("1"));
        let evicted = ledger.evicted().clone();
        let cursor = restore_cursor(&mut ledger, &xvsm);
        let replay = ledger.replay().map(|r| {
            json!({ "ok": r.ok, "reason": r.reason, "seals": r.seals, "cubes": r.cubes, "rows": r.rows })
        });
        let boot = json!({
            "state_rows": report.state_rows,
            "diff_rows": report.diff_rows,
            "canon_restored": report.canon_restored,
            "sweep_error": report.sweep_error,
            "evicted": evicted.len(),
            "blocks": ledger.blocks_len(),
            "pooled": ledger.pool_len(),
            "cubes": ledger.cubes_len(),
            "replay": replay,
            "cursor": cursor,
        });
        let mut xvsm = xvsm;
        let initial_root = xvsm.get_state_root();
        let init_blocks = count(&mut ledger.kv.0.borrow_mut(), b"block:", b"block;").unwrap_or(0);
        let init_height = init_blocks.max(if report.state_rows > 0 { 1 } else { 0 });
        Ok((
            Stores {
                xvsm,
                ledger,
                evicted: Arc::new(RwLock::new(evicted)),
                counts: None,
                head_height: init_height,
                last_root: initial_root,
                signer,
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

    /// `clearStoredCursor`: an error stops the write before it starts.
    fn clear_cursor(&mut self) -> Result<(), String> {
        self.ledger
            .clear_cursor()
            .map_err(|e| format!("the canonical cursor row could not be deleted: {e}"))
    }

    /// `storeCursor`: the cursor with the canonical key count it was written over; `false` when there is no key
    /// set to check it against at boot or the row could not be written.
    fn store_cursor(&mut self, c: Option<&Value>) -> bool {
        let Some(c) = c else { return false };
        let Some(n) = self.xvsm.canon_count() else {
            return false;
        };
        let row = json!({ "gen": c["gen"], "seq": c["seq"], "root": c["root"], "at": c["at"], "canon_n": n });
        self.ledger.write_cursor(&row).is_ok()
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
            let mut db = self.ledger.kv.0.borrow_mut();
            let b = count(&mut db, b"block:", b"block;");
            let c = count(&mut db, b"cube:", b"cube;");
            drop(db);
            match (b, c) {
                (Ok(b), Ok(c)) => self.counts = Some((now, b, c)),
                _ => return (None, None),
            }
        }
        self.counts
            .map_or((None, None), |(_, b, c)| (Some(b), Some(c)))
    }

    /// `heldNow`: the blocks the ledger holds in memory and in its pool.
    fn held(&self) -> u64 {
        (self.ledger.blocks_len() + self.ledger.pool_len()) as u64
    }

    /// Flush both stores to disk.
    fn flush(&mut self) {
        let _ = self.xvsm.flush();
        let _ = self.ledger.kv.0.borrow_mut().flush();
    }

    /// Build a MAYO-1 signed head commitment bound to this node's Verkle `state_root` and monotonic `height`.
    fn signed_head_commitment(&mut self) -> Result<crate::lite_state::HeadCommitment, String> {
        let state_root = self.xvsm.get_state_root();
        let (blocks, cubes) = self.counts();
        let height = self.head_height.max(blocks.unwrap_or(0));
        self.head_height = height;
        let (Some(addr), Some(pk), Some(sk)) = (
            self.signer.address.as_deref(),
            self.signer.public_key.as_deref(),
            self.signer.secret_key.as_deref(),
        ) else {
            return Err("node cannot sign head commitment (no MAYO signing key)".into());
        };
        crate::lite_state::HeadCommitment::sign(
            state_root,
            height,
            cubes.unwrap_or(0),
            now_ms(),
            addr.to_string(),
            pk.to_string(),
            sk,
        )
    }
}

/// `Number.isSafeInteger(v) && v >= 0`.
fn safe_uint(v: &Value) -> Option<u64> {
    const MAX: u64 = 9_007_199_254_740_991;
    let Value::Number(n) = v else { return None };
    if let Some(u) = n.as_u64() {
        return (u <= MAX).then_some(u);
    }
    let f = n.as_f64()?;
    (f.is_finite() && f.fract() == 0.0 && (0.0..=MAX as f64).contains(&f)).then_some(f as u64)
}

/// A seq the canon digest computed (an `f64`), as the integer it is.
fn seq_value(v: &Value) -> Value {
    v.as_f64().map_or(Value::Null, |x| json!(x as u64))
}

/// `restoreCanonCursor`: the stored cursor back, if both stores are the ones it was written over. A row that
/// fails any check is deleted.
fn restore_cursor(ledger: &mut Ledger<LdbKv>, xvsm: &PersistentStateMachine) -> Value {
    let Some(row) = ledger.read_cursor() else {
        return json!({ "restored": false, "reason": "no cursor stored" });
    };
    let replay = ledger.replay().cloned();
    let mut refuse = |mut reason: String| {
        if let Err(e) = ledger.clear_cursor() {
            reason.push_str(&format!("; the row could not be deleted ({e})"));
        }
        json!({ "restored": false, "reason": reason })
    };
    let gen = row["gen"].as_str().filter(|g| !g.is_empty());
    let seq = safe_uint(&row["seq"]);
    let root = row["root"].as_str().filter(|r| {
        r.len() == 64
            && r.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let canon_n = safe_uint(&row["canon_n"]);
    let (Some(gen), Some(seq), Some(root), Some(canon_n)) = (gen, seq, root, canon_n) else {
        return refuse("the stored cursor is malformed".into());
    };
    if !replay.as_ref().is_some_and(|r| r.ok) {
        let why = replay
            .and_then(|r| r.reason)
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "no replay".into());
        return refuse(format!("the ledger did not replay its seal log ({why})"));
    }
    let Some(n) = xvsm.canon_count() else {
        return refuse("the state machine holds no canonical key set".into());
    };
    if n as u64 != canon_n {
        return refuse(format!(
            "the state machine holds {n} canonical key(s), the cursor was written over {canon_n}"
        ));
    }
    let at = match &row["at"] {
        Value::String(a) => a.clone(),
        _ => iso8601_ms(now_ms()),
    };
    let cursor = json!({ "gen": gen, "seq": seq, "root": root, "at": at });
    json!({ "restored": true, "reason": "seal log replayed and canonical key set matches", "cursor": cursor })
}

/// `cursorFromRebuild(req)`: the cursor a full set names, only when it carries a numbering and its rows chain
/// from the start to the root the caller named.
fn cursor_from_rebuild(req: &Value) -> Option<Value> {
    let gen = req["gen"].as_str().filter(|g| !g.is_empty())?;
    let anchors = req
        .get("anchors")
        .filter(|a| a.as_array().is_some_and(|a| !a.is_empty()))?;
    let v = verify_canon_run(anchors, &canon_d0(), 0.0);
    if v["ok"] != json!(true) {
        return None;
    }
    let root = v["root"].as_str()?.to_string();
    if let Some(r) = req["root"].as_str() {
        if !r.is_empty() && r.to_lowercase() != root {
            return None;
        }
    }
    Some(
        json!({ "gen": gen, "seq": seq_value(&v["to_seq"]), "root": root, "at": iso8601_ms(now_ms()) }),
    )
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
    /// `{gen, seq, root, at}`: where this ledger stands in the broker's journal. A full `rebuild_ledger` that
    /// names its numbering sets it, `append_canonical` advances it, and a boot restores the stored one.
    cursor: Option<Value>,
    /// Faces sealed since boot (`leadBatchesSealed`).
    faces_sealed: u64,
}

type HeadPublisher = Box<dyn Fn(crate::lite_state::HeadCommitment) + Send>;

/// The ledger thread, its write lock and the readings `chain` hands out.
pub struct LedgerOps {
    jobs: mpsc::Sender<Job>,
    state: Mutex<WriteState>,
    signer: Signer,
    evicted: Arc<RwLock<HashSet<String>>>,
    /// What opening the stores found.
    pub boot: Value,
    /// The mempool reading `chain` reports, `{stats, recent_tx, validations_completed}`, set by the consensus
    /// thread (see [`crate::consensus_ops`]); `None` on a node that runs none.
    mempool: Mutex<Option<Value>>,
    /// The XZK face commitments (`XZK_COMMIT=1`, see [`crate::zk_commit`]); `None` when off.
    zk: Option<crate::zk_commit::Records>,
    /// Optional callback invoked whenever `xvsm`'s Verkle state root changes with a MAYO-signed head.
    head_pub: Arc<Mutex<Option<HeadPublisher>>>,
}

impl LedgerOps {
    /// Open both stores under `dir` on their own thread.
    pub fn open(dir: &Path, signer: Signer) -> Result<LedgerOps, String> {
        let (jobs, rx) = mpsc::channel::<Job>();
        let (otx, orx) = mpsc::channel::<Result<(Value, Arc<RwLock<HashSet<String>>>), String>>();
        let dir: PathBuf = dir.to_path_buf();
        let (faces, zk) = if crate::zk_commit::enabled() {
            let (tx, recs) = crate::zk_commit::spawn(signer.address.as_deref())?;
            (Some(tx), Some(recs))
        } else {
            (None, None)
        };
        let head_pub: Arc<Mutex<Option<HeadPublisher>>> = Arc::new(Mutex::new(None));
        let head_pub_in = head_pub.clone();
        let store_signer = signer.clone();
        std::thread::Builder::new()
            .name("xmbl-ledger".into())
            .spawn(move || {
                let mut stores = match Stores::open(&dir, store_signer) {
                    Ok((s, boot)) => {
                        let _ = otx.send(Ok((boot, s.evicted.clone())));
                        s
                    }
                    Err(e) => {
                        let _ = otx.send(Err(e));
                        return;
                    }
                };
                if faces.is_some() {
                    stores.ledger.collect_faces();
                }
                while let Ok(job) = rx.recv() {
                    let _ = catch_unwind(AssertUnwindSafe(|| job(&mut stores)));
                    // `face:complete` → the commitment thread, off this one (`setImmediate`)
                    if let Some(tx) = &faces {
                        for f in stores.ledger.take_faces() {
                            let _ = tx.send(f);
                        }
                    }
                    let root = stores.xvsm.get_state_root();
                    if root != stores.last_root {
                        stores.last_root = root;
                        let blocks = stores.counts().0.unwrap_or(0);
                        stores.head_height = stores.head_height.max(blocks).saturating_add(1);
                        let mut g = head_pub_in.lock().unwrap_or_else(|p| p.into_inner());
                        if let Some(cb) = g.as_mut() {
                            if let Ok(head) = stores.signed_head_commitment() {
                                cb(head);
                            }
                        }
                    }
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
            mempool: Mutex::new(None),
            zk,
            head_pub,
        };
        // the first settled reading, so a write that lands before any `chain` read still answers signed
        let first = ops.chain();
        let mut st = ops.lock();
        if ops.boot["cursor"]["restored"] == json!(true) {
            st.cursor = Some(ops.boot["cursor"]["cursor"].clone());
        }
        if first["ok"] == json!(true) && first.get("stmt").is_some() {
            st.settled = Some(first.clone());
        }
        st.last = Some(first);
        drop(st);
        Ok(ops)
    }

    /// Faces this node sealed as lead since boot (`leadBatchesSealed`).
    /// The `zk` op: the XZK face commitments this node has made (`getZkCommitments`).
    pub fn zk(&self, req: &Value) -> Value {
        crate::zk_commit::answer(self.zk.is_some(), self.zk.as_deref(), req)
    }

    pub fn faces_sealed(&self) -> u64 {
        self.lock().faces_sealed
    }

    /// Validations this node completed since boot (`validationsCompleted`), as the consensus thread last set it.
    pub fn validations_completed(&self) -> u64 {
        self.mempool
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|m| m["validations_completed"].as_u64())
            .unwrap_or(0)
    }

    /// Every persisted cube's consensus identity, `{id, merkleRoot}`, from the `cube:` rows (unparseable rows
    /// skipped), sorted by id.
    pub fn cube_keys(&self) -> Result<Vec<(Value, Value)>, String> {
        self.run(|s| {
            let mut cubes: Vec<(Value, Value)> = Vec::new();
            s.ledger.kv.for_each("cube:", "cube;", &mut |_, v| {
                if let Ok(c) = serde_json::from_str::<Value>(v) {
                    let root = c.get("merkleRoot").cloned().unwrap_or(Value::Null);
                    cubes.push((c.get("id").cloned().unwrap_or(Value::Null), root));
                }
                true
            })?;
            cubes.sort_by_key(|(id, _)| xmbl_cubic_ledger::tx_validator::js_string(id));
            Ok(cubes)
        })?
    }

    /// Cube sync's inventory (`CubeSyncManager.localCubes`): `(id, merkleRoot)` of every `cube:` row with both,
    /// sorted by id.
    pub fn local_cubes(&self) -> Result<Vec<(String, String)>, String> {
        self.run(|s| s.ledger.local_cubes())
    }

    /// Bounded page of persisted cubes strictly after `after` (`<= limit` entries), plus `next_cursor` and total.
    pub fn local_cubes_page(
        &self,
        after: Option<String>,
        limit: usize,
    ) -> Result<CubePage, String> {
        self.run(move |s| s.ledger.local_cubes_page(after.as_deref(), limit))
    }

    /// Filter `ids` down to only those not yet present in `cube_index` (O(K log N) without cloning all cubes).
    pub fn filter_missing_cubes(&self, ids: Vec<String>) -> Result<Vec<String>, String> {
        self.run(move |s| s.ledger.filter_missing_cubes(&ids))
    }

    /// In-memory structure sizes of the ledger and Verkle state machine for `debug.mem`.
    pub fn mem_stats(&self) -> Result<Value, String> {
        self.run(|s| {
            let mut m = s.ledger.mem_stats();
            let stats = s.xvsm.get_statistics();
            if let Some(obj) = m.as_object_mut() {
                obj.insert("xvsm_transactions".into(), json!(stats.total_transactions));
                obj.insert("xvsm_diffs".into(), json!(stats.total_diffs));
            }
            m
        })
    }

    /// Cached `(count, set_digest)` over persisted cubes — O(1) when unchanged since last cube write.
    pub fn cube_digest(&self) -> Result<(usize, String), String> {
        self.run(|s| s.ledger.cube_digest())
    }

    /// O(1) check whether a cube is already persisted locally.
    pub fn has_cube(&self, id: String) -> Result<bool, String> {
        self.run(move |s| s.ledger.has_cube(&id))
    }

    /// Cube sync's `buildPayload`: the cube's 27 members as `{faces:[{blocks:[{hash, tx}]}]}`, or `None` when
    /// this node cannot name all of them.
    pub fn cube_payload(&self, cube_id: String) -> Result<Option<Value>, String> {
        self.run(move |s| s.ledger.build_payload(&cube_id))
    }

    /// Cube sync's `adopt`: plan against the ledger as it stands and write the plan, both on the ledger thread
    /// (JS: under the seal lock), so no seal lands between them. `None` when this node already holds the cube;
    /// otherwise the number of blocks planned and of pooled members evicted.
    pub fn adopt_cube(
        &self,
        verified: xmbl_cubic_ledger::cube_sync::Verified,
        payload: Value,
    ) -> Result<Option<(usize, usize)>, String> {
        use xmbl_cubic_ledger::cube_sync::{plan_adoption, AdoptCtx};
        self.run(move |s| {
            if s.ledger.has_cube(&verified.id) {
                return Ok(None);
            }
            let ctx = AdoptCtx {
                next_seq: Some(json!(s.ledger.cube_count())),
                have_cube_ids: HashSet::new(),
                pool_hashes: s.ledger.pool_hashes(),
                known_block_hashes: HashSet::new(),
            };
            let Some(plan) = plan_adoption(&verified, &payload, &ctx) else {
                return Ok(None);
            };
            s.ledger.adopt_cube(&plan)?;
            s.counts = None;
            Ok(Some((plan.blocks.len(), plan.evict_from_pool.len())))
        })?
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

    /// The consensus thread's latest mempool reading, for `chain`.
    pub fn set_mempool(&self, v: Value) {
        *self.mempool.lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
    }

    /// A lead's seal (`LeadWorker.handleFinalizedTx` → `addSealedBatch([tx], { validationTimestamp })`) on the
    /// ledger thread, each completed cube handed to the state machine; `check` is the signer-key check. The faces
    /// it seals count toward `faces_sealed_since_boot`.
    pub fn seal(
        &self,
        tx: Value,
        vt: Option<Value>,
        check: impl Fn(&Value) -> Option<bool> + Send + 'static,
    ) -> Result<usize, String> {
        let r = self.run(move |s| {
            let at = iso8601_ms(now_ms());
            let Stores { xvsm, ledger, .. } = &mut *s;
            let mut hook = |e: &mut Value| {
                xvsm.handle_cube_complete(e);
            };
            let r = ledger.add_sealed_batch(
                std::slice::from_ref(&tx),
                vt.as_ref(),
                Some(&check),
                &at,
                &mut hook,
            );
            for b in ledger.take_sealed() {
                xvsm.apply_block(&b, now_ms() as f64);
            }
            // a block row was written: the persisted counts are stale
            s.counts = None;
            r
        })??;
        if r.sealed_faces > 0 {
            self.lock().faces_sealed += r.sealed_faces as u64;
        }
        match r.error {
            Some(e) => Err(e),
            None => Ok(r.sealed_faces),
        }
    }

    /// `xclt.addTransaction(tx)` on the ledger thread (a contract deployment or receipt this node anchors): each
    /// completed cube handed to the state machine, the faces it seals counted toward `faces_sealed_since_boot`.
    pub fn add_transaction(&self, tx: Value) -> Result<Added, String> {
        let r = self.run(move |s| {
            let at = iso8601_ms(now_ms());
            let Stores { xvsm, ledger, .. } = &mut *s;
            let mut hook = |e: &mut Value| {
                xvsm.handle_cube_complete(e);
            };
            let r = ledger.add_transaction(&tx, &at, &mut hook);
            for b in ledger.take_sealed() {
                xvsm.apply_block(&b, now_ms() as f64);
            }
            s.counts = None;
            r
        })??;
        if let Added::Pooled { sealed_faces, .. } = &r {
            if *sealed_faces > 0 {
                self.lock().faces_sealed += *sealed_faces as u64;
            }
        }
        Ok(r)
    }

    /// The L1 seal round's candidates (`getMembershipPool()`): each pooled block's `(id, hash)`, in pool order.
    pub fn pool_members(&self) -> Vec<(String, String)> {
        self.run(|s| s.ledger.pool_members()).unwrap_or_default()
    }

    /// The L2 seal round's candidates (`getPendingCubeFaces()`): each agreed face's merkle root, in seal order.
    pub fn pending_face_roots(&self) -> Vec<String> {
        self.run(|s| s.ledger.pending_face_roots())
            .unwrap_or_default()
    }

    /// `sealAgreedBlocks(blocks)` on the ledger thread: the agreed nine pooled blocks sealed into one face, queued
    /// for the L2 round, each block handed to the state machine. The face's root, `None` when fewer than nine of
    /// the ids are pooled. As in JS an agreed face does not count toward `faces_sealed_since_boot`.
    pub fn seal_agreed_blocks(&self, ids: Vec<String>) -> Result<Option<String>, String> {
        self.run(move |s| {
            let r = s.ledger.seal_agreed_blocks(&ids);
            let Stores { xvsm, ledger, .. } = &mut *s;
            for b in ledger.take_sealed() {
                xvsm.apply_block(&b, now_ms() as f64);
            }
            s.counts = None;
            r
        })?
    }

    /// `sealAgreedCube(faces)` on the ledger thread: three agreed faces made one cube and handed to the state
    /// machine. The cube's id, `None` when fewer than three of the roots are pending.
    pub fn seal_agreed_cube(&self, roots: Vec<String>) -> Result<Option<String>, String> {
        self.run(move |s| {
            let Stores { xvsm, ledger, .. } = &mut *s;
            let mut hook = |e: &mut Value| {
                xvsm.handle_cube_complete(e);
            };
            let r = ledger.seal_agreed_cube(&roots, &mut hook);
            s.counts = None;
            r
        })?
    }

    /// Register a publisher invoked whenever the Verkle state root changes.
    pub fn set_head_publisher(
        &self,
        cb: impl Fn(crate::lite_state::HeadCommitment) + Send + 'static,
    ) {
        *self.head_pub.lock().unwrap_or_else(|p| p.into_inner()) = Some(Box::new(cb));
    }

    /// Current MAYO-1 signed head commitment from the state machine and ledger.
    pub fn head_commitment(&self) -> Result<crate::lite_state::HeadCommitment, String> {
        self.run(|s| s.signed_head_commitment())?
    }

    /// Read one key from the Verkle state tree together with its Verkle inclusion proof and signed head.
    pub fn state_with_proof(&self, key: &str) -> Result<Value, String> {
        let k = key.to_string();
        self.run(move |s| -> Result<Value, String> {
            let head = s.signed_head_commitment()?;
            let root = head.state_root.clone();
            match s.xvsm.tree_get(&k).cloned() {
                Some(val) => {
                    let proof = s.xvsm.generate_proof(&k)?;
                    let proof_val = serde_json::to_value(proof).map_err(|e| e.to_string())?;
                    Ok(json!({
                        "ok": true,
                        "found": true,
                        "key": k,
                        "value": val,
                        "state_root": root,
                        "proof": proof_val,
                        "head": head,
                    }))
                }
                None => Ok(json!({
                    "ok": true,
                    "found": false,
                    "key": k,
                    "state_root": root,
                    "head": head,
                })),
            }
        })?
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
                // rebuild_ledger keeps every block row that is not an anchor
                "rescues_non_anchor_blocks": true,
                "reports_wiped_count": true,
                // the `evict` op writes a durable `evicted:` row, loaded at boot
                "evicts_invalid_for_good": true,
                "evict_op": true,
                "eviction_survives_rebuild": true,
                "content_addressed_block_ids": true,
                // the engine does not rekey legacy rows at boot (no compactToContentIds)
                "rekeys_legacy_rows_on_boot": false,
                "requires_typed_anchors": true,
                "rebuild_counts_untyped": true,
                "rebuild_is_content_addressed": true,
                "apply_canonical_accepts_untyped": true,
                "appends_canonical": true,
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
        if op == "append_canonical" {
            let f = |k: &str| req.get(k).map_or_else(|| "undefined".to_string(), template);
            return Ok(format!(
                "{op}:{}:{}:{}:{}",
                f("gen"),
                f("since"),
                f("to_seq"),
                f("to_root")
            ));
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
                        if op == "rebuild_ledger" {
                            // the same set over the same ledger: the cursor is the one this set names. The row
                            // is written under the state lock, so no write can start until it lands.
                            match cursor_from_rebuild(req) {
                                None => r["canon_cursor"] = cursor_view(st.cursor.as_ref()),
                                Some(c) => {
                                    r["canon_cursor"] = cursor_view(Some(&c));
                                    let row = c.clone();
                                    r["canon_cursor_stored"] = json!(self
                                        .run(move |s| s.store_cursor(Some(&row)))
                                        .unwrap_or(false));
                                    st.cursor = Some(c);
                                }
                            }
                        }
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
            "rebuild_ledger" => self.rebuild_ledger(req),
            "append_canonical" => self.append_canonical(req),
            "apply_canonical" => self.apply_canonical(req),
            "apply_backfill" => self.apply_backfill(),
            "evict" => self.evict(req),
            _ => json!({ "ok": false, "error": "unknown op" }),
        };
        // the write's last step: the reading of what it left, taken while it still holds the lock
        let settled = self.chain();
        let applied = r["ok"] == json!(true) && (op == "apply_canonical" || op == "rebuild_ledger");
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

    /// `rebuild_ledger {anchors, gen?, root?}`: rebuild the cube ledger and the tree from the canonical set, and
    /// take the cursor the set names.
    fn rebuild_ledger(&self, req: &Value) -> Value {
        let anchors = req["anchors"].as_array().cloned().unwrap_or_default();
        if anchors.is_empty() {
            return json!({ "ok": false, "error": "rebuild_ledger requires anchors[]" });
        }
        // whatever happens below, the old position no longer describes this ledger
        self.lock().cursor = None;
        let req = req.clone();
        let r = self.run(move |s| -> Result<(Value, Option<Value>), String> {
            s.clear_cursor()?;
            let all = Value::Array(anchors);
            let ledger = {
                let Stores { xvsm, ledger, .. } = &mut *s;
                let mut hook = |e: &mut Value| {
                    xvsm.handle_cube_complete(e);
                };
                ledger.rebuild(&all, &mut hook)?
            };
            if truthy(ledger.get("refused")) {
                let mut out = Map::new();
                out.insert("ok".into(), json!(false));
                out.insert("error".into(), ledger["reason"].clone());
                if let Value::Object(m) = ledger {
                    out.extend(m);
                }
                return Ok((Value::Object(out), None));
            }
            let (kept, _) = s.drop_evicted(all.as_array().map_or(&[][..], Vec::as_slice));
            let st = s
                .xvsm
                .rebuild_from_canonical(&Value::Array(kept), now_ms() as f64);
            let state_root = st.state_root.filter(|r| !r.is_empty());
            s.counts = None;
            let cursor = state_root.as_ref().and_then(|_| cursor_from_rebuild(&req));
            let stored = s.store_cursor(cursor.as_ref());
            let mut out = Map::new();
            out.insert("ok".into(), json!(true));
            if let Value::Object(m) = ledger {
                out.extend(m);
            }
            out.insert("state_root".into(), json!(state_root));
            out.insert("canon_cursor".into(), cursor_view(cursor.as_ref()));
            out.insert("canon_cursor_stored".into(), json!(stored));
            Ok((Value::Object(out), cursor))
        });
        match r {
            Ok(Ok((out, cursor))) => {
                if out["ok"] == json!(true) {
                    let mut st = self.lock();
                    st.cursor = cursor;
                    st.faces_sealed = out["faces_sealed"].as_u64().unwrap_or(0);
                }
                out
            }
            Ok(Err(e)) | Err(e) => json!({ "ok": false, "error": e }),
        }
    }

    /// `append_canonical {gen, since, prev_root?, to_seq?, to_root?, anchors}`: extend both stores by a journal
    /// delta, only when it extends exactly the set this node holds; anything else answers `reset` and touches
    /// nothing.
    fn append_canonical(&self, req: &Value) -> Value {
        let cur = self.lock().cursor.clone();
        let view = cursor_view(cur.as_ref());
        let reset = |reason: String| {
            json!({
                "ok": false, "reset": true, "reason": reason,
                "error": format!("append refused: {reason} — send the full set (rebuild_ledger with gen and root)"),
                "canon_cursor": view,
            })
        };
        let Some(c) = cur.clone() else {
            return reset("this node holds no canonical cursor (no full rebuild with a numbering since it booted)".into());
        };
        let cgen = c["gen"].as_str().unwrap_or("").to_string();
        let rgen = match req.get("gen") {
            None | Some(Value::Null) => String::new(),
            Some(v) => template(v),
        };
        if rgen != cgen {
            let shown = req
                .get("gen")
                .map_or_else(|| "undefined".to_string(), template);
            return reset(format!(
                "gen {shown} is not the numbering this node holds ({cgen})"
            ));
        }
        let since = match req.get("since").and_then(number) {
            Some(x) if x.is_finite() && x.fract() == 0.0 && x >= 0.0 => x,
            _ => return reset("since must be a non-negative integer".into()),
        };
        let cur_seq = c["seq"].as_f64().unwrap_or(0.0);
        let cur_root = c["root"].as_str().unwrap_or("").to_string();
        let to_root = req["to_root"].as_str().map(str::to_lowercase);
        if since < cur_seq {
            if req.get("to_seq").and_then(number) == Some(cur_seq)
                && to_root.as_deref() == Some(cur_root.as_str())
            {
                return json!({ "ok": true, "unchanged": true, "appended": 0, "canon_cursor": view });
            }
            return json!({
                "ok": false, "stale": true,
                "reason": format!("since {} is behind this node's cursor {}", num_text(since), num_text(cur_seq)),
                "error": format!("stale delta: this node is at seq {}", num_text(cur_seq)),
                "canon_cursor": view,
            });
        }
        if since > cur_seq {
            return reset(format!(
                "since {} is past this node's cursor {} — the rows between are missing",
                num_text(since),
                num_text(cur_seq)
            ));
        }
        if let Some(p) = req["prev_root"].as_str() {
            if p.to_lowercase() != cur_root {
                return reset("prev_root is not the root this node holds".into());
            }
        }
        let anchors = match &req["anchors"] {
            Value::Array(a) => a.clone(),
            _ => Vec::new(),
        };
        let n = anchors.len();
        let all = Value::Array(anchors);
        let v = verify_canon_run(&all, &cur_root, cur_seq);
        if v["ok"] != json!(true) {
            return reset(template(&v["reason"]));
        }
        let vroot = v["root"].as_str().unwrap_or("").to_string();
        if let Some(tr) = to_root.as_deref().filter(|t| !t.is_empty()) {
            if tr != vroot {
                let p16 = |x: &str| x.chars().take(16).collect::<String>();
                return reset(format!(
                    "the delta's rows chain to {}…, not to_root {}…",
                    p16(&vroot),
                    p16(tr)
                ));
            }
        }
        let to_seq = v["to_seq"].as_f64().unwrap_or(cur_seq);
        if let Some(ts) = req.get("to_seq").filter(|t| !t.is_null()) {
            if number(ts) != Some(to_seq) {
                return reset(format!(
                    "to_seq {} does not match the {n} row(s) sent",
                    template(ts)
                ));
            }
        }
        enum Out {
            Done(Value, Value, u64),
            Reset(String),
        }
        let gen = cgen.clone();
        let r = self.run(move |s| -> Result<Out, String> {
            // the in-memory cursor stays where it is until both stores have taken the delta
            s.clear_cursor()?;
            let ledger = {
                let Stores { xvsm, ledger, .. } = &mut *s;
                let mut hook = |e: &mut Value| {
                    xvsm.handle_cube_complete(e);
                };
                ledger.append(&all, &mut hook)?
            };
            let (kept, _) = s.drop_evicted(all.as_array().map_or(&[][..], Vec::as_slice));
            let st = s.xvsm.append_canonical(&Value::Array(kept), now_ms() as f64);
            if !st.started {
                return Ok(Out::Reset(
                    st.error
                        .filter(|e| !e.is_empty())
                        .unwrap_or_else(|| "the state tree could not be extended".into()),
                ));
            }
            let cursor = json!({ "gen": gen, "seq": to_seq as u64, "root": vroot, "at": iso8601_ms(now_ms()) });
            let stored = s.store_cursor(Some(&cursor));
            if let Some((_, b, c)) = s.counts.as_mut() {
                *b += ledger["persisted_new"].as_u64().unwrap_or(0);
                *c += ledger["cubes_new"].as_u64().unwrap_or(0);
            }
            let faces = ledger["faces_sealed"].as_u64().unwrap_or(0);
            let mut out = Map::new();
            out.insert("ok".into(), json!(true));
            if let Value::Object(m) = ledger {
                out.extend(m);
            }
            out.insert("state_root".into(), json!(st.state_root));
            out.insert("forgot".into(), json!(st.forgot));
            out.insert("canon_cursor".into(), cursor_view(Some(&cursor)));
            out.insert("canon_cursor_stored".into(), json!(stored));
            Ok(Out::Done(Value::Object(out), cursor, faces))
        });
        match r {
            Ok(Ok(Out::Done(out, cursor, faces))) => {
                let mut st = self.lock();
                st.cursor = Some(cursor);
                st.faces_sealed += faces;
                out
            }
            Ok(Ok(Out::Reset(reason))) => {
                self.lock().cursor = None;
                reset(reason)
            }
            Ok(Err(e)) | Err(e) => json!({ "ok": false, "error": e }),
        }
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
                let r = s.ledger.evict(&content, &reason, &iso8601_ms(now_ms()));
                let gone = r["evicted"] == json!(true);
                let rows = r["rows_deleted"].as_u64().unwrap_or(0);
                entry["evicted"] = json!(gone);
                entry["block_deleted"] = json!(rows);
                if gone {
                    s.evicted
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(content.clone());
                    evicted += 1;
                    blocks_deleted += rows;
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
            let rows = match range(&mut s.ledger.kv.0.borrow_mut(), b"block:", b"block;") {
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
            let mem = (
                s.ledger.blocks_len(),
                s.ledger.cubes_len(),
                s.ledger.faces_in_memory(),
                s.ledger.pool_len(),
            );
            (
                root,
                stats.total_transactions,
                stats.total_diffs,
                blocks,
                cubes,
                mem,
            )
        });
        let (state_root, applied, diffs, blocks, cubes, mem) = match read {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let (faces_sealed, cursor) = {
            let st = self.lock();
            (st.faces_sealed, st.cursor.clone())
        };
        let pool = self
            .mempool
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let stats = pool.as_ref().map(|p| p["stats"].clone());
        let n = |k: &str| stats.as_ref().and_then(|s| s[k].as_u64()).unwrap_or(0);
        let tx_count = n("raw") + n("processing") + n("final");
        let stmt_mempool = stats.as_ref().map_or(
            Value::Null,
            |_| json!({ "raw": n("raw"), "processing": n("processing"), "final": n("final") }),
        );
        let completed = pool
            .as_ref()
            .map_or(json!(0), |p| p["validations_completed"].clone());
        let recent_tx = pool.as_ref().map_or(json!([]), |p| p["recent_tx"].clone());
        let cube_curve = json!({
            "blocks_in_memory": mem.0,
            "cubes_in_memory": mem.1,
            "faces_in_memory": mem.2,
            "pooled_blocks": mem.3,
            "blocks_persisted": blocks,
            "cubes_persisted": cubes,
            "faces_sealed_since_boot": faces_sealed,
            "validations_completed": completed,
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
            "mempool": stmt_mempool,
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
            "mempool": stats.unwrap_or(Value::Null),
            "applied_tx_count": applied,
            "state_diffs": diffs,
            "cube_curve": cube_curve,
            "recent_tx": recent_tx,
            "versions": running_versions(),
            "build": build_digest(),
            "suspended": Value::Null,
            "canon_cursor": cursor_view(cursor.as_ref()),
            "perf": { "cpu_ms": cpu_ms(), "verify": mayo::verify_stats() },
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

/// A number as a JS template literal prints it.
fn num_text(x: f64) -> String {
    jsjson::number_to_string(x)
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
