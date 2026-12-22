//! The node's transaction pipeline (`packages/core/index.js` with `@xmbl/consensus`): the five-stage mempool at
//! `<data_dir>/xpc/mempool`, the validation worker (role `validate`), the lead's finalize and seal (role `lead`),
//! and the control-socket ops over them: `submit_tx`, `submit_batch` and `validations`.
//!
//! One thread owns the mempool store and the [`Node`]: gossip from peers, a control socket's submit and the timers
//! all run there, one at a time, as the JS event loop runs them. A lead's seal runs on the ledger thread
//! ([`LedgerOps::seal`]), so a long `rebuild_ledger` holds back sealing but never ingress. After every step the
//! queued gossip goes out on `consensus:raw_tx` and the mempool reading `chain` reports is refreshed.
//!
//! A tx's signer key resolves as the JS `keyOf` does: this node's own, else a key a signed raw tx carried for its
//! signer (kept only when it derives to the tx's `from`), else the key in that peer's presence. The lead set is
//! every live peer with `roles.lead` (this node too when it leads), narrowed by `XPC_LEAD_ALLOWLIST`; no live lead
//! leaves this node as its own.
//!
//! The timers are the JS ones: the stranded-recovery sweep (`XPC_RECOVERY_SWEEP_MS`, at most
//! `XPC_RECOVERY_MAX_PASSES`, re-armed when the lead set changes), `drainInvalid` at 20, 60 and 180 s, the
//! abandoned-tx reaper, the mempool bound (`XPC_MEMPOOL_MAX` raw txs, evicting only those older than
//! `XPC_RETRY_MAX_AGE_MS`) and the finalized-tier sweep.
use crate::ledger_ops::{LdbKv, LedgerOps};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::gossip::{Gossip, PeerRegistry, TOPIC};
use xmbl_consensus::mempool::{env_num, Clock, MempoolConfig};
use xmbl_consensus::node::{Node, Sealer};
use xmbl_consensus::signer_keys::SignerKeys;
use xmbl_consensus::workflow::{Hooks, Options, Workflow};
use xmbl_cubic_ledger::tx_validator::micromine_tx;
use xmbl_identity::tx::{sign_transaction, verify_transaction};
use xmbl_networking::net::NetNode;
use xmbl_storage_compute::net::now_ms;

/// `SUBMIT_TIMEOUT_MS`.
const SUBMIT_TIMEOUT_MS: u64 = 5000;
/// `SUBMIT_BATCH_MAX`.
const SUBMIT_BATCH_MAX: usize = 500;
/// The validations `validations` keeps (`recentValidations`).
const RECENT_VALIDATIONS: usize = 50;
/// The gossip and submits queued for the consensus thread; past this a peer's message is dropped.
const QUEUE: usize = 8192;

/// The ops this module answers.
pub const OPS: [&str; 3] = ["submit_tx", "submit_batch", "validations"];

type Keys = Arc<Mutex<SignerKeys<fn(&str) -> Option<String>>>>;

/// The signer-key lookup both the workflow and the seal use (`keyOf`).
#[derive(Clone)]
pub struct KeyOf {
    me: String,
    my_key: Option<String>,
    signers: Keys,
    registry: Arc<Mutex<PeerRegistry>>,
}

impl KeyOf {
    /// The public key for `address`.
    pub fn get(&self, address: &str) -> Option<String> {
        if address == self.me {
            return self.my_key.clone();
        }
        if let Some(k) = self
            .signers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(address)
        {
            return Some(k.to_string());
        }
        self.registry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peers
            .get(address)
            .and_then(|p| p.public_key.clone())
    }

    /// `SignerKeys.learn`: keep `key` for `address` only when it derives to it.
    pub fn learn(&self, address: &str, key: &str) -> bool {
        self.signers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .learn(address, key)
    }
}

/// `liveLeadsFrom`: every live peer with `roles.lead`, this node when it leads, narrowed by
/// `XPC_LEAD_ALLOWLIST`; this node alone when that leaves no one. Sorted.
fn live_leads(me: &str, leads: bool, registry: &Arc<Mutex<PeerRegistry>>) -> Vec<String> {
    let ttl = env_num("XPC_PRESENCE_TTL_MS")
        .filter(|v| *v > 0.0)
        .unwrap_or(20000.0)
        .max(8000.0) as u64;
    let allow: Option<Vec<String>> = std::env::var("XPC_LEAD_ALLOWLIST").ok().and_then(|v| {
        let l: Vec<String> = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        (!l.is_empty()).then_some(l)
    });
    let allowed = |a: &str| allow.as_ref().map_or(true, |l| l.iter().any(|x| x == a));
    let mut out: Vec<String> = Vec::new();
    if leads && allowed(me) {
        out.push(me.to_string());
    }
    let now = now_ms();
    let reg = registry.lock().unwrap_or_else(|p| p.into_inner());
    for (addr, p) in reg.peers.iter() {
        if addr != me
            && p.roles.get("lead") == Some(&json!(true))
            && now.saturating_sub(p.last_seen) < ttl
            && allowed(addr)
        {
            out.push(addr.clone());
        }
    }
    if out.is_empty() {
        out.push(me.to_string());
    }
    out.sort();
    out
}

/// The lead's seal: `addSealedBatch([tx])` on the ledger thread, checking the signer's key.
struct LedgerSeal {
    ledger: Arc<LedgerOps>,
    keys: KeyOf,
}

impl Sealer for LedgerSeal {
    fn seal(&mut self, tx: &Value, vt: Option<&Value>) -> Result<usize, String> {
        let keys = self.keys.clone();
        let check = move |t: &Value| -> Option<bool> {
            let pk = keys.get(t.get("from")?.as_str()?)?;
            Some(verify_transaction(t, &pk, None))
        };
        self.ledger.seal(tx.clone(), vt.cloned(), check)
    }
}

enum Msg {
    Gossip(Value),
    Submit(Vec<Value>, mpsc::Sender<Vec<Option<String>>>),
}

/// The handle the daemon keeps.
pub struct Consensus {
    queue: SyncSender<Msg>,
    keys: KeyOf,
    address: String,
    public_key: Option<String>,
    secret_key: Option<String>,
    recent: Arc<Mutex<VecDeque<Value>>>,
}

/// What [`Consensus::start`] needs.
pub struct Config {
    pub dir: PathBuf,
    pub address: String,
    pub public_key: Option<String>,
    pub secret_key: Option<String>,
    pub validates: bool,
    pub leads: bool,
}

impl Consensus {
    /// Open the mempool under `<dir>/xpc/mempool` and start the consensus thread.
    pub fn start(
        cfg: Config,
        ledger: Arc<LedgerOps>,
        registry: Arc<Mutex<PeerRegistry>>,
        net: NetNode,
    ) -> Result<Consensus, String> {
        let keys = KeyOf {
            me: cfg.address.clone(),
            my_key: cfg.public_key.clone(),
            signers: Arc::new(Mutex::new(SignerKeys::new())),
            registry: registry.clone(),
        };
        let (queue, rx) = mpsc::sync_channel::<Msg>(QUEUE);
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let (otx, orx) = mpsc::channel::<Result<(), String>>();
        let t = Thread {
            dir: cfg.dir.join("xpc").join("mempool"),
            address: cfg.address.clone(),
            public_key: cfg.public_key.clone(),
            validates: cfg.validates,
            leads: cfg.leads,
            keys: keys.clone(),
            registry,
            ledger,
            net,
            recent: recent.clone(),
        };
        std::thread::Builder::new()
            .name("xmbl-consensus".into())
            .spawn(move || t.run(rx, otx))
            .map_err(|e| e.to_string())?;
        orx.recv()
            .map_err(|_| "the consensus thread stopped while opening".to_string())??;
        Ok(Consensus {
            queue,
            keys,
            address: cfg.address,
            public_key: cfg.public_key,
            secret_key: cfg.secret_key,
            recent,
        })
    }

    /// A consensus message a peer sent: learn a signed raw tx's carried key, then hand it to the thread.
    pub fn gossip(&self, g: Gossip) {
        let m = match g {
            Gossip::RawTx {
                leader_id,
                tx,
                leaders,
                signer_key,
            } => {
                if let (Some(k), Some(from)) = (
                    signer_key.as_deref(),
                    tx.get("from").and_then(Value::as_str),
                ) {
                    if xmbl_consensus::js::truthy(tx.get("sig")) {
                        self.keys.learn(from, k);
                    }
                }
                json!({ "type": "raw_tx", "leaderId": leader_id, "tx": tx,
                        "leaders": leaders.unwrap_or(Value::Null) })
            }
            Gossip::ValidationReport {
                raw_tx_id,
                task_id,
                validator_id,
                timestamp,
            } => json!({ "type": "validation_report", "rawTxId": raw_tx_id, "taskId": task_id,
                         "validatorId": validator_id, "timestamp": timestamp }),
            _ => return,
        };
        let _ = self.queue.try_send(Msg::Gossip(m));
    }

    /// `core.submitTransaction`'s typing and signing: a content-addressed datum as it is, a tx with an xid signed
    /// as it is, anything else micromined with this node as `from`, then signed.
    fn prepare(&self, tx: &Value) -> Result<Value, String> {
        let xid = tx.get("xid").and_then(Value::as_str);
        let content_addressed = xid.is_some_and(|x| {
            let b = x.as_bytes();
            b.len() >= 2 && b[0] == b'0' && b[1].is_ascii_digit()
        }) && tx.get("from").is_some_and(Value::is_array);
        if content_addressed {
            return Ok(tx.clone());
        }
        let typed = if xid.is_some() {
            tx.clone()
        } else {
            let mut t = tx.clone();
            t["from"] = json!(self.address);
            micromine_tx(&t)?
        };
        let (Some(pk), Some(sk)) = (&self.public_key, &self.secret_key) else {
            return Err("this node cannot sign (see the signing op): only a content-addressed tx is admitted"
                .into());
        };
        sign_transaction(&typed, pk, sk)
    }

    /// Submit prepared txs on the consensus thread: each one's raw tx id, `None` when ingress refused it.
    fn submit(&self, txs: Vec<Value>, label: &str) -> Result<Vec<Option<String>>, String> {
        let (tx, rx) = mpsc::channel();
        match self.queue.try_send(Msg::Submit(txs, tx)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(format!("{label}: the consensus queue is full"))
            }
            Err(TrySendError::Disconnected(_)) => return Err("the consensus thread is gone".into()),
        }
        rx.recv_timeout(Duration::from_millis(SUBMIT_TIMEOUT_MS))
            .map_err(|_| format!("{label} timed out"))
    }

    /// Answer one of [`OPS`].
    pub fn handle(&self, req: &Value) -> Value {
        match req["op"].as_str().unwrap_or("") {
            "submit_tx" => {
                let tx = Some(&req["params"]["tx"])
                    .filter(|t| xmbl_consensus::js::truthy(Some(t)))
                    .unwrap_or(&req["tx"]);
                if !tx.is_object() {
                    return json!({ "ok": false, "error": "submit_tx requires a tx object" });
                }
                let prepared = match self.prepare(tx) {
                    Ok(p) => p,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                match self.submit(vec![prepared], "submit_tx") {
                    Ok(ids) => match ids.into_iter().next().flatten() {
                        Some(id) => json!({ "ok": true, "tx_id": id }),
                        None => rejected_at_ingress(),
                    },
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            }
            "submit_batch" => {
                let txs = req["params"]["txs"]
                    .as_array()
                    .or_else(|| req["txs"].as_array());
                let Some(txs) = txs else {
                    return json!({ "ok": false, "error": "submit_batch requires params.txs[]" });
                };
                if txs.len() > SUBMIT_BATCH_MAX {
                    return json!({ "ok": false, "error": format!("submit_batch capped at {SUBMIT_BATCH_MAX} txs per call (got {})", txs.len()) });
                }
                let mut results: Vec<Value> = vec![Value::Null; txs.len()];
                let mut prepared = Vec::new();
                let mut at = Vec::new();
                for (i, tx) in txs.iter().enumerate() {
                    if !tx.is_object() {
                        results[i] =
                            json!({ "ok": false, "tx_id": null, "error": "not a tx object" });
                        continue;
                    }
                    match self.prepare(tx) {
                        Ok(p) => {
                            prepared.push(p);
                            at.push(i);
                        }
                        Err(e) => {
                            results[i] = json!({ "ok": false, "tx_id": null, "error": e });
                        }
                    }
                }
                if !prepared.is_empty() {
                    match self.submit(prepared, "submit_batch") {
                        Ok(ids) => {
                            for (i, id) in at.iter().zip(ids) {
                                results[*i] = match id {
                                    Some(id) => json!({ "ok": true, "tx_id": id }),
                                    None => rejected_at_ingress(),
                                };
                            }
                        }
                        Err(e) => {
                            for i in at {
                                results[i] = json!({ "ok": false, "tx_id": null, "error": e });
                            }
                        }
                    }
                }
                let accepted = results.iter().filter(|r| r["ok"] == json!(true)).count();
                let failed = results.len() - accepted;
                json!({ "ok": failed == 0, "accepted": accepted, "failed": failed,
                        "total": results.len(), "results": results })
            }
            "validations" => {
                let r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
                json!({ "ok": true, "validations": r.iter().rev().cloned().collect::<Vec<_>>() })
            }
            _ => json!({ "ok": false, "error": "unknown op" }),
        }
    }
}

fn rejected_at_ingress() -> Value {
    json!({
        "ok": false,
        "tx_id": null,
        "error": "rejected at ingress — the node admitted no transaction",
        "hint": "xpc.submitTransaction returns null when the tx is unsigned, its signature does not verify, its anchor is malformed, or its user is unresolvable; see the node log for the ingress-guard line naming which",
    })
}

fn env_ms(name: &str, default: f64) -> f64 {
    env_num(name).filter(|v| *v > 0.0).unwrap_or(default)
}

/// The consensus thread's state.
struct Thread {
    dir: PathBuf,
    address: String,
    public_key: Option<String>,
    validates: bool,
    leads: bool,
    keys: KeyOf,
    registry: Arc<Mutex<PeerRegistry>>,
    ledger: Arc<LedgerOps>,
    net: NetNode,
    recent: Arc<Mutex<VecDeque<Value>>>,
}

/// One timer: when it next fires (ms since boot), `None` when off.
struct Timers {
    recovery: Option<f64>,
    recovery_passes: u32,
    lead_watch: f64,
    leads_seen: Vec<String>,
    drains: VecDeque<f64>,
    reap: f64,
    bound: f64,
    finalized: f64,
}

fn open_kv(dir: &Path) -> Result<LdbKv, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let opts = rusty_leveldb::Options {
        compressor: 1,
        ..rusty_leveldb::Options::default()
    };
    let db = rusty_leveldb::DB::open(dir, opts)
        .map_err(|e| format!("mempool {}: {e}", dir.display()))?;
    Ok(LdbKv(RefCell::new(db)))
}

impl Thread {
    fn run(self, rx: mpsc::Receiver<Msg>, opened: mpsc::Sender<Result<(), String>>) {
        let kv = match open_kv(&self.dir) {
            Ok(k) => k,
            Err(e) => {
                let _ = opened.send(Err(e));
                return;
            }
        };
        let clock: Clock = Arc::new(|| now_ms() as f64);
        let resolve_keys = self.keys.clone();
        let (me, leads, reg) = (self.address.clone(), self.leads, self.registry.clone());
        let hooks = Hooks {
            resolve: Some(Box::new(move |a: &str| resolve_keys.get(a))),
            verify: Box::new(|tx: &Value, pk: &str| verify_transaction(tx, pk, None)),
            live: Box::new(move || live_leads(&me, leads, &reg)),
        };
        let wf = Workflow::open(
            kv,
            MempoolConfig::from_env(),
            Options::from_env(self.leads),
            hooks,
            clock.clone(),
        );
        let ready = wf.ready().to_json();
        let mut seal = LedgerSeal {
            ledger: self.ledger.clone(),
            keys: self.keys.clone(),
        };
        let mut node = Node::new(
            wf,
            &self.address,
            self.public_key.clone(),
            self.validates,
            self.leads,
            clock,
            &mut seal,
        );
        eprintln!(
            "xmbl-node: consensus up (validate={}, lead={}): {ready}",
            self.validates, self.leads
        );
        let _ = opened.send(Ok(()));
        let start = now_ms() as f64;
        let elapsed = || now_ms() as f64 - start;
        let mut completed: u64 = 0;
        let recovery_ms = env_ms("XPC_RECOVERY_SWEEP_MS", 15000.0);
        let max_passes = env_ms("XPC_RECOVERY_MAX_PASSES", 40.0) as u32;
        let max_per_pass = env_ms("XPC_RECOVERY_MAX_PER_PASS", 2000.0) as usize;
        let abandon_ms = env_ms("XPC_RETRY_MAX_AGE_MS", 300000.0).max(1000.0);
        let reap_every = env_ms("XPC_REAP_SWEEP_MS", 6.0 * 3_600_000.0).max(60000.0);
        let reap_age = env_ms("XPC_REAP_AGE_MS", 7.0 * 86_400_000.0).max(abandon_ms * 10.0);
        let bound_every = env_ms("XPC_BOUND_SWEEP_MS", 15000.0).max(1000.0);
        let lite = std::env::var("XMBL_LITE").as_deref() == Ok("1");
        let bound_max =
            env_ms("XPC_MEMPOOL_MAX", if lite { 1000.0 } else { 5000.0 }).max(100.0) as usize;
        let finalized_every = node.wf.mempool.cfg.ttl_ms.clamp(1.0, 15000.0);
        let mut t = Timers {
            recovery: Some(recovery_ms),
            recovery_passes: 0,
            lead_watch: 5000.0,
            leads_seen: live_leads(&self.address, self.leads, &self.registry),
            drains: VecDeque::from([20000.0, 60000.0, 180000.0]),
            reap: 60000.0,
            bound: 20000.0,
            finalized: finalized_every,
        };
        self.after(&mut node, &mut completed);
        loop {
            let next = [
                t.recovery.unwrap_or(f64::MAX),
                t.lead_watch,
                t.drains.front().copied().unwrap_or(f64::MAX),
                t.reap,
                t.bound,
                t.finalized,
            ]
            .into_iter()
            .fold(f64::MAX, f64::min);
            let wait = (next - elapsed()).clamp(0.0, 60000.0) as u64;
            match rx.recv_timeout(Duration::from_millis(wait)) {
                Ok(Msg::Gossip(m)) => node.recv(&m, &mut seal),
                Ok(Msg::Submit(txs, reply)) => {
                    let ids: Vec<Option<String>> = txs
                        .iter()
                        .map(|tx| {
                            let id = node.submit(tx, &mut seal)["id"].as_str().map(String::from);
                            if id.is_none() {
                                eprintln!(
                                    "[XPC-INGRESS] refused a local tx: {}",
                                    refusal(&node.wf, tx)
                                );
                            }
                            id
                        })
                        .collect();
                    let _ = reply.send(ids);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = elapsed();
            if t.recovery.is_some_and(|at| now >= at) {
                t.recovery_passes += 1;
                node.wf.drain_invalid();
                let n = node.wf.recover_stranded(max_per_pass);
                let p = node.wf.promote_satisfied();
                node.settle(&mut seal);
                t.recovery = if (n == 0 && p == 0) || t.recovery_passes >= max_passes {
                    None
                } else {
                    Some(now + recovery_ms)
                };
            }
            if now >= t.lead_watch {
                t.lead_watch = now + 5000.0;
                let live = live_leads(&self.address, self.leads, &self.registry);
                if live != t.leads_seen {
                    t.leads_seen = live;
                    if t.recovery.is_none() {
                        t.recovery_passes = 0;
                        t.recovery = Some(now + recovery_ms);
                    }
                }
            }
            if t.drains.front().is_some_and(|at| now >= *at) {
                t.drains.pop_front();
                node.wf.drain_invalid();
                node.settle(&mut seal);
            }
            if now >= t.reap {
                t.reap = now + reap_every;
                node.wf.reap_abandoned(reap_age);
                node.settle(&mut seal);
            }
            if now >= t.bound {
                t.bound = now + bound_every;
                bound(&mut node.wf, bound_max, abandon_ms);
            }
            if now >= t.finalized {
                t.finalized = now + finalized_every;
                node.wf.mempool.sweep_finalized(now_ms() as f64);
            }
            self.after(&mut node, &mut completed);
        }
        let kv = node.wf.into_kv();
        let _ = kv.0.borrow_mut().flush();
    }

    /// Send the queued gossip, record the worker's completed validations, and refresh the `chain` reading.
    fn after(&self, node: &mut Node<LdbKv>, completed: &mut u64) {
        for m in node.outbox.drain(..) {
            if let Ok(bytes) = serde_json::to_vec(&m) {
                let _ = futures::executor::block_on(self.net.publish(TOPIC, bytes));
            }
        }
        node.events.clear();
        if !node.validations.is_empty() {
            let mut r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
            for v in node.validations.drain(..) {
                *completed += 1;
                r.push_back(json!({ "tx_id": v["rawTxId"], "task_id": v["taskId"],
                    "validator": self.address, "ts": now_ms(), "count": v["count"], "required": v["required"] }));
                while r.len() > RECENT_VALIDATIONS {
                    r.pop_front();
                }
            }
        }
        let wf = &node.wf;
        let mut recent: Vec<Value> = wf
            .mempool
            .raw
            .values()
            .flat_map(|m| m.iter())
            .map(|(id, e)| {
                json!({ "id": id, "type": e["txData"].get("type").cloned().unwrap_or(Value::Null),
                        "timestamp": e.get("txTimestamp").cloned().unwrap_or(Value::Null) })
            })
            .collect();
        recent.sort_by(|a, b| {
            let (x, y) = (
                a["timestamp"].as_f64().unwrap_or(0.0),
                b["timestamp"].as_f64().unwrap_or(0.0),
            );
            y.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal)
        });
        recent.truncate(20);
        self.ledger.set_mempool(json!({
            "stats": wf.stats(),
            "recent_tx": recent,
            "validations_completed": *completed,
        }));
    }
}

/// Which ingress guard refused `tx`.
fn refusal(wf: &Workflow<LdbKv>, tx: &Value) -> String {
    if let Err(e) = xmbl_consensus::validate::validate_for_consensus(tx) {
        return format!("stage {}: {}", e.stage, e.reason);
    }
    if wf.is_positively_invalid(tx) {
        return "its signature does not verify under its sender's key".into();
    }
    "its user is unresolvable, or it is already pooled or tombstoned".into()
}

/// `_startMempoolBound`'s sweep: over `max` raw txs, evict those older than `abandon_ms` until under it (all
/// oldest-first with `XPC_BOUND_FORCE=1`), from the map and the store, tombstoned so gossip does not re-add them.
fn bound(wf: &mut Workflow<LdbKv>, max: usize, abandon_ms: f64) {
    let count = wf.mempool.raw_count();
    if count <= max {
        return;
    }
    let over = count - max;
    let now = now_ms() as f64;
    let force = std::env::var("XPC_BOUND_FORCE").as_deref() == Ok("1");
    let mut victims: Vec<(String, String)> = Vec::new();
    if force {
        let mut cand: Vec<(String, String, f64)> = wf
            .mempool
            .raw
            .iter()
            .flat_map(|(l, m)| {
                m.iter().map(move |(id, e)| {
                    (
                        l.clone(),
                        id.clone(),
                        e["txTimestamp"].as_f64().unwrap_or(0.0),
                    )
                })
            })
            .collect();
        cand.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
        victims.extend(cand.into_iter().take(over).map(|(l, i, _)| (l, i)));
    } else {
        'outer: for (l, m) in wf.mempool.raw.iter() {
            for (id, e) in m.iter() {
                let Some(ts) = e["txTimestamp"].as_f64() else {
                    continue;
                };
                if now - ts <= abandon_ms {
                    continue;
                }
                victims.push((l.clone(), id.clone()));
                if victims.len() >= over {
                    break 'outer;
                }
            }
        }
    }
    for (l, id) in &victims {
        if let Some(m) = wf.mempool.raw.get_mut(l) {
            m.shift_remove(id);
        }
        wf.mempool.tombstone(id);
        wf.delete_raw_tx(l, id);
    }
    if victims.is_empty() {
        eprintln!("[XPC-BOUND] sweep: pool {count} over cap {max} but nothing past {abandon_ms}ms — in flight, not leaking");
    } else {
        eprintln!(
            "[XPC-BOUND] sweep: pool {count} over cap {max} — evicted {} abandoned (now {})",
            victims.len(),
            wf.mempool.raw_count()
        );
    }
}
