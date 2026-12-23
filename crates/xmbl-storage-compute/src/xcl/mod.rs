//! XCL smart contracts: the Rust port of `packages/contracts` `ContractHost` (src/xcl/contract-host.js) and its
//! placement (src/xcl/placement.js), executed in a wasmi sandbox ([`run`]).
//!
//! A contract is content-addressed (`xc1_` + sha256 of its module) and placed on a cube plane derived from its id.
//! A call runs as a transaction of frames: the entry frame, then every message a frame sends, drained FIFO up to a
//! frame cap. Frames read committed state overlaid with the transaction's own writes; nothing reaches committed
//! state until the cascade finished and the UTXO value it moved is conserved. Then spend markers, created UTXOs and
//! state writes are applied in the JS order, as one batch.
//!
//! A `gated` contract runs only for a call whose delegation presentation (`opts.auth`) the host's authorizer
//! ([`xmbl_identity::delegation::Authorize`], e.g. `Authorizer`) accepts with the contract's function as the action;
//! with no authorizer set, its calls fail closed, as in JS. Every capability host is carried (crypto, zk, he, fhe,
//! air).
mod fhe;
pub mod js;
mod run;

pub use js::{JsOut, JsVal};
pub use run::{run_job, JobError, JobRun, Limits, FUEL_PER_MS};

use num_bigint::BigInt;
use num_traits::Zero;
use run::{Abis, Stage, W};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// The committed state a contract host reads and writes: the node's Verkle state machine.
pub trait ContractState {
    /// The committed value at `key`, if any (`state.get`).
    fn get(&self, key: &str) -> Option<Value>;
    /// Commit every entry, in order, as one diff.
    fn insert_all(&mut self, entries: Vec<(String, Value)>);
    /// The state root after the last commit (`state.getRoot()`).
    fn root(&mut self) -> String;
}

/// An in-memory [`ContractState`] (`InMemoryState`), for tests and tools.
#[derive(Default)]
pub struct MemoryState(pub HashMap<String, Value>);

impl ContractState for MemoryState {
    fn get(&self, key: &str) -> Option<Value> {
        self.0.get(key).cloned()
    }
    fn insert_all(&mut self, entries: Vec<(String, Value)>) {
        self.0.extend(entries);
    }
    fn root(&mut self) -> String {
        String::new()
    }
}

pub fn slot_key(id: &str, slot: i32) -> String {
    format!("xcl/{id}/slot/{slot}")
}
pub fn byte_key(id: &str, hk: &str) -> String {
    format!("xcl/{id}/bkey/{hk}")
}
pub fn utxo_key(id: &str) -> String {
    format!("utxo:{id}")
}
pub fn spend_key(id: &str) -> String {
    format!("spend:{id}")
}

/// `callerTag(id)`: `parseInt(id.slice(0, 8), 16) | 0`, the i32 caller a messaged frame sees (0 for an `xc1_` id).
pub fn caller_tag(id: &str) -> i32 {
    let head: String = id.chars().take(8).collect();
    let digits: String = head
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if digits.is_empty() {
        return 0;
    }
    js::to_int32(u64::from_str_radix(&digits, 16).unwrap_or(0) as f64)
}

/// `contractId(bytes)`.
pub fn contract_id(bytes: &[u8]) -> String {
    format!("xc1_{}", hex::encode(Sha256::digest(bytes)))
}

/// `contractCoordinates(id)`: `{ cubeAddress, coordinates: [{x, y, z} × 3] }`, a non-collinear plane from the id.
pub fn contract_coordinates(id: &str) -> Value {
    let mut h = hex::encode(Sha256::digest(id.as_bytes()));
    for _ in 0..8 {
        let b =
            |i: usize| i64::from(u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)) % 3 - 1;
        let p: Vec<[i64; 3]> = (0..3)
            .map(|k| [b(k * 3), b(k * 3 + 1), b(k * 3 + 2)])
            .collect();
        let u = [p[1][0] - p[0][0], p[1][1] - p[0][1], p[1][2] - p[0][2]];
        let v = [p[2][0] - p[0][0], p[2][1] - p[0][1], p[2][2] - p[0][2]];
        let n = [
            u[1] * v[2] - u[2] * v[1],
            u[2] * v[0] - u[0] * v[2],
            u[0] * v[1] - u[1] * v[0],
        ];
        if n != [0, 0, 0] {
            let cube = format!("cube-{:x}", u32::from_str_radix(&h[..8], 16).unwrap_or(0));
            let pts: Vec<Value> = p
                .iter()
                .map(|q| json!({ "x": q[0], "y": q[1], "z": q[2] }))
                .collect();
            return json!({ "cubeAddress": cube, "coordinates": pts });
        }
        h = hex::encode(Sha256::digest(h.as_bytes()));
    }
    Value::Null
}

/// An insertion-ordered set (a JS `Set`).
#[derive(Clone, Debug, Default)]
pub struct OrderedSet<T: std::hash::Hash + Eq + Clone> {
    order: Vec<T>,
    seen: HashSet<T>,
}

impl<T: std::hash::Hash + Eq + Clone> OrderedSet<T> {
    pub fn add(&mut self, v: T) {
        if self.seen.insert(v.clone()) {
            self.order.push(v);
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.order.iter()
    }
    pub fn len(&self) -> usize {
        self.order.len()
    }
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// `deployOpts`: which calling convention the module uses and which host ABIs it may reach.
#[derive(Clone, Debug, Default)]
pub struct DeployOpts {
    pub gated: bool,
    pub byte_state: bool,
    pub word_abi: bool,
    pub crypto_host: bool,
    pub zk_host: bool,
    pub he_host: bool,
    pub fhe_host: bool,
    pub air_host: bool,
    pub utxo_host: bool,
    pub compose_host: bool,
    /// The ordered field names a word reader resolves a field index against (`fields.map(String)`).
    pub fields: Option<Vec<String>>,
}

impl DeployOpts {
    /// A JS `deployOpts` object, each flag taken by truthiness (`!!`), `fields` only if it is an array.
    pub fn from_json(o: &Value) -> Self {
        let t = |k: &str| crate::js::truthy(o.get(k));
        DeployOpts {
            gated: t("gated"),
            byte_state: t("byteState"),
            word_abi: t("wordAbi"),
            crypto_host: t("cryptoHost"),
            zk_host: t("zkHost"),
            he_host: t("heHost"),
            fhe_host: t("fheHost"),
            air_host: t("airHost"),
            utxo_host: t("utxoHost"),
            compose_host: t("composeHost"),
            fields: match o.get("fields") {
                Some(Value::Array(a)) => {
                    Some(a.iter().map(|v| crate::js::string(Some(v))).collect())
                }
                _ => None,
            },
        }
    }
}

/// A linked message target: `{ id, fn }`.
#[derive(Clone, Debug)]
pub struct Peer {
    pub id: String,
    pub func: String,
}

/// One deployed contract (an entry of `ContractHost.contracts`).
pub struct Contract {
    pub wasm: Vec<u8>,
    pub coordinates: Value,
    pub slots: OrderedSet<i32>,
    pub byte_keys: OrderedSet<String>,
    pub opts: DeployOpts,
    pub peers: Vec<Peer>,
    pub reads: Vec<(i32, i32)>,
    module: Option<wasmi::Module>,
}

/// A call's options (`opts` of `ContractHost.call`).
#[derive(Clone, Debug, Default)]
pub struct CallOpts {
    pub caller: i32,
    /// UTXO inputs presented to the entry frame (`String`-ed).
    pub inputs: Vec<String>,
    /// The staged signatures the crypto host verifies against (`opts.crypto`).
    pub crypto: Value,
    /// The additive-HE public parameters `{ n, q }` (`opts.he`).
    pub he: Value,
    /// The staged zk proof `{ opts?, proof, publicPoints }` (`opts.zk`), BigInts tagged.
    pub zk: Value,
    /// The staged AIR proof `{ statement, proof }` (`opts.air`).
    pub air: Value,
    /// The staged FHE ciphertexts and relinearization key `{ inputs, rlk }` (`opts.fhe`), BigInts tagged.
    pub fhe: Value,
    /// A delegation presentation (`opts.auth`: `{ grant, token, actionSig, nonce }`) for a gated contract; the host
    /// adds the call's function and arguments as the action.
    pub auth: Option<Value>,
    pub fee: BigInt,
    /// `opts.maxFrames || 64`.
    pub max_frames: usize,
    /// The whole call's wall-clock limit: past it between frames, the call fails as timed out.
    pub deadline: Option<Duration>,
}

/// A transaction-level state write (`tx.writes`).
#[derive(Clone, Debug)]
pub enum StateWrite {
    Slot { id: String, slot: i32, val: i32 },
    Bytes { id: String, hk: String, hv: String },
}

/// A UTXO a call created.
#[derive(Clone, Debug)]
pub struct Created {
    pub id: String,
    pub to: String,
    pub amount: String,
}

/// A call's outcome (`call()`'s return).
#[derive(Clone, Debug)]
pub struct CallOut {
    pub result: JsOut,
    /// The entry frame's raw writes.
    pub writes: Vec<Value>,
    pub all_writes: Vec<StateWrite>,
    pub state_root: String,
    pub coordinates: Value,
    pub frames: usize,
    /// `{ spent, created }`, present for a utxoHost contract or a call that moved value.
    pub utxo: Option<(Vec<String>, Vec<Created>)>,
}

impl CallOut {
    pub fn utxo_json(&self) -> Option<Value> {
        self.utxo.as_ref().map(|(spent, created)| {
            json!({
                "spent": spent,
                "created": created.iter().map(|c| json!({ "id": c.id, "to": c.to, "amount": c.amount })).collect::<Vec<_>>(),
            })
        })
    }
}

struct Msg {
    from: String,
    to: String,
    func: String,
    args: Vec<JsVal>,
}

#[derive(Default)]
struct Tx {
    overlay: HashMap<String, Value>,
    writes: Vec<StateWrite>,
    spent_ids: Vec<String>,
    outputs: Vec<(String, String, BigInt)>,
    spend_markers: Vec<(String, String, String)>,
    staged_utxos: HashMap<String, String>,
    queue: VecDeque<Msg>,
    frames: usize,
}

/// `opts.auth ? { ...opts.auth, action: fnName, args } : null`. An argument JSON cannot carry (a BigInt revived from
/// `__bigint__`) is refused here: the JS authorizer throws on it when it signs the action over, so a gated call with
/// one never runs on either side.
fn presentation(
    auth: Option<&Value>,
    fn_name: &str,
    args: &[JsVal],
) -> Result<Option<Value>, String> {
    let truthy = match auth {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    };
    if !truthy {
        return Ok(None);
    }
    // object spread: an object's own fields, an array's or a string's indices, nothing of a number or boolean
    let mut pres = serde_json::Map::new();
    match auth {
        Some(Value::Object(o)) => pres.extend(o.iter().map(|(k, v)| (k.clone(), v.clone()))),
        Some(Value::Array(a)) => pres.extend(
            a.iter()
                .enumerate()
                .map(|(i, v)| (i.to_string(), v.clone())),
        ),
        Some(Value::String(s)) => pres.extend(
            s.encode_utf16()
                .enumerate()
                .map(|(i, u)| (i.to_string(), Value::String(String::from_utf16_lossy(&[u])))),
        ),
        _ => {}
    }
    let mut list = Vec::with_capacity(args.len());
    for a in args {
        list.push(match a {
            JsVal::Null => Value::Null,
            JsVal::Bool(b) => Value::Bool(*b),
            JsVal::Num(n) => serde_json::Number::from_f64(*n)
                .map(Value::Number)
                .ok_or("ContractHost.call: a gated call's argument is not finite")?,
            JsVal::Str(s) => Value::String(s.clone()),
            JsVal::Json(v) => v.clone(),
            JsVal::Big(_) => return Err("Do not know how to serialize a BigInt".into()),
            JsVal::Undefined => {
                return Err("ContractHost.call: a gated call's argument is undefined".into())
            }
        });
    }
    pres.insert("action".into(), Value::String(fn_name.into()));
    pres.insert("args".into(), Value::Array(list));
    Ok(Some(Value::Object(pres)))
}

/// The contract host: deploy, link, call (`ContractHost`).
pub struct ContractHost {
    engine: wasmi::Engine,
    pub limits: Limits,
    order: Vec<String>,
    contracts: HashMap<String, Contract>,
    /// The delegation authorizer a gated contract's calls must pass (`deps.authorizer`); `None` fails them closed.
    pub authorizer: Option<std::sync::Arc<dyn xmbl_identity::delegation::Authorize>>,
}

impl ContractHost {
    pub fn new(limits: Limits) -> Self {
        ContractHost {
            engine: run::engine(),
            limits,
            order: Vec::new(),
            contracts: HashMap::new(),
            authorizer: None,
        }
    }

    /// Deploy (or re-deploy, which resets the entry in place) a module. Nothing is compiled until the first call.
    pub fn deploy(&mut self, bytes: &[u8], slots: &[i32], opts: DeployOpts) -> (String, Value) {
        let id = contract_id(bytes);
        let coordinates = contract_coordinates(&id);
        let mut s = OrderedSet::default();
        for v in slots {
            s.add(*v);
        }
        let c = Contract {
            wasm: bytes.to_vec(),
            coordinates: coordinates.clone(),
            slots: s,
            byte_keys: OrderedSet::default(),
            opts,
            peers: Vec::new(),
            reads: Vec::new(),
            module: None,
        };
        if self.contracts.insert(id.clone(), c).is_none() {
            self.order.push(id.clone());
        }
        (id, coordinates)
    }

    pub fn get(&self, id: &str) -> Option<&Contract> {
        self.contracts.get(id)
    }

    pub fn has(&self, id: &str) -> bool {
        self.contracts.contains_key(id)
    }

    /// Every contract, in deployment order.
    pub fn list(&self) -> impl Iterator<Item = (&String, &Contract)> {
        self.order
            .iter()
            .filter_map(|id| self.contracts.get(id).map(|c| (id, c)))
    }

    /// Re-register a committed state key (boot replay of a receipt's write-set).
    pub fn restore_bytes_key(&mut self, id: &str, hk: &str) -> bool {
        self.contracts
            .get_mut(id)
            .map(|c| c.byte_keys.add(hk.to_string()))
            .is_some()
    }
    pub fn restore_slot(&mut self, id: &str, slot: i32) -> bool {
        self.contracts
            .get_mut(id)
            .map(|c| c.slots.add(slot))
            .is_some()
    }

    /// `link(id, { peers, reads })`.
    pub fn link(
        &mut self,
        id: &str,
        peers: Option<Vec<Peer>>,
        reads: Option<Vec<(i32, i32)>>,
    ) -> Result<(), String> {
        let Some(c) = self.contracts.get(id) else {
            return Err(format!("ContractHost.link: unknown contract {id}"));
        };
        let word = c.opts.word_abi;
        let abi = |w: bool| if w { "word" } else { "i32" };
        if let Some(peers) = &peers {
            for (i, p) in peers.iter().enumerate() {
                let Some(peer) = self.contracts.get(&p.id) else {
                    return Err(format!(
                        "ContractHost.link: contract {id} peer[{i}] is unknown contract {}",
                        p.id
                    ));
                };
                if peer.opts.word_abi != word {
                    return Err(format!(
                        "ContractHost.link: ABI mismatch — contract {id} ({} ABI) cannot message peer[{i}] {} ({} ABI)",
                        abi(word),
                        p.id,
                        abi(peer.opts.word_abi)
                    ));
                }
            }
        }
        let linked: Vec<Peer> = peers.clone().unwrap_or_else(|| c.peers.clone());
        if let Some(reads) = &reads {
            if word {
                for (i, (p_idx, f_idx)) in reads.iter().enumerate() {
                    let Some(peer_ref) = usize::try_from(*p_idx).ok().and_then(|p| linked.get(p))
                    else {
                        return Err(format!("ContractHost.link: contract {id} read[{i}] names peer index {p_idx} with no linked peer"));
                    };
                    let pid = &peer_ref.id;
                    let Some(peer) = self.contracts.get(pid) else {
                        return Err(format!(
                            "ContractHost.link: contract {id} read[{i}] peer {pid} is unknown"
                        ));
                    };
                    if !peer.opts.byte_state {
                        return Err(format!("ContractHost.link: contract {id} read[{i}] peer {pid} does not persist byte-keyed state (cannot be word-read)"));
                    }
                    let Some(fields) = &peer.opts.fields else {
                        return Err(format!("ContractHost.link: contract {id} read[{i}] peer {pid} declared no field list at deploy (cannot resolve a field index — fail-closed)"));
                    };
                    if *f_idx < 0 || *f_idx as usize >= fields.len() {
                        return Err(format!(
                            "ContractHost.link: contract {id} read[{i}] field index {f_idx} is out of range for peer {pid} ({} fields)",
                            fields.len()
                        ));
                    }
                }
            }
        }
        let c = self.contracts.get_mut(id).expect("checked above");
        if let Some(p) = peers {
            c.peers = p;
        }
        if let Some(r) = reads {
            c.reads = r;
        }
        Ok(())
    }

    /// A contract's committed slot (`getSlot`).
    pub fn get_slot(&self, state: &dyn ContractState, id: &str, slot: i32) -> i32 {
        state
            .get(&slot_key(id, slot))
            .map(|v| js::int32_json(Some(&v)))
            .unwrap_or(0)
    }

    /// A byteState contract's committed field as an unsigned 256-bit integer (`getBytes`).
    pub fn get_bytes(&self, state: &dyn ContractState, id: &str, name: &str) -> BigInt {
        match state.get(&byte_key(id, &hex::encode(name.as_bytes()))) {
            Some(Value::String(hv)) => {
                let mut v = BigInt::zero();
                for i in 0..32 {
                    let b = hv
                        .get(i * 2..i * 2 + 2)
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                        .unwrap_or(0);
                    v |= BigInt::from(b) << (i * 8);
                }
                v
            }
            _ => BigInt::zero(),
        }
    }

    /// `call(id, fnName, args, opts)`: run the transaction, check conservation, apply it, return the outcome.
    pub fn call(
        &mut self,
        state: &mut dyn ContractState,
        id: &str,
        fn_name: &str,
        args: &[JsVal],
        opts: &CallOpts,
    ) -> Result<CallOut, String> {
        let Some(entry) = self.contracts.get(id) else {
            return Err(format!("ContractHost.call: unknown contract {id}"));
        };
        if entry.opts.gated {
            let Some(authorizer) = &self.authorizer else {
                return Err(format!(
                    "ContractHost.call: contract {id} is gated but no authorizer is configured (fail-closed)"
                ));
            };
            let decision = match presentation(opts.auth.as_ref(), fn_name, args)? {
                Some(pres) => authorizer.authorize(&pres)?,
                None => xmbl_identity::delegation::Decision {
                    ok: false,
                    reason: Some("no-authorization-presented".into()),
                    tier: None,
                    attested: None,
                    verifier: None,
                    token_hash: None,
                    nonce: None,
                },
            };
            if !decision.ok {
                return Err(format!(
                    "ContractHost.call: unauthorized ({}) for {fn_name} on {id}",
                    decision.reason.as_deref().unwrap_or("undefined")
                ));
            }
        }
        let started = Instant::now();
        let mut tx = Tx::default();
        let max_frames = if opts.max_frames == 0 {
            64
        } else {
            opts.max_frames
        };
        let (result, first_writes) =
            self.run_frame(&*state, &mut tx, id, fn_name, args, opts, opts.caller)?;
        let none = CallOpts::default();
        while let Some(msg) = tx.queue.front() {
            if tx.frames >= max_frames {
                return Err(format!(
                    "ContractHost.call: message cascade exceeded {max_frames} frames — reverted"
                ));
            }
            if opts.deadline.is_some_and(|d| started.elapsed() > d) {
                return Err("contract_call timed out".into());
            }
            let _ = msg;
            let msg = tx.queue.pop_front().expect("front exists");
            self.run_frame(
                &*state,
                &mut tx,
                &msg.to,
                &msg.func,
                &msg.args,
                &none,
                caller_tag(&msg.from),
            )?;
        }
        let mut created = Vec::new();
        if !tx.spent_ids.is_empty() || !tx.outputs.is_empty() {
            let mut sum_in = BigInt::zero();
            for uid in &tx.spent_ids {
                let Some(amt) = tx.staged_utxos.get(uid) else {
                    return Err(format!(
                        "ContractHost.call: spent utxo {uid} was not a staged input"
                    ));
                };
                if state.get(&spend_key(uid)).is_some() {
                    return Err(format!("ContractHost.call: input utxo {uid} is already spent (double-spend refused)"));
                }
                sum_in += js::bigint_ctor(&JsVal::Str(amt.clone()))?;
            }
            let sum_out: BigInt = tx.outputs.iter().map(|o| o.2.clone()).sum();
            if sum_in != &sum_out + &opts.fee {
                return Err(format!(
                    "ContractHost.call: value not conserved (in={sum_in} out={sum_out} fee={}) — mint refused",
                    opts.fee
                ));
            }
        }
        let mut batch: Vec<(String, Value)> = Vec::new();
        for (cid, uid, f) in &tx.spend_markers {
            batch.push((spend_key(uid), json!({ "by": cid, "spentBy": f })));
        }
        let mut spends_sorted = tx.spent_ids.clone();
        spends_sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        for (idx, (from, to, amount)) in tx.outputs.iter().enumerate() {
            let mut m = Map::new();
            m.insert("from".into(), Value::String(from.clone()));
            m.insert("to".into(), Value::String(to.clone()));
            m.insert("amount".into(), Value::String(amount.to_string()));
            m.insert("spends".into(), json!(spends_sorted));
            m.insert("i".into(), json!(idx));
            let digest = hex::encode(Sha256::digest(
                xmbl_identity::jsjson::stringify(&Value::Object(m)).as_bytes(),
            ));
            let new_id = digest[..16].to_string();
            batch.push((
                utxo_key(&new_id),
                json!({ "from": from, "to": to, "amount": amount.to_string() }),
            ));
            created.push(Created {
                id: new_id,
                to: to.clone(),
                amount: amount.to_string(),
            });
        }
        for w in &tx.writes {
            match w {
                StateWrite::Bytes { id: wid, hk, hv } => {
                    if let Some(c) = self.contracts.get_mut(wid) {
                        c.byte_keys.add(hk.clone());
                    }
                    batch.push((byte_key(wid, hk), Value::String(hv.clone())));
                }
                StateWrite::Slot { id: wid, slot, val } => {
                    if let Some(c) = self.contracts.get_mut(wid) {
                        c.slots.add(*slot);
                    }
                    batch.push((slot_key(wid, *slot), json!(val)));
                }
            }
        }
        state.insert_all(batch);
        let entry = &self.contracts[id];
        let moved = !tx.spent_ids.is_empty() || !tx.outputs.is_empty();
        Ok(CallOut {
            result,
            writes: first_writes.iter().map(W::to_json).collect(),
            all_writes: tx.writes,
            state_root: state.root(),
            coordinates: entry.coordinates.clone(),
            frames: tx.frames,
            utxo: (entry.opts.utxo_host || moved).then_some((tx.spent_ids, created)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_frame(
        &mut self,
        state: &dyn ContractState,
        tx: &mut Tx,
        id: &str,
        fn_name: &str,
        args: &[JsVal],
        opts: &CallOpts,
        caller: i32,
    ) -> Result<(JsOut, Vec<W>), String> {
        let Some(c) = self.contracts.get(id) else {
            return Err(format!("ContractHost.call: unknown message target {id}"));
        };
        tx.frames += 1;
        let tx_get = |tx: &Tx, k: &str| -> Option<Value> {
            match tx.overlay.get(k) {
                Some(v) => Some(v.clone()),
                None => state.get(k),
            }
        };
        let mut stage = Stage {
            caller,
            peers_len: c.peers.len(),
            crypto: Value::Null,
            ..Default::default()
        };
        for slot in c.slots.iter() {
            let v = tx_get(tx, &slot_key(id, *slot));
            let n = match v {
                None | Some(Value::Null) => 0,
                Some(v) => js::int32_json(Some(&v)),
            };
            stage.slots.insert(*slot, n);
        }
        for hk in c.byte_keys.iter() {
            match tx_get(tx, &byte_key(id, hk)) {
                None | Some(Value::Null) => {}
                Some(v) => {
                    stage.kv.insert(hk.clone(), v);
                }
            }
        }
        if c.opts.utxo_host {
            let mut ids: Vec<String> = opts.inputs.clone();
            ids.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            ids.dedup();
            for uid in &ids {
                if tx_get(tx, &spend_key(uid)).is_some() {
                    return Err(format!("ContractHost.call: input utxo {uid} is already spent (double-spend refused)"));
                }
                let rec = match tx_get(tx, &utxo_key(uid)) {
                    None | Some(Value::Null) => {
                        return Err(format!(
                            "ContractHost.call: input utxo {uid} does not exist"
                        ))
                    }
                    Some(r) => r,
                };
                let amt = match &rec {
                    Value::Object(o) => o.get("amount").cloned(),
                    Value::Array(_) => None,
                    r => Some(r.clone()),
                };
                let amt = match amt {
                    None | Some(Value::Null) => {
                        return Err(format!("ContractHost.call: input utxo {uid} has no amount"))
                    }
                    Some(a) => crate::js::string(Some(&a)),
                };
                stage.utxos.insert(uid.clone(), amt.clone());
                tx.staged_utxos.insert(uid.clone(), amt);
            }
            stage.input_ids = ids;
        }
        if c.opts.compose_host {
            for (p_idx, idx) in &c.reads {
                let Some(peer) = usize::try_from(*p_idx).ok().and_then(|p| c.peers.get(p)) else {
                    continue;
                };
                let key = format!("{p_idx}|{idx}");
                if c.opts.word_abi {
                    let name = self
                        .contracts
                        .get(&peer.id)
                        .and_then(|pc| pc.opts.fields.as_ref())
                        .and_then(|f| usize::try_from(*idx).ok().and_then(|i| f.get(i)))
                        .ok_or_else(|| {
                            "Cannot read properties of undefined (reading 'fields')".to_string()
                        })?;
                    let hv = tx_get(tx, &byte_key(&peer.id, &hex::encode(name.as_bytes())));
                    let hv = match hv {
                        None | Some(Value::Null) => "00".repeat(32),
                        Some(Value::String(s)) => s,
                        Some(v) => crate::js::string(Some(&v)),
                    };
                    stage.foreign_word.insert(key, hv);
                } else {
                    let v = match tx_get(tx, &slot_key(&peer.id, *idx)) {
                        None | Some(Value::Null) => 0,
                        Some(v) => js::int32_json(Some(&v)),
                    };
                    stage.foreign_i32.insert(key, v);
                }
            }
        }
        if c.opts.crypto_host && crate::js::truthy(Some(&opts.crypto)) {
            stage.crypto = opts.crypto.clone();
        }
        if c.opts.he_host && crate::js::truthy(Some(&opts.he)) {
            stage.he = opts.he.clone();
        }
        if c.opts.zk_host && crate::js::truthy(Some(&opts.zk)) {
            stage.zk = opts.zk.clone();
        }
        if c.opts.air_host && crate::js::truthy(Some(&opts.air)) {
            stage.air = opts.air.clone();
        }
        if c.opts.fhe_host && crate::js::truthy(Some(&opts.fhe)) {
            stage.fhe = opts.fhe.clone();
        }
        let abis = Abis {
            byte_state: c.opts.byte_state,
            utxo: c.opts.utxo_host,
            compose: c.opts.compose_host,
            word: c.opts.word_abi,
            crypto: c.opts.crypto_host,
            zk: c.opts.zk_host,
            he: c.opts.he_host,
            fhe: c.opts.fhe_host,
            air: c.opts.air_host,
        };
        let peers = c.peers.clone();
        let c = self.contracts.get_mut(id).expect("present");
        if c.module.is_none() {
            c.module = Some(run::compile(&self.engine, &c.wasm)?);
        }
        let module = c.module.as_ref().expect("compiled");
        let (result, writes) = run::execute(
            &self.engine,
            module,
            &c.wasm,
            fn_name,
            args,
            stage,
            abis,
            self.limits,
        )?;
        for w in &writes {
            match w {
                W::Spend(uid) => {
                    tx.spent_ids.push(uid.clone());
                    tx.spend_markers
                        .push((id.to_string(), uid.clone(), fn_name.to_string()));
                    tx.overlay
                        .insert(spend_key(uid), json!({ "by": id, "spentBy": fn_name }));
                }
                W::Create(to, amt) => {
                    tx.outputs.push((
                        id.to_string(),
                        to.clone(),
                        js::bigint_ctor(&JsVal::Str(amt.clone()))?,
                    ));
                }
                W::SendI32(idx, amt) => {
                    let peer = usize::try_from(*idx).ok().and_then(|i| peers.get(i)).ok_or_else(|| {
                        format!("ContractHost.call: contract {id} sent to undefined peer index {idx}")
                    })?;
                    tx.queue.push_back(Msg {
                        from: id.to_string(),
                        to: peer.id.clone(),
                        func: peer.func.clone(),
                        args: vec![JsVal::Num(f64::from(*amt))],
                    });
                }
                W::SendWord(idx, amts) => {
                    let peer = peers.get(*idx).ok_or_else(|| {
                        format!(
                            "ContractHost.call: contract {id} sent to undefined peer index {idx}"
                        )
                    })?;
                    let mut a = Vec::with_capacity(amts.len());
                    for s in amts {
                        a.push(JsVal::Big(js::bigint_ctor(&JsVal::Str(s.clone()))?));
                    }
                    tx.queue.push_back(Msg {
                        from: id.to_string(),
                        to: peer.id.clone(),
                        func: peer.func.clone(),
                        args: a,
                    });
                }
                W::Bytes(hk, hv) => {
                    tx.writes.push(StateWrite::Bytes {
                        id: id.to_string(),
                        hk: hk.clone(),
                        hv: hv.clone(),
                    });
                    tx.overlay
                        .insert(byte_key(id, hk), Value::String(hv.clone()));
                }
                W::Slot(slot, val) => {
                    tx.writes.push(StateWrite::Slot {
                        id: id.to_string(),
                        slot: *slot,
                        val: *val,
                    });
                    tx.overlay.insert(slot_key(id, *slot), json!(val));
                }
            }
        }
        Ok((result, writes))
    }
}
