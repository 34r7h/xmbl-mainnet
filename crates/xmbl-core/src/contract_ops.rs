//! The contracts role (`roles.contracts`): XCL contracts deployed, executed and anchored on this node, and the
//! control-socket ops over them — `contract_deploy`, `contract_call`, `contracts` and `settlement_seal`
//! (`packages/core/control-socket.js`, with `@xmbl/contracts` `ContractHost`).
//!
//! The host is [`xmbl_storage_compute::xcl::ContractHost`] (wasmi), its state the node's own Verkle tree in the
//! state machine store, so a call moves the same state root the canonical rebuild computes. Calls run on the ledger
//! thread, one at a time, as the JS event loop runs them. A deployment is anchored as a `contract` tx carrying the
//! bytecode and every call as a `state_diff` receipt naming its write set (`anchorContractTx`: micromined and added
//! to this node's cubic ledger); at boot the block store is scanned, every deployment re-deployed and every receipt's
//! keys re-registered (`replayContracts`).
//!
//! The sandbox limits are the JS node's: `resource_caps.compute_mem_mb` MiB of guest memory and
//! `resource_caps.compute_cpu_ms` of CPU, metered as fuel. Every capability host is carried (crypto,
//! zk, he, fhe, air). The node sets no delegation authorizer, as the JS node sets none, so a gated contract is
//! refused fail-closed on both; a host built with `ContractHost::authorizer` set runs one for a presentation
//! `xmbl_identity::delegation` accepts.
use crate::ledger_ops::LedgerOps;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_cubic_ledger::ledger::{Added, Kv};
use xmbl_cubic_ledger::tx_validator::micromine_tx;
use xmbl_state_machine::persist::PersistentStateMachine;
use xmbl_storage_compute::js::truthy;
use xmbl_storage_compute::lng::{compile, CompileOpts};
use xmbl_storage_compute::net::now_ms;
use xmbl_storage_compute::xcl::js::{int32_json, js_string};
use xmbl_storage_compute::xcl::{
    CallOpts, ContractHost, ContractState, DeployOpts, JsVal, Limits, StateWrite,
};

/// The ops this module answers.
pub const OPS: [&str; 4] = [
    "contract_deploy",
    "contract_call",
    "contracts",
    "settlement_seal",
];
/// `CONTRACT_WASM_MAX`: a block carries the module to every node.
pub const WASM_MAX: usize = 262144;
/// `CONTRACT_CALL_TIMEOUT_MS`.
pub const CALL_TIMEOUT_MS: u64 = 30000;
const LNG_BACKENDS: [&str; 4] = ["hostState", "compose", "crypto", "utxo"];
const CHAINS: [&str; 4] = ["evm", "bitcoin", "solana", "sui"];

/// The state machine store as a contract's state (`xvsm.stateTree`).
struct Xvsm<'a>(&'a mut PersistentStateMachine);

impl ContractState for Xvsm<'_> {
    fn get(&self, key: &str) -> Option<Value> {
        self.0.tree_get(key).cloned()
    }
    fn insert_all(&mut self, entries: Vec<(String, Value)>) {
        self.0.tree_insert_all(entries);
    }
    fn root(&mut self) -> String {
        self.0.get_state_root()
    }
}

/// The sandbox limits from a node config: `compute_mem_mb` (default 512) MiB and `compute_cpu_ms` (default 10000;
/// 0 is the runtime's 5000), as the JS node hands them to `ComputeRuntime`.
pub fn limits(cfg: &Value) -> Limits {
    let caps = &cfg["resource_caps"];
    let mem_mb = caps["compute_mem_mb"].as_f64().unwrap_or(512.0);
    let mut mem = (mem_mb * 1024.0 * 1024.0).max(0.0) as u64;
    if mem == 0 {
        mem = 64 * 1024 * 1024;
    }
    let mut cpu = caps["compute_cpu_ms"].as_f64().unwrap_or(10000.0).max(0.0) as u64;
    if cpu == 0 {
        cpu = 5000;
    }
    Limits::new(mem, cpu)
}

/// `Buffer.from(s, 'base64')`: both alphabets, anything else skipped, `=` ends the data, a trailing partial group
/// keeps its whole bytes.
pub fn base64_lenient(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn base64_std(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        s.push(A[(n >> 18) as usize & 63] as char);
        s.push(A[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// A request value as JS hands it to the host: not revived (only the staged surfaces revive tagged BigInts).
fn plain(v: &Value) -> JsVal {
    match v {
        Value::Object(_) | Value::Array(_) => JsVal::Json(v.clone()),
        v => JsVal::from_json(v),
    }
}

fn string_of(v: &Value) -> String {
    js_string(&plain(v))
}

/// `a || b` on request fields.
fn either<'a>(req: &'a Value, a: &str, b: &str) -> Option<&'a Value> {
    [a, b]
        .into_iter()
        .map(|k| req.get(k))
        .find(|v| truthy(*v))
        .flatten()
}

fn or_null(v: Option<&Value>) -> Value {
    v.cloned().unwrap_or(Value::Null)
}

/// The contract host, held for the life of the node.
pub struct Contracts {
    host: Arc<Mutex<ContractHost>>,
    ledger: Arc<LedgerOps>,
    /// This node's address, a deployment's `deployer`.
    deployer: Option<String>,
}

impl Contracts {
    /// Start the host and re-deploy what the block store records (`replayContracts`), logging the count as JS
    /// does.
    pub fn start(
        limits: Limits,
        ledger: Arc<LedgerOps>,
        deployer: Option<String>,
    ) -> Result<Contracts, String> {
        let c = Contracts {
            host: Arc::new(Mutex::new(ContractHost::new(limits))),
            ledger,
            deployer,
        };
        let r = c.replay()?;
        let n = |k: &str| r[k].as_u64().unwrap_or(0);
        if n("scanned") > 0 {
            println!(
                "[XCL] replayed {} of {} contract deployment(s) from the block store, {} state key(s) re-registered from {} receipt(s){}",
                n("deployed"),
                n("scanned"),
                n("keys_restored"),
                n("receipts"),
                if n("failed") > 0 { format!(", {} unreadable", n("failed")) } else { String::new() }
            );
        }
        Ok(c)
    }

    /// `replayContracts`: `{ scanned, deployed, failed, receipts, keys_restored }`.
    pub fn replay(&self) -> Result<Value, String> {
        let host = self.host.clone();
        self.ledger.run(move |s| {
            let (mut scanned, mut deployed, mut failed, mut keys) = (0u64, 0u64, 0u64, 0u64);
            let mut receipts = Vec::new();
            let mut h = host.lock().unwrap_or_else(|p| p.into_inner());
            for (_, row) in s.ledger.kv.scan("block:", "block;").unwrap_or_default() {
                let Ok(raw) = serde_json::from_str::<Value>(&row) else { continue };
                let tx = &raw["tx"];
                if !truthy(Some(tx)) {
                    continue;
                }
                if tx["type"] == json!("state_diff")
                    && truthy(tx.get("contractAddress"))
                    && tx["args"]["writes"].is_array()
                {
                    receipts.push(tx.clone());
                    continue;
                }
                if tx["type"] != json!("contract") || !truthy(tx.get("bytecode")) {
                    continue;
                }
                scanned += 1;
                let Some(b64) = tx["bytecode"].as_str() else {
                    failed += 1;
                    continue;
                };
                let bytes = base64_lenient(b64);
                let abi = if tx["abi"].is_object() { tx["abi"].clone() } else { json!({}) };
                let slots: Vec<i32> =
                    abi["slots"].as_array().map(|a| a.iter().map(|x| int32_json(Some(x))).collect()).unwrap_or_default();
                let opts = if truthy(abi.get("opts")) { abi["opts"].clone() } else { json!({}) };
                h.deploy(&bytes, &slots, DeployOpts::from_json(&opts));
                deployed += 1;
            }
            for r in &receipts {
                let Some(addr) = r["contractAddress"].as_str() else { continue };
                if !h.has(addr) {
                    continue;
                }
                for w in r["args"]["writes"].as_array().into_iter().flatten() {
                    if !truthy(Some(w)) {
                        continue;
                    }
                    let target = match w.get("contract").filter(|c| truthy(Some(c))) {
                        Some(c) => string_of(c),
                        None => addr.to_string(),
                    };
                    if !h.has(&target) {
                        continue;
                    }
                    if w["kind"] == json!("bytes") && w.get("key").is_some() {
                        h.restore_bytes_key(&target, &string_of(&w["key"]));
                        keys += 1;
                    } else if w["kind"] == json!("slot") && w.get("slot").is_some() {
                        h.restore_slot(&target, int32_json(w.get("slot")));
                        keys += 1;
                    }
                }
            }
            json!({ "scanned": scanned, "deployed": deployed, "failed": failed, "receipts": receipts.len(),
                    "keys_restored": keys })
        })
    }

    fn root(&self) -> Value {
        self.ledger
            .run(|s| s.xvsm.get_state_root())
            .map_or(Value::Null, Value::String)
    }

    /// `anchorContractTx`: `{ anchored, tx_id }` plus `duplicate`, or `anchor_error`.
    fn anchor(&self, tx: Value) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("anchored".into(), json!(false));
        out.insert("tx_id".into(), Value::Null);
        let mut t = tx;
        t["ts"] = json!(now_ms());
        let r = micromine_tx(&t).and_then(|typed| {
            let xid = typed["xid"].clone();
            self.ledger.add_transaction(typed).map(|a| (xid, a))
        });
        match r {
            Err(e) => {
                out.insert("anchor_error".into(), json!(e));
            }
            Ok((_, Added::Evicted { .. })) => {
                out.insert("anchor_error".into(), json!("evicted"));
            }
            Ok((xid, a)) => {
                out.insert("anchored".into(), json!(true));
                out.insert("tx_id".into(), xid);
                out.insert(
                    "duplicate".into(),
                    json!(matches!(a, Added::Duplicate { .. })),
                );
            }
        }
        out
    }

    /// Answer one of [`OPS`].
    pub fn handle(&self, req: &Value) -> Value {
        match req["op"].as_str().unwrap_or("") {
            "contract_deploy" => self.deploy(req),
            "contract_call" => self.call(req),
            "contracts" => self.list(),
            "settlement_seal" => self.seal(req),
            _ => json!({ "ok": false, "error": "unknown op" }),
        }
    }

    fn deploy(&self, req: &Value) -> Value {
        let flag = |k: &str| truthy(req.get(k));
        let byte_state = req.get("byte_state") != Some(&json!(false));
        let (bytes, from_lng) = match (&req["wasm"], &req["lng_source"]) {
            (Value::String(w), _) if !w.is_empty() => (base64_lenient(w), false),
            (_, Value::String(src)) if !src.is_empty() => {
                let unreachable: Vec<&str> = ["zk_host", "he_host", "fhe_host", "air_host"]
                    .into_iter()
                    .filter(|k| flag(k))
                    .collect();
                if !unreachable.is_empty() {
                    return json!({ "ok": false, "error": format!("lng_source cannot reach {} — the LNG backend emits only hostState/compose/crypto/utxo imports and has no zk/he/fhe/air builtin; deploy hand-encoded `wasm` for those", unreachable.join(", ")), "lng_backends": LNG_BACKENDS });
                }
                let opts = CompileOpts {
                    host_state: byte_state,
                    crypto: flag("crypto_host"),
                    utxo: flag("utxo_host"),
                    compose: flag("compose_host"),
                };
                match compile(src, &opts) {
                    Ok(b) => (b, true),
                    Err(e) => {
                        return json!({ "ok": false, "error": format!("lng compile failed: {e}") })
                    }
                }
            }
            _ => {
                return json!({ "ok": false, "error": "contract_deploy requires wasm (base64) or lng_source" })
            }
        };
        if bytes.len() > WASM_MAX {
            return json!({ "ok": false, "error": format!("contract module capped at {WASM_MAX} bytes (got {}) — a block carries these bytes to every node", bytes.len()) });
        }
        let slots: Vec<i32> = req["slots"]
            .as_array()
            .map(|a| a.iter().map(|x| int32_json(Some(x))).collect())
            .unwrap_or_default();
        let mut opts = json!({
            "gated": flag("gated"), "byteState": byte_state, "wordAbi": req.get("word_abi") != Some(&json!(false)),
            "cryptoHost": flag("crypto_host"), "zkHost": flag("zk_host"), "heHost": flag("he_host"),
            "fheHost": flag("fhe_host"), "airHost": flag("air_host"), "utxoHost": flag("utxo_host"),
            "composeHost": flag("compose_host"),
        });
        let fields = req["fields"].as_array().map(|a| Value::Array(a.clone()));
        if let Some(f) = &fields {
            opts["fields"] = f.clone();
        }
        let placed = {
            let mut h = self.host.lock().unwrap_or_else(|p| p.into_inner());
            h.deploy(&bytes, &slots, DeployOpts::from_json(&opts))
        };
        let (id, coordinates) = placed;
        let anchored = self.anchor(json!({
            "type": "contract",
            "contractHash": id,
            "abi": { "slots": slots, "opts": opts, "fields": fields.unwrap_or(Value::Null) },
            "bytecode": base64_std(&bytes),
            "deployer": self.deployer,
        }));
        let mut out = Map::new();
        out.insert("ok".into(), json!(true));
        out.insert("contract_id".into(), json!(id));
        out.insert("coordinates".into(), coordinates);
        out.insert("bytes".into(), json!(bytes.len()));
        out.insert("compiled_from_lng".into(), json!(from_lng));
        out.insert("state_root".into(), self.root());
        out.extend(anchored);
        Value::Object(out)
    }

    fn call(&self, req: &Value) -> Value {
        let (Some(id_v), Some(method_v)) = (
            either(req, "contract_id", "contractId"),
            either(req, "method", "function_name"),
        ) else {
            return json!({ "ok": false, "error": "contract_call requires contract_id and method" });
        };
        let (id, method) = (string_of(id_v), string_of(method_v));
        let params: Vec<Value> = req["params"]
            .as_array()
            .or_else(|| req["args"].as_array())
            .cloned()
            .unwrap_or_default();
        let args: Vec<JsVal> = params.iter().map(plain).collect();
        let caller = req.get("caller").filter(|c| !c.is_null());
        let opts = CallOpts {
            caller: int32_json(caller),
            inputs: req["inputs"]
                .as_array()
                .map(|a| a.iter().map(|x| js_string(&JsVal::from_json(x))).collect())
                .unwrap_or_default(),
            crypto: req.get("crypto").cloned().unwrap_or(Value::Null),
            he: req.get("he").cloned().unwrap_or(Value::Null),
            zk: req.get("zk").cloned().unwrap_or(Value::Null),
            air: req.get("air").cloned().unwrap_or(Value::Null),
            fhe: req.get("fhe").cloned().unwrap_or(Value::Null),
            auth: req.get("auth").cloned(),
            deadline: Some(Duration::from_millis(CALL_TIMEOUT_MS)),
            ..CallOpts::default()
        };
        let host = self.host.clone();
        let (cid, m) = (id.clone(), method.clone());
        let ran = self.ledger.run(move |s| {
            let before = s.xvsm.get_state_root();
            let mut h = host.lock().unwrap_or_else(|p| p.into_inner());
            let out = h.call(&mut Xvsm(&mut s.xvsm), &cid, &m, &args, &opts);
            let now = s.xvsm.get_state_root();
            (before, out, now)
        });
        let (before, out, now) = match ran {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                return json!({ "ok": false, "error": e, "reverted": true, "contract_id": id_v, "method": method_v,
                               "state_root": now, "state_root_before": before })
            }
        };
        let write_set: Vec<Value> = out
            .all_writes
            .iter()
            .map(|w| match w {
                StateWrite::Bytes { id, hk, .. } => {
                    json!({ "kind": "bytes", "contract": id, "key": hk })
                }
                StateWrite::Slot { id, slot, .. } => {
                    json!({ "kind": "slot", "contract": id, "slot": slot })
                }
            })
            .collect();
        let anchored = self.anchor(json!({
            "type": "state_diff",
            "function": method_v,
            "args": { "params": params, "writes": write_set },
            "contractAddress": id_v,
            "caller": caller.map_or_else(|| "0".to_string(), string_of),
        }));
        let mut r = Map::new();
        r.insert("ok".into(), json!(true));
        r.insert("contract_id".into(), id_v.clone());
        r.insert("method".into(), method_v.clone());
        if let Some(v) = out.result.to_json() {
            r.insert("result".into(), v);
        }
        r.insert("writes".into(), json!(write_set.len()));
        r.insert("write_set".into(), Value::Array(write_set));
        r.insert("frames".into(), json!(out.frames));
        r.insert("coordinates".into(), out.coordinates.clone());
        r.insert("utxo".into(), out.utxo_json().unwrap_or(Value::Null));
        r.insert("state_root_before".into(), json!(before));
        r.insert("root_moved".into(), json!(before != out.state_root));
        r.insert("state_root".into(), json!(out.state_root));
        // the JS key order: write_set before writes, state_root before root_moved
        let order = [
            "ok",
            "contract_id",
            "method",
            "result",
            "write_set",
            "writes",
            "frames",
            "coordinates",
            "utxo",
            "state_root_before",
            "state_root",
            "root_moved",
        ];
        let mut o = Map::new();
        for k in order {
            if let Some(v) = r.remove(k) {
                o.insert(k.into(), v);
            }
        }
        o.extend(anchored);
        Value::Object(o)
    }

    fn list(&self) -> Value {
        let rows: Vec<Value> = {
            let h = self.host.lock().unwrap_or_else(|p| p.into_inner());
            h.list()
                .map(|(id, e)| {
                    let o = &e.opts;
                    json!({
                        "contract_id": id, "coordinates": e.coordinates, "bytes": e.wasm.len(), "gated": o.gated,
                        "slots": e.slots.iter().collect::<Vec<_>>(), "byte_keys": e.byte_keys.len(),
                        "hosts": { "byteState": o.byte_state, "wordAbi": o.word_abi, "crypto": o.crypto_host,
                                   "zk": o.zk_host, "he": o.he_host, "fhe": o.fhe_host, "air": o.air_host,
                                   "utxo": o.utxo_host, "compose": o.compose_host },
                    })
                })
                .collect()
        };
        json!({
            "ok": true, "count": rows.len(), "contracts": rows,
            "capabilities": {
                "contract_ops": true, "anchors_receipts": true, "replays_from_blocks": true,
                "staged_bigints_tagged": true, "wasm_max_bytes": WASM_MAX, "call_timeout_ms": CALL_TIMEOUT_MS,
                "hosts": { "byteState": "lng", "wordAbi": "lng", "compose": "lng", "crypto": "lng", "utxo": "lng",
                           // As the JS node answers: the four hosts the LNG backend cannot emit take hand-encoded wasm.
                           "zk": "wasm", "he": "wasm", "fhe": "wasm", "air": "wasm" },
                "lng_backends": LNG_BACKENDS,
            },
            "state_root": self.root(),
        })
    }

    fn seal(&self, req: &Value) -> Value {
        let chain = if truthy(req.get("chain")) {
            string_of(&req["chain"])
        } else {
            String::new()
        };
        if !CHAINS.contains(&chain.as_str()) {
            return json!({ "ok": false, "error": format!("settlement_seal requires a supported chain ({})", CHAINS.join(", ")), "chains": CHAINS });
        }
        let Some(contract_v) = either(req, "contract_id", "contract") else {
            return json!({ "ok": false, "error": "settlement_seal requires contract_id — the authorization this envelope is bound to" });
        };
        let contract = string_of(contract_v);
        let held = contract_v.is_string()
            && self
                .host
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .has(&contract);
        if !held {
            return json!({ "ok": false, "error": format!("settlement_seal: this node does not hold contract {contract} — it cannot vouch for an authorization it never executed") });
        }
        if !truthy(req.get("receiver")) || !truthy(req.get("receiver_pk")) {
            return json!({ "ok": false, "error": "settlement_seal requires receiver (XMBL address) and receiver_pk (the payee Cubic-LWE public key)" });
        }
        if truthy(req.get("state_key")) {
            let key = string_of(&req["state_key"]);
            let k = key.clone();
            match self.ledger.run(move |s| s.xvsm.tree_get(&k).is_some()) {
                Err(_) => {
                    return json!({ "ok": false, "error": "state machine not initialized — the authorization cannot be read" })
                }
                Ok(false) => {
                    return json!({ "ok": false, "error": format!("settlement_seal: {key} is not committed on this node — nothing authorized this payout"), "authorized": false })
                }
                Ok(true) => {}
            }
        }
        let nn = |k: &str| or_null(req.get(k).filter(|v| !v.is_null()));
        let authorization = json!({
            "contract": contract_v, "method": nn("method"), "payout_id": nn("payout_id"),
            "amount": req.get("amount").filter(|v| !v.is_null()).map_or(Value::Null, |v| json!(string_of(v))),
            "asset": nn("asset"), "state_key": nn("state_key"),
        });
        let receiver = string_of(&req["receiver"]);
        let minted = match xmbl_identity::settlement::seal_chain_key(
            &chain,
            &req["receiver_pk"],
            &receiver,
            &authorization,
        ) {
            Ok(m) => m,
            Err(e) => {
                return json!({ "ok": false, "error": format!("settlement_seal failed: {e}") })
            }
        };
        let anchored = self.anchor(json!({
            "type": "state_diff", "function": "settlement_seal",
            "args": { "chain": chain, "address": minted.address, "authorization": authorization },
            "contractAddress": contract_v, "caller": receiver,
        }));
        let mut out = Map::new();
        out.insert("ok".into(), json!(true));
        out.insert("chain".into(), json!(chain));
        out.insert("address".into(), json!(minted.address));
        out.insert("public_key".into(), json!(minted.public_key));
        out.insert("envelope".into(), minted.envelope);
        out.insert("authorization".into(), authorization);
        out.extend(anchored);
        Value::Object(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_reads_as_node_buffer_does() {
        let hex = |b: Vec<u8>| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for (s, want) in [
            ("ab$cd", "69b71d"),
            ("AAEC=AAA", "000102"),
            ("A", ""),
            ("AB", "00"),
            ("ABC", "0010"),
            ("QU JD\nRA", "41424344"),
            ("-_8", "fbff"),
            ("QUJD==", "414243"),
        ] {
            assert_eq!(hex(base64_lenient(s)), want, "{s:?}");
        }
        for b in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            &[0u8, 255, 128, 7, 9][..],
        ] {
            assert_eq!(base64_lenient(&base64_std(b)), b);
        }
        assert_eq!(base64_std(b"ab"), "YWI=");
    }
}
