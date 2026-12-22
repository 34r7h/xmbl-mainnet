//! Replays `vectors/workflow.json`: the JS ConsensusWorkflow, ValidationWorker, LeadWorker and Ledger driven step by
//! step (`scripts/gen-rust-vectors.mjs`), here on [`Node`] over in-memory stores. Each step compares the reply, the
//! events, the gossip queued, the workflow's memory, and the change to both keyspaces; the first divergence is
//! reported by step, node and field.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use xmbl_consensus::mempool::{Clock, MempoolConfig};
use xmbl_consensus::node::{Node, Sealer};
use xmbl_consensus::workflow::{Hooks, Options, Workflow};
use xmbl_cubic_ledger::ledger::{Ledger, MemKv};
use xmbl_identity::tx::verify_transaction;

type Keys = Arc<BTreeMap<String, String>>;

fn iso(ms: f64) -> String {
    let ms = ms as i64;
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

struct Seal {
    led: Ledger<MemKv>,
    keys: Keys,
    clock: Arc<Mutex<f64>>,
    root: String,
}

impl Sealer for Seal {
    fn seal(&mut self, tx: &Value, vt: Option<&Value>) -> Result<usize, String> {
        let keys = self.keys.clone();
        let check = move |t: &Value| -> Option<bool> {
            let pk = keys.get(t.get("from")?.as_str()?)?;
            Some(verify_transaction(t, pk, None))
        };
        let at = iso(*self.clock.lock().unwrap());
        let root = self.root.clone();
        let mut hook = move |e: &mut Value| {
            e["cube"]["stateRoot"] = json!(root);
        };
        let r = self.led.add_sealed_batch(
            std::slice::from_ref(tx),
            vt,
            Some(&check),
            &at,
            &mut hook,
        )?;
        match r.error {
            Some(e) => Err(e),
            None => Ok(r.sealed_faces),
        }
    }
}

struct N {
    name: String,
    node: Node<MemKv>,
    seal: Seal,
}

fn open(
    name: &str,
    addr: &str,
    live: Vec<String>,
    kv: (MemKv, MemKv),
    keys: &Keys,
    clock: &Arc<Mutex<f64>>,
    root: &str,
) -> N {
    let c = clock.clone();
    let now: Clock = Arc::new(move || *c.lock().unwrap());
    let c2 = clock.clone();
    let led = Ledger::open(kv.1, Box::new(move || *c2.lock().unwrap()));
    let mut seal = Seal {
        led,
        keys: keys.clone(),
        clock: clock.clone(),
        root: root.to_string(),
    };
    let k1 = keys.clone();
    let hooks = Hooks {
        resolve: Some(Box::new(move |a: &str| k1.get(a).cloned())),
        verify: Box::new(|tx: &Value, pk: &str| verify_transaction(tx, pk, None)),
        live: Box::new(move || live.clone()),
    };
    let opts = Options {
        finalizes: true,
        required: 3,
        has_xid: true,
        validation_leaders: None,
    };
    let wf = Workflow::open(kv.0, MempoolConfig::from_env(), opts, hooks, now.clone());
    let pk = keys.get(addr).cloned();
    let node = Node::new(wf, addr, pk, true, true, now, &mut seal);
    N {
        name: name.to_string(),
        node,
        seal,
    }
}

fn close(n: N) -> (MemKv, MemKv) {
    (n.node.wf.into_kv(), n.seal.led.kv)
}

fn mem(n: &mut N) -> Value {
    let wf = &n.node.wf;
    let raw: Vec<Value> = wf
        .mempool
        .raw
        .iter()
        .map(|(l, m)| {
            json!([
                l,
                m.iter()
                    .map(|(id, e)| json!([
                        id,
                        e.get("validationTimestamps"),
                        e.get("txTimestamp"),
                        e.get("validationLeaders").cloned().unwrap_or(Value::Null)
                    ]))
                    .collect::<Vec<_>>()
            ])
        })
        .collect();
    let mut applied: Vec<&String> = n.node.applied.iter().collect();
    applied.sort();
    json!({
        "stats": wf.stats(),
        "raw": raw,
        "raw_tx_to_id": wf.raw_tx_to_id.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "raw_tx_leaders": wf.raw_tx_leaders.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "processed": wf.processed.iter().collect::<Vec<_>>(),
        "tasks": wf.tasks.tasks.iter().map(|(l, m)| json!([l, m.values().collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "by_tx": wf.tasks.by_tx.iter().map(|(id, m)| json!([id, m.iter().map(|(l, v)| json!([l, v])).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "locked": wf.mempool.locked,
        "final": wf.mempool.tx.keys().collect::<Vec<_>>(),
        "pending_reports": n.node.pending_json(),
        "applied": applied,
        "validations": std::mem::take(&mut n.node.validations),
        "sealed": n.node.sealed,
        "ledger": { "blocks": n.seal.led.blocks_len(), "pool": n.seal.led.pool_ids(), "cubes": n.seal.led.cubes_len() },
    })
}

#[derive(Default)]
struct Dumps(BTreeMap<String, BTreeMap<String, String>>);

impl Dumps {
    fn diff(&mut self, tag: String, cur: &BTreeMap<String, String>) -> Value {
        let prev = self.0.remove(&tag).unwrap_or_default();
        let mut out: Vec<(String, Value)> = Vec::new();
        for (k, v) in cur {
            if prev.get(k) != Some(v) {
                out.push((k.clone(), json!(v)));
            }
        }
        for k in prev.keys() {
            if !cur.contains_key(k) {
                out.push((k.clone(), Value::Null));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        self.0.insert(tag, cur.clone());
        Value::Array(out.into_iter().map(|(k, v)| json!([k, v])).collect())
    }
}

/// The first place two values differ, as a path.
fn first_diff(path: &str, a: &Value, b: &Value) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (k, v) in x {
                match y.get(k) {
                    Some(w) => {
                        if let Some(d) = first_diff(&format!("{path}.{k}"), v, w) {
                            return Some(d);
                        }
                    }
                    None => return Some(format!("{path}.{k}: missing in rust (js {v})")),
                }
            }
            y.keys()
                .find(|k| !x.contains_key(*k))
                .map(|k| format!("{path}.{k}: extra in rust"))
        }
        (Value::Array(x), Value::Array(y)) => {
            for (i, (v, w)) in x.iter().zip(y).enumerate() {
                if let Some(d) = first_diff(&format!("{path}[{i}]"), v, w) {
                    return Some(d);
                }
            }
            (x.len() != y.len()).then(|| format!("{path}: js len {} rust len {}", x.len(), y.len()))
        }
        _ if a == b => None,
        _ => {
            let s = |v: &Value| {
                let t = v.to_string();
                if t.len() > 400 {
                    format!("{}…", &t[..400])
                } else {
                    t
                }
            };
            Some(format!("{path}: js {} rust {}", s(a), s(b)))
        }
    }
}

struct Run {
    clock: Arc<Mutex<f64>>,
    dumps: Dumps,
    steps: Vec<Value>,
    at: usize,
}

impl Run {
    fn record(&mut self, top: Value, nodes: &mut [&mut N], solo: bool) {
        let want = &self.steps[self.at];
        let mut got = json!({});
        for n in nodes.iter_mut() {
            let mut events = std::mem::take(&mut n.node.events);
            events.sort();
            let m = mem(n);
            let mp = self
                .dumps
                .diff(format!("{}/mempool", n.name), &n.node.wf.mempool.kv.0);
            let lg = self
                .dumps
                .diff(format!("{}/ledger", n.name), &n.seal.led.kv.0);
            got[n.name.as_str()] = json!({ "events": events, "outbox": n.node.outbox, "mem": m, "mempool": mp, "ledger": lg });
            if solo {
                n.node.outbox.clear();
            }
        }
        let mut want_top = want.clone();
        let want_nodes = want_top.as_object_mut().unwrap().remove("nodes").unwrap();
        let label = format!("step {} ({} {})", self.at, want["phase"], want["op"]);
        // the vector's top level carries inputs the replay does not rebuild: compare what the replay produced
        for (k, v) in top.as_object().unwrap() {
            if let Some(d) = first_diff(&format!(".{k}"), &want_top[k], v) {
                panic!("{label}: {d}");
            }
        }
        for (name, w) in want_nodes.as_object().unwrap() {
            for f in ["mem", "events", "outbox", "mempool", "ledger"] {
                if let Some(d) = first_diff(&format!("{name}.{f}"), &w[f], &got[name.as_str()][f]) {
                    panic!("{label}: {d}");
                }
            }
        }
        self.at += 1;
    }

    fn tick(&mut self, step: u64, t0: f64) -> f64 {
        let c = t0 + step as f64 * 1000.0;
        *self.clock.lock().unwrap() = c;
        c
    }
}

#[test]
fn workflow_matches_the_js_pipeline() {
    for (k, _) in std::env::vars() {
        if k.starts_with("XPC_") {
            std::env::remove_var(k);
        }
    }
    let v: Value = serde_json::from_str(include_str!("vectors/workflow.json")).unwrap();
    let fx = &v["fixtures"];
    let t: Vec<Value> = fx["txs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            let mut x = x.clone();
            x.as_object_mut().unwrap().shift_remove("bad");
            x
        })
        .collect();
    let a = fx["keys"]["A"]["address"].as_str().unwrap().to_string();
    let b = fx["keys"]["B"]["address"].as_str().unwrap().to_string();
    let keys: Keys = Arc::new(BTreeMap::from([
        (
            a.clone(),
            fx["keys"]["A"]["publicKey"].as_str().unwrap().to_string(),
        ),
        (
            b.clone(),
            fx["keys"]["B"]["publicKey"].as_str().unwrap().to_string(),
        ),
    ]));
    let root = v["extra"]["stateRoot"].as_str().unwrap().to_string();
    let t0 = v["extra"]["t0"].as_f64().unwrap();
    let clock = Arc::new(Mutex::new(t0));
    let mut run = Run {
        clock: clock.clone(),
        dumps: Dumps::default(),
        steps: v["steps"].as_array().unwrap().clone(),
        at: 0,
    };
    let mut step_no = 0u64;
    let fresh = || (MemKv::default(), MemKv::default());

    // SOLO
    let mut na = open("A", &a, vec![a.clone()], fresh(), &keys, &clock, &root);
    step_no += 1;
    let c = run.tick(step_no, t0);
    let ready = na.node.wf.ready().to_json();
    run.record(
        json!({ "clock": c as i64, "ready": ready }),
        &mut [&mut na],
        true,
    );
    for (i, tx) in t.iter().enumerate().take(29) {
        step_no += 1;
        let c = run.tick(step_no, t0);
        let r = na.node.submit(tx, &mut na.seal);
        run.record(
            json!({ "clock": c as i64, "tx": i, "reply": r }),
            &mut [&mut na],
            true,
        );
    }
    let extra = &v["extra"];
    for tx in [
        &t[3],
        &t[36],
        &t[37],
        &t[38],
        &t[39],
        &extra["unsignedAnchor"],
        &extra["unsignedPlain"],
        &json!("nope"),
    ] {
        step_no += 1;
        let c = run.tick(step_no, t0);
        let r = na.node.submit(tx, &mut na.seal);
        run.record(
            json!({ "clock": c as i64, "reply": r }),
            &mut [&mut na],
            true,
        );
    }
    step_no += 1;
    let c = run.tick(step_no, t0);
    na.node.recv(
        &json!({ "type": "raw_tx", "leaderId": b, "tx": t[30], "leaders": [b, a] }),
        &mut na.seal,
    );
    run.record(json!({ "clock": c as i64 }), &mut [&mut na], true);
    step_no += 1;
    let c = run.tick(step_no, t0);
    let stranded = na.node.wf.raw_tx_to_id.keys().next().unwrap().clone();
    let intruder = json!({ "type": "validation_report", "rawTxId": stranded, "taskId": format!("{stranded}:xmbIntruder:validate"),
                           "validatorId": "xmbIntruder", "timestamp": c as i64 });
    na.node.recv(&intruder, &mut na.seal);
    run.record(
        json!({ "clock": c as i64, "msg": intruder }),
        &mut [&mut na],
        true,
    );
    let kv = close(na);
    step_no += 1;
    let c = run.tick(step_no, t0);
    let mut na = open("A", &a, vec![a.clone()], kv, &keys, &clock, &root);
    let ready = na.node.wf.ready().to_json();
    run.record(
        json!({ "clock": c as i64, "ready": ready }),
        &mut [&mut na],
        true,
    );
    step_no += 1;
    let c = run.tick(step_no, t0);
    let late = json!({ "type": "validation_report", "rawTxId": stranded, "taskId": format!("{stranded}:{b}:validate"),
                       "validatorId": b, "timestamp": c as i64 - 500 });
    na.node.recv(&late, &mut na.seal);
    run.record(
        json!({ "clock": c as i64, "msg": late }),
        &mut [&mut na],
        true,
    );
    step_no += 1;
    let c = run.tick(step_no, t0);
    let r = na.node.submit(&t[29], &mut na.seal);
    run.record(
        json!({ "clock": c as i64, "reply": r }),
        &mut [&mut na],
        true,
    );
    step_no += 1;
    let c = run.tick(step_no, t0);
    let sw = na.node.wf.mempool.sweep_finalized(c + 60001.0).to_json();
    na.node.settle(&mut na.seal);
    run.record(
        json!({ "clock": c as i64, "reply": sw }),
        &mut [&mut na],
        true,
    );
    step_no += 1;
    let c = run.tick(step_no, t0);
    let re = na.node.wf.reap_abandoned(1.0);
    na.node.settle(&mut na.seal);
    run.record(
        json!({ "clock": c as i64, "reply": re }),
        &mut [&mut na],
        true,
    );
    drop(close(na));

    // PAIR
    step_no = 100;
    let both = vec![a.clone(), b.clone()];
    let mut pa = open("PA", &a, both.clone(), fresh(), &keys, &clock, &root);
    let mut pb = open("PB", &b, both.clone(), fresh(), &keys, &clock, &root);
    fn deliver(from: &mut N, to: &mut N, pick: &dyn Fn(&Value) -> bool) -> Vec<Value> {
        let (go, keep): (Vec<Value>, Vec<Value>) = std::mem::take(&mut from.node.outbox)
            .into_iter()
            .partition(|m| pick(m));
        from.node.outbox = keep;
        for m in &go {
            to.node.recv(m, &mut to.seal);
        }
        go
    }
    fn pump(pa: &mut N, pb: &mut N, log: &mut Vec<Value>) {
        for _ in 0..6 {
            if pa.node.outbox.is_empty() && pb.node.outbox.is_empty() {
                break;
            }
            log.push(json!({ "from": "PA", "msgs": deliver(pa, pb, &|_| true) }));
            log.push(json!({ "from": "PB", "msgs": deliver(pb, pa, &|_| true) }));
        }
    }
    for tx in &t[..4] {
        step_no += 1;
        let c = run.tick(step_no, t0);
        let mut log = Vec::new();
        let r = pa.node.submit(tx, &mut pa.seal);
        pump(&mut pa, &mut pb, &mut log);
        run.record(
            json!({ "clock": c as i64, "reply": r, "delivered": log }),
            &mut [&mut pa, &mut pb],
            false,
        );
    }
    for tx in &t[30..33] {
        step_no += 1;
        let c = run.tick(step_no, t0);
        let mut log = Vec::new();
        let r = pb.node.submit(tx, &mut pb.seal);
        pump(&mut pa, &mut pb, &mut log);
        run.record(
            json!({ "clock": c as i64, "reply": r, "delivered": log }),
            &mut [&mut pa, &mut pb],
            false,
        );
    }
    // report_first
    step_no += 1;
    let c = run.tick(step_no, t0);
    let mut log = Vec::new();
    let r = pa.node.submit(&t[4], &mut pa.seal);
    log.push(json!({ "from": "PA", "msgs": deliver(&mut pa, &mut pb, &|m| m["type"] == "validation_report") }));
    log.push(json!({ "from": "PA", "msgs": deliver(&mut pa, &mut pb, &|_| true) }));
    pump(&mut pa, &mut pb, &mut log);
    run.record(
        json!({ "clock": c as i64, "reply": r, "delivered": log }),
        &mut [&mut pa, &mut pb],
        false,
    );
    // foreign_report
    step_no += 1;
    let c = run.tick(step_no, t0);
    let mut log = Vec::new();
    let r = pa.node.submit(&t[5], &mut pa.seal);
    let own = pa
        .node
        .outbox
        .iter()
        .find(|m| m["type"] == "validation_report")
        .unwrap()["rawTxId"]
        .clone();
    let own = own.as_str().unwrap();
    let foreign = json!({ "type": "validation_report", "rawTxId": own, "taskId": format!("{own}:xmbIntruder:validate"),
                          "validatorId": "xmbIntruder", "timestamp": c as i64 });
    pa.node.recv(&foreign, &mut pa.seal);
    log.push(json!({ "to": "PA", "msgs": [foreign] }));
    log.push(
        json!({ "from": "PA", "msgs": deliver(&mut pa, &mut pb, &|m| m["type"] == "raw_tx") }),
    );
    run.record(
        json!({ "clock": c as i64, "reply": r, "delivered": log }),
        &mut [&mut pa, &mut pb],
        false,
    );
    // drain
    step_no += 1;
    let c = run.tick(step_no, t0);
    let mut log = Vec::new();
    pump(&mut pa, &mut pb, &mut log);
    run.record(
        json!({ "clock": c as i64, "delivered": log }),
        &mut [&mut pa, &mut pb],
        false,
    );
    // regossip
    step_no += 1;
    let c = run.tick(step_no, t0);
    let mut log = Vec::new();
    let m = json!({ "type": "raw_tx", "leaderId": a, "tx": t[6], "leaders": [a, b], "signerKey": keys[&a] });
    pb.node.recv(&m, &mut pb.seal);
    pb.node.recv(&m, &mut pb.seal);
    log.push(json!({ "to": "PB", "msgs": [m, m] }));
    pump(&mut pa, &mut pb, &mut log);
    run.record(
        json!({ "clock": c as i64, "delivered": log }),
        &mut [&mut pa, &mut pb],
        false,
    );
    assert_eq!(run.at, run.steps.len(), "every step replayed");
}
