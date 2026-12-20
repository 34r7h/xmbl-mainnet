//! Parity with `packages/consensus/src/{seal-agreement,seal-round,leader-election}.js` (vectors emitted by the JS,
//! `scripts/gen-rust-vectors.mjs`).
use serde_json::Value;
use std::collections::VecDeque;
use xmbl_consensus::leader_election::*;
use xmbl_consensus::seal_agreement::*;
use xmbl_consensus::seal_round::*;

fn sha_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn item_key(id: &str) -> String {
    sha_hex(&format!("item|{id}"))
}
fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}
fn opt_strs(v: &Value) -> Option<Vec<String>> {
    if v.is_null() {
        None
    } else {
        Some(strs(v))
    }
}
fn proposal(v: &Value) -> Proposal {
    Proposal {
        node_id: v.get("nodeId").and_then(|x| x.as_str()).map(String::from),
        set_hash: v.get("setHash").and_then(|x| x.as_str()).map(String::from),
        member_ids: v.get("memberIds").map(opt_strs).unwrap_or(None),
    }
}

// ── seal-agreement.js ──
#[test]
fn seal_agreement_matches_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/seal_agreement.json")).unwrap();
    for c in v["prefix"].as_array().unwrap() {
        let n = c["n"].as_u64().unwrap() as usize;
        let ids: Vec<String> = (0..n).map(|i| format!("p{n}|{i}")).collect();
        let got = candidate_prefix(
            &ids,
            |id| item_key(id),
            c["chunk"].as_u64().unwrap() as usize,
            c["maxChunks"].as_u64().unwrap() as usize,
        );
        assert_eq!(got, strs(&c["ids"]), "{c}");
    }
    let dup: Vec<(String, String)> = v["dup"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().unwrap().into(), p[1].as_str().unwrap().into()))
        .collect();
    let got: Vec<String> = candidate_prefix(&dup, |p| p.1.clone(), 2, 2)
        .into_iter()
        .map(|p| p.0)
        .collect();
    assert_eq!(got, strs(&v["dup"]["ids"]), "equal keys keep input order");
    for s in v["sets"].as_array().unwrap() {
        let keys = strs(&s[0]);
        assert_eq!(set_hash(&keys, |k| k.clone()), s[1].as_str().unwrap());
        let mut rev = keys.clone();
        rev.reverse();
        assert_eq!(
            set_hash(&rev, |k| k.clone()),
            s[1].as_str().unwrap(),
            "order-free"
        );
    }
    let cases = v["decide"].as_array().unwrap();
    let mut seen = [0usize; 3];
    for c in cases {
        let mine = if c["mine"].is_null() {
            None
        } else {
            Some(proposal(&c["mine"]))
        };
        let peers: Vec<Proposal> = c["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(proposal)
            .collect();
        let got = decide_round(
            mine.as_ref(),
            &peers,
            c["quorum"].as_u64().unwrap() as usize,
        );
        let o = &c["out"];
        let want = match o["action"].as_str().unwrap() {
            "seal" => Decision::Seal {
                set_hash: o["setHash"].as_str().unwrap().into(),
            },
            "adopt" => Decision::Adopt {
                set_hash: o["setHash"].as_str().unwrap().into(),
                member_ids: opt_strs(&o["memberIds"]),
            },
            _ => Decision::Stall,
        };
        seen[match want {
            Decision::Seal { .. } => 0,
            Decision::Adopt { .. } => 1,
            Decision::Stall => 2,
        }] += 1;
        assert_eq!(got, want, "{c}");
    }
    assert!(
        seen.iter().all(|n| *n > 50),
        "every outcome exercised: {seen:?}"
    );
}

// ── seal-round.js, over the same scripted bus the generator used ──
struct Node {
    items: Vec<String>,
    chunk: usize,
    quorum: usize,
    outbox: Vec<(String, Vec<String>)>,
    sealed: Vec<(String, Vec<String>)>,
}
impl Node {
    fn drop_ids(&mut self, ids: &[String]) {
        for id in ids {
            if let Some(i) = self.items.iter().position(|p| p == id) {
                self.items.remove(i);
            }
        }
    }
}
impl SealDeps for Node {
    type Item = String;
    fn get_items(&self) -> Vec<String> {
        self.items.clone()
    }
    fn key(&self, id: &String) -> String {
        item_key(id)
    }
    fn member_id(&self, id: &String) -> String {
        id.clone()
    }
    fn chunk_size(&self) -> usize {
        self.chunk
    }
    fn quorum(&self) -> usize {
        self.quorum
    }
    fn broadcast(&mut self, h: &str, ids: &[String]) {
        self.outbox.push((h.to_string(), ids.to_vec()));
    }
    fn seal_set(&mut self, set: &[String]) {
        self.drop_ids(set);
        self.sealed.push(("seal".into(), set.to_vec()));
    }
    fn adopt_set(&mut self, _h: &str, ids: Option<&[String]>) -> bool {
        let ids = ids.expect("the scenarios never adopt a proposal without member ids");
        let set: Vec<String> = ids
            .iter()
            .filter(|m| self.items.contains(m))
            .cloned()
            .collect();
        if set.len() < ids.len() {
            return false;
        }
        self.drop_ids(&set);
        self.sealed.push(("adopt".into(), set));
        true
    }
}

#[test]
fn seal_round_matches_js_over_every_scenario() {
    let v: Value = serde_json::from_str(include_str!("vectors/seal_round.json")).unwrap();
    let dr = v["doneRebroadcast"].as_u64().unwrap() as usize;
    let mut actions = std::collections::BTreeMap::new();
    for sc in v["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let chunk = sc["chunk"].as_u64().unwrap() as usize;
        let mut quorum = sc["quorum"].as_u64().unwrap() as usize;
        let mut nodes: Vec<(String, SealRoundManager<Node>)> = sc["pools"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, ids)| {
                (
                    id.clone(),
                    SealRoundManager::with_done_rebroadcast(
                        Node {
                            items: strs(ids),
                            chunk,
                            quorum,
                            outbox: vec![],
                            sealed: vec![],
                        },
                        dr,
                    ),
                )
            })
            .collect();
        let mut queue: VecDeque<(String, String, Vec<String>)> = VecDeque::new();
        let mut seen = std::collections::HashSet::new();
        let mut partition: Option<Vec<Vec<String>>> = None;
        let same_side = |p: &Option<Vec<Vec<String>>>, a: &str, b: &str| {
            p.as_ref().map_or(true, |g| {
                g.iter()
                    .any(|s| s.iter().any(|x| x == a) && s.iter().any(|x| x == b))
            })
        };
        let ops = sc["ops"].as_array().unwrap();
        let trace = sc["trace"].as_array().unwrap();
        assert_eq!(ops.len(), trace.len());
        for (step, (op, want)) in ops.iter().zip(trace).enumerate() {
            let mut emitted: Vec<(String, String, Vec<String>)> = Vec::new();
            let collect = |id: &str,
                           m: &mut SealRoundManager<Node>,
                           emitted: &mut Vec<_>,
                           queue: &mut VecDeque<_>| {
                for (h, ids) in m.deps.outbox.drain(..) {
                    emitted.push((id.to_string(), h.clone(), ids.clone()));
                    queue.push_back((id.to_string(), h, ids));
                }
            };
            let mut result: Option<TickResult> = None;
            if let Some(t) = op.get("tick") {
                let (id, m) = nodes
                    .iter_mut()
                    .find(|(id, _)| id == t.as_str().unwrap())
                    .unwrap();
                m.deps.quorum = quorum;
                result = Some(m.tick());
                collect(id, m, &mut emitted, &mut queue);
            } else if op.get("drain").is_some() {
                while let Some((from, h, ids)) = queue.pop_front() {
                    for (id, m) in nodes.iter_mut() {
                        if *id == from || !same_side(&partition, &from, id) {
                            continue;
                        }
                        if !seen.insert(format!("{from}>{id}:{h}")) {
                            continue;
                        }
                        m.on_peer_proposal(&Proposal {
                            node_id: Some(from.clone()),
                            set_hash: Some(h.clone()),
                            member_ids: Some(ids.clone()),
                        });
                        collect(id, m, &mut emitted, &mut queue);
                    }
                }
            } else if let Some(i) = op.get("inject") {
                let (id, m) = nodes
                    .iter_mut()
                    .find(|(id, _)| id == i["to"].as_str().unwrap())
                    .unwrap();
                m.on_peer_proposal(&proposal(&i["p"]));
                collect(id, m, &mut emitted, &mut queue);
            } else if let Some(a) = op.get("add") {
                let (_, m) = nodes
                    .iter_mut()
                    .find(|(id, _)| id == a["to"].as_str().unwrap())
                    .unwrap();
                m.deps.items.extend(strs(&a["ids"]));
            } else if let Some(q) = op.get("quorum") {
                quorum = q.as_u64().unwrap() as usize;
            } else if let Some(p) = op.get("partition") {
                partition = Some(p.as_array().unwrap().iter().map(strs).collect());
            } else if op.get("heal").is_some() {
                partition = None;
            }
            let ctx = format!("{name} step {step} {op}");
            let wr = &want["result"];
            match &result {
                None => assert!(wr.is_null(), "{ctx}"),
                Some(r) => {
                    let (a, h) = match r {
                        TickResult::Idle => ("idle", None),
                        TickResult::Seal(h) => ("seal", Some(h)),
                        TickResult::Adopt(h) => ("adopt", Some(h)),
                        TickResult::StallAdopt(h) => ("stall-adopt", Some(h)),
                        TickResult::Stall => ("stall", None),
                    };
                    *actions.entry(a).or_insert(0) += 1;
                    assert_eq!(a, wr["action"].as_str().unwrap(), "{ctx}");
                    assert_eq!(
                        h.map(|s| s.as_str()),
                        wr.get("setHash").and_then(|x| x.as_str()),
                        "{ctx}"
                    );
                }
            }
            let we: Vec<(String, String, Vec<String>)> = want["emitted"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    (
                        e[0].as_str().unwrap().into(),
                        e[1].as_str().unwrap().into(),
                        strs(&e[2]),
                    )
                })
                .collect();
            assert_eq!(emitted, we, "{ctx}: broadcasts");
        }
        for (id, m) in &nodes {
            let f = &sc["final"][id];
            let sealed: Vec<(String, Vec<String>)> = f["sealed"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| (s[0].as_str().unwrap().into(), strs(&s[1])))
                .collect();
            assert_eq!(m.deps.sealed, sealed, "{name} {id}: what was sealed");
            assert_eq!(m.deps.items, strs(&f["left"]), "{name} {id}: what is left");
            assert_eq!(
                m.done_count() as u64,
                f["done"].as_u64().unwrap(),
                "{name} {id}"
            );
            assert_eq!(
                m.vouching() as u64,
                f["vouching"].as_u64().unwrap(),
                "{name} {id}: vouching window"
            );
        }
    }
    for a in ["idle", "seal", "adopt", "stall-adopt", "stall"] {
        assert!(
            actions.get(a).copied().unwrap_or(0) > 0,
            "{a} never exercised: {actions:?}"
        );
    }
}

// ── leader-election.js (JS clock stubbed; Rust takes `now`) ──
#[test]
fn leader_election_matches_js() {
    let v: Value = serde_json::from_str(include_str!("vectors/leader_election.json")).unwrap();
    let start = v["start"].as_i64().unwrap();
    let mut e = LeaderElection::new(start);
    let mut kinds = std::collections::BTreeMap::new();
    for op in v["ops"].as_array().unwrap() {
        let now = start + op["t"].as_i64().unwrap();
        let kind = op["op"].as_str().unwrap();
        *kinds.entry(kind).or_insert(0) += 1;
        match kind {
            "pulse" => e.record_pulse(
                now,
                op["nodeId"].as_str().unwrap(),
                op["ip"].as_str().unwrap(),
                op["rt"].as_f64(),
            ),
            "elect" => assert_eq!(
                e.elect_leaders(now, op["count"].as_u64().unwrap() as usize),
                strs(&op["out"]),
                "{op}"
            ),
            "force" => assert_eq!(
                e.force_election(now, op["count"].as_u64().unwrap() as usize),
                strs(&op["out"]),
                "{op}"
            ),
            "uptime" => {
                let got = e.get_uptime(op["nodeId"].as_str().unwrap());
                let w = &op["out"];
                match got {
                    None => assert!(w.is_null(), "{op}"),
                    Some(u) => {
                        assert_eq!(u.timestamp - start, w["t"].as_i64().unwrap(), "{op}");
                        assert_eq!(u.count, w["count"].as_u64().unwrap(), "{op}");
                        assert_eq!(
                            u.avg_response_time,
                            w["avg"].as_f64().unwrap(),
                            "{op}: bit-identical running mean"
                        );
                    }
                }
            }
            "next" => {
                assert_eq!(
                    e.get_time_until_next_election(now),
                    op["out"].as_i64().unwrap(),
                    "{op}"
                );
                assert_eq!(e.get_current_leaders(), strs(&op["leaders"]), "{op}");
            }
            _ => panic!("unknown op {kind}"),
        }
    }
    assert!(
        kinds.len() == 5 && kinds.values().all(|n| *n > 40),
        "{kinds:?}"
    );
}
