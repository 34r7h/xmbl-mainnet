//! Stateful seal-round orchestrator — port of `packages/consensus/src/seal-round.js`.
//!
//! One manager per level wraps [`crate::seal_agreement`]. Transport, sealing and adoption are injected through
//! [`SealDeps`]. The set hash is the round identity: a set seals only when a quorum (including this node)
//! proposed exactly that hash. A resolved set keeps being re-announced for the few most recent rounds, so a
//! peer still counting votes on it is not stranded (the 3-node deadlock documented in the JS).
//!
//! The JS `sealSet`/`adoptSet` are async; here they are synchronous calls and the order of effects is the same.
use crate::seal_agreement::{candidate_prefix, decide_round, set_hash, Decision, Proposal};
use std::collections::{HashSet, VecDeque};

/// What the node injects.
pub trait SealDeps {
    type Item: Clone;
    /// Current unsealed items.
    fn get_items(&self) -> Vec<Self::Item>;
    /// Node-consistent content key (block hash | face merkle root).
    fn key(&self, item: &Self::Item) -> String;
    /// Stable id carried in proposals so a minority can reconstruct the set.
    fn member_id(&self, item: &Self::Item) -> String;
    /// 9 at L1, 3 at L2.
    fn chunk_size(&self) -> usize;
    /// Current strict-majority threshold of live seal-leads.
    fn quorum(&self) -> usize;
    /// Gossip a proposal.
    fn broadcast(&mut self, set_hash: &str, member_ids: &[String]);
    /// Seal exactly these agreed items. Must be idempotent.
    fn seal_set(&mut self, items: &[Self::Item]);
    /// Reconstruct from ids, verify, adopt. `false` stalls (missing data, retried next tick).
    fn adopt_set(&mut self, set_hash: &str, member_ids: Option<&[String]>) -> bool;
}

/// What one tick did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TickResult {
    Idle,
    Seal(String),
    Adopt(String),
    StallAdopt(String),
    Stall,
}

/// `XPC_SEAL_DONE_REBROADCAST`, read as the JS reads it: `max(1, Number(v) || 3)`. Non-integers are floored.
pub fn done_rebroadcast_from_env() -> usize {
    let n = std::env::var("XPC_SEAL_DONE_REBROADCAST")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(0.0);
    let n = if n == 0.0 || n.is_nan() { 3.0 } else { n };
    n.max(1.0) as usize
}

/// Peer proposals per set hash, each a list of (node id, member ids), both in arrival order.
type PeerTally = Vec<(String, Vec<(String, Option<Vec<String>>)>)>;

pub struct SealRoundManager<D: SealDeps> {
    pub deps: D,
    done_rebroadcast: usize,
    peers: PeerTally,
    done: HashSet<String>,
    done_order: VecDeque<String>,
    done_members: Vec<(String, Vec<String>)>,
}

const DONE_CAP: usize = 4096;

impl<D: SealDeps> SealRoundManager<D> {
    /// Vouching window from `XPC_SEAL_DONE_REBROADCAST` (default 3).
    pub fn new(deps: D) -> Self {
        Self::with_done_rebroadcast(deps, done_rebroadcast_from_env())
    }

    pub fn with_done_rebroadcast(deps: D, done_rebroadcast: usize) -> Self {
        SealRoundManager {
            deps,
            done_rebroadcast: done_rebroadcast.max(1),
            peers: Vec::new(),
            done: HashSet::new(),
            done_order: VecDeque::new(),
            done_members: Vec::new(),
        }
    }

    /// Sets resolved and still remembered (capped at 4096).
    pub fn done_count(&self) -> usize {
        self.done_order.len()
    }

    /// Sets this node is still vouching for.
    pub fn vouching(&self) -> usize {
        self.done_members.len()
    }

    fn members_of_done(&self, h: &str) -> Option<Vec<String>> {
        self.done_members
            .iter()
            .find(|(k, _)| k == h)
            .map(|(_, m)| m.clone())
    }

    fn rebroadcast_done(&mut self) {
        let n = self.done_rebroadcast.max(1);
        let recent: Vec<String> = self
            .done_order
            .iter()
            .skip(self.done_order.len().saturating_sub(n))
            .cloned()
            .collect();
        for h in recent {
            if let Some(m) = self.members_of_done(&h) {
                self.deps.broadcast(&h, &m);
            }
        }
    }

    /// Record a peer's proposal; idempotent per (set hash, node). A proposal for a set this node already
    /// resolved is answered at once with that set.
    pub fn on_peer_proposal(&mut self, p: &Proposal) {
        let (Some(h), Some(node)) = (p.hash(), p.node_id.as_deref().filter(|n| !n.is_empty()))
        else {
            return;
        };
        if self.done.contains(h) {
            if let Some(m) = self.members_of_done(h) {
                self.deps.broadcast(h, &m);
            }
            return;
        }
        let ids = p.member_ids.clone();
        let slot = match self.peers.iter().position(|(k, _)| k == h) {
            Some(i) => i,
            None => {
                self.peers.push((h.to_string(), Vec::new()));
                self.peers.len() - 1
            }
        };
        let by_node = &mut self.peers[slot].1;
        match by_node.iter_mut().find(|(n, _)| n == node) {
            Some(e) => e.1 = ids,
            None => by_node.push((node.to_string(), ids)),
        }
    }

    /// One agreement step.
    pub fn tick(&mut self) -> TickResult {
        self.rebroadcast_done();
        let items = self.deps.get_items();
        let cand = candidate_prefix(&items, |it| self.deps.key(it), self.deps.chunk_size(), 1);
        if cand.is_empty() {
            return TickResult::Idle;
        }
        let my_hash = set_hash(&cand, |it| self.deps.key(it));
        if self.done.contains(&my_hash) {
            return TickResult::Idle;
        }
        let my_ids: Vec<String> = cand.iter().map(|it| self.deps.member_id(it)).collect();
        self.deps.broadcast(&my_hash, &my_ids);

        let mut peers = Vec::new();
        for (h, by_node) in &self.peers {
            for (node, ids) in by_node {
                peers.push(Proposal {
                    node_id: Some(node.clone()),
                    set_hash: Some(h.clone()),
                    member_ids: ids.clone(),
                });
            }
        }
        let mine = Proposal {
            node_id: None,
            set_hash: Some(my_hash.clone()),
            member_ids: Some(my_ids.clone()),
        };
        match decide_round(Some(&mine), &peers, self.deps.quorum()) {
            Decision::Seal { .. } => {
                self.deps.seal_set(&cand);
                self.mark_done(&my_hash, Some(my_ids));
                TickResult::Seal(my_hash)
            }
            Decision::Adopt {
                set_hash,
                member_ids,
            } => {
                if self.deps.adopt_set(&set_hash, member_ids.as_deref()) {
                    self.mark_done(&set_hash, member_ids);
                    TickResult::Adopt(set_hash)
                } else {
                    TickResult::StallAdopt(set_hash)
                }
            }
            Decision::Stall => TickResult::Stall,
        }
    }

    fn mark_done(&mut self, h: &str, member_ids: Option<Vec<String>>) {
        self.peers.retain(|(k, _)| k != h);
        if let Some(m) = member_ids {
            match self.done_members.iter_mut().find(|(k, _)| k == h) {
                Some(e) => e.1 = m,
                None => self.done_members.push((h.to_string(), m)),
            }
        }
        if !self.done.contains(h) {
            self.done.insert(h.to_string());
            self.done_order.push_back(h.to_string());
            if self.done_order.len() > DONE_CAP {
                let old = self.done_order.pop_front().unwrap();
                self.done.remove(&old);
                self.done_members.retain(|(k, _)| *k != old);
            }
        }
        let window = self.done_rebroadcast.saturating_mul(4);
        if self.done_members.len() > window {
            let keep: HashSet<&String> = self
                .done_order
                .iter()
                .skip(self.done_order.len().saturating_sub(window))
                .collect();
            let mut i = 0;
            while i < self.done_members.len() && self.done_members.len() > window {
                if keep.contains(&self.done_members[i].0) {
                    i += 1;
                } else {
                    self.done_members.remove(i);
                }
            }
        }
    }
}
