//! Pure seal-boundary agreement policy — port of `packages/consensus/src/seal-agreement.js`.
//!
//! No transport, no timers, no node state: given the unsealed items and the peer proposals, this decides the
//! bounded candidate set, its agreement digest, and whether a round SEALS, ADOPTS or STALLS. Level-agnostic:
//! L1 blocks→faces uses `key = block hash`, chunk 9; L2 faces→cubes uses `key = face merkle root`, chunk 3.
//!
//! Key order is byte order of the UTF-8 key. The JS compares UTF-16 code units; the two agree for every key
//! the protocol uses (lowercase hex) and for any string without characters above U+FFFF.
use sha2::{Digest, Sha256};

/// The bounded, stable candidate: the lowest `chunk_size * max(1, max_chunks)` items by key, key-sorted,
/// whole chunks only. Equal keys keep their input order (stable sort, as in the JS). Empty when fewer than
/// `chunk_size` items exist.
pub fn candidate_prefix<T: Clone>(
    items: &[T],
    key: impl Fn(&T) -> String,
    chunk_size: usize,
    max_chunks: usize,
) -> Vec<T> {
    if chunk_size == 0 {
        return Vec::new();
    }
    let mut keyed: Vec<(String, &T)> = items.iter().map(|it| (key(it), it)).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let complete = keyed.len() / chunk_size;
    let take = complete.min(max_chunks.max(1)) * chunk_size;
    keyed
        .into_iter()
        .take(take)
        .map(|(_, it)| it.clone())
        .collect()
}

/// The agreement digest: sha256 hex of the sorted keys joined by `|`. Order-free.
pub fn set_hash<T>(items: &[T], key: impl Fn(&T) -> String) -> String {
    let mut keys: Vec<String> = items.iter().map(key).collect();
    keys.sort();
    let mut h = Sha256::new();
    h.update(keys.join("|").as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// One proposal for a round. `None` and `""` both mean "absent", as JS falsiness does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proposal {
    pub node_id: Option<String>,
    pub set_hash: Option<String>,
    pub member_ids: Option<Vec<String>>,
}

impl Proposal {
    pub(crate) fn hash(&self) -> Option<&str> {
        self.set_hash.as_deref().filter(|h| !h.is_empty())
    }
}

/// The round's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// A quorum (including me) proposed my set: seal it.
    Seal { set_hash: String },
    /// A quorum proposed a different set: adopt it from its member ids (stall until all member data is held).
    Adopt {
        set_hash: String,
        member_ids: Option<Vec<String>>,
    },
    /// No set reached quorum: retain everything and retry. Never seal a set that was not agreed.
    Stall,
}

/// The quorum decision. Every proposal carrying a set hash is one vote (mine first, then peers in order). The
/// winner is the first hash, in order of first appearance, with the strictly highest count; fewer votes than
/// `quorum` stalls. Pigeonhole: one proposal per node means at most one hash can hold a strict majority.
pub fn decide_round(mine: Option<&Proposal>, peers: &[Proposal], quorum: usize) -> Decision {
    let mut proposals: Vec<&Proposal> = Vec::new();
    if let Some(m) = mine.filter(|m| m.hash().is_some()) {
        proposals.push(m);
    }
    proposals.extend(peers.iter().filter(|p| p.hash().is_some()));
    let mut votes: Vec<(&str, usize)> = Vec::new();
    for p in &proposals {
        let h = p.hash().unwrap();
        match votes.iter_mut().find(|(k, _)| *k == h) {
            Some(v) => v.1 += 1,
            None => votes.push((h, 1)),
        }
    }
    let mut win: Option<&str> = None;
    let mut win_count = 0;
    for (h, c) in &votes {
        if *c > win_count {
            win = Some(h);
            win_count = *c;
        }
    }
    let Some(win) = win else {
        return Decision::Stall;
    };
    if win_count < quorum {
        return Decision::Stall;
    }
    if mine.and_then(|m| m.hash()) == Some(win) {
        return Decision::Seal {
            set_hash: win.to_string(),
        };
    }
    let member_ids = proposals
        .iter()
        .find(|p| p.hash() == Some(win))
        .and_then(|p| p.member_ids.clone());
    Decision::Adopt {
        set_hash: win.to_string(),
        member_ids,
    }
}
