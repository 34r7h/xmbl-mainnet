//! The state commitment: port of `packages/state-machine/src/verkle-tree.js`, in memory.
//!
//! A 256-ary sha256 trie over the 32-byte sha256 of each key, 32 levels deep. The node at depth 32 is the
//! value's hash; every node above hashes the 256 × 32-byte row of its children's hashes (zeros in an empty
//! slot); an empty tree is 32 zero bytes. A key alone below a node is held as one [`Leaf`] standing for its
//! whole single-child chain, as the JS holds it, and the chain's hashes are computed from it, so the root,
//! [`VerkleStateTree::generate_proof`], [`VerkleStateTree::key_path`] and
//! [`VerkleStateTree::get_tree_shape`] answer byte for byte what the JS answers (`tests/js_parity.rs`).
//!
//! **Order is part of the answer.** A node's children are kept in arrival order — a split or a collapse keeps
//! its slot, a deleted and re-inserted key goes last — because a proof lists siblings in that order. The
//! key → value map keeps insertion order too, since a rebuild re-inserts in it.
//!
//! A string value is hashed as its UTF-8 text; any other value as its JS `JSON.stringify` text
//! ([`xmbl_identity::jsjson::stringify`]). Not ported: the LevelDB `state:` keyspace the JS tree persists to.

use indexmap::IndexMap;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use xmbl_identity::jsjson;

/// A 32-byte sha256 digest.
pub type Hash = [u8; 32];

const ZERO: Hash = [0; 32];

fn sha(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

/// sha256 of a key's UTF-8 bytes: its path through the trie, one byte per level.
pub fn key_hash(key: &str) -> Hash {
    sha(key.as_bytes())
}

/// The node at depth 32: sha256 of a string value's text, or of any other value's `JSON.stringify` text.
pub fn value_hash(value: &Value) -> Hash {
    match value {
        Value::String(s) => sha(s.as_bytes()),
        v => sha(jsjson::stringify(v).as_bytes()),
    }
}

/// The hash of a node whose only child, at `nib`, hashes to `h`.
fn one_child(nib: u8, h: &Hash) -> Hash {
    // The same bytes as hashing the 8 KiB row, resuming from the hasher state after its leading zero slots (each
    // computed once), so only `h` and the zeros after it are hashed here.
    static ZEROS: [u8; 256 * 32] = [0u8; 256 * 32];
    static PREFIX: std::sync::OnceLock<Vec<Sha256>> = std::sync::OnceLock::new();
    let prefix = PREFIX.get_or_init(|| {
        let mut out = Vec::with_capacity(256);
        let mut s = Sha256::new();
        for _ in 0..256 {
            out.push(s.clone());
            s.update([0u8; 32]);
        }
        out
    });
    let o = nib as usize * 32;
    let mut s = prefix[nib as usize].clone();
    s.update(h);
    s.update(&ZEROS[o + 32..]);
    s.finalize().into()
}

#[derive(Debug, Default)]
struct Branch {
    children: IndexMap<u8, Node>,
    hash: Option<Hash>,
}

/// One key alone below its parent: the virtual nodes at `depth` ..= 32, each the only child of the one above.
#[derive(Debug)]
struct Leaf {
    key: Hash,
    value: Hash,
    depth: usize,
    hash: Option<Hash>,
    /// The node at `depth + 1`, kept so a one-level move costs one hash, not thirty.
    below: Option<Hash>,
}

#[derive(Debug)]
enum Node {
    Branch(Branch),
    Leaf(Leaf),
}

#[derive(Clone, Copy)]
enum Cur<'a> {
    B(&'a Branch),
    L(&'a Leaf),
}

fn cur(n: &Node) -> Cur<'_> {
    match n {
        Node::Branch(b) => Cur::B(b),
        Node::Leaf(l) => Cur::L(l),
    }
}

fn leaf_below(l: &Leaf) -> Hash {
    let mut b = l.value;
    for j in (l.depth + 1..=31).rev() {
        b = one_child(l.key[j], &b);
    }
    b
}

fn leaf_hash(l: &mut Leaf) -> Hash {
    if let Some(h) = l.hash {
        return h;
    }
    if l.depth == 32 {
        l.hash = Some(l.value);
        return l.value;
    }
    let below = match l.below {
        Some(b) => b,
        None => {
            let b = leaf_below(l);
            l.below = Some(b);
            b
        }
    };
    let h = one_child(l.key[l.depth], &below);
    l.hash = Some(h);
    h
}

fn branch_hash(b: &mut Branch) -> Hash {
    if let Some(h) = b.hash {
        return h;
    }
    if b.children.is_empty() {
        b.hash = Some(ZERO);
        return ZERO;
    }
    let mut row = vec![0u8; 256 * 32];
    for (nib, c) in b.children.iter_mut() {
        let h = hash_of(c);
        let o = *nib as usize * 32;
        row[o..o + 32].copy_from_slice(&h);
    }
    let h = sha(&row);
    b.hash = Some(h);
    h
}

fn hash_of(n: &mut Node) -> Hash {
    match n {
        Node::Branch(b) => branch_hash(b),
        Node::Leaf(l) => leaf_hash(l),
    }
}

/// The hash of a node already hashed by `get_root` (computed afresh, uncached, if it was not).
fn hash_ro(n: Cur<'_>) -> Hash {
    match n {
        Cur::B(b) => b.hash.unwrap_or_else(|| {
            if b.children.is_empty() {
                return ZERO;
            }
            let mut row = vec![0u8; 256 * 32];
            for (nib, c) in &b.children {
                let o = *nib as usize * 32;
                row[o..o + 32].copy_from_slice(&hash_ro(cur(c)));
            }
            sha(&row)
        }),
        Cur::L(l) => l.hash.unwrap_or_else(|| {
            if l.depth == 32 {
                l.value
            } else {
                one_child(l.key[l.depth], &l.below.unwrap_or_else(|| leaf_below(l)))
            }
        }),
    }
}

/// Every node of a leaf's chain from `from` down to the value: `out[j - from]` is the node at depth `j`.
fn chain_of(l: &Leaf, from: usize) -> Vec<Hash> {
    let mut out = vec![ZERO; 33 - from];
    let mut h = l.value;
    out[32 - from] = h;
    for j in (from..=31).rev() {
        h = one_child(l.key[j], &h);
        out[j - from] = h;
    }
    out
}

fn put(node: &mut Branch, depth: usize, kh: &Hash, vh: &Hash) {
    node.hash = None;
    let nib = kh[depth];
    let split = match node.children.get_mut(&nib) {
        None => {
            node.children.insert(
                nib,
                Node::Leaf(Leaf {
                    key: *kh,
                    value: *vh,
                    depth: depth + 1,
                    hash: None,
                    below: None,
                }),
            );
            return;
        }
        Some(Node::Branch(b)) => return put(b, depth + 1, kh, vh),
        Some(Node::Leaf(l)) if l.key == *kh => {
            l.value = *vh;
            l.hash = None;
            l.below = None;
            return;
        }
        Some(slot) => slot,
    };
    // A key landing where another key's Leaf stands: that slot becomes a Branch one level down holding the
    // Leaf (the slot keeps its place in the arrival order), and the walk continues into it.
    let Node::Leaf(mut l) = std::mem::replace(split, Node::Branch(Branch::default())) else {
        unreachable!()
    };
    l.depth += 1;
    l.hash = l.below.take();
    let Node::Branch(b) = split else {
        unreachable!()
    };
    b.children.insert(l.key[l.depth - 1], Node::Leaf(l));
    put(b, depth + 1, kh, vh);
}

/// Remove one key below `node`. A Branch left empty is removed and one left holding a lone Leaf becomes that
/// Leaf one level up, in its slot; the root is never collapsed.
fn drop_key(node: &mut Branch, depth: usize, kh: &Hash) -> bool {
    if depth >= 32 {
        return false;
    }
    let nib = kh[depth];
    match node.children.get_mut(&nib) {
        None => return false,
        Some(Node::Leaf(l)) => {
            if l.key != *kh {
                return false;
            }
            node.children.shift_remove(&nib);
        }
        Some(slot) => {
            let Node::Branch(b) = slot else {
                unreachable!()
            };
            if !drop_key(b, depth + 1, kh) {
                return false;
            }
            if b.children.is_empty() {
                node.children.shift_remove(&nib);
            } else if b.children.len() == 1 && matches!(b.children[0], Node::Leaf(_)) {
                let (_, only) = b.children.pop().unwrap();
                let Node::Leaf(mut only) = only else {
                    unreachable!()
                };
                only.depth -= 1;
                only.below = only.hash.take();
                *slot = Node::Leaf(only);
            }
        }
    }
    node.hash = None;
    true
}

/// One sibling a proof carries: the slot and the hash of the node in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sibling {
    pub nibble: u8,
    pub hash: String,
}

/// One level of a proof: the key's own node's siblings at `depth`, in arrival order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofLevel {
    pub depth: usize,
    pub siblings: Vec<Sibling>,
}

/// `generateProof`'s answer, serialised with the JS field names and order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proof {
    pub root: String,
    pub path: Vec<ProofLevel>,
    pub key: String,
    #[serde(rename = "valueHash")]
    pub value_hash: String,
}

/// One step of [`KeyPath`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathStep {
    pub depth: usize,
    pub nibble: u8,
    pub id: String,
    pub hash: String,
    pub siblings: usize,
}

/// `keyPath`'s answer: the bytes a key takes through the tree and the hash at each step.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeyPath {
    pub ok: bool,
    pub key: String,
    pub key_hash: String,
    pub present: bool,
    pub value: Value,
    pub depth: usize,
    pub steps: Vec<PathStep>,
}

/// One node of [`TreeShape`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShapeNode {
    pub id: String,
    pub depth: usize,
    pub nibble: Option<u8>,
    pub hash: String,
    pub children: usize,
    pub descendants: usize,
    pub leaf: bool,
}

/// One parent → child edge of [`TreeShape`]. An edge may point at a node cut by `max_nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShapeEdge {
    pub from: String,
    pub to: String,
    pub nibble: u8,
}

/// `getTreeShape`'s answer: real nodes and edges, bounded, with the counts that say what was cut.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TreeShape {
    pub ok: bool,
    pub at: Vec<Value>,
    pub root: String,
    pub total_keys: usize,
    pub total_nodes: usize,
    pub max_depth: usize,
    pub truncated: bool,
    pub nodes: Vec<ShapeNode>,
    pub edges: Vec<ShapeEdge>,
}

/// `getTreeShape`'s refusal when `at` names no node.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShapeError {
    pub ok: bool,
    pub error: String,
    pub at: Vec<Value>,
}

/// A JS number as JSON would carry it: an integer when it is one (so -0 is 0), a float otherwise.
fn js_number(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9.007_199_254_740_992e15 {
        Value::from(x as i64)
    } else {
        serde_json::Number::from_f64(x)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

/// The in-memory state tree: key → value map plus the hashed trie over it, always moved together.
#[derive(Debug, Default)]
pub struct VerkleStateTree {
    root: Branch,
    state: IndexMap<String, Value>,
}

impl VerkleStateTree {
    /// An empty tree; its root is 64 zeros.
    pub fn new() -> Self {
        Self::default()
    }

    /// A tree over `entries`, placed in the order given (the JS `_loadState` + `_rebuildTrie`).
    pub fn from_entries<I: IntoIterator<Item = (String, Value)>>(entries: I) -> Self {
        let mut t = Self {
            root: Branch::default(),
            state: entries.into_iter().collect(),
        };
        t.rebuild_trie();
        t
    }

    /// Rebuild the trie from the map in one pass, in the map's order (`_rebuildTrie`).
    pub fn rebuild_trie(&mut self) {
        self.root = Branch::default();
        for (k, v) in &self.state {
            put(&mut self.root, 0, &key_hash(k), &value_hash(v));
        }
        self.get_root();
    }

    /// Set a key. An existing key keeps its place in the map.
    pub fn insert(&mut self, key: &str, value: Value) {
        let vh = value_hash(&value);
        self.state.insert(key.to_string(), value);
        put(&mut self.root, 0, &key_hash(key), &vh);
    }

    /// Remove a key; a key that is not there leaves the tree alone.
    pub fn delete(&mut self, key: &str) {
        self.state.shift_remove(key);
        drop_key(&mut self.root, 0, &key_hash(key));
    }

    /// Drop every key.
    pub fn clear(&mut self) {
        self.root = Branch::default();
        self.state = IndexMap::new();
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.state.get(key)
    }

    /// The key → value map, in insertion order.
    pub fn state(&self) -> &IndexMap<String, Value> {
        &self.state
    }

    pub fn len(&self) -> usize {
        self.state.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }

    /// The root's 32 bytes, hashing every node changed since the last read.
    pub fn root_hash(&mut self) -> Hash {
        branch_hash(&mut self.root)
    }

    /// The root as 64 hex characters (`getRoot`).
    pub fn get_root(&mut self) -> String {
        hex::encode(self.root_hash())
    }

    /// A proof for a present key; `Key <key> not found in state tree` otherwise (`generateProof`).
    pub fn generate_proof(&mut self, key: &str) -> Result<Proof, String> {
        let kh = key_hash(key);
        let vh = match self.state.get(key) {
            Some(v) => value_hash(v),
            None => return Err(format!("Key {key} not found in state tree")),
        };
        let root = self.get_root();
        let mut path = Vec::new();
        let mut node = Cur::B(&self.root);
        for (depth, &nib) in kh.iter().enumerate() {
            match node {
                Cur::L(l) => {
                    if l.key[depth] != nib {
                        break;
                    }
                    path.push(ProofLevel {
                        depth,
                        siblings: vec![],
                    });
                }
                Cur::B(b) => {
                    let Some(child) = b.children.get(&nib) else {
                        break;
                    };
                    let siblings = b
                        .children
                        .iter()
                        .filter(|(n, _)| **n != nib)
                        .map(|(n, c)| Sibling {
                            nibble: *n,
                            hash: hex::encode(hash_ro(cur(c))),
                        })
                        .collect();
                    path.push(ProofLevel { depth, siblings });
                    node = cur(child);
                }
            }
        }
        Ok(Proof {
            root,
            path,
            key: hex::encode(kh),
            value_hash: hex::encode(vh),
        })
    }

    /// The path a key takes through the tree and the hash at each step; a pure read (`keyPath`).
    pub fn key_path(&mut self, key: &str) -> KeyPath {
        let kh = key_hash(key);
        self.get_root();
        let mut steps = Vec::new();
        let mut node = Cur::B(&self.root);
        let mut id = String::from("r");
        let mut chain: Option<Vec<Hash>> = None;
        for (depth, &nib) in kh.iter().enumerate() {
            let (hash, siblings) = match node {
                Cur::L(l) => {
                    if l.key[depth] != nib {
                        break;
                    }
                    let c = chain.get_or_insert_with(|| chain_of(l, l.depth));
                    (c[depth + 1 - l.depth], 0)
                }
                Cur::B(b) => {
                    let Some(child) = b.children.get(&nib) else {
                        break;
                    };
                    node = cur(child);
                    (hash_ro(node), b.children.len() - 1)
                }
            };
            id = format!("{id}.{nib}");
            steps.push(PathStep {
                depth,
                nibble: nib,
                id: id.clone(),
                hash: hex::encode(hash),
                siblings,
            });
        }
        KeyPath {
            ok: !steps.is_empty(),
            key: key.to_string(),
            key_hash: hex::encode(kh),
            present: self.state.contains_key(key),
            value: self.state.get(key).cloned().unwrap_or(Value::Null),
            depth: steps.len(),
            steps,
        }
    }

    /// The tree's real nodes and edges, breadth first from the node at prefix `at`, at most `max_depth` levels
    /// below it and `max_nodes` nodes in all (`getTreeShape`). `at` holds JS numbers: one that is not a byte
    /// naming an existing child refuses, as the JS does.
    pub fn get_tree_shape(
        &mut self,
        max_depth: usize,
        max_nodes: usize,
        at: &[f64],
    ) -> Result<TreeShape, ShapeError> {
        let root = self.get_root();
        let at_json: Vec<Value> = at.iter().map(|&x| js_number(x)).collect();
        let refuse = || ShapeError {
            ok: false,
            error: format!(
                "no node at prefix {}",
                at.iter()
                    .map(|&x| jsjson::number_to_string(x))
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            at: at_json.clone(),
        };
        let mut start = Cur::B(&self.root);
        let mut abs = 0usize;
        for &x in at {
            let byte = (x.fract() == 0.0 && (0.0..=255.0).contains(&x)).then_some(x as u8);
            match start {
                Cur::L(l) => {
                    if abs >= 32 || Some(l.key[abs]) != byte {
                        return Err(refuse());
                    }
                }
                Cur::B(b) => match byte.and_then(|n| b.children.get(&n)) {
                    Some(c) => start = cur(c),
                    None => return Err(refuse()),
                },
            }
            abs += 1;
        }

        let mut sizes: HashMap<*const Branch, usize> = HashMap::new();
        fn size_of(n: Cur<'_>, d: usize, memo: &mut HashMap<*const Branch, usize>) -> usize {
            match n {
                Cur::L(_) => 33 - d,
                Cur::B(b) => {
                    if let Some(&s) = memo.get(&(b as *const Branch)) {
                        return s;
                    }
                    let s = 1 + b
                        .children
                        .values()
                        .map(|c| size_of(cur(c), d + 1, memo))
                        .sum::<usize>();
                    memo.insert(b as *const Branch, s);
                    s
                }
            }
        }
        let mut chains: HashMap<*const Leaf, Vec<Hash>> = HashMap::new();
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut truncated = false;
        let mut queue: VecDeque<(Cur<'_>, usize, String, usize, Option<u8>)> = VecDeque::new();
        queue.push_back((start, abs, "r".to_string(), 0, None));
        while let Some((node, d, id, depth, nibble)) = queue.pop_front() {
            if nodes.len() >= max_nodes {
                truncated = true;
                break;
            }
            let kids: Vec<(u8, Cur<'_>)> = match node {
                Cur::L(l) => {
                    if d < 32 {
                        vec![(l.key[d], node)]
                    } else {
                        vec![]
                    }
                }
                Cur::B(b) => {
                    let mut k: Vec<(u8, Cur<'_>)> =
                        b.children.iter().map(|(n, c)| (*n, cur(c))).collect();
                    k.sort_by_key(|e| e.0);
                    k
                }
            };
            let hash = match node {
                Cur::B(_) => hash_ro(node),
                Cur::L(l) => chains
                    .entry(l as *const Leaf)
                    .or_insert_with(|| chain_of(l, l.depth))[d - l.depth],
            };
            nodes.push(ShapeNode {
                id: id.clone(),
                depth,
                nibble,
                hash: hex::encode(hash),
                children: kids.len(),
                descendants: size_of(node, d, &mut sizes) - 1,
                leaf: matches!(node, Cur::L(_)) && d == 32,
            });
            if depth >= max_depth {
                if !kids.is_empty() {
                    truncated = true;
                }
                continue;
            }
            for (nib, child) in kids {
                let cid = format!("{id}.{nib}");
                edges.push(ShapeEdge {
                    from: id.clone(),
                    to: cid.clone(),
                    nibble: nib,
                });
                queue.push_back((child, d + 1, cid, depth + 1, Some(nib)));
            }
        }
        let total_nodes = size_of(Cur::B(&self.root), 0, &mut sizes) - 1;
        Ok(TreeShape {
            ok: true,
            at: at_json,
            root,
            total_keys: self.state.len(),
            total_nodes,
            max_depth,
            truncated,
            nodes,
            edges,
        })
    }
}

/// Node's `Buffer.from(s, 'hex')`: pairs of UTF-16 units, stopping at the first pair that is not two hex
/// digits; a trailing odd unit is dropped.
fn lenient_hex(s: &str) -> Vec<u8> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let digit = |u: u16| char::from_u32(u as u32).and_then(|c| c.to_digit(16));
    let mut out = Vec::with_capacity(units.len() / 2);
    for p in units.chunks_exact(2) {
        match (digit(p[0]), digit(p[1])) {
            (Some(a), Some(b)) => out.push((a * 16 + b) as u8),
            _ => break,
        }
    }
    out
}

/// A proof field read as JS's `Buffer.from(v, 'hex')` reads it. `Err` where JS throws — and where JS would
/// coerce a byte array or an array-like object, which Rust refuses rather than coerce (a documented gap).
fn hex_field(v: Option<&Value>) -> Result<Vec<u8>, String> {
    match v {
        Some(Value::String(s)) => Ok(lenient_hex(s)),
        Some(Value::Array(_)) => {
            Err("a byte-array hash is not read (JS coerces it; Rust refuses)".into())
        }
        Some(Value::Object(o)) if o.contains_key("length") || o.contains_key("type") => {
            Err("an array-like hash is not read (JS may coerce it; Rust refuses)".into())
        }
        _ => Err("hash is not a string".into()),
    }
}

/// `VerkleStateTree.verifyProof`: fold `proof.path` from its last entry up, the key's own slot filled from
/// below and every other slot from the first sibling whose `nibble` equals it as a number (else zeros), and
/// compare with `proof.root`. Each entry's own `depth` is ignored: the depth starts at 31 and steps down per
/// entry, and below 0 there is no own slot. It binds to `proof.root`, not to any tree, so a caller must
/// compare that root with the one it trusts.
///
/// `Ok(verdict)` wherever the JS returns one; `Err` where the JS throws (a missing `path`, `siblings` or
/// `root`, a `null` sibling, a non-string hash) and where it would coerce a byte-array or array-like hash,
/// which Rust refuses: so Rust never accepts a proof the JS refuses.
pub fn verify_proof(key: &str, value: &Value, proof: &Value) -> Result<bool, String> {
    let kh = key_hash(key);
    let vh = value_hash(value);
    let obj = match proof {
        Value::Null => return Err("proof is null".into()),
        Value::Object(o) => Some(o),
        _ => None,
    };
    if obj.and_then(|o| o.get("valueHash")) != Some(&Value::String(hex::encode(vh))) {
        return Ok(false);
    }
    let obj = obj.expect("valueHash matched");
    let levels: &[Value] = match obj.get("path") {
        None | Some(Value::Null) => return Err("proof.path is missing".into()),
        Some(Value::Array(a)) => a,
        Some(Value::String(s)) if !s.is_empty() => {
            return Err("proof.path entries have no siblings".into())
        }
        Some(Value::Object(o)) if o.contains_key("length") => {
            return Err("an array-like proof.path is not read (Rust refuses)".into())
        }
        Some(_) => &[],
    };
    let mut current = vh.to_vec();
    let mut depth: i64 = 31;
    for level in levels.iter().rev() {
        let siblings = match level {
            Value::Object(o) => match o.get("siblings") {
                Some(Value::Array(s)) => s,
                _ => return Err("a path entry has no siblings array".into()),
            },
            _ => return Err("a path entry is not an object".into()),
        };
        let own = (0..32).contains(&depth).then(|| kh[depth as usize]);
        let mut row = Vec::with_capacity(256 * 32);
        for j in 0..256u16 {
            if own.map(u16::from) == Some(j) {
                row.extend_from_slice(&current);
                continue;
            }
            let mut found = None;
            for s in siblings {
                match s {
                    Value::Null => return Err("a sibling is null".into()),
                    Value::Object(o)
                        if o.get("nibble").and_then(Value::as_f64) == Some(j as f64) =>
                    {
                        found = Some(o);
                        break;
                    }
                    _ => {}
                }
            }
            match found {
                Some(o) => row.extend_from_slice(&hex_field(o.get("hash"))?),
                None => row.extend_from_slice(&ZERO),
            }
        }
        current = sha(&row).to_vec();
        depth -= 1;
    }
    let root = hex_field(obj.get("root"))?;
    Ok(current == root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The reference root from the JS suite, sharing no code with the trie: group by byte, recurse, hash rows.
    fn ref_root(entries: &[(Hash, Hash)], depth: usize) -> Hash {
        if entries.is_empty() {
            return ZERO;
        }
        if depth == 32 {
            return entries[0].1;
        }
        let mut row = vec![0u8; 256 * 32];
        for nib in 0..=255u8 {
            let g: Vec<_> = entries
                .iter()
                .filter(|e| e.0[depth] == nib)
                .cloned()
                .collect();
            if !g.is_empty() {
                row[nib as usize * 32..][..32].copy_from_slice(&ref_root(&g, depth + 1));
            }
        }
        sha(&row)
    }

    fn ref_of(t: &VerkleStateTree) -> String {
        let e: Vec<_> = t
            .state()
            .iter()
            .map(|(k, v)| (key_hash(k), value_hash(v)))
            .collect();
        hex::encode(ref_root(&e, 0))
    }

    #[test]
    fn empty_root_is_zeros() {
        assert_eq!(VerkleStateTree::new().get_root(), "0".repeat(64));
    }

    #[test]
    fn random_ops_match_a_from_scratch_root() {
        let mut t = VerkleStateTree::new();
        let mut seed: u64 = 11;
        let mut rnd = || {
            seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
            seed as f64 / 2_147_483_648.0
        };
        for step in 0..1200 {
            let k = format!("k{}", (rnd() * 60.0) as u32);
            if rnd() < 0.6 {
                t.insert(&k, json!({ "v": (rnd() * 3.0) as u32 }));
            } else {
                t.delete(&k);
            }
            if step % 37 == 0 {
                assert_eq!(t.get_root(), ref_of(&t), "op {step}");
            }
        }
        assert_eq!(t.get_root(), ref_of(&t));
        let mut keys: Vec<String> = t.state().keys().cloned().collect();
        let root = t.get_root();
        for k in &keys {
            let p = t.generate_proof(k).unwrap();
            let pv = serde_json::to_value(&p).unwrap();
            assert_eq!(verify_proof(k, &t.get(k).unwrap().clone(), &pv), Ok(true));
            assert_eq!(p.root, root);
        }
        keys.reverse();
        let r = VerkleStateTree::from_entries(
            keys.iter().map(|k| (k.clone(), t.get(k).unwrap().clone())),
        );
        let mut r = r;
        assert_eq!(r.get_root(), root);
    }

    #[test]
    fn lenient_hex_reads_like_node() {
        assert_eq!(lenient_hex("abz1"), vec![0xab]);
        assert_eq!(lenient_hex("a"), Vec::<u8>::new());
        assert_eq!(lenient_hex("AbCd"), vec![0xab, 0xcd]);
        assert_eq!(lenient_hex("0g12"), Vec::<u8>::new());
        assert_eq!(lenient_hex("é1ab"), Vec::<u8>::new());
    }
}
