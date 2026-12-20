//! What a storage node holds and for whom — port of the bookkeeping in `packages/storage-compute/src/storage-node.js`
//! (`storeShard`, `unrefLocal`, `listLocal`, the writer allowlist, the shard id) and of its peer circuit breaker.
//!
//! A shard's id is its content (`sha256(String(index) ‖ data)`), so the same shard put twice is one shard: the second
//! put adds a WRITER REF and nothing else. Each writer (the peer id its connection authenticated, or `"self"` for a
//! local put) holds named refs on a shard; only the writer that added a ref can drop it, and the bytes go when no
//! ref from any writer remains. [`ShardIndex`] keeps that ledger and the capacity count; the bytes themselves live in
//! whatever store the caller runs, which writes on [`Stored::New`] and deletes on [`Unref::deleted`].
//!
//! [`PeerBreaker`] is the fail-fast half of the shard client: a peer whose dial failed or whose call missed its
//! deadline is held down for `down_for_ms`, and calls to it fail at once with [`PeerDownError`] instead of waiting out
//! another dial. A peer that answered — even with an error — is up. The `/xmbl/shard/1.0.0` stream protocol itself
//! is the JS package's; it is not in this crate.
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The writer name a local (non-peer) put records.
pub const SELF_WRITER: &str = "self";

/// `sha256(String(index) ‖ data)` as hex: the shard id every node computes for the same bytes.
pub fn shard_id(index: impl std::fmt::Display, data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(index.to_string().as_bytes());
    h.update(data);
    hex::encode(h.finalize())
}

/// A JS array index key ("0" … "4294967294"): such keys enumerate first, in numeric order, in a JS object.
fn array_index(k: &str) -> Option<u32> {
    let n: u32 = k.parse().ok()?;
    (n != u32::MAX && n.to_string() == k).then_some(n)
}

/// One shard's refs by writer, in the order a JS object enumerates them: array-index-like writer names first
/// (ascending), then the rest in insertion order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refs(Vec<(String, Vec<String>)>);

impl Refs {
    pub fn get(&self, writer: &str) -> Option<&Vec<String>> {
        self.0.iter().find(|(w, _)| w == writer).map(|(_, l)| l)
    }
    fn get_mut(&mut self, writer: &str) -> Option<&mut Vec<String>> {
        self.0.iter_mut().find(|(w, _)| w == writer).map(|(_, l)| l)
    }
    fn insert(&mut self, writer: &str, list: Vec<String>) {
        match self.get_mut(writer) {
            Some(l) => *l = list,
            None => self.0.push((writer.to_string(), list)),
        }
    }
    fn remove(&mut self, writer: &str) {
        self.0.retain(|(w, _)| w != writer);
    }
    /// `(writer, refs)` in JS enumeration order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Vec<String>)> {
        let mut idx: Vec<(u32, &(String, Vec<String>))> = self
            .0
            .iter()
            .filter_map(|e| array_index(&e.0).map(|n| (n, e)))
            .collect();
        idx.sort_by_key(|(n, _)| *n);
        idx.into_iter()
            .map(|(_, e)| e)
            .chain(self.0.iter().filter(|e| array_index(&e.0).is_none()))
            .map(|(w, l)| (w.as_str(), l))
    }
    /// Every ref, across writers, in enumeration order.
    pub fn flat(&self) -> Vec<String> {
        self.iter().flat_map(|(_, l)| l.iter().cloned()).collect()
    }
    pub fn count(&self) -> usize {
        self.0.iter().map(|(_, l)| l.len()).sum()
    }
    /// From `(writer, refs)` pairs in insertion order (e.g. a persisted meta record's `refs` object).
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, Vec<String>)>) -> Self {
        let mut r = Refs::default();
        for (w, l) in pairs {
            r.insert(&w, l);
        }
        r
    }
}

/// A held shard: its id, byte size, and refs (`None` for a shard stored before refs existed — any allowed writer's
/// unref deletes it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardMeta {
    pub shard_id: String,
    pub size: u64,
    pub refs: Option<Refs>,
}

/// What a put did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// A new shard: the caller writes its bytes.
    New,
    /// Already held; this writer's ref was added.
    RefAdded,
    /// Already held with this writer and ref: nothing changed.
    Unchanged,
}

/// What an unref did. `refs` is the count of refs (all writers) still holding the shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unref {
    pub shard_id: String,
    pub deleted: bool,
    pub refs: usize,
    /// The shard was not held here.
    pub missing: bool,
}

/// One row of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub shard_id: String,
    pub size: u64,
    pub refs: Vec<String>,
}

/// A page of a listing; `next` is the id to pass as `after` for the next page, `None` on the last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub shards: Vec<Listed>,
    pub next: Option<String>,
}

/// The shard ledger of one storage node.
#[derive(Debug, Clone)]
pub struct ShardIndex {
    pub capacity: u64,
    used: u64,
    shards: BTreeMap<String, ShardMeta>,
    /// Peer puts are off unless the operator opts in: a node that takes bytes from any peer is a free disk.
    pub accept_peer_puts: bool,
    writers: Option<BTreeSet<String>>,
}

impl ShardIndex {
    pub fn new(capacity: u64, accept_peer_puts: bool, writers: Option<Vec<String>>) -> Self {
        ShardIndex {
            capacity,
            used: 0,
            shards: BTreeMap::new(),
            accept_peer_puts,
            writers: writers.map(|w| w.into_iter().collect()),
        }
    }

    pub fn used(&self) -> u64 {
        self.used
    }
    pub fn len(&self) -> usize {
        self.shards.len()
    }
    pub fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }
    pub fn get(&self, shard_id: &str) -> Option<&ShardMeta> {
        self.shards.get(shard_id)
    }
    pub fn has(&self, shard_id: &str) -> bool {
        self.shards.contains_key(shard_id)
    }

    /// Replace the writer allowlist; `None` admits any peer (when peer puts are on).
    pub fn set_writers(&mut self, list: Option<Vec<String>>) {
        self.writers = list.map(|w| w.into_iter().collect());
    }

    /// May `peer` put, unref or list here? The JS refuses with these words.
    pub fn assert_writer(&self, peer: &str) -> Result<(), String> {
        if !self.accept_peer_puts {
            return Err(
                "this node does not accept shards from peers (acceptPeerPuts is off)".into(),
            );
        }
        if self.writers.as_ref().is_some_and(|w| !w.contains(peer)) {
            return Err(format!("peer {peer} is not an allowed writer on this node"));
        }
        Ok(())
    }

    /// Rebuild from a persisted meta record (boot). Counts its size against capacity; replaces a record with the same id.
    pub fn restore(&mut self, meta: ShardMeta) {
        if let Some(old) = self.shards.remove(&meta.shard_id) {
            self.used -= old.size;
        }
        self.used += meta.size;
        self.shards.insert(meta.shard_id.clone(), meta);
    }

    /// Record a put of `size` bytes under `shard_id` by `writer` (`None` = [`SELF_WRITER`]) with ref `ref_name`
    /// (`None` = `""`). A shard already held gains the ref and costs nothing; a new one must fit or it is refused
    /// with `"Storage full"`.
    pub fn store(
        &mut self,
        shard_id: &str,
        size: u64,
        writer: Option<&str>,
        ref_name: Option<&str>,
    ) -> Result<Stored, String> {
        let w = writer.unwrap_or(SELF_WRITER);
        let r = ref_name.unwrap_or("").to_string();
        if let Some(have) = self.shards.get_mut(shard_id) {
            let refs = have.refs.get_or_insert_with(Refs::default);
            let mut list = refs.get(w).cloned().unwrap_or_default();
            if list.contains(&r) {
                return Ok(Stored::Unchanged);
            }
            list.push(r);
            refs.insert(w, list);
            return Ok(Stored::RefAdded);
        }
        if self.used + size > self.capacity {
            return Err("Storage full".into());
        }
        let meta = ShardMeta {
            shard_id: shard_id.to_string(),
            size,
            refs: Some(Refs::from_pairs([(w.to_string(), vec![r])])),
        };
        self.shards.insert(shard_id.to_string(), meta);
        self.used += size;
        Ok(Stored::New)
    }

    /// Drop `writer`'s ref `ref_name` (all of its refs when `None`) on a shard; delete it when no ref from any writer
    /// remains. A writer holding no ref changes nothing.
    pub fn unref(&mut self, shard_id: &str, writer: Option<&str>, ref_name: Option<&str>) -> Unref {
        let out = |deleted, refs, missing| Unref {
            shard_id: shard_id.to_string(),
            deleted,
            refs,
            missing,
        };
        let Some(have) = self.shards.get_mut(shard_id) else {
            return out(false, 0, true);
        };
        let w = writer.unwrap_or(SELF_WRITER);
        if let Some(refs) = have.refs.as_mut() {
            let Some(list) = refs.get(w).cloned() else {
                return out(false, refs.count(), false);
            };
            match ref_name {
                None => refs.remove(w),
                Some(r) => {
                    let left: Vec<String> = list.into_iter().filter(|x| x != r).collect();
                    if left.is_empty() {
                        refs.remove(w)
                    } else {
                        refs.insert(w, left)
                    }
                }
            }
            let remaining = refs.count();
            if remaining > 0 {
                return out(false, remaining, false);
            }
        }
        self.delete(shard_id);
        out(true, 0, false)
    }

    /// Forget a shard outright (its bytes are the caller's to delete).
    pub fn delete(&mut self, shard_id: &str) -> Option<ShardMeta> {
        let m = self.shards.remove(shard_id)?;
        self.used -= m.size;
        Some(m)
    }

    /// The shards `writer` holds a ref on (every shard, with all refs flattened, when `writer` is `None`), optionally
    /// only those under `ref_name`, sorted by id, after `after` (an empty `after` is no bound), at most `limit` per page
    /// (JS `Math.max(1, Math.min(5000, Number(limit) || 1000))`; `None`, 0 or NaN is 1000).
    pub fn list(
        &self,
        writer: Option<&str>,
        ref_name: Option<&str>,
        after: Option<&str>,
        limit: Option<f64>,
    ) -> Listing {
        let lim = match limit {
            Some(x) if x != 0.0 && !x.is_nan() => x,
            _ => 1000.0,
        }
        .clamp(1.0, 5000.0);
        let after = after.filter(|a| !a.is_empty());
        let mut shards: Vec<Listed> = Vec::new();
        let mut next = None;
        for (id, m) in &self.shards {
            if after.is_some_and(|a| id.as_str() <= a) {
                continue;
            }
            let mine: Vec<String> = match (writer, &m.refs) {
                (None, Some(r)) => r.flat(),
                (Some(w), Some(r)) => r.get(w).cloned().unwrap_or_default(),
                (_, None) => Vec::new(),
            };
            if writer.is_some() && mine.is_empty() {
                continue;
            }
            if ref_name.is_some_and(|r| !mine.iter().any(|x| x == r)) {
                continue;
            }
            if shards.len() as f64 >= lim {
                next = shards.last().map(|s| s.shard_id.clone());
                break;
            }
            shards.push(Listed {
                shard_id: id.clone(),
                size: m.size,
                refs: mine,
            });
        }
        Listing { shards, next }
    }
}

/// A shard call refused at once because the peer is held down. `until` is ms since the epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDownError {
    pub peer: String,
    pub until: u64,
}

impl PeerDownError {
    /// The JS `code`.
    pub const CODE: &'static str = "PEER_DOWN";
}

impl std::fmt::Display for PeerDownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "peer {} is down (a recent dial or deadline failed); retry after {}",
            self.peer,
            iso8601_ms(self.until)
        )
    }
}
impl std::error::Error for PeerDownError {}

/// JS `new Date(ms).toISOString()` for a non-negative ms timestamp: `YYYY-MM-DDTHH:MM:SS.sssZ` (6-digit `+YYYYYY`
/// years past 9999).
pub fn iso8601_ms(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let rem = ms % 86_400_000;
    // days → civil date (H. Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let year = if y > 9999 {
        format!("+{y:06}")
    } else {
        format!("{y:04}")
    };
    format!(
        "{year}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

/// Why a peer is held down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Down {
    pub until: u64,
    pub error: String,
}

/// The shard client's circuit breaker.
#[derive(Debug, Clone)]
pub struct PeerBreaker {
    pub down_for_ms: u64,
    down: Vec<(String, Down)>,
}

impl Default for PeerBreaker {
    fn default() -> Self {
        PeerBreaker::new(10_000)
    }
}

impl PeerBreaker {
    pub fn new(down_for_ms: u64) -> Self {
        PeerBreaker {
            down_for_ms,
            down: Vec::new(),
        }
    }

    /// Is `peer` held down at `now`? A mark whose time is up is dropped.
    pub fn peer_down(&mut self, peer: &str, now: u64) -> Option<Down> {
        let i = self.down.iter().position(|(p, _)| p == peer)?;
        if self.down[i].1.until <= now {
            self.down.remove(i);
            return None;
        }
        Some(self.down[i].1.clone())
    }

    /// Every peer held down at `now`, oldest mark first.
    pub fn down_peers(&mut self, now: u64) -> Vec<(String, Down)> {
        self.down.retain(|(_, d)| d.until > now);
        self.down.clone()
    }

    /// Gate an outbound call: `Err` when the peer is held down.
    pub fn check(&mut self, peer: &str, now: u64) -> Result<(), PeerDownError> {
        match self.peer_down(peer, now) {
            Some(d) => Err(PeerDownError {
                peer: peer.to_string(),
                until: d.until,
            }),
            None => Ok(()),
        }
    }

    /// The call finished: the peer is up.
    pub fn record_success(&mut self, peer: &str) {
        self.mark_up(peer);
    }

    /// The call failed. Only a peer that never answered, on a call the caller did not abort, is held down.
    pub fn record_failure(
        &mut self,
        peer: &str,
        now: u64,
        error: &str,
        answered: bool,
        caller_aborted: bool,
    ) {
        if answered || caller_aborted {
            return;
        }
        let d = Down {
            until: now + self.down_for_ms,
            error: error.to_string(),
        };
        match self.down.iter_mut().find(|(p, _)| p == peer) {
            Some(e) => e.1 = d,
            None => self.down.push((peer.to_string(), d)),
        }
    }

    /// Forget a peer's mark (it reconnected).
    pub fn mark_up(&mut self, peer: &str) {
        self.down.retain(|(p, _)| p != peer);
    }
}
