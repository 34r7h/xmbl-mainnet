//! A storage node's shard store and its side of `/xmbl/shard/1.0.0` — port of `StorageNode` in
//! `packages/storage-compute/src/storage-node.js` (`storeShard`, `getShard`, `unrefLocal`, `listLocal`,
//! `respondToProbe` and `_serveShardStream`'s request handling).
//!
//! The bookkeeping is [`ShardIndex`]; this adds the bytes and each shard's meta (its `index`, and whatever else the
//! put carried, such as `objectId`). A durable store is a directory: `shards/<id>` holds the bytes, written to a
//! temporary file and renamed into place, then `meta/<id>.json` holds the meta. At open, a meta whose bytes are missing
//! or the wrong size is dropped, so a crash between the two writes loses the put rather than serving a hole. It is not
//! the JS node's LevelDB and does not read one. A volatile store keeps everything in memory, by request only.
//!
//! [`ShardStore::serve`] answers one decoded request the way the JS server does: the same ops, the same replies, the
//! same refusal text. Who may do what: `get`, `stat`, `has` and `probe` are open to any peer; `put`, `unref` and
//! `list` need peer puts on and the peer on the writer allowlist (when there is one), and act on that peer's refs only.
//! With feature `net`, a peer off the allowlist is also admitted when its request carries a `grant` signed by one of
//! the store's writer authorities ([`ShardStore::set_writer_authorities`], see [`crate::writer_grant`]).
use crate::js;
use crate::shard_index::{shard_id, Listing, Refs, ShardIndex, ShardMeta, Stored, Unref};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

/// How to open a store.
#[derive(Debug, Clone, Default)]
pub struct StoreOptions {
    /// Bytes this node offers.
    pub capacity: u64,
    /// Take shards from peers at all.
    pub accept_peer_puts: bool,
    /// The peers allowed to put, unref and list (`None` = any peer, when peer puts are on).
    pub writers: Option<Vec<String>>,
    /// This node's failure domain, reported by `stat` (`None` = null).
    pub failure_domain: Option<String>,
    /// The store's directory; `None` keeps everything in memory.
    pub dir: Option<PathBuf>,
}

/// A storage node's shards.
#[derive(Debug)]
pub struct ShardStore {
    pub index: ShardIndex,
    pub failure_domain: Option<String>,
    dir: Option<PathBuf>,
    durable: bool,
    init_error: Option<String>,
    mem: HashMap<String, Vec<u8>>,
    meta: HashMap<String, Map<String, Value>>,
    /// Inbound shard-protocol requests answered, by op.
    pub ops_served: BTreeMap<String, u64>,
    /// Shards newly stored since open.
    pub shards_stored: u64,
    /// Peer ids whose signed grants admit a writer off the allowlist (feature `net`).
    writer_authorities: Vec<String>,
}

fn meta_file(meta: &ShardMeta, extra: &Map<String, Value>) -> Value {
    let refs: Option<Vec<Value>> = meta
        .refs
        .as_ref()
        .map(|r| r.iter().map(|(w, l)| json!([w, l])).collect());
    json!({ "shardId": meta.shard_id, "size": meta.size, "refs": refs, "meta": extra })
}

fn parse_meta_file(v: &Value) -> Option<(ShardMeta, Map<String, Value>)> {
    let shard_id = v.get("shardId")?.as_str()?;
    if shard_id.len() != 64 || !shard_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let size = v.get("size")?.as_u64()?;
    let refs = match v.get("refs") {
        None | Some(Value::Null) => None,
        Some(Value::Array(pairs)) => {
            let mut out = Vec::new();
            for p in pairs {
                let w = p.get(0)?.as_str()?.to_string();
                let l = p
                    .get(1)?
                    .as_array()?
                    .iter()
                    .map(|x| x.as_str().map(String::from))
                    .collect::<Option<Vec<_>>>()?;
                out.push((w, l));
            }
            Some(Refs::from_pairs(out))
        }
        Some(_) => return None,
    };
    let extra = v.get("meta")?.as_object()?.clone();
    Some((
        ShardMeta {
            shard_id: shard_id.to_string(),
            size,
            refs,
        },
        extra,
    ))
}

fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

impl ShardStore {
    /// Open a store. A directory that cannot be opened leaves the store working but not durable: it then refuses every
    /// put, as the JS node does, rather than take bytes that would not survive a restart.
    pub fn open(opts: StoreOptions) -> Self {
        let mut s = ShardStore {
            index: ShardIndex::new(opts.capacity, opts.accept_peer_puts, opts.writers),
            failure_domain: opts.failure_domain,
            dir: opts.dir,
            durable: false,
            init_error: None,
            mem: HashMap::new(),
            meta: HashMap::new(),
            ops_served: BTreeMap::new(),
            shards_stored: 0,
            writer_authorities: Vec::new(),
        };
        if let Some(dir) = s.dir.clone() {
            match s.load(&dir) {
                Ok(()) => s.durable = true,
                Err(e) => s.init_error = Some(format!("{}: {e}", dir.display())),
            }
        }
        s
    }

    fn load(&mut self, dir: &std::path::Path) -> std::io::Result<()> {
        let (sd, md) = (dir.join("shards"), dir.join("meta"));
        std::fs::create_dir_all(&sd)?;
        std::fs::create_dir_all(&md)?;
        for e in std::fs::read_dir(&md)? {
            let p = e?.path();
            if p.extension().is_some_and(|x| x == "tmp") {
                let _ = std::fs::remove_file(&p);
                continue;
            }
            let parsed = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            let Some((m, extra)) = parsed.as_ref().and_then(parse_meta_file) else {
                continue;
            };
            let held = std::fs::metadata(sd.join(&m.shard_id)).map(|x| x.len());
            if held.ok() != Some(m.size) {
                let _ = std::fs::remove_file(&p);
                continue;
            }
            self.meta.insert(m.shard_id.clone(), extra);
            self.index.restore(m);
        }
        for e in std::fs::read_dir(&sd)? {
            let p = e?.path();
            let stray = p.extension().is_some_and(|x| x == "tmp")
                || p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !self.index.has(n));
            if stray {
                let _ = std::fs::remove_file(&p);
            }
        }
        Ok(())
    }

    /// The directory opened and every write lands on disk.
    pub fn durable(&self) -> bool {
        self.durable
    }
    /// Kept in memory by request.
    pub fn volatile(&self) -> bool {
        self.dir.is_none()
    }
    /// Why the directory did not open.
    pub fn init_error(&self) -> Option<&str> {
        self.init_error.as_deref()
    }

    fn persist_meta(&self, id: &str) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let (Some(m), Some(extra)) = (self.index.get(id), self.meta.get(id)) else {
            return Ok(());
        };
        let body = meta_file(m, extra).to_string();
        write_atomic(
            &dir.join("meta").join(format!("{id}.json")),
            body.as_bytes(),
        )
        .map_err(|e| e.to_string())
    }

    /// Store a shard: `extra` is its meta (the put's, without `ref`/`refs`), `index` its index, `writer` the peer that
    /// put it (`None` = a local put) and `ref_name` the ref it holds it under (`None`/null = `""`). The same bytes and
    /// index put again add a ref and cost nothing. Returns the shard id.
    pub fn store_shard(
        &mut self,
        mut extra: Map<String, Value>,
        index: Option<&Value>,
        data: &[u8],
        writer: Option<&str>,
        ref_name: Option<&Value>,
    ) -> Result<String, String> {
        if !self.durable && !self.volatile() {
            let dir = self
                .dir
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_default();
            let why = self
                .init_error
                .as_ref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            return Err(format!("Storage not durable ({dir}{why}) — refusing to store bytes that will not survive a restart. Pass {{ volatile: true }} to accept in-memory storage deliberately."));
        }
        let id = shard_id(js::to_string(index)?, data);
        let r = (!js::nullish(ref_name)).then(|| js::string(ref_name));
        match self
            .index
            .store(&id, data.len() as u64, writer, r.as_deref())?
        {
            Stored::Unchanged => {}
            Stored::RefAdded => self.persist_meta(&id)?,
            Stored::New => {
                extra.remove("data");
                extra.insert("index".into(), index.cloned().unwrap_or(Value::Null));
                if let Some(dir) = &self.dir {
                    if let Err(e) = write_atomic(&dir.join("shards").join(&id), data) {
                        self.index.delete(&id);
                        return Err(e.to_string());
                    }
                } else {
                    self.mem.insert(id.clone(), data.to_vec());
                }
                self.meta.insert(id.clone(), extra);
                if let Err(e) = self.persist_meta(&id) {
                    self.drop_bytes(&id);
                    return Err(e);
                }
                self.shards_stored += 1;
            }
        }
        Ok(id)
    }

    /// A held shard's meta (with `shardId` and `size`) and bytes. Errors `"Shard not found"` as the JS does.
    pub fn get_shard(&self, id: &str) -> Result<(Map<String, Value>, Vec<u8>), String> {
        let m = self.index.get(id).ok_or("Shard not found")?;
        let data = match &self.dir {
            Some(dir) => std::fs::read(dir.join("shards").join(id))
                .map_err(|_| "Shard data not found".to_string())?,
            None => self.mem.get(id).cloned().ok_or("Shard data not found")?,
        };
        let mut meta = self.meta.get(id).cloned().unwrap_or_default();
        meta.insert("shardId".into(), json!(m.shard_id));
        meta.insert("size".into(), json!(m.size));
        Ok((meta, data))
    }

    fn drop_bytes(&mut self, id: &str) {
        self.index.delete(id);
        self.meta.remove(id);
        self.mem.remove(id);
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_file(dir.join("meta").join(format!("{id}.json")));
            let _ = std::fs::remove_file(dir.join("shards").join(id));
        }
    }

    /// Drop `writer`'s ref (every ref of its when `ref_name` is `None`); the bytes go with the last ref.
    pub fn unref_local(
        &mut self,
        id: &str,
        writer: Option<&str>,
        ref_name: Option<&str>,
    ) -> Result<Unref, String> {
        let u = self.index.unref(id, writer, ref_name);
        if u.deleted {
            self.meta.remove(id);
            self.mem.remove(id);
            if let Some(dir) = &self.dir {
                let _ = std::fs::remove_file(dir.join("meta").join(format!("{id}.json")));
                let _ = std::fs::remove_file(dir.join("shards").join(id));
            }
        } else if !u.missing {
            self.persist_meta(id)?;
        }
        Ok(u)
    }

    /// Delete a shard whoever holds refs on it.
    pub fn delete_shard(&mut self, id: &str) {
        self.drop_bytes(id);
    }

    /// The shards `writer` holds refs on: see [`ShardIndex::list`].
    pub fn list_local(
        &self,
        writer: Option<&str>,
        ref_name: Option<&str>,
        after: Option<&str>,
        limit: Option<f64>,
    ) -> Listing {
        self.index.list(writer, ref_name, after, limit)
    }

    /// Answer an availability probe: `sha256(String(nonce) ‖ bytes)` when held.
    pub fn respond_to_probe(&self, req: &Value) -> Map<String, Value> {
        let mut out = Map::new();
        if let Some(v) = req.get("shardId") {
            out.insert("shardId".into(), v.clone());
        }
        if let Some(v) = req.get("probeId") {
            out.insert("probeId".into(), v.clone());
        }
        let nonce = match req.get("nonce") {
            None => String::new(),
            v => js::string(v),
        };
        let held = req
            .get("shardId")
            .and_then(Value::as_str)
            .and_then(|id| self.get_shard(id).ok());
        match held {
            Some((_, data)) => {
                out.insert("held".into(), json!(true));
                out.insert(
                    "proof".into(),
                    json!(crate::probe_proof(nonce.as_bytes(), &data)),
                );
            }
            None => {
                out.insert("held".into(), json!(false));
            }
        }
        out
    }

    /// The `stat` reply's fields.
    pub fn stat(&self) -> Value {
        json!({ "capacity": self.index.capacity, "used": self.index.used(),
            "free": self.index.capacity as i64 - self.index.used() as i64,
            "failureDomain": self.failure_domain, "acceptPeerPuts": self.index.accept_peer_puts, "durable": self.durable })
    }

    /// Admit grants signed by these peer ids for writers off the allowlist (empty = no grants). Without feature `net`
    /// a grant cannot be checked and is refused.
    pub fn set_writer_authorities(&mut self, authorities: Vec<String>) {
        self.writer_authorities = authorities;
    }

    pub fn writer_authorities(&self) -> &[String] {
        &self.writer_authorities
    }

    /// May `peer` put, unref or list with `req`? The allowlist first, then the request's `grant`. A grant never
    /// overrides peer puts being off.
    pub fn admit_writer(&self, peer: &str, req: &Value) -> Result<(), String> {
        let refused = match self.index.assert_writer(peer) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        let grant = req.get("grant").filter(|g| !g.is_null());
        let grant = match grant {
            Some(g) if self.index.accept_peer_puts && !self.writer_authorities.is_empty() => g,
            _ => return Err(refused),
        };
        self.check_grant(grant, peer)
            .map_err(|e| format!("{refused} (grant refused: {e})"))
    }

    #[cfg(feature = "net")]
    fn check_grant(&self, grant: &Value, peer: &str) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        crate::writer_grant::verify_grant_json(grant, peer, &self.writer_authorities, now)
    }

    #[cfg(not(feature = "net"))]
    fn check_grant(&self, _grant: &Value, _peer: &str) -> Result<(), String> {
        Err("this build cannot check grants (feature net is off)".into())
    }

    /// Does answering `req` from `peer` read a second frame (an allowed put)? The JS refuses a writer before it reads
    /// the bytes.
    pub fn wants_data(&self, peer: &str, req: &Value) -> bool {
        req.get("op").and_then(Value::as_str) == Some("put") && self.admit_writer(peer, req).is_ok()
    }

    /// Answer one request from `peer`. `data` is the put's second frame (read when [`ShardStore::wants_data`] said
    /// so). Returns the reply and, for a get, the bytes that follow it.
    pub fn serve(
        &mut self,
        peer: &str,
        req: &Value,
        data: Option<Result<Vec<u8>, String>>,
    ) -> (Value, Option<Vec<u8>>) {
        let op = js::string(req.get("op"));
        *self.ops_served.entry(op.clone()).or_insert(0) += 1;
        match self.answer(&op, peer, req, data) {
            Ok((mut v, bytes)) => {
                let mut out = Map::new();
                out.insert("ok".into(), json!(true));
                if let Some(o) = v.as_object_mut() {
                    out.append(o);
                }
                (Value::Object(out), bytes)
            }
            Err(e) => (json!({ "ok": false, "error": e }), None),
        }
    }

    fn answer(
        &mut self,
        op: &str,
        peer: &str,
        req: &Value,
        data: Option<Result<Vec<u8>, String>>,
    ) -> Result<(Value, Option<Vec<u8>>), String> {
        let id = || req.get("shardId").and_then(Value::as_str).unwrap_or("");
        let opt_str = |k: &str| (!js::nullish(req.get(k))).then(|| js::string(req.get(k)));
        Ok(match op {
            "get" => {
                let (meta, bytes) = self.get_shard(id())?;
                let reply = json!({ "shardId": meta.get("shardId"), "index": meta.get("index"), "size": bytes.len() });
                (reply, Some(bytes))
            }
            "stat" => (self.stat(), None),
            "has" => (json!({ "has": self.index.has(id()) }), None),
            "probe" => (Value::Object(self.respond_to_probe(req)), None),
            "put" => {
                self.admit_writer(peer, req)?;
                let data =
                    data.unwrap_or_else(|| Err("stream closed before the expected frame".into()))?;
                let mut meta = req
                    .get("meta")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                meta.remove("ref");
                meta.remove("refs");
                let id =
                    self.store_shard(meta, req.get("index"), &data, Some(peer), req.get("ref"))?;
                (json!({ "shardId": id, "from": peer }), None)
            }
            "unref" => {
                self.admit_writer(peer, req)?;
                let u = self.unref_local(id(), Some(peer), opt_str("ref").as_deref())?;
                let mut v = json!({ "shardId": u.shard_id, "deleted": u.deleted, "refs": u.refs });
                if u.missing {
                    v["missing"] = json!(true);
                }
                (v, None)
            }
            "list" => {
                self.admit_writer(peer, req)?;
                let after = js::truthy(req.get("after")).then(|| js::string(req.get("after")));
                let limit = (!js::nullish(req.get("limit"))).then(|| js::number(req.get("limit")));
                let l = self.list_local(
                    Some(peer),
                    opt_str("ref").as_deref(),
                    after.as_deref(),
                    limit,
                );
                (listing_json(&l), None)
            }
            other => return Err(format!("unknown op {other}")),
        })
    }
}

/// A listing as the JS reply carries it: `{ shards: [{ shardId, size, refs }], next }`.
pub fn listing_json(l: &Listing) -> Value {
    let shards: Vec<Value> = l
        .shards
        .iter()
        .map(|s| json!({ "shardId": s.shard_id, "size": s.size, "refs": s.refs }))
        .collect();
    json!({ "shards": shards, "next": l.next })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(dir: Option<PathBuf>) -> StoreOptions {
        StoreOptions {
            capacity: 1 << 20,
            accept_peer_puts: true,
            writers: None,
            failure_domain: None,
            dir,
        }
    }

    #[test]
    fn put_get_list_unref_over_requests() {
        let mut s = ShardStore::open(opts(None));
        let req = json!({ "op": "put", "index": 2, "meta": { "objectId": "o", "ref": "x" }, "ref": "r1" });
        assert!(s.wants_data("P", &req));
        let (rep, _) = s.serve("P", &req, Some(Ok(b"abc".to_vec())));
        let id = shard_id("2", b"abc");
        assert_eq!(rep, json!({ "ok": true, "shardId": id, "from": "P" }));
        let (rep, bytes) = s.serve("Q", &json!({ "op": "get", "shardId": id }), None);
        assert_eq!(
            rep,
            json!({ "ok": true, "shardId": id, "index": 2, "size": 3 })
        );
        assert_eq!(bytes.unwrap(), b"abc");
        let (rep, _) = s.serve("P", &json!({ "op": "list" }), None);
        assert_eq!(rep["shards"].as_array().unwrap().len(), 1);
        let (rep, _) = s.serve("Q", &json!({ "op": "list" }), None);
        assert_eq!(rep["shards"].as_array().unwrap().len(), 0);
        let (rep, _) = s.serve(
            "P",
            &json!({ "op": "unref", "shardId": id, "ref": "r1" }),
            None,
        );
        assert_eq!(
            rep,
            json!({ "ok": true, "shardId": id, "deleted": true, "refs": 0 })
        );
        assert_eq!(s.index.len(), 0);
        let (rep, _) = s.serve("P", &json!({ "op": "nope" }), None);
        assert_eq!(rep, json!({ "ok": false, "error": "unknown op nope" }));
        assert_eq!(s.ops_served.values().sum::<u64>(), 6);
    }

    #[test]
    fn durable_store_survives_reopen_and_drops_holes() {
        let dir = std::env::temp_dir().join(format!("xmbl-shard-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let id;
        {
            let mut s = ShardStore::open(opts(Some(dir.clone())));
            assert!(s.durable());
            id = s
                .store_shard(
                    Map::new(),
                    Some(&json!(0)),
                    b"hello",
                    Some("P"),
                    Some(&json!("a")),
                )
                .unwrap();
            s.store_shard(Map::new(), Some(&json!(1)), b"gone", Some("P"), None)
                .unwrap();
        }
        let other = shard_id("1", b"gone");
        std::fs::remove_file(dir.join("shards").join(&other)).unwrap();
        let s = ShardStore::open(opts(Some(dir.clone())));
        assert_eq!(s.index.len(), 1);
        assert_eq!(s.index.used(), 5);
        let (meta, data) = s.get_shard(&id).unwrap();
        assert_eq!((meta["index"].clone(), data), (json!(0), b"hello".to_vec()));
        assert_eq!(
            s.index
                .get(&id)
                .unwrap()
                .refs
                .as_ref()
                .unwrap()
                .get("P")
                .unwrap(),
            &vec!["a".to_string()]
        );
        assert!(!dir.join("meta").join(format!("{other}.json")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refusals_match_js() {
        let mut s = ShardStore::open(StoreOptions {
            accept_peer_puts: false,
            ..opts(None)
        });
        let (rep, _) = s.serve("P", &json!({ "op": "put", "index": 0 }), None);
        assert_eq!(
            rep["error"],
            "this node does not accept shards from peers (acceptPeerPuts is off)"
        );
        s.index.accept_peer_puts = true;
        s.index.set_writers(Some(vec!["W".into()]));
        let (rep, _) = s.serve("P", &json!({ "op": "list" }), None);
        assert_eq!(rep["error"], "peer P is not an allowed writer on this node");
        let (rep, _) = s.serve("P", &json!({ "op": "get", "shardId": "f" }), None);
        assert_eq!(rep["error"], "Shard not found");
    }
}
