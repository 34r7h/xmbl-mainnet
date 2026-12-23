//! The Rust shard and compute protocols against the JS ones, both ways, counted on both sides; and placement across
//! Rust and JS peers. Needs node and the monorepo's packages (tests/js_peer.mjs); without them the JS halves are
//! skipped, unless XMBL_INTEROP_REQUIRED=1, which makes a missing JS side a failure.
#![cfg(feature = "net")]

use futures::executor::block_on;
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xmbl_networking::net::{Keypair, NetNode, NodeOptions};
use xmbl_storage_compute::cdc::CdcOptions;
use xmbl_storage_compute::compute_slots::{ComputeSlots, SlotConfig};
use xmbl_storage_compute::host_memory::HostProbe;
use xmbl_storage_compute::net::{
    now_ms, serve_compute, serve_shards, BlockingPlacement, ComputeClient, Placement,
    PlacementOptions, ShardClient,
};
use xmbl_storage_compute::object_store::{ManifestSigner, ObjectStore};
use xmbl_storage_compute::shard_index::shard_id;
use xmbl_storage_compute::shard_store::{ShardStore, StoreOptions};

struct Sig(String);
impl ManifestSigner for Sig {
    fn public_key(&self) -> String {
        self.0.clone()
    }
    fn sign(&self, m: &[u8]) -> Result<String, String> {
        Ok(sig_of(m))
    }
}
fn sig_of(m: &[u8]) -> String {
    xmbl_storage_compute::probe_proof(b"sig|", m)
}
fn verify(m: &[u8], sig: &str, _pk: &str) -> bool {
    sig == sig_of(m)
}

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

struct FakeHost;
impl HostProbe for FakeHost {
    fn totalmem(&mut self) -> f64 {
        8.0 * GB
    }
    fn freemem(&mut self) -> f64 {
        8.0 * GB
    }
    fn cpus(&mut self) -> f64 {
        4.0
    }
}

struct RustPeer {
    node: NetNode,
    store: Arc<Mutex<ShardStore>>,
    slots: Arc<Mutex<ComputeSlots<FakeHost>>>,
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xsc-interop-{}-{name}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn rust_peer(domain: Option<&str>) -> RustPeer {
    rust_peer_in(domain, None)
}

/// A peer whose store is durable in `dir` (placement only uses durable peers), or in memory.
fn rust_peer_in(domain: Option<&str>, dir: Option<PathBuf>) -> RustPeer {
    let opts = NodeOptions {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        ..NodeOptions::default()
    };
    let node = NetNode::start(Keypair::generate_ed25519(), opts).expect("start node");
    let store = Arc::new(Mutex::new(ShardStore::open(StoreOptions {
        capacity: 512 * 1024 * 1024,
        accept_peer_puts: true,
        failure_domain: domain.map(String::from),
        dir,
        ..StoreOptions::default()
    })));
    let cfg = SlotConfig {
        slot_mem_mb: 1024.0,
        reserve_mem_mb: 0.0,
        ..SlotConfig::default()
    };
    let slots = Arc::new(Mutex::new(
        ComputeSlots::new(cfg, FakeHost, now_ms()).expect("slots"),
    ));
    serve_shards(&node, store.clone()).expect("serve shards");
    serve_compute(&node, slots.clone()).expect("serve compute");
    RustPeer { node, store, slots }
}

impl RustPeer {
    fn id(&self) -> String {
        self.node.peer_id().to_string()
    }
    fn addr(&self) -> String {
        block_on(self.node.addrs()).unwrap()[0].to_string()
    }
    fn count(&self) -> usize {
        self.store.lock().unwrap().index.len()
    }
}

struct JsPeer {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    id: String,
    addr: String,
    seq: u64,
}

fn js_available() -> Option<PathBuf> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = here.join("tests/js_peer.mjs");
    let root = here.join("../..");
    let ok = root
        .join("packages/storage-compute/src/storage-node.js")
        .exists()
        && root.join("node_modules/libp2p").exists()
        && Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    if ok {
        return Some(script);
    }
    if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
        panic!("XMBL_INTEROP_REQUIRED=1 but node or the monorepo packages are missing");
    }
    eprintln!("skipping the JS half: node or the monorepo packages are missing");
    None
}

impl JsPeer {
    fn start(script: &PathBuf, domain: Option<&str>) -> JsPeer {
        Self::start_in(script, domain, None)
    }

    fn start_in(script: &PathBuf, domain: Option<&str>, db: Option<&PathBuf>) -> JsPeer {
        let mut cmd = Command::new("node");
        if let Some(d) = db {
            cmd.env("JS_DB", d);
        }
        cmd.arg(script)
            .env("XMBL_MDNS", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(d) = domain {
            cmd.env("JS_DOMAIN", d);
        }
        let mut child = cmd.spawn().expect("spawn node");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let ready = loop {
            let mut line = String::new();
            assert!(
                out.read_line(&mut line).unwrap() > 0,
                "js peer exited before ready"
            );
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v.get("ready") == Some(&json!(true)) {
                    break v;
                }
            }
        };
        JsPeer {
            child,
            stdin,
            out,
            id: ready["peer"].as_str().unwrap().into(),
            addr: ready["addrs"][0].as_str().unwrap().into(),
            seq: 0,
        }
    }

    /// Run a command; `Ok(result)` or `Err((error, code))`.
    fn call(&mut self, mut req: Value) -> Result<Value, (String, Value)> {
        self.seq += 1;
        req["seq"] = json!(self.seq);
        writeln!(self.stdin, "{req}").unwrap();
        loop {
            let mut line = String::new();
            assert!(self.out.read_line(&mut line).unwrap() > 0, "js peer exited");
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v["seq"] != json!(self.seq) {
                continue;
            }
            return if v["ok"] == json!(true) {
                Ok(v["result"].clone())
            } else {
                Err((v["error"].as_str().unwrap_or("").into(), v["code"].clone()))
            };
        }
    }

    fn ok(&mut self, req: Value) -> Value {
        let what = req.to_string();
        self.call(req)
            .unwrap_or_else(|e| panic!("js {what}: {e:?}"))
    }
}

impl Drop for JsPeer {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "{}", json!({ "seq": 0, "cmd": "quit" }));
        std::thread::sleep(Duration::from_millis(100));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn unb64(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let mut out = Vec::new();
    for c in s.as_bytes().chunks(4) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| {
            if x == b'=' {
                n
            } else {
                n | (val(x) as u32) << (18 - 6 * i)
            }
        });
        let pad = c.iter().filter(|&&x| x == b'=').count();
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }
    out
}

fn bytes(seed: u8, n: usize) -> Vec<u8> {
    let mut x = (seed as u32).wrapping_mul(2654435761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[test]
fn shards_rust_to_js_and_back() {
    let Some(script) = js_available() else { return };
    let r = rust_peer(None);
    let mut j = JsPeer::start(&script, None);
    block_on(r.node.dial(j.addr.parse().unwrap())).expect("rust dials js");
    let c = ShardClient::new(r.node.clone()).with_timeout(Duration::from_secs(20));

    // Rust calls a JS node.
    let stat = block_on(c.peer_stat(&j.id)).expect("stat");
    assert_eq!(stat["acceptPeerPuts"], json!(true));
    assert_eq!(stat["capacity"], json!(512 * 1024 * 1024));
    let shards: Vec<(u64, Vec<u8>)> = (0..3)
        .map(|i| (i, bytes(i as u8 + 1, 100_000 + i as usize * 7)))
        .collect();
    let mut ids = Vec::new();
    for (i, d) in &shards {
        let meta: Map<String, Value> = [("objectId".to_string(), json!("obj-r"))]
            .into_iter()
            .collect();
        let id = block_on(c.push_shard(&j.id, json!(i), d.clone(), meta, Some("obj-r")))
            .expect("push to js");
        assert_eq!(id, shard_id(i, d));
        ids.push(id);
    }
    assert_eq!(
        j.ok(json!({ "cmd": "count" })),
        json!(3),
        "JS holds the 3 shards Rust pushed"
    );
    let listed = block_on(c.list_peer_shards(&j.id, Some("obj-r"), None, None)).unwrap();
    assert_eq!(listed["shards"].as_array().unwrap().len(), 3);
    for ((i, d), id) in shards.iter().zip(&ids) {
        let (index, got) = block_on(c.fetch_shard(&j.id, id)).expect("fetch from js");
        assert_eq!((index, &got), (json!(i), d));
        assert!(block_on(c.peer_has_shard(&j.id, id)).unwrap());
        assert!(block_on(c.probe_peer(&j.id, id, d)).unwrap());
    }
    let missing = block_on(c.fetch_shard(&j.id, &"f".repeat(64))).unwrap_err();
    assert_eq!(missing.code, "PEER_REFUSED");
    assert!(missing.message.contains("not found"), "{}", missing.message);
    for id in &ids {
        let u = block_on(c.unref_shard(&j.id, id, Some("obj-r"))).expect("unref on js");
        assert_eq!(u["deleted"], json!(true));
    }
    assert_eq!(
        j.ok(json!({ "cmd": "count" })),
        json!(0),
        "JS dropped every shard once Rust unref'd"
    );

    // A JS node calls Rust.
    let rid = r.id();
    let st = j.ok(json!({ "cmd": "stat", "peer": rid }));
    assert_eq!(st["free"], json!(512 * 1024 * 1024));
    assert_eq!(st["failureDomain"], Value::Null);
    let mut jids = Vec::new();
    for (i, d) in &shards {
        let id = j.ok(json!({ "cmd": "push", "peer": rid, "index": i, "data": b64(d), "ref": "obj-j", "meta": { "objectId": "obj-j" } }));
        assert_eq!(id, json!(shard_id(i, d)));
        jids.push(id.as_str().unwrap().to_string());
    }
    assert_eq!(r.count(), 3, "Rust holds the 3 shards JS pushed");
    let l = j.ok(json!({ "cmd": "list", "peer": rid, "ref": "obj-j" }));
    assert_eq!(l["shards"].as_array().unwrap().len(), 3);
    for ((i, d), id) in shards.iter().zip(&jids) {
        let f = j.ok(json!({ "cmd": "fetch", "peer": rid, "id": id }));
        assert_eq!(f["index"], json!(i));
        assert_eq!(unb64(f["data"].as_str().unwrap()), *d);
        assert_eq!(
            j.ok(json!({ "cmd": "has", "peer": rid, "id": id })),
            json!(true)
        );
        assert_eq!(
            j.ok(json!({ "cmd": "probe", "peer": rid, "id": id, "data": b64(d) })),
            json!(true)
        );
    }
    let (e, _) = j
        .call(json!({ "cmd": "fetch", "peer": rid, "id": "f".repeat(64) }))
        .unwrap_err();
    assert!(e.contains("not found"), "{e}");
    for id in &jids {
        let u = j.ok(json!({ "cmd": "unref", "peer": rid, "id": id, "ref": "obj-j" }));
        assert_eq!(u["deleted"], json!(true));
    }
    assert_eq!(r.count(), 0, "Rust dropped every shard once JS unref'd");
    r.node.shutdown();
}

#[test]
fn compute_rust_to_js_and_back() {
    let Some(script) = js_available() else { return };
    let r = rust_peer(None);
    let mut j = JsPeer::start(&script, None);
    block_on(r.node.dial(j.addr.parse().unwrap())).expect("rust dials js");
    let c = ComputeClient::new(r.node.clone());

    let cap = block_on(c.peer_capacity(&j.id)).expect("cap");
    assert_eq!(
        (
            cap["totalSlots"].clone(),
            cap["freeSlots"].clone(),
            cap["lessee"].clone()
        ),
        (json!(4), json!(4), json!(true))
    );
    let lease =
        block_on(c.lease_on(&j.id, 2, Some(30_000), json!({ "vm": "a" }))).expect("lease on js");
    assert_eq!(
        (lease["slots"].clone(), lease["peer"].clone()),
        (json!(2), json!(j.id))
    );
    assert_eq!(
        j.ok(json!({ "cmd": "leases" })).as_array().unwrap().len(),
        1
    );
    let renewed = block_on(c.renew_on(&j.id, &lease, Some(60_000))).expect("renew on js");
    assert!(renewed["expiresAt"].as_f64() > lease["expiresAt"].as_f64());
    let found = block_on(c.find_capacity(&[j.id.clone()], 2));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["freeSlots"], json!(2));
    assert!(block_on(c.find_capacity(&[j.id.clone()], 3)).is_empty());
    let rel = block_on(c.release_on(&j.id, &renewed)).expect("release on js");
    assert_eq!(rel["released"], json!(true));
    assert_eq!(
        j.ok(json!({ "cmd": "leases" })).as_array().unwrap().len(),
        0
    );
    let again = block_on(c.release_on(&j.id, &renewed)).unwrap_err();
    assert_eq!(again.code, "NO_LEASE", "a refusal carries the peer's code");

    let rid = r.id();
    let cap = j.ok(json!({ "cmd": "cap", "peer": rid }));
    assert_eq!(
        (cap["totalSlots"].clone(), cap["lessee"].clone()),
        (json!(4), json!(true))
    );
    let lease = j.ok(json!({ "cmd": "lease", "peer": rid, "slots": 3, "ttlMs": 30_000 }));
    assert_eq!(lease["slots"], json!(3));
    assert_eq!(
        r.slots.lock().unwrap().leases(now_ms()).len(),
        1,
        "Rust holds the lease JS took"
    );
    let (e, code) = j
        .call(json!({ "cmd": "lease", "peer": rid, "slots": 2 }))
        .unwrap_err();
    assert!(!e.is_empty() && code.is_string(), "{e} {code}");
    let renewed = j.ok(json!({ "cmd": "renew", "peer": rid, "lease": lease, "ttlMs": 60_000 }));
    assert!(renewed["expiresAt"].as_f64() > lease["expiresAt"].as_f64());
    let found = j.ok(json!({ "cmd": "find", "peers": [rid], "slots": 1 }));
    assert_eq!(found[0]["freeSlots"], json!(1));
    let rel = j.ok(json!({ "cmd": "release", "peer": rid, "lease": renewed }));
    assert_eq!(rel["released"], json!(true));
    assert_eq!(
        r.slots.lock().unwrap().leases(now_ms()).len(),
        0,
        "Rust dropped the lease JS released"
    );
    r.node.shutdown();
}

/// k = 2, m = 1 over three Rust peers and one JS peer, each its own failure domain; an object stored through
/// ObjectStore comes back; a lost shard is repaired onto the peer that held none.
#[test]
fn placement_put_get_repair_across_rust_and_js() {
    let script = js_available();
    let root = scratch("placement");
    let me = rust_peer(None);
    let mut peers: Vec<RustPeer> = (0..3)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("r{i}")))))
        .collect();
    let jsdb = root.join("js");
    let mut js = script
        .as_ref()
        .map(|s| JsPeer::start_in(s, Some("rack-js"), Some(&jsdb)));
    if js.is_none() {
        peers.push(rust_peer_in(Some("rack-3"), Some(root.join("r3"))));
    }
    let mut ids: Vec<String> = peers.iter().map(RustPeer::id).collect();
    for p in &peers {
        block_on(me.node.dial(p.addr().parse().unwrap())).unwrap();
    }
    if let Some(j) = &js {
        block_on(me.node.dial(j.addr.parse().unwrap())).unwrap();
        ids.push(j.id.clone());
    }
    let opts = PlacementOptions {
        k: 2,
        m: 1,
        peers: Some(ids.clone()),
        ..PlacementOptions::default()
    };
    let p = Placement::new(
        ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(20)),
        opts,
    )
    .unwrap();

    let data = bytes(9, 300_001);
    let mut rec = block_on(p.put("obj-1", &data, None)).expect("put");
    let shards = rec["shards"].as_array().unwrap().clone();
    assert_eq!(shards.len(), 3);
    let held: std::collections::HashSet<&str> =
        shards.iter().map(|s| s["peer"].as_str().unwrap()).collect();
    assert_eq!(held.len(), 3, "three distinct peers");
    let count_on = |id: &str, js: &mut Option<JsPeer>| -> usize {
        if let Some(r) = peers.iter().find(|r| r.id() == id) {
            return r.count();
        }
        js.as_mut()
            .unwrap()
            .ok(json!({ "cmd": "count" }))
            .as_u64()
            .unwrap() as usize
    };
    let total: usize = ids.iter().map(|id| count_on(id, &mut js)).sum();
    assert_eq!(total, 3, "3 shards stored across the peers");
    assert_eq!(block_on(p.get(&rec)).unwrap(), data);

    // Lose shard 0: its holder drops it.
    let lost = shards[0].clone();
    let lost_peer = lost["peer"].as_str().unwrap().to_string();
    let lost_id = lost["shardId"].as_str().unwrap().to_string();
    match peers.iter().find(|r| r.id() == lost_peer) {
        Some(r) => r.store.lock().unwrap().delete_shard(&lost_id),
        None => {
            // A JS holder: drop it through the protocol, as this node is the writer.
            block_on(p.shards.unref_shard(&lost_peer, &lost_id, None)).unwrap();
        }
    }
    assert_eq!(
        block_on(p.get(&rec)).unwrap(),
        data,
        "any 2 of 3 still read"
    );
    let report = block_on(p.repair(&mut rec, Some(0))).expect("repair");
    assert_eq!(report["repaired"].as_array().unwrap().len(), 1, "{report}");
    assert_eq!(rec["epoch"], json!(2));
    let to = report["repaired"][0]["to"].as_str().unwrap().to_string();
    assert!(
        !held.contains(to.as_str()),
        "moved to the peer that held none"
    );
    assert_eq!(
        count_on(&to, &mut js),
        1,
        "the fresh peer holds the rebuilt shard"
    );
    assert_eq!(block_on(p.get(&rec)).unwrap(), data);

    let del = block_on(p.delete(&rec, None));
    assert_eq!(del["failed"], json!([]));
    let total: usize = ids.iter().map(|id| count_on(id, &mut js)).sum();
    assert_eq!(total, 0, "every shard gone after delete");

    // The same placement under an ObjectStore: a 700 kB object, chunked, sealed and placed; read back; one chunk's
    // shard lost and repaired through the object's own placements; then dropped.
    let backend = BlockingPlacement::new(p);
    let place = backend.0.clone();
    let mut os = ObjectStore::new(backend, CdcOptions::default());
    let signer = Sig("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into());
    let body = bytes(42, 700_000);
    let mut obj = os
        .put_stream(&signer, &body[..], None, Some("vm-disk"))
        .expect("put_stream");
    assert!(
        obj.placements.len() >= 3,
        "several chunks placed: {}",
        obj.placements.len()
    );
    let shards_now: usize = ids.iter().map(|id| count_on(id, &mut js)).sum();
    assert_eq!(
        shards_now,
        obj.placements.len() * 3,
        "3 shards a chunk on the peers"
    );
    assert_eq!(os.get_object(&obj, &verify).unwrap(), body);
    let streamed: Vec<u8> = os
        .get_stream(&obj, &verify)
        .unwrap()
        .flat_map(|c| c.unwrap())
        .collect();
    assert_eq!(streamed, body);
    let (cid, crec) = obj
        .placements
        .iter()
        .next()
        .map(|(k, v)| (k.clone(), v.clone()))
        .unwrap();
    let s0 = &crec["shards"][0];
    block_on(place.shards.unref_shard(
        s0["peer"].as_str().unwrap(),
        s0["shardId"].as_str().unwrap(),
        None,
    ))
    .unwrap();
    let reports = block_on(place.repair_object(&mut obj, Some(0)));
    let moved: usize = reports
        .iter()
        .map(|r| r["repaired"].as_array().map_or(0, Vec::len))
        .sum();
    assert_eq!(moved, 1, "{reports:?}");
    assert_eq!(obj.placements[&cid]["epoch"], json!(2));
    assert_eq!(os.get_object(&obj, &verify).unwrap(), body);
    os.drop_object(&obj, &[], None).expect("drop");
    let left: usize = ids.iter().map(|id| count_on(id, &mut js)).sum();
    assert_eq!(left, 0, "every shard gone after drop_object");
    me.node.shutdown();
    drop(js);
    let _ = std::fs::remove_dir_all(&root);
}

/// The peer id of the libp2p key file at `path` as the JS node computes it (loading, or creating, the file).
fn js_peer_id_of(path: &std::path::Path) -> Result<String, String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let script = r#"
        const { loadOrCreatePeerKey } = await import(process.env.XMBL_ROOT + '/packages/networking/src/peer-identity.js');
        const { peerIdFromPrivateKey } = await import('@libp2p/peer-id');
        const { privateKey } = await loadOrCreatePeerKey(process.env.KEY);
        console.log(peerIdFromPrivateKey(privateKey).toString());
    "#;
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .current_dir(&root)
        .env("XMBL_ROOT", &root)
        .env("KEY", path)
        .output()
        .unwrap();
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

/// A Rust node started on a JS node's data keeps its peer id, and the other way round; a corrupt key file is an
/// error and is left as it was, never replaced by a new key.
#[test]
fn peer_key_file_is_shared_with_js() {
    if js_available().is_none() {
        return;
    }
    use xmbl_networking::net::load_or_create_peer_key;
    let dir = scratch("peerkey");

    let js_made = dir.join("js/libp2p-peer.key");
    let js_id = js_peer_id_of(&js_made).expect("js creates a key");
    let (key, created) = load_or_create_peer_key(&js_made).unwrap();
    assert!(!created);
    assert_eq!(key.public().to_peer_id().to_string(), js_id);

    let rust_made = dir.join("rust/libp2p-peer.key");
    let (key, created) = load_or_create_peer_key(&rust_made).unwrap();
    assert!(created);
    assert_eq!(
        js_peer_id_of(&rust_made).expect("js loads a rust key"),
        key.public().to_peer_id().to_string()
    );

    let bad = dir.join("bad/libp2p-peer.key");
    std::fs::create_dir_all(bad.parent().unwrap()).unwrap();
    std::fs::write(&bad, b"not a key").unwrap();
    assert!(load_or_create_peer_key(&bad).is_err());
    assert_eq!(std::fs::read(&bad).unwrap(), b"not a key");
    let _ = std::fs::remove_dir_all(&dir);
}

/// k = 2, m = 1 over exactly three Rust peers: no fresh peer exists, so a shard its holder lost goes back onto that
/// holder under the same shard id; when the holder does not answer at all, repair refuses rather than guess.
#[test]
fn repair_heals_in_place_when_no_fresh_peer_qualifies() {
    let root = scratch("in-place");
    let me = rust_peer(None);
    let peers: Vec<RustPeer> = (0..3)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("r{i}")))))
        .collect();
    let ids: Vec<String> = peers.iter().map(RustPeer::id).collect();
    for p in &peers {
        block_on(me.node.dial(p.addr().parse().unwrap())).unwrap();
    }
    let p = Placement::new(
        ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(5)),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            stat_cache_ms: 0,
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data = bytes(7, 200_003);
    let mut rec = block_on(p.put("obj-ip", &data, None)).expect("put");
    let total = |peers: &[RustPeer]| peers.iter().map(RustPeer::count).sum::<usize>();
    assert_eq!(total(&peers), 3);

    // The holder of shard 0 loses it (a wiped store) but stays up.
    let lost = rec["shards"][0].clone();
    let holder = peers.iter().find(|r| r.id() == lost["peer"]).unwrap();
    holder
        .store
        .lock()
        .unwrap()
        .delete_shard(lost["shardId"].as_str().unwrap());
    assert_eq!(holder.count(), 0);
    let report = block_on(p.repair(&mut rec, Some(0))).expect("repair");
    assert_eq!(report["failed"], json!([]), "{report}");
    assert_eq!(report["repaired"].as_array().unwrap().len(), 1, "{report}");
    assert_eq!(report["repaired"][0]["inPlace"], json!(true), "{report}");
    assert_eq!(report["repaired"][0]["to"], lost["peer"]);
    assert_eq!(
        rec["shards"][0]["shardId"], lost["shardId"],
        "same shard id"
    );
    assert_eq!(rec["epoch"], json!(2));
    assert_eq!(holder.count(), 1, "the holder holds its shard again");
    assert_eq!(total(&peers), 3);
    assert_eq!(block_on(p.get(&rec)).unwrap(), data);

    // A holder that is gone: nowhere distinct to put its shard, so repair fails and the record keeps it missing.
    let gone = rec["shards"][1]["peer"].as_str().unwrap().to_string();
    peers
        .iter()
        .find(|r| r.id() == gone)
        .unwrap()
        .node
        .shutdown();
    let err = block_on(p.repair(&mut rec, Some(0))).expect_err("no peer to repair onto");
    assert!(err.contains("distinct peers"), "{err}");
    assert!(!rec["shards"][1]["missingSince"].is_null());
    assert_eq!(block_on(p.get(&rec)).unwrap(), data, "2 of 3 still read");
    let _ = std::fs::remove_dir_all(&root);
}

/// A holder that was down when its shard was re-placed comes back still holding the old copy under the client's
/// ref: `sweep` drops exactly that ref, keeps every shard a record still lists there, and never touches a shard of
/// the same ref that no record it was given lists (a put in flight).
#[test]
fn sweep_drops_refs_a_returning_holder_kept_for_moved_shards() {
    let root = scratch("sweep");
    let me = rust_peer(None);
    let peers: Vec<RustPeer> = (0..4)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("r{i}")))))
        .collect();
    let ids: Vec<String> = peers.iter().map(RustPeer::id).collect();
    for p in &peers {
        block_on(me.node.dial(p.addr().parse().unwrap())).unwrap();
    }
    let p = Placement::new(
        ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(5)),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            stat_cache_ms: 0,
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data = bytes(11, 150_007);
    let mut rec = block_on(p.put("obj-sw", &data, Some("box"))).expect("put");
    let in_flight = block_on(p.put("obj-new", &bytes(12, 90_001), Some("box"))).expect("put 2");
    let total = |peers: &[RustPeer]| peers.iter().map(RustPeer::count).sum::<usize>();
    assert_eq!(total(&peers), 6);

    // Shard 0 was re-placed onto a fresh peer while its holder was away; the holder is back with its copy.
    let old = rec["shards"][0].clone();
    let old_peer = old["peer"].as_str().unwrap().to_string();
    let id0 = old["shardId"].as_str().unwrap().to_string();
    let used: Vec<String> = rec["shards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["peer"].as_str().unwrap().to_string())
        .collect();
    let fresh = ids.iter().find(|i| !used.contains(i)).unwrap().clone();
    let (_, shard) = block_on(p.shards.fetch_shard(&old_peer, &id0)).expect("fetch");
    let meta: Map<String, Value> = [("objectId".to_string(), json!("obj-sw"))]
        .into_iter()
        .collect();
    let moved = block_on(
        p.shards
            .push_shard(&fresh, old["i"].clone(), shard, meta, Some("box")),
    )
    .expect("push");
    assert_eq!(moved, id0, "a re-placed shard keeps its id");
    rec["shards"][0]["peer"] = json!(fresh);
    rec["epoch"] = json!(2);
    let holder = peers.iter().find(|r| r.id() == old_peer).unwrap();
    let before = holder.count();
    assert_eq!(
        total(&peers),
        7,
        "the returning holder still holds the moved shard"
    );

    let rep = block_on(p.sweep(&[rec.clone()], &ids));
    assert_eq!(rep["failed"], json!([]), "{rep}");
    assert_eq!(
        rep["dropped"],
        json!([{ "peer": old_peer, "shardId": id0, "ref": "box" }]),
        "{rep}"
    );
    assert_eq!(holder.count(), before - 1, "the stale copy is gone");
    assert_eq!(total(&peers), 6);
    assert_eq!(block_on(p.get(&rec)).unwrap(), data);
    assert_eq!(
        block_on(p.get(&in_flight)).unwrap(),
        bytes(12, 90_001),
        "a shard of the same ref no record given lists is kept"
    );
    let again = block_on(p.sweep(&[rec.clone()], &ids));
    assert_eq!(again["dropped"], json!([]), "{again}");
    let _ = std::fs::remove_dir_all(&root);
}

/// One failed stat does not drop a live peer: k = 2, m = 1 over exactly three Rust peers, the third unreachable for
/// the first put (which must fail: only two qualify, and that failure is cached and holds the peer down), then
/// reachable. The very next put, inside the stat cache window and the breaker's 10 s, places on all three.
#[test]
fn placement_restats_a_peer_whose_last_stat_failed() {
    let root = scratch("restat");
    let me = rust_peer(None);
    let peers: Vec<RustPeer> = (0..3)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("r{i}")))))
        .collect();
    let ids: Vec<String> = peers.iter().map(RustPeer::id).collect();
    for p in &peers[..2] {
        block_on(me.node.dial(p.addr().parse().unwrap())).unwrap();
    }
    let p = Placement::new(
        ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(5)),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data = bytes(9, 100_001);
    let err = block_on(p.put("obj-a", &data, None)).expect_err("two peers cannot take k + m = 3");
    assert!(err.contains("only 2 qualify"), "{err}");
    assert!(
        p.shards.down_peers().iter().any(|d| d.0 == ids[2]),
        "the unreachable peer is held down: {:?}",
        p.shards.down_peers()
    );

    block_on(me.node.dial(peers[2].addr().parse().unwrap())).unwrap();
    let rec =
        block_on(p.put("obj-b", &data, None)).expect("the peer answers now, so it is placed on");
    let holders: std::collections::HashSet<&str> = rec["shards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["peer"].as_str().unwrap())
        .collect();
    assert_eq!(holders.len(), 3, "{rec}");
    assert_eq!(peers.iter().map(RustPeer::count).sum::<usize>(), 3);
    assert_eq!(peers[2].count(), 1);
    assert_eq!(block_on(p.get(&rec)).unwrap(), data);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn writer_grant_admits_a_writer_off_every_holders_allowlist() {
    use xmbl_storage_compute::writer_grant::WriterGrant;
    let cp = Keypair::generate_ed25519();
    let cp_id = cp.public().to_peer_id().to_string();
    let me = rust_peer(None);
    let root = scratch("grant");
    let holders: Vec<RustPeer> = (0..3)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("g{i}")))))
        .collect();
    for h in &holders {
        let mut st = h.store.lock().unwrap();
        st.index
            .set_writers(Some(vec!["12D3KooWsomeoneElse".into()]));
        st.set_writer_authorities(vec![cp_id.clone()]);
        drop(st);
        block_on(me.node.dial(h.addr().parse().unwrap())).unwrap();
    }
    let ids: Vec<String> = holders.iter().map(RustPeer::id).collect();
    let h0 = &ids[0];
    let c = ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(10));
    let d = bytes(3, 4096);
    let put = |c: &ShardClient| {
        block_on(c.push_shard(h0, json!(0), d.clone(), Map::new(), Some("obj-g")))
    };

    // No grant: the allowlist refuses, before the bytes are read.
    let e = put(&c).unwrap_err();
    assert!(e.to_string().contains("is not an allowed writer"), "{e}");
    assert_eq!(holders[0].count(), 0);

    // A grant from an authority the holders do not list, an expired one, and one for another writer: all refused.
    let stranger = Keypair::generate_ed25519();
    c.set_grant(Some(
        WriterGrant::sign(&stranger, &me.id(), now_ms() + 60_000).unwrap(),
    ));
    assert!(put(&c)
        .unwrap_err()
        .to_string()
        .contains("not a writer authority"));
    c.set_grant(Some(
        WriterGrant::sign(&cp, &me.id(), now_ms() - 1).unwrap(),
    ));
    assert!(put(&c).unwrap_err().to_string().contains("expired"));
    c.set_grant(Some(
        WriterGrant::sign(&cp, &ids[1], now_ms() + 60_000).unwrap(),
    ));
    assert!(put(&c).unwrap_err().to_string().contains("grant is for"));
    assert_eq!(holders[0].count(), 0);

    // A live grant from the authority: put, list and unref all go through, as this writer's refs.
    let c = c.with_grant(WriterGrant::sign(&cp, &me.id(), now_ms() + 60_000).unwrap());
    let id = put(&c).expect("granted put");
    assert_eq!(holders[0].count(), 1);
    let listed = block_on(c.list_peer_shards(h0, Some("obj-g"), None, None)).unwrap();
    assert_eq!(listed["shards"][0]["shardId"], json!(id));
    let u = block_on(c.unref_shard(h0, &id, Some("obj-g"))).expect("granted unref");
    assert_eq!(u["deleted"], json!(true), "{u}");
    assert_eq!(holders[0].count(), 0);

    // Placement over the granted client: an erasure-coded object across holders none of which list this writer.
    let p = Placement::new(
        c.clone(),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            stat_cache_ms: 0,
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data = bytes(9, 150_001);
    let rec = block_on(p.put("obj-gp", &data, None)).expect("placement put");
    assert_eq!(holders.iter().map(RustPeer::count).sum::<usize>(), 3);
    assert_eq!(block_on(p.get(&rec)).expect("placement get"), data);

    // A holder with peer puts off refuses even a live grant.
    holders[1].store.lock().unwrap().index.accept_peer_puts = false;
    let e = block_on(c.push_shard(&ids[1], json!(5), bytes(4, 64), Map::new(), None)).unwrap_err();
    assert!(e.to_string().contains("acceptPeerPuts is off"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A holder refuses a writer without reading the shard, so a shard bigger than the stream's flow-control window must
/// not leave the client blocked writing it: the refusal comes back at once, not at the call's deadline.
#[test]
fn a_refused_put_of_a_shard_past_the_stream_window_returns_at_once() {
    use xmbl_storage_compute::writer_grant::WriterGrant;
    let cp = Keypair::generate_ed25519();
    let me = rust_peer(None);
    let holder = rust_peer(None);
    {
        let mut st = holder.store.lock().unwrap();
        st.index
            .set_writers(Some(vec!["12D3KooWsomeoneElse".into()]));
        st.set_writer_authorities(vec![cp.public().to_peer_id().to_string()]);
    }
    block_on(me.node.dial(holder.addr().parse().unwrap())).unwrap();
    let c = ShardClient::new(me.node.clone()).with_timeout(Duration::from_secs(20));
    let h = holder.id();
    let big = bytes(5, 3 * 1024 * 1024);
    for (what, grant) in [
        ("no grant", None),
        (
            "an expired grant",
            Some(WriterGrant::sign(&cp, &me.id(), now_ms() - 1).unwrap()),
        ),
    ] {
        c.set_grant(grant);
        let t = Instant::now();
        let e = block_on(c.push_shard(&h, json!(0), big.clone(), Map::new(), Some("obj-big")))
            .unwrap_err();
        assert_eq!(e.code, "PEER_REFUSED", "{what}: {e}");
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "{what}: refused after {:?}: {e}",
            t.elapsed()
        );
    }
    assert_eq!(holder.count(), 0);
    // and an admitted writer still puts the same shard whole
    holder.store.lock().unwrap().index.set_writers(None);
    block_on(c.push_shard(&h, json!(0), big.clone(), Map::new(), Some("obj-big"))).unwrap();
    assert_eq!(holder.count(), 1);
}

#[test]
fn concurrent_clients_do_not_drop_inbound_shard_streams() {
    let server = rust_peer(Some("rack-s"));
    let sid = server.id();
    let saddr = server.addr();
    let clients: Vec<RustPeer> = (0..4).map(|_| rust_peer(None)).collect();
    for cl in &clients {
        block_on(cl.node.dial(saddr.parse().unwrap())).unwrap();
    }
    let data = bytes(11, 32 * 1024);
    let sc0 = ShardClient::new(clients[0].node.clone()).with_timeout(Duration::from_secs(10));
    let id =
        block_on(sc0.push_shard(&sid, json!(0), data.clone(), Map::new(), Some("conc"))).unwrap();

    // Burst concurrent fetch_shard calls across 4 separate connections to the same holder,
    // mirroring a background node repairer + mbx-store client hitting one holder at once.
    let handles: Vec<_> = clients
        .iter()
        .map(|cl| {
            let sc = ShardClient::new(cl.node.clone()).with_timeout(Duration::from_secs(10));
            let sid = sid.clone();
            let id = id.clone();
            let expect = data.clone();
            std::thread::spawn(move || -> Result<(), String> {
                for round in 0..40 {
                    let (_, got) = block_on(sc.fetch_shard(&sid, &id))
                        .map_err(|e| format!("round {round}: [{}] {}", e.code, e.message))?;
                    if got != expect {
                        return Err(format!("round {round}: data mismatch"));
                    }
                }
                Ok(())
            })
        })
        .collect();
    let mut errs = Vec::new();
    for h in handles {
        if let Err(e) = h.join().unwrap() {
            errs.push(e);
        }
    }
    assert!(errs.is_empty(), "dropped inbound streams: {errs:?}");
}

#[test]
fn placement_get_unrecoverable_reports_per_shard_errors() {
    let root = scratch("geterr");
    let client = rust_peer(None);
    let holders: Vec<RustPeer> = (0..3)
        .map(|i| rust_peer_in(Some(&format!("rack-{i}")), Some(root.join(format!("h{i}")))))
        .collect();
    for h in &holders {
        block_on(client.node.dial(h.addr().parse().unwrap())).unwrap();
    }
    let ids: Vec<String> = holders.iter().map(RustPeer::id).collect();
    let p = Placement::new(
        ShardClient::new(client.node.clone()).with_timeout(Duration::from_secs(10)),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            stat_cache_ms: 0,
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data = bytes(13, 8192);
    let rec = block_on(p.put("obj-err", &data, None)).unwrap();
    let shards = rec["shards"].as_array().unwrap();
    // Forget shard 0 on its holder (PEER_REFUSED: Shard not found) and shut down shard 1's holder (NET).
    let s0_peer = shards[0]["peer"].as_str().unwrap().to_string();
    let s0_id = shards[0]["shardId"].as_str().unwrap().to_string();
    let s1_peer = shards[1]["peer"].as_str().unwrap().to_string();
    holders
        .iter()
        .find(|h| h.id() == s0_peer)
        .unwrap()
        .store
        .lock()
        .unwrap()
        .delete_shard(&s0_id);
    holders
        .iter()
        .find(|h| h.id() == s1_peer)
        .unwrap()
        .node
        .shutdown();
    let err = block_on(p.get(&rec)).unwrap_err();
    assert!(
        err.starts_with("unrecoverable: only 1 of the needed 2 shards are reachable ("),
        "{err}"
    );
    assert!(
        err.contains(&format!("shard 0 ({s0_peer}) [PEER_REFUSED]"))
            && err.contains("Shard not found"),
        "{err}"
    );
    assert!(err.contains(&format!("shard 1 ({s1_peer}) [NET]")), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}
