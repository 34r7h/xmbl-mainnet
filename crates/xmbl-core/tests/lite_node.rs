//! Lite node end-to-end tests (`mode: "lite"`, `XMBL_NODE_MODE=lite`, `--lite`).
//! Loopback only (`XMBL_MDNS=0`, `XMBL_BOOTSTRAP_PEERS=""`, isolated `HOME` & `XMBL_MACHINE_LOCK`).
#![cfg(all(feature = "net", unix))]

use futures::executor::block_on;
use futures::{AsyncWriteExt, StreamExt};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xmbl_core::daemon::control_request;
use xmbl_core::lite_state::{HeadCommitment, HEAD_TOPIC, STATE_PROTOCOL};
use xmbl_core::node_config::{apply_mode_override, normalize_config, validate_config};
use xmbl_networking::net::{Keypair, NetNode, NodeOptions, StreamProtocol};
use xmbl_state_machine::verkle_tree::VerkleStateTree;
use xmbl_storage_compute::frames::{read_json, write_json};
use xmbl_storage_compute::net::{now_ms, ShardClient};

const BIN: &str = env!("CARGO_BIN_EXE_xmbl-node");

fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from("/tmp").join(format!(
        "xl-{name}-{}-{}",
        std::process::id(),
        now_ms() % 1_000_000
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_cfg(root: &Path, name: &str, extra: Value) -> (PathBuf, PathBuf) {
    let mut cfg = json!({
        "identity_path": root.join(format!("agents/{name}/xmbl.json")).display().to_string(),
        "data_dir": root.join(name).display().to_string(),
        "listen_addrs": ["/ip4/127.0.0.1/tcp/0"],
        "roles": {
            "storage": false,
            "compute": false,
            "validate": false,
            "lead": false,
            "contracts": false,
            "relay": false,
        },
        "resource_caps": { "disk_mb": 64, "compute_mem_mb": 64 },
    });
    if let Some(m) = extra.as_object() {
        for (k, v) in m {
            cfg[k] = v.clone();
        }
    }
    let path = root.join(format!("{name}.json"));
    std::fs::write(&path, cfg.to_string()).unwrap();
    (path, root.join(format!("{name}/node.sock")))
}

fn node_cmd(root: &Path, cfg: &Path, lock: &Path, cmd: &str) -> Command {
    let mut c = Command::new(BIN);
    c.args([cmd, "--config", &cfg.display().to_string()])
        .env("HOME", root)
        .env("XMBL_MACHINE_LOCK", lock)
        .env("XMBL_MDNS", "0")
        .env("XMBL_BOOTSTRAP_PEERS", "")
        .env_remove("XMBL_ALLOW_COLOCATED_NODES")
        .env_remove("XMBL_RELAY_SERVER")
        .env_remove("XMBL_NODE_MODE")
        .env_remove("XMBL_TRUSTED_VALIDATORS")
        .env_remove("XPC_LEAD_ALLOWLIST")
        .env_remove("XMBL_LITE_STATE_CAP_BYTES")
        .env("XPC_CONSENSUS_V2", "0")
        .env("XPC_TX_TTL_MS", "60000");
    c
}

fn run(root: &Path, cfg: &Path, lock: &Path, cmd: &str) -> Output {
    node_cmd(root, cfg, lock, cmd).output().unwrap()
}

struct Running {
    pid: u32,
    exit: std::sync::mpsc::Receiver<Option<i32>>,
}

impl Running {
    fn exit_code(&self, within: Duration) -> Option<i32> {
        self.exit.recv_timeout(within).ok().flatten()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.exit.try_recv().is_err() {
            unsafe { libc::kill(self.pid as i32, libc::SIGKILL) };
        }
    }
}

fn start_cmd(mut cmd: Command, sock: &Path) -> Running {
    let mut child: Child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (tx, exit) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait().ok().and_then(|s| s.code()));
    });
    let r = Running { pid, exit };
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        if ask(sock, json!({ "op": "status" })).is_ok() {
            return r;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("daemon did not answer on {}", sock.display());
}

fn ask(sock: &Path, req: Value) -> Result<Value, String> {
    control_request(sock, &req, Duration::from_secs(30))
}

fn ok(sock: &Path, req: Value) -> Value {
    let r = ask(sock, req.clone()).unwrap();
    assert_eq!(r["ok"], json!(true), "{req} -> {r}");
    r
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(path) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(md) = entry.metadata() {
                if md.is_dir() {
                    total += dir_size_bytes(&p);
                } else if md.is_file() {
                    total += md.len();
                }
            }
        }
    }
    total
}

fn process_rss_kib(pid: u32) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next() {
                    return kb.parse::<u64>().unwrap();
                }
            }
        }
        panic!("VmRSS not found in /proc/{pid}/status");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        assert!(out.status.success(), "ps failed for pid {pid}");
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap()
    }
}

fn stop_all(root: &Path, nodes: Vec<(PathBuf, PathBuf, Running)>) {
    for (cfg, lock, n) in nodes {
        let _ = run(root, &cfg, &lock, "stop");
        let _ = n.exit_code(Duration::from_secs(10));
    }
}

/// (a) Mesh full A <-> lite L <-> full B: gossip from A reaches B through L.
#[test]
fn lite_a_gossip_reaches_full_b_from_full_a_through_lite_l() {
    let root = scratch("lite-a");
    let (cfg_l, sock_l) = write_cfg(&root, "l", json!({ "mode": "lite" }));
    let lock_l = root.join("l.lock");
    let l = start_cmd(node_cmd(&root, &cfg_l, &lock_l, "start"), &sock_l);

    let st_l = ok(&sock_l, json!({ "op": "status" }));
    assert_eq!(st_l["mode"], json!("lite"), "{st_l}");
    assert_eq!(st_l["roles"]["relay"], json!(true), "{st_l}");
    let addr_l = ok(&sock_l, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let peer_l = ok(&sock_l, json!({ "op": "addrs" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Full A and Full B connect ONLY to lite L (never directly to each other).
    let (cfg_a, sock_a) = write_cfg(&root, "a", json!({ "bootstrap_peers": [addr_l] }));
    let (cfg_b, sock_b) = write_cfg(&root, "b", json!({ "bootstrap_peers": [addr_l] }));
    let lock_a = root.join("a.lock");
    let lock_b = root.join("b.lock");
    let a = start_cmd(node_cmd(&root, &cfg_a, &lock_a, "start"), &sock_a);
    let b = start_cmd(node_cmd(&root, &cfg_b, &lock_b, "start"), &sock_b);

    // Wait until L sees both A and B connected.
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        let pl = ok(&sock_l, json!({ "op": "peers" }));
        if pl["count"].as_u64() >= Some(2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let peer_a = ok(&sock_a, json!({ "op": "addrs" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let peer_b = ok(&sock_b, json!({ "op": "addrs" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let peers_a: Vec<String> = ok(&sock_a, json!({ "op": "peers" }))["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let peers_b: Vec<String> = ok(&sock_b, json!({ "op": "peers" }))["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        peers_a.contains(&peer_l),
        "A must connect to L: {peers_a:?}"
    );
    assert!(
        peers_b.contains(&peer_l),
        "B must connect to L: {peers_b:?}"
    );
    assert!(
        !peers_a.contains(&peer_b),
        "A and B must be separated by lite L, not directly peered"
    );

    // Subscribe B to consensus:raw_tx (which A, L, and B all participate in) and publish from A.
    let mut sub_stream = UnixStream::connect(&sock_b).unwrap();
    sub_stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    writeln!(
        sub_stream,
        "{}",
        json!({ "op": "subscribe", "topic": xmbl_consensus::gossip::TOPIC })
    )
    .unwrap();
    let mut reader = BufReader::new(sub_stream);
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let ack: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(ack["event"], json!("subscribed"), "{ack}");

    // Give gossipsub mesh grafting a moment to propagate subscriptions across A <-> L <-> B.
    let probe_nonce = format!("lite-probe-{}", now_ms());
    let (tx, rx) = std::sync::mpsc::channel();
    let want_nonce = probe_nonce.clone();
    std::thread::spawn(move || {
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v["event"] == json!("message")
                    && v["data"]["type"] == json!("lite_mesh_probe")
                    && v["data"]["nonce"] == json!(want_nonce)
                {
                    let _ = tx.send(v);
                    return;
                }
            }
            line.clear();
        }
    });

    let until = Instant::now() + Duration::from_secs(25);
    let mut received = None;
    while Instant::now() < until {
        let _ = ok(
            &sock_a,
            json!({
                "op": "publish",
                "topic": xmbl_consensus::gossip::TOPIC,
                "data": { "type": "lite_mesh_probe", "nonce": probe_nonce, "from": peer_a },
            }),
        );
        if let Ok(msg) = rx.recv_timeout(Duration::from_millis(500)) {
            received = Some(msg);
            break;
        }
    }
    assert!(
        received.is_some(),
        "gossip published by full A did not reach full B through lite L"
    );

    stop_all(
        &root,
        vec![(cfg_a, lock_a, a), (cfg_b, lock_b, b), (cfg_l, lock_l, l)],
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn synth_cube(cube_seq: usize, pad_bytes: usize) -> (String, String, Value) {
    use sha2::{Digest, Sha256};
    use xmbl_cubic_ledger::cube_sync::{face_root_of, verify_cube};
    use xmbl_cubic_ledger::ledger::consensus_body;
    use xmbl_cubic_ledger::micromine::micromine;
    use xmbl_cubic_ledger::tx_validator::micromine_body;

    let sha256_hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let pad = "c".repeat(pad_bytes);
    let mut blocks: Vec<(String, Value)> = Vec::with_capacity(27);
    for j in 0..27 {
        let seq = cube_seq * 27 + j + 1;
        let ev_hash = sha256_hex(format!("lite-b-{seq}").as_bytes());
        let stub = json!({
            "type": "anchor",
            "event": "task.created",
            "hash": ev_hash,
            "ts": 1_700_000_000_000u64 + seq as u64,
            "prior": "",
        });
        let body = micromine_body(&stub).unwrap();
        let mined = micromine(&xmbl_identity::jsjson::stringify(&body), 7).unwrap();
        let mut tx = stub;
        tx["xid"] = json!(mined.xid);
        tx["nonce"] = json!(mined.nonce);
        tx["payload"] = json!(pad);
        let cbody = consensus_body(Some(&tx)).unwrap();
        let bhash = sha256_hex(cbody.as_bytes());
        blocks.push((bhash, tx));
    }
    let mut faces_with_root: Vec<(String, Value)> = Vec::with_capacity(3);
    for chunk in blocks.chunks(9) {
        let mut grp = chunk.to_vec();
        grp.sort_by(|a, b| a.0.cmp(&b.0));
        let hashes: Vec<String> = grp.iter().map(|(h, _)| h.clone()).collect();
        let root = face_root_of(&hashes).unwrap();
        let face_blocks: Vec<Value> = grp
            .into_iter()
            .map(|(h, tx)| json!({ "hash": h, "tx": tx }))
            .collect();
        faces_with_root.push((root, json!({ "blocks": face_blocks })));
    }
    faces_with_root.sort_by(|a, b| a.0.cmp(&b.0));
    let faces: Vec<Value> = faces_with_root.into_iter().map(|(_, f)| f).collect();
    let payload = json!({ "faces": faces });
    let v = verify_cube(&payload, None).unwrap();
    (v.id, v.merkle_root, payload)
}

/// (b) Full A holds far more cubes than lite L's cap: L's data dir and RSS stay under cap, L holds 0 cubes
/// even with `XCS_SYNC=1`, L advertises no storage/compute capacity, and watched-state LRU stays under cap.
#[test]
fn lite_b_stays_under_cap_with_zero_cubes_when_full_a_holds_many_cubes() {
    use xmbl_cubic_ledger::cube_sync::{plan_adoption, verify_cube, AdoptCtx};
    use xmbl_cubic_ledger::ledger::{Kv, KvOp, Ledger};

    let root = scratch("lite-b");
    let (cfg_a, sock_a) = write_cfg(&root, "a", json!({}));
    let lock_a = root.join("a.lock");

    // Pre-populate full A's LevelDB ledger with 24 real cubes (~10.4 MiB of cube rows) — far above L's 1 MiB cap.
    const CUBES: usize = 24;
    const PAD: usize = 16 * 1024;
    let ledger_dir = root.join("a/ledger");
    std::fs::create_dir_all(&ledger_dir).unwrap();
    {
        struct TempLdb(std::cell::RefCell<rusty_leveldb::DB>);
        impl Kv for TempLdb {
            fn get(&self, key: &str) -> Result<Option<String>, String> {
                Ok(self
                    .0
                    .borrow_mut()
                    .get(key.as_bytes())
                    .map(|v| String::from_utf8_lossy(&v).into_owned()))
            }
            fn scan(&self, lo: &str, hi: &str) -> Result<Vec<(String, String)>, String> {
                use rusty_leveldb::LdbIterator;
                let mut db = self.0.borrow_mut();
                let mut it = db.new_iter().map_err(|e| e.to_string())?;
                it.seek(lo.as_bytes());
                let mut out = Vec::new();
                while let Some((k, v)) = it.current() {
                    if k.as_ref() >= hi.as_bytes() {
                        break;
                    }
                    out.push((
                        String::from_utf8_lossy(&k).into_owned(),
                        String::from_utf8_lossy(&v).into_owned(),
                    ));
                    if !it.advance() {
                        break;
                    }
                }
                Ok(out)
            }
            fn batch(&mut self, ops: Vec<KvOp>) -> Result<(), String> {
                let mut b = rusty_leveldb::WriteBatch::default();
                for op in ops {
                    match op {
                        KvOp::Put(k, v) => b.put(k.as_bytes(), v.as_bytes()),
                        KvOp::Del(k) => b.delete(k.as_bytes()),
                    }
                }
                self.0.get_mut().write(b, false).map_err(|e| e.to_string())
            }
        }
        let db = rusty_leveldb::DB::open(
            &ledger_dir,
            rusty_leveldb::Options {
                compressor: 1,
                ..rusty_leveldb::Options::default()
            },
        )
        .unwrap();
        let mut led = Ledger::open(TempLdb(std::cell::RefCell::new(db)), Box::new(|| 1.0));
        let mut have = std::collections::HashSet::new();
        for i in 0..CUBES {
            let (_id, _mr, payload) = synth_cube(i, PAD);
            let v = verify_cube(&payload, None).unwrap();
            let ctx = AdoptCtx {
                have_cube_ids: have.clone(),
                pool_hashes: Default::default(),
                known_block_hashes: Default::default(),
                next_seq: Some(json!(i)),
            };
            let plan = plan_adoption(&v, &payload, &ctx).unwrap();
            led.adopt_cube(&plan).unwrap();
            have.insert(v.id);
        }
        let _ = led.kv.0.borrow_mut().flush();
    }

    let mut cmd_a = node_cmd(&root, &cfg_a, &lock_a, "start");
    cmd_a.env("XCS_SYNC", "1").env("XCS_SYNC_DIGEST_MS", "250");
    let a = start_cmd(cmd_a, &sock_a);
    assert_eq!(
        ok(&sock_a, json!({ "op": "list_cube_keys" }))["count"],
        json!(CUBES)
    );
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let val_a = ok(&sock_a, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();

    // Also put 6 canonical keys in A's Verkle tree so we can exercise L's watched-state LRU eviction under cap.
    let anchors: Vec<Value> = (0..6)
        .map(|i| {
            json!({
                "event": "cap.test",
                "hash": format!("{:064x}", i + 1),
                "ts": 1000 + i,
            })
        })
        .collect();
    ok(
        &sock_a,
        json!({ "op": "apply_canonical", "anchors": anchors }),
    );

    // Boot lite L with a 1 MiB disk/mem cap AND XCS_SYNC=1 (cube sync MUST stay off anyway).
    let (cfg_l, sock_l) = write_cfg(
        &root,
        "l",
        json!({
            "mode": "lite",
            "bootstrap_peers": [addr_a],
            "trusted_validators": [val_a],
            "resource_caps": { "disk_mb": 1, "compute_mem_mb": 1 },
        }),
    );
    let lock_l = root.join("l.lock");
    let mut cmd_l = node_cmd(&root, &cfg_l, &lock_l, "start");
    cmd_l
        .env("XCS_SYNC", "1")
        .env("XCS_SYNC_DIGEST_MS", "250")
        .env("XMBL_LITE_STATE_CAP_BYTES", "2400");
    let l = start_cmd(cmd_l, &sock_l);
    let rss_initial = process_rss_kib(l.pid);

    // Wait for L to connect to A and let multiple sync:digest cycles pass.
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "peers" }))["count"].as_u64() >= Some(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(2));

    // L must hold 0 cubes and zero ledger/shard directories.
    assert_eq!(
        ok(&sock_l, json!({ "op": "list_cube_keys" }))["count"],
        json!(0)
    );
    let ch_l = ok(&sock_l, json!({ "op": "chain" }));
    assert_eq!(ch_l["cube_curve"]["cubes_persisted"], json!(0), "{ch_l}");
    assert_eq!(ch_l["cube_curve"]["blocks_persisted"], json!(0), "{ch_l}");
    assert!(!root.join("l/ledger").exists());
    assert!(!root.join("l/xvsm").exists());
    assert!(!root.join("l/xpc").exists());
    assert!(!root.join("l/xsc-shards").exists());

    // Fetch 6 watched keys through L with a 2400-byte state cap: LRU eviction kicks in, head stays intact.
    for i in 0..6 {
        let key = format!("anchor:cap.test:{:064x}", i + 1);
        let r = ok(&sock_l, json!({ "op": "get_state", "key": key }));
        assert_eq!(r["verified"], json!(true), "{r}");
        assert_eq!(r["value"]["ts"], json!(1000 + i), "{r}");
    }
    let ls = ok(&sock_l, json!({ "op": "lite_state" }));
    assert!(ls["head"].is_object(), "head must never be evicted: {ls}");
    assert!(
        ls["bytes"].as_u64().unwrap() <= 2400,
        "watched state bytes exceeded cap: {ls}"
    );
    assert!(
        ls["evictions"].as_u64().unwrap() >= 1,
        "LRU eviction must have run above cap: {ls}"
    );

    // Data dir size stays tiny (well under 1 MiB cap) and RSS stays bounded.
    let l_disk = dir_size_bytes(&root.join("l"));
    let a_disk = dir_size_bytes(&root.join("a"));
    let rss_after = process_rss_kib(l.pid);
    eprintln!(
        "lite-b: A disk={a_disk} B (24 cubes), L disk={l_disk} B, L RSS initial={rss_initial} KiB after={rss_after} KiB"
    );
    assert!(
        l_disk < 1024 * 1024,
        "L data dir {l_disk} bytes exceeded 1 MiB cap"
    );
    assert!(
        rss_after.saturating_sub(rss_initial) <= 24 * 1024,
        "L RSS grew unexpectedly: initial={rss_initial} KiB, after={rss_after} KiB"
    );

    // Verify L's presence (when heard by A) advertises relay=true and NO storage/compute resourceCaps.
    let addr_l_xmb = ok(&sock_l, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();
    let until = Instant::now() + Duration::from_secs(15);
    let mut seen_presence = None;
    while Instant::now() < until {
        let pres = ok(&sock_a, json!({ "op": "presence" }));
        if let Some(p) = pres["peers"].get(&addr_l_xmb) {
            seen_presence = Some(p.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let lp = seen_presence.expect("A did not hear L's presence");
    assert_eq!(lp["roles"]["relay"], json!(true), "{lp}");
    assert_eq!(lp["roles"]["storage"], json!(false), "{lp}");
    assert_eq!(lp["roles"]["compute"], json!(false), "{lp}");
    assert!(
        lp.get("resourceCaps").is_none() || lp["resourceCaps"].is_null(),
        "lite node must never advertise storage/compute capacity in presence: {lp}"
    );

    stop_all(&root, vec![(cfg_l, lock_l, l), (cfg_a, lock_a, a)]);
    let _ = std::fs::remove_dir_all(&root);
}

/// (c) Client asks lite L for a key: L returns the verified value full A has. A changes it: L serves the new
/// value after the next head arrives over gossip.
#[test]
fn lite_c_fetches_verified_key_and_updates_after_next_head() {
    let root = scratch("lite-c");
    let (cfg_a, sock_a) = write_cfg(&root, "a", json!({}));
    let lock_a = root.join("a.lock");
    let a = start_cmd(node_cmd(&root, &cfg_a, &lock_a, "start"), &sock_a);

    let key_hash = "ab".repeat(32);
    let key = format!("anchor:kv.update:{key_hash}");
    ok(
        &sock_a,
        json!({
            "op": "apply_canonical",
            "anchors": [{ "event": "kv.update", "hash": key_hash, "ts": 1000 }],
        }),
    );
    let head1 = ok(&sock_a, json!({ "op": "head" }))["head"]["state_root"]
        .as_str()
        .unwrap()
        .to_string();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let val_a = ok(&sock_a, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();

    // Turn on lite mode via XMBL_NODE_MODE=lite env var and pin A as trusted validator via XPC_LEAD_ALLOWLIST.
    let (cfg_l, sock_l) = write_cfg(&root, "l", json!({ "bootstrap_peers": [addr_a] }));
    let lock_l = root.join("l.lock");
    let mut cmd_l = node_cmd(&root, &cfg_l, &lock_l, "start");
    cmd_l
        .env("XMBL_NODE_MODE", "lite")
        .env("XPC_LEAD_ALLOWLIST", &val_a);
    let l = start_cmd(cmd_l, &sock_l);
    assert_eq!(
        ok(&sock_l, json!({ "op": "status" }))["mode"],
        json!("lite")
    );

    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "peers" }))["count"].as_u64() >= Some(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // First query: L fetches and verifies value=1000 from A.
    let r1 = ok(&sock_l, json!({ "op": "get_state", "key": key }));
    assert_eq!(r1["found"], json!(true), "{r1}");
    assert_eq!(r1["verified"], json!(true), "{r1}");
    assert_eq!(r1["value"]["ts"], json!(1000), "{r1}");
    assert_eq!(r1["state_root"], json!(head1), "{r1}");

    // Give gossipsub subscription on xmbl:head a brief beat to settle across A <-> L.
    std::thread::sleep(Duration::from_millis(500));

    // A updates the key -> publishes new HeadCommitment on xmbl:head -> L refreshes watched key.
    ok(
        &sock_a,
        json!({
            "op": "apply_canonical",
            "anchors": [{ "event": "kv.update", "hash": key_hash, "ts": 2000 }],
        }),
    );
    let head2 = ok(&sock_a, json!({ "op": "head" }))["head"]["state_root"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(head1, head2, "state root must advance when value changes");

    let until = Instant::now() + Duration::from_secs(20);
    let mut r2 = Value::Null;
    while Instant::now() < until {
        let cur = ok(&sock_l, json!({ "op": "get_state", "key": key }));
        if cur["state_root"] == json!(head2) && cur["value"]["ts"] == json!(2000) {
            r2 = cur;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        r2["value"]["ts"],
        json!(2000),
        "L did not serve updated value after next head: last={}",
        ok(&sock_l, json!({ "op": "lite_state" }))
    );
    assert_eq!(r2["verified"], json!(true), "{r2}");
    assert_eq!(r2["state_root"], json!(head2), "{r2}");

    stop_all(&root, vec![(cfg_l, lock_l, l), (cfg_a, lock_a, a)]);
    let _ = std::fs::remove_dir_all(&root);
}

/// (d) A tampered value, tampered proof, or wrong-root proof from a full node is rejected by lite L.
#[test]
fn lite_d_rejects_tampered_value_or_proof_from_full_node() {
    let root = scratch("lite-d");

    // Build a real Verkle tree and a second tree with a different root.
    let mut tree = VerkleStateTree::new();
    tree.insert("acct:alice", json!({ "balance": 100 }));
    tree.insert("acct:bob", json!({ "balance": 50 }));
    let good_root = tree.get_root();
    let good_proof = serde_json::to_value(tree.generate_proof("acct:alice").unwrap()).unwrap();

    let mut other_tree = VerkleStateTree::new();
    other_tree.insert("acct:alice", json!({ "balance": 999 }));
    let other_root = other_tree.get_root();
    let other_proof =
        serde_json::to_value(other_tree.generate_proof("acct:alice").unwrap()).unwrap();

    let (val_addr, val_pk, val_sk) = gen_mayo_keypair();

    let rogue = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let rogue_addr = block_on(rogue.addrs()).unwrap()[0].to_string();
    let _ = block_on(rogue.subscribe(HEAD_TOPIC));

    let signed_head = HeadCommitment::sign(
        good_root.clone(),
        1,
        1,
        now_ms(),
        val_addr.clone(),
        val_pk,
        &val_sk,
    )
    .unwrap();

    // Mode: 0 = tampered value, 1 = tampered proof, 2 = wrong root, 3 = honest.
    let mode = Arc::new(AtomicU8::new(0));
    let mut incoming = rogue
        .control()
        .accept(StreamProtocol::new(STATE_PROTOCOL))
        .unwrap();
    let rt = rogue.runtime().clone();
    let m_srv = mode.clone();
    let gr = good_root.clone();
    let gp = good_proof.clone();
    let or = other_root.clone();
    let op = other_proof.clone();
    let sh = signed_head.clone();
    rogue.runtime().spawn(async move {
        while let Some((_p, mut stream)) = incoming.next().await {
            let m_srv = m_srv.clone();
            let gr = gr.clone();
            let gp = gp.clone();
            let or = or.clone();
            let op = op.clone();
            let head = sh.clone();
            rt.spawn(async move {
                let req = match read_json(&mut stream).await {
                    Ok(r) => r,
                    Err(_) => return,
                };
                let reply = match req["op"].as_str().unwrap_or("") {
                    "head" => json!({ "ok": true, "head": head }),
                    "get_state" => {
                        let key = req["key"].as_str().unwrap_or("");
                        match m_srv.load(Ordering::SeqCst) {
                            // 0: tampered value with real proof
                            0 => json!({
                                "ok": true, "found": true, "key": key,
                                "value": { "balance": 999_999 },
                                "state_root": gr, "proof": gp, "head": head,
                            }),
                            // 1: real value with tampered sibling hash in proof
                            1 => {
                                let mut bad_p = gp.clone();
                                bad_p["path"][0]["siblings"][0]["hash"] = json!("00".repeat(32));
                                json!({
                                    "ok": true, "found": true, "key": key,
                                    "value": { "balance": 100 },
                                    "state_root": gr, "proof": bad_p, "head": head,
                                })
                            }
                            // 2: valid proof against a different root
                            2 => json!({
                                "ok": true, "found": true, "key": key,
                                "value": { "balance": 999 },
                                "state_root": or, "proof": op, "head": head,
                            }),
                            // 3: honest
                            _ => json!({
                                "ok": true, "found": true, "key": key,
                                "value": { "balance": 100 },
                                "state_root": gr, "proof": gp, "head": head,
                            }),
                        }
                    }
                    _ => json!({ "ok": false, "error": "unknown" }),
                };
                let _ = write_json(&mut stream, &reply).await;
                let _ = stream.close().await;
            });
        }
    });

    let (cfg_l, sock_l) = write_cfg(
        &root,
        "l",
        json!({
            "mode": "lite",
            "bootstrap_peers": [rogue_addr],
            "trusted_validators": [val_addr],
        }),
    );
    let lock_l = root.join("l.lock");
    let l = start_cmd(node_cmd(&root, &cfg_l, &lock_l, "start"), &sock_l);
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "peers" }))["count"].as_u64() >= Some(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 1. Tampered value -> rejected.
    mode.store(0, Ordering::SeqCst);
    let r_val = ask(&sock_l, json!({ "op": "get_state", "key": "acct:alice" })).unwrap();
    assert_eq!(
        r_val["ok"],
        json!(false),
        "tampered value must fail: {r_val}"
    );
    assert_eq!(
        ok(&sock_l, json!({ "op": "lite_state" }))["entries"],
        json!(0)
    );

    // 2. Tampered proof -> rejected.
    mode.store(1, Ordering::SeqCst);
    let r_prf = ask(&sock_l, json!({ "op": "get_state", "key": "acct:alice" })).unwrap();
    assert_eq!(
        r_prf["ok"],
        json!(false),
        "tampered proof must fail: {r_prf}"
    );
    assert_eq!(
        ok(&sock_l, json!({ "op": "lite_state" }))["entries"],
        json!(0)
    );

    // 3. Proof for wrong root -> rejected.
    mode.store(2, Ordering::SeqCst);
    let r_root = ask(&sock_l, json!({ "op": "get_state", "key": "acct:alice" })).unwrap();
    assert_eq!(r_root["ok"], json!(false), "wrong root must fail: {r_root}");
    let ls = ok(&sock_l, json!({ "op": "lite_state" }));
    assert_eq!(ls["entries"], json!(0));
    assert!(ls["rejected_proofs"].as_u64().unwrap() >= 3, "{ls}");

    // 4. Control: honest response succeeds and caches.
    mode.store(3, Ordering::SeqCst);
    let r_ok = ok(&sock_l, json!({ "op": "get_state", "key": "acct:alice" }));
    assert_eq!(r_ok["value"]["balance"], json!(100), "{r_ok}");
    assert_eq!(r_ok["verified"], json!(true), "{r_ok}");

    stop_all(&root, vec![(cfg_l, lock_l, l)]);
    rogue.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

/// (e) Lite L (booted via CLI `--lite` flag) refuses inbound cube/shard store and sync requests.
#[test]
fn lite_e_refuses_cube_and_shard_store_requests() {
    let root = scratch("lite-e");
    let (cfg_l, sock_l) = write_cfg(&root, "l", json!({}));
    let lock_l = root.join("l.lock");
    let mut cmd_l = node_cmd(&root, &cfg_l, &lock_l, "start");
    cmd_l.arg("--lite");
    let l = start_cmd(cmd_l, &sock_l);
    assert_eq!(
        ok(&sock_l, json!({ "op": "status" }))["mode"],
        json!("lite")
    );

    let addr_l: xmbl_networking::net::Multiaddr = ok(&sock_l, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let peer_l: xmbl_networking::net::PeerId = ok(&sock_l, json!({ "op": "addrs" }))["peer_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let caller = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    block_on(caller.dial(addr_l)).unwrap();

    // 1. Shard/cube put over /xmbl/shard/1.0.0 -> PEER_REFUSED.
    let sc = ShardClient::new(caller.clone());
    let put_res = block_on(sc.push_shard(
        &peer_l.to_string(),
        json!(0),
        b"cube-payload".to_vec(),
        serde_json::Map::new(),
        Some("cube-1"),
    ));
    let err = put_res.expect_err("lite node must refuse shard/cube put");
    assert_eq!(err.code, "PEER_REFUSED", "{err:?}");

    // 2. Direct cube store & sync requests over /xmbl/state/1.0.0 -> PEER_REFUSED.
    let peer_l_str = peer_l.to_string();
    for op in ["store_cube", "sync_cube"] {
        let reply: Value = block_on(caller.runtime().spawn({
            let c = caller.clone();
            let target = peer_l_str.clone();
            async move {
                let (mut s, _) = c.open_stream(&target, STATE_PROTOCOL).await.unwrap();
                write_json(&mut s, &json!({ "op": op, "id": "deadbeef" }))
                    .await
                    .unwrap();
                let _ = s.close().await;
                read_json(&mut s).await.unwrap()
            }
        }))
        .unwrap();
        assert_eq!(reply["ok"], json!(false), "{op} -> {reply}");
        assert_eq!(reply["code"], json!("PEER_REFUSED"), "{op} -> {reply}");
    }

    // 3. Control-socket cube/shard/ledger writes -> refused.
    for req in [
        json!({ "op": "store_shard", "data": "x" }),
        json!({ "op": "store_cube", "id": "deadbeef" }),
        json!({ "op": "rebuild_ledger", "anchors": [{ "event": "e", "hash": "h", "ts": 1 }] }),
        json!({ "op": "apply_canonical", "anchors": [{ "event": "e", "hash": "h", "ts": 1 }] }),
    ] {
        let r = ask(&sock_l, req.clone()).unwrap();
        assert_eq!(r["ok"], json!(false), "lite must refuse {req}: {r}");
    }

    stop_all(&root, vec![(cfg_l, lock_l, l)]);
    caller.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

/// (f) Config validation rejects `lite+storage`, `lite+validate`, and `lite+lead` (via config, env, and `--lite`),
/// and accepts valid `mode: "lite"` with `roles.relay == true`.
#[test]
fn lite_f_config_validation_rejects_lite_with_storage_validate_or_lead() {
    let base = json!({ "identity_path": "/tmp/id.json" });

    // Default mode is "full".
    let def = normalize_config(&base);
    assert_eq!(def["mode"], json!("full"));
    assert!(validate_config(&def).is_empty());

    // Valid lite config always implies relay=true.
    let lite = normalize_config(&json!({ "identity_path": "/tmp/id.json", "mode": "lite" }));
    assert_eq!(lite["mode"], json!("lite"));
    assert_eq!(lite["roles"]["relay"], json!(true));
    assert!(validate_config(&lite).is_empty());

    // Invalid mode string rejected.
    let bad_mode = normalize_config(&json!({ "identity_path": "/tmp/id.json", "mode": "ultra" }));
    assert!(validate_config(&bad_mode)
        .iter()
        .any(|e| e.contains("field mode")));

    // lite + storage / validate / lead all rejected by validate_config.
    for role in ["storage", "validate", "lead"] {
        let bad = normalize_config(&json!({
            "identity_path": "/tmp/id.json",
            "mode": "lite",
            "roles": { role: true },
        }));
        let errs = validate_config(&bad);
        assert!(
            errs.iter().any(|e| e.contains(&format!("roles.{role}"))),
            "expected lite+{role} rejection, got {errs:?}"
        );

        // Also rejected when turned on via env XMBL_NODE_MODE=lite or CLI --lite.
        let mut via_env = normalize_config(&json!({
            "identity_path": "/tmp/id.json",
            "roles": { role: true },
        }));
        assert!(apply_mode_override(&mut via_env, Some("lite"), false).is_err());

        let mut via_cli = normalize_config(&json!({
            "identity_path": "/tmp/id.json",
            "roles": { role: true },
        }));
        assert!(apply_mode_override(&mut via_cli, None, true).is_err());
    }

    // Real binary refuses to start for lite+storage (config), lite+validate (env), and lite+lead (--lite).
    let root = scratch("lite-f");
    let (cfg_s, _) = write_cfg(
        &root,
        "s",
        json!({ "mode": "lite", "roles": { "storage": true } }),
    );
    let out_s = run(&root, &cfg_s, &root.join("s.lock"), "start");
    assert!(!out_s.status.success(), "lite+storage must refuse start");

    let (cfg_v, _) = write_cfg(&root, "v", json!({ "roles": { "validate": true } }));
    let out_v = node_cmd(&root, &cfg_v, &root.join("v.lock"), "start")
        .env("XMBL_NODE_MODE", "lite")
        .output()
        .unwrap();
    assert!(
        !out_v.status.success(),
        "env lite+validate must refuse start"
    );

    let (cfg_lead, _) = write_cfg(&root, "lead", json!({ "roles": { "lead": true } }));
    let out_lead = node_cmd(&root, &cfg_lead, &root.join("lead.lock"), "start")
        .arg("--lite")
        .output()
        .unwrap();
    assert!(
        !out_lead.status.success(),
        "--lite + lead must refuse start"
    );

    let _ = std::fs::remove_dir_all(&root);
}

fn b64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn gen_mayo_keypair() -> (String, String, String) {
    let (pk, sk) = xmbl_identity::mayo::keypair().unwrap();
    let pk_b64 = b64_encode(&pk);
    let sk_b64 = b64_encode(&sk);
    let addr = xmbl_identity::address_of(&pk_b64).unwrap().0;
    (addr, pk_b64, sk_b64)
}

/// Start a rogue non-validator peer that serves a matching forged Verkle proof for `forged_val` under
/// `forged_root`, and returns the peer handle, its listen multiaddr, its forged root, and a helper to
/// gossip forged heads (unsigned, signed by a non-validator key, and forged-sig claiming the honest validator)
/// all with `height = u64::MAX` and `seq = u64::MAX`.
fn start_forger_peer(key: &str, forged_val: Value) -> (NetNode, String, String, Vec<Vec<u8>>) {
    let mut forged_tree = VerkleStateTree::new();
    forged_tree.insert(key, forged_val.clone());
    let forged_root = forged_tree.get_root();
    let forged_proof = serde_json::to_value(forged_tree.generate_proof(key).unwrap()).unwrap();

    let (rogue_addr, rogue_pk, rogue_sk) = gen_mayo_keypair();

    let rogue_signed = HeadCommitment::sign(
        forged_root.clone(),
        u64::MAX,
        999,
        u64::MAX,
        rogue_addr,
        rogue_pk,
        &rogue_sk,
    )
    .unwrap();

    let forged_msgs = vec![
        // 1. Raw JSON with seq=u64::MAX, height=u64::MAX, no signature (legacy unauthenticated shape).
        serde_json::to_vec(&json!({
            "state_root": forged_root,
            "height": u64::MAX,
            "seq": u64::MAX,
            "cubes": 999,
            "ts": u64::MAX,
            "signer": "",
            "public_key": "",
            "sig": "",
        }))
        .unwrap(),
        // 2. Properly MAYO-signed head at height=u64::MAX, but from a NON-validator keypair.
        serde_json::to_vec(&rogue_signed).unwrap(),
        // 3. Same non-validator signed head plus an injected seq=u64::MAX field.
        {
            let mut v = serde_json::to_value(&rogue_signed).unwrap();
            v["seq"] = json!(u64::MAX);
            serde_json::to_vec(&v).unwrap()
        },
    ];

    let rogue = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let rogue_addr_ma = block_on(rogue.addrs()).unwrap()[0].to_string();
    let _ = block_on(rogue.subscribe(HEAD_TOPIC));

    let mut incoming = rogue
        .control()
        .accept(StreamProtocol::new(STATE_PROTOCOL))
        .unwrap();
    let rt = rogue.runtime().clone();
    let fr = forged_root.clone();
    let fp = forged_proof.clone();
    let fv = forged_val;
    let rh = rogue_signed;
    rogue.runtime().spawn(async move {
        while let Some((_p, mut stream)) = incoming.next().await {
            let fr = fr.clone();
            let fp = fp.clone();
            let fv = fv.clone();
            let rh = rh.clone();
            rt.spawn(async move {
                let req = match read_json(&mut stream).await {
                    Ok(r) => r,
                    Err(_) => return,
                };
                let reply = match req["op"].as_str().unwrap_or("") {
                    "head" => json!({ "ok": true, "head": rh }),
                    "get_state" => json!({
                        "ok": true,
                        "found": true,
                        "key": req["key"],
                        "value": fv,
                        "state_root": fr,
                        "proof": fp,
                        "head": rh,
                    }),
                    _ => json!({ "ok": false, "error": "unknown" }),
                };
                let _ = write_json(&mut stream, &reply).await;
                let _ = stream.close().await;
            });
        }
    });

    (rogue, rogue_addr_ma, forged_root, forged_msgs)
}

/// (g) A forged head from a non-validator, including `seq=u64::MAX` / `height=u64::MAX` and a matching forged
/// proof, is ignored and the lite node keeps serving the honest value.
#[test]
fn lite_g_forged_head_from_non_validator_including_max_seq_is_ignored() {
    let root = scratch("lite-g");
    let (cfg_a, sock_a) = write_cfg(&root, "a", json!({}));
    let lock_a = root.join("a.lock");
    let a = start_cmd(node_cmd(&root, &cfg_a, &lock_a, "start"), &sock_a);

    let key_hash = "77".repeat(32);
    let key = format!("anchor:kv.forgery:{key_hash}");
    ok(
        &sock_a,
        json!({
            "op": "apply_canonical",
            "anchors": [{ "event": "kv.forgery", "hash": key_hash, "ts": 1000 }],
        }),
    );
    let honest_head = ok(&sock_a, json!({ "op": "head" }))["head"].clone();
    let honest_root = honest_head["state_root"].as_str().unwrap().to_string();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let val_a = ok(&sock_a, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();

    let (rogue, rogue_addr, forged_root, forged_msgs) =
        start_forger_peer(&key, json!({ "ts": 999_999 }));
    assert_ne!(forged_root, honest_root);

    // Lite L trusts ONLY honest validator A, and is connected to both A and the rogue non-validator peer.
    let (cfg_l, sock_l) = write_cfg(
        &root,
        "l",
        json!({
            "mode": "lite",
            "bootstrap_peers": [addr_a, rogue_addr],
            "trusted_validators": [val_a],
        }),
    );
    let lock_l = root.join("l.lock");
    let l = start_cmd(node_cmd(&root, &cfg_l, &lock_l, "start"), &sock_l);

    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "peers" }))["count"].as_u64() >= Some(2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // L fetches the honest verified value first.
    let r1 = ok(&sock_l, json!({ "op": "get_state", "key": key }));
    assert_eq!(r1["value"]["ts"], json!(1000), "{r1}");
    assert_eq!(r1["state_root"], json!(honest_root), "{r1}");

    // Rogue non-validator gossips forged heads (unsigned + non-validator signed + seq=u64::MAX / height=u64::MAX).
    std::thread::sleep(Duration::from_millis(400));
    for payload in &forged_msgs {
        let _ = block_on(rogue.publish(HEAD_TOPIC, payload.clone()));
    }

    // Wait until L has processed and rejected all forged head gossip payloads.
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        let ls = ok(&sock_l, json!({ "op": "lite_state" }));
        if ls["rejected_heads"].as_u64().unwrap_or(0) >= forged_msgs.len() as u64 {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    let ls = ok(&sock_l, json!({ "op": "lite_state" }));
    assert!(
        ls["rejected_heads"].as_u64().unwrap_or(0) >= forged_msgs.len() as u64,
        "expected all forged heads to be rejected: {ls}"
    );
    assert_eq!(
        ls["head"]["state_root"],
        json!(honest_root),
        "forged head must NOT overwrite honest head: {ls}"
    );
    assert_ne!(ls["head"]["height"], json!(u64::MAX), "{ls}");

    // L keeps serving the honest value.
    let r2 = ok(&sock_l, json!({ "op": "get_state", "key": key }));
    assert_eq!(r2["value"]["ts"], json!(1000), "{r2}");
    assert_eq!(r2["state_root"], json!(honest_root), "{r2}");

    stop_all(&root, vec![(cfg_l, lock_l, l), (cfg_a, lock_a, a)]);
    rogue.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

/// (h) An honest signed head that arrives AFTER a non-validator `u64::MAX` forgery still lands cleanly and
/// refreshes the watched keys.
#[test]
fn lite_h_honest_signed_head_after_forgery_lands_and_refreshes_watched_keys() {
    let root = scratch("lite-h");
    let (cfg_a, sock_a) = write_cfg(&root, "a", json!({}));
    let lock_a = root.join("a.lock");
    let a = start_cmd(node_cmd(&root, &cfg_a, &lock_a, "start"), &sock_a);

    let key_hash = "88".repeat(32);
    let key = format!("anchor:kv.recover:{key_hash}");
    ok(
        &sock_a,
        json!({
            "op": "apply_canonical",
            "anchors": [{ "event": "kv.recover", "hash": key_hash, "ts": 1000 }],
        }),
    );
    let head1 = ok(&sock_a, json!({ "op": "head" }))["head"].clone();
    let root1 = head1["state_root"].as_str().unwrap().to_string();
    let height1 = head1["height"].as_u64().unwrap();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let val_a = ok(&sock_a, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();

    let (rogue, rogue_addr, _forged_root, forged_msgs) =
        start_forger_peer(&key, json!({ "ts": 999_999 }));

    let (cfg_l, sock_l) = write_cfg(
        &root,
        "l",
        json!({
            "mode": "lite",
            "bootstrap_peers": [addr_a, rogue_addr],
            "trusted_validators": [val_a],
        }),
    );
    let lock_l = root.join("l.lock");
    let l = start_cmd(node_cmd(&root, &cfg_l, &lock_l, "start"), &sock_l);

    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "peers" }))["count"].as_u64() >= Some(2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 1. Client watches key at honest value 1000.
    let r1 = ok(&sock_l, json!({ "op": "get_state", "key": key }));
    assert_eq!(r1["value"]["ts"], json!(1000), "{r1}");
    assert_eq!(r1["state_root"], json!(root1), "{r1}");

    // 2. Non-validator blasts forged heads with seq=u64::MAX / height=u64::MAX.
    std::thread::sleep(Duration::from_millis(400));
    for payload in &forged_msgs {
        let _ = block_on(rogue.publish(HEAD_TOPIC, payload.clone()));
    }
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        if ok(&sock_l, json!({ "op": "lite_state" }))["rejected_heads"]
            .as_u64()
            .unwrap_or(0)
            >= forged_msgs.len() as u64
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    // 3. Honest validator A updates the key -> signs and gossips honest head2 (height = height1 + 1).
    ok(
        &sock_a,
        json!({
            "op": "apply_canonical",
            "anchors": [{ "event": "kv.recover", "hash": key_hash, "ts": 2000 }],
        }),
    );
    let head2 = ok(&sock_a, json!({ "op": "head" }))["head"].clone();
    let root2 = head2["state_root"].as_str().unwrap().to_string();
    let height2 = head2["height"].as_u64().unwrap();
    assert!(
        height2 > height1,
        "honest height must advance: {height1} -> {height2}"
    );
    assert_ne!(root2, root1);

    // 4. Lite L accepts honest head2 and automatically refreshes the watched key to 2000.
    let until = Instant::now() + Duration::from_secs(20);
    let mut refreshed = Value::Null;
    while Instant::now() < until {
        let cur = ok(&sock_l, json!({ "op": "get_state", "key": key }));
        if cur["state_root"] == json!(root2) && cur["value"]["ts"] == json!(2000) {
            refreshed = cur;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        refreshed["value"]["ts"],
        json!(2000),
        "honest signed head after forgery did not refresh watched key: {}",
        ok(&sock_l, json!({ "op": "lite_state" }))
    );
    assert_eq!(refreshed["verified"], json!(true), "{refreshed}");
    assert_eq!(refreshed["state_root"], json!(root2), "{refreshed}");
    assert_eq!(refreshed["head"]["height"], json!(height2), "{refreshed}");

    stop_all(&root, vec![(cfg_l, lock_l, l), (cfg_a, lock_a, a)]);
    rogue.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
