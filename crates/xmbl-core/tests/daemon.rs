//! The `xmbl-node` binary end to end: start it on temp dirs with its own machine lock, ask its control socket, lease
//! compute and store shards on it over libp2p from a Rust client, stop it, and start it again on the same data.
#![cfg(all(feature = "net", unix))]

use futures::executor::block_on;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use xmbl_core::daemon::control_request;
use xmbl_networking::net::{Keypair, NetNode, NodeOptions};
use xmbl_storage_compute::net::{ComputeClient, ShardClient};

const BIN: &str = env!("CARGO_BIN_EXE_xmbl-node");

fn scratch(name: &str) -> PathBuf {
    // Short: a unix socket path must fit in 104 bytes on macOS.
    let d = PathBuf::from("/tmp").join(format!(
        "xd-{name}-{}-{}",
        std::process::id(),
        xmbl_storage_compute::net::now_ms() % 1_000_000
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_config(root: &Path, data: &str, roles: Value) -> PathBuf {
    let cfg = json!({
        "identity_path": root.join("keys/identity.json").display().to_string(),
        "data_dir": root.join(data).display().to_string(),
        "listen_addrs": ["/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/tcp/0/ws"],
        "failure_domain": "rack-a",
        "compute_slots": { "slot_mem_mb": 64, "slot_cpus": 0.05, "reserve_cpus": 0, "reserve_mem_mb": 0, "max_slots": 4, "max_ttl_ms": 60000 },
        "roles": roles,
        "resource_caps": { "disk_mb": 64 },
    });
    let p = root.join(format!("{data}.json"));
    std::fs::write(&p, cfg.to_string()).unwrap();
    p
}

fn node_cmd(cfg: &Path, lock: &Path, cmd: &str) -> Command {
    let mut c = Command::new(BIN);
    c.args([cmd, "--config", &cfg.display().to_string()])
        .env("XMBL_MACHINE_LOCK", lock)
        .env_remove("XMBL_ALLOW_COLOCATED_NODES");
    c
}

fn run(cfg: &Path, lock: &Path, cmd: &str) -> Output {
    node_cmd(cfg, lock, cmd).output().unwrap()
}

/// A started daemon, reaped by a thread as soon as it exits (an unreaped child would still answer `kill -0`, so
/// `xmbl-node stop` would wait for a zombie).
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
        // SAFETY: our own child; a no-op once it has been reaped and its pid is free... unless reused, which the
        // reaper thread's prompt wait makes vanishingly unlikely within a test.
        if self.exit.try_recv().is_err() {
            unsafe { libc::kill(self.pid as i32, libc::SIGKILL) };
        }
    }
}

/// Start the daemon and wait for its control socket to answer.
fn start(cfg: &Path, lock: &Path, sock: &Path) -> Running {
    let mut child: Child = node_cmd(cfg, lock, "start")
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
    let until = Instant::now() + Duration::from_secs(20);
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

#[test]
fn daemon_serves_storage_and_compute() {
    let root = scratch("serve");
    let lock = root.join("machine.lock");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false, "relay": false });
    let cfg = write_config(&root, "node-a", roles.clone());
    let dir = root.join("node-a");
    let sock = dir.join("node.sock");

    assert_eq!(
        serde_json::from_slice::<Value>(&run(&cfg, &lock, "status").stdout).unwrap(),
        json!({ "running": false, "reason": "no pidfile" })
    );

    let node = start(&cfg, &lock, &sock);
    let pid = node.pid;
    assert_eq!(
        std::fs::read_to_string(dir.join("node.pid")).unwrap(),
        pid.to_string()
    );
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&lock).unwrap()).unwrap();
    assert_eq!(held["pid"], json!(pid));
    let status: Value = serde_json::from_slice(&run(&cfg, &lock, "status").stdout).unwrap();
    assert_eq!(status["running"], json!(true));
    assert_eq!(status["pid"], json!(pid));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // A second node on this machine is refused by the lock; a second start on this data_dir by the pidfile.
    let other = write_config(&root, "node-b", roles.clone());
    let out = run(&other, &lock, "start");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ALREADY RUNNING ON THIS MACHINE"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&cfg, &lock, "start");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));
    assert!(
        ask(&sock, json!({ "op": "status" })).is_ok(),
        "the live socket survived both refused starts"
    );

    // Control socket.
    let st = ok(&sock, json!({ "op": "status" }));
    let peer_id = st["peer_id"].as_str().unwrap().to_string();
    assert_eq!(st["implementation"], json!("rust"));
    assert_eq!(ok(&sock, json!({ "op": "roles" }))["roles"], roles);
    let addrs = ok(&sock, json!({ "op": "addrs" }));
    let addr = addrs["addrs"][0].as_str().unwrap().to_string();
    assert!(
        addr.contains("/tcp/") && addr.ends_with(&format!("/p2p/{peer_id}")),
        "{addr}"
    );
    assert!(!addrs["addrs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a.as_str().unwrap().contains("/ws")));
    let cap = ok(&sock, json!({ "op": "compute_capacity" }));
    assert_eq!(cap["totalSlots"], json!(4), "{cap}");
    assert_eq!(cap["leases"], json!([]));
    assert_eq!(
        ask(&sock, json!({ "op": "nope" })).unwrap(),
        json!({ "ok": false, "error": "unknown op" })
    );
    assert_eq!(
        ask(&sock, json!({ "op": "connect" })).unwrap()["error"],
        json!("connect requires an address (multiaddr)")
    );
    let proof = ok(&sock, json!({ "op": "store_shard", "data": "hello" }));
    assert_eq!(proof["round_tripped"], json!(true));
    assert_eq!(proof["durable"], json!(true));
    assert_eq!(
        (
            proof["shards_stored_before"].as_u64(),
            proof["shards_stored_after"].as_u64()
        ),
        (Some(0), Some(1))
    );
    let big = "x".repeat(65537);
    assert_eq!(
        ask(&sock, json!({ "op": "store_shard", "data": big })).unwrap()["error"],
        json!("proof payload capped at 64KB")
    );

    // Over libp2p from a Rust client: lease two slots, store three shards.
    let client = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    block_on(client.dial(addr.parse().unwrap())).unwrap();
    let compute = ComputeClient::new(client.clone());
    let lease =
        block_on(compute.lease_on(&peer_id, 2, Some(30_000), json!({ "vm": "a" }))).unwrap();
    let cap = ok(&sock, json!({ "op": "compute_capacity" }));
    assert_eq!(cap["leases"].as_array().unwrap().len(), 1, "{cap}");
    assert_eq!(cap["leases"][0]["leaseId"], lease["leaseId"]);
    assert_eq!(
        cap["leases"][0]["lessee"],
        json!(client.peer_id().to_string())
    );
    assert_eq!(cap["freeSlots"], json!(2), "{cap}");
    let found = block_on(compute.find_capacity(std::slice::from_ref(&peer_id), 2));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        block_on(compute.lease_on(&peer_id, 3, None, json!({}))).is_err(),
        "only 2 slots are free"
    );

    let shards = ShardClient::new(client.clone());
    let mut ids = Vec::new();
    for i in 0..3u8 {
        let data = vec![i; 1000 + i as usize];
        ids.push(
            block_on(shards.push_shard(&peer_id, json!(i), data, Map::new(), Some("vm-disk")))
                .unwrap(),
        );
    }
    let xsc = ok(&sock, json!({ "op": "xsc" }));
    assert_eq!(xsc["storage"]["shards"], json!(4), "{xsc}");
    assert_eq!(xsc["storage"]["accept_peer_puts"], json!(true));
    assert_eq!(
        xsc["compute"]["slots"]["leases"].as_array().unwrap().len(),
        1
    );
    let (_, back) = block_on(shards.fetch_shard(&peer_id, &ids[2])).unwrap();
    assert_eq!(back, vec![2u8; 1002]);

    // Stop: files and lock go away, the socket stops answering.
    let out = run(&cfg, &lock, "stop");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        node.exit_code(Duration::from_secs(1)),
        Some(0),
        "SIGTERM is a clean exit"
    );
    drop(node);
    for f in ["node.pid", "node.status.json", "node.sock"] {
        assert!(!dir.join(f).exists(), "{f} left behind");
    }
    assert!(!lock.exists(), "machine lock left behind");
    assert_eq!(
        serde_json::from_slice::<Value>(&run(&cfg, &lock, "status").stdout).unwrap()["running"],
        json!(false)
    );

    // Restart on the same data: same peer id, the shards are still there, the leases are not.
    let node = start(&cfg, &lock, &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "status" }))["peer_id"],
        json!(peer_id)
    );
    let xsc = ok(&sock, json!({ "op": "xsc" }));
    assert_eq!(xsc["storage"]["shards"], json!(4), "{xsc}");
    let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    block_on(client.dial(addr.parse().unwrap())).unwrap();
    let (_, back) = block_on(shards.fetch_shard(&peer_id, &ids[0])).unwrap();
    assert_eq!(back, vec![0u8; 1000]);
    for id in &ids {
        block_on(shards.unref_shard(&peer_id, id, Some("vm-disk"))).unwrap();
    }
    assert_eq!(
        ok(&sock, json!({ "op": "xsc" }))["storage"]["shards"],
        json!(1)
    );
    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);
    client.shutdown();
    assert!(!lock.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_refuses_roles_it_does_not_run_and_bad_configs() {
    let root = scratch("refuse");
    let lock = root.join("machine.lock");
    let cfg = write_config(
        &root,
        "node-v",
        json!({ "storage": true, "compute": false, "validate": true }),
    );
    let out = run(&cfg, &lock, "start");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("roles.validate not run by this daemon"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!lock.exists(), "a refused start released the lock");
    assert!(!root.join("node-v/node.pid").exists());

    let bad = root.join("bad.json");
    std::fs::write(&bad, json!({ "identity_path": "", "bogus": 1 }).to_string()).unwrap();
    let out = run(&bad, &lock, "start");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("invalid xmbl-node config at {}", bad.display()))
            && err.contains("unknown field: bogus"),
        "{err}"
    );

    // Compute off: the control socket says so.
    let cfg = write_config(
        &root,
        "node-s",
        json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false }),
    );
    let sock = root.join("node-s/node.sock");
    let node = start(&cfg, &lock, &sock);
    let r = ask(&sock, json!({ "op": "compute_capacity" })).unwrap();
    assert_eq!(
        r["error"],
        json!("no compute slots on this node (roles.compute with compute_slots.slot_mem_mb > 0)")
    );
    assert_eq!(
        ok(&sock, json!({ "op": "xsc" }))["compute"]["enabled"],
        json!(false)
    );
    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_dials_bootstrap_peers_and_connect() {
    let root = scratch("boot");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false });
    let (lock_a, lock_b) = (root.join("a.lock"), root.join("b.lock"));
    let cfg_a = write_config(&root, "a", roles.clone());
    let sock_a = root.join("a/node.sock");
    let a = start(&cfg_a, &lock_a, &sock_a);
    let st_a = ok(&sock_a, json!({ "op": "status" }));
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();

    // b is configured with a as its bootstrap peer (its own identity dir, its own lock).
    let mut cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "b", roles.clone())).unwrap(),
    )
    .unwrap();
    cfg["identity_path"] = json!(root.join("keys-b/identity.json").display().to_string());
    cfg["bootstrap_peers"] = json!([addr_a]);
    let cfg_b = root.join("b.json");
    std::fs::write(&cfg_b, cfg.to_string()).unwrap();
    let sock_b = root.join("b/node.sock");
    let b = start(&cfg_b, &lock_b, &sock_b);
    let st_b = ok(&sock_b, json!({ "op": "status" }));
    assert_ne!(st_a["peer_id"], st_b["peer_id"]);
    let until = Instant::now() + Duration::from_secs(15);
    let mut peers = json!([]);
    while Instant::now() < until {
        peers = ok(&sock_a, json!({ "op": "peers" }))["peers"].clone();
        if peers.as_array().unwrap().contains(&st_b["peer_id"]) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        peers.as_array().unwrap().contains(&st_b["peer_id"]),
        "a sees b after b's bootstrap dial: {peers}"
    );
    assert!(ok(&sock_b, json!({ "op": "peers" }))["peers"]
        .as_array()
        .unwrap()
        .contains(&st_a["peer_id"]));

    // The connect op dials a multiaddr; a bad one is an error, not a hang.
    assert_eq!(
        ok(&sock_b, json!({ "op": "connect", "address": addr_a }))["address"],
        json!(addr_a)
    );
    assert_eq!(
        ask(
            &sock_b,
            json!({ "op": "connect", "address": "not-an-addr" })
        )
        .unwrap()["ok"],
        json!(false)
    );

    for (cfg, lock, n) in [(&cfg_b, &lock_b, b), (&cfg_a, &lock_a, a)] {
        assert_eq!(run(cfg, lock, "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(1)), Some(0));
    }
    let _ = std::fs::remove_dir_all(&root);
}
