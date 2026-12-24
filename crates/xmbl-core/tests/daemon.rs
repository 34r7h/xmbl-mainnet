//! The `xmbl-node` binary end to end: start it on temp dirs with its own machine lock, ask its control socket, lease
//! compute and store shards on it over libp2p from a Rust client, stop it, and start it again on the same data.
#![cfg(all(feature = "net", unix))]

use futures::executor::block_on;
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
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
        .env_remove("XMBL_ALLOW_COLOCATED_NODES")
        .env_remove("XMBL_RELAY_SERVER")
        // A test node dials only what its test names, never the published seeds, and runs the consensus and tx TTL
        // its test asks for (each test that wants v2 or another TTL sets it after this).
        .env("XMBL_BOOTSTRAP_PEERS", "")
        .env("XPC_CONSENSUS_V2", "0")
        .env("XPC_TX_TTL_MS", "60000");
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
    start_cmd(node_cmd(cfg, lock, "start"), sock)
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
    // The version proof, in the JS node's shape: `versions.core` and the running code's digest (the binary's sha256).
    let exe = std::fs::read(BIN).unwrap();
    let digest: String = <sha2::Sha256 as sha2::Digest>::digest(&exe)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        st["versions"]["core"],
        json!(env!("CARGO_PKG_VERSION")),
        "{st}"
    );
    assert_eq!(
        st["versions"]["storage-compute"],
        json!(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        st["build"],
        json!(digest),
        "status.build is the binary's sha256"
    );
    assert!(st["validations"].is_array(), "{st}");
    let rel = ok(&sock, json!({ "op": "release" }));
    assert_eq!(rel["versions"], st["versions"]);
    assert_eq!(rel["build"]["digest"], json!(digest), "{rel}");
    assert_eq!(rel["suspended"], Value::Null);
    assert_eq!(ok(&sock, json!({ "op": "roles" }))["roles"], roles);
    let addrs = ok(&sock, json!({ "op": "addrs" }));
    let addr = addrs["addrs"][0].as_str().unwrap().to_string();
    assert!(
        addr.contains("/tcp/") && addr.ends_with(&format!("/p2p/{peer_id}")),
        "{addr}"
    );
    // The `/ws` listen address is listened on too.
    assert!(
        addrs["addrs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().ends_with(&format!("/ws/p2p/{peer_id}"))),
        "{addrs}"
    );
    let cap = ok(&sock, json!({ "op": "compute_capacity" }));
    assert_eq!(cap["totalSlots"], json!(4), "{cap}");
    assert_eq!(cap["leases"], json!([]));
    // The data dir's disk, as statvfs reads it here, and whether /dev/kvm opens for this user.
    let (_, total) = xmbl_storage_compute::host_memory::disk_bytes(&dir).unwrap();
    assert_eq!(cap["diskTotalBytes"], json!(total), "{cap}");
    let free = cap["diskFreeBytes"].as_u64().unwrap();
    assert!(free > 0 && free <= total, "{cap}");
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    assert_eq!(cap["kvm"], json!(kvm), "{cap}");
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
    // A peer reads the same host facts in the `cap` reply.
    assert_eq!(found[0]["diskTotalBytes"], json!(total), "{found:?}");
    assert!(found[0]["diskFreeBytes"].is_u64(), "{found:?}");
    assert_eq!(found[0]["kvm"], json!(kvm), "{found:?}");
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
        json!({ "storage": true, "compute": false, "contracts": true }),
    );
    let out = run(&cfg, &lock, "start");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(
            "roles.contracts requires roles.compute — the ComputeRuntime is the sandbox contracts execute in"
        ),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!lock.exists(), "a refused start released the lock");
    assert!(!root.join("node-v/node.pid").exists());

    // validate and lead need an identity to validate and lead as
    let cfg = write_config(
        &root,
        "node-l",
        json!({ "storage": false, "compute": false, "validate": true, "lead": true }),
    );
    let out = run(&cfg, &lock, "start");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("roles.validate and roles.lead need a keystore record"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!lock.exists(), "a refused start released the lock");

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
    // a runs the circuit relay server (roles.relay); b, which dials it, reserves a slot on it.
    let mut relay_roles = roles.clone();
    relay_roles["relay"] = json!(true);
    let cfg_a = write_config(&root, "a", relay_roles);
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

    // b reserved on a: it now advertises a/p2p-circuit/p2p/b, which any peer can dial to reach it through a.
    let circuit = format!(
        "/p2p/{}/p2p-circuit/p2p/{}",
        st_a["peer_id"].as_str().unwrap(),
        st_b["peer_id"].as_str().unwrap()
    );
    let until = Instant::now() + Duration::from_secs(15);
    let mut addrs_b = json!([]);
    while Instant::now() < until {
        addrs_b = ok(&sock_b, json!({ "op": "addrs" }))["addrs"].clone();
        if addrs_b
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().ends_with(&circuit))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        addrs_b
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().ends_with(&circuit)),
        "b reserved on the roles.relay node a: {addrs_b}"
    );
    assert!(
        !ok(&sock_a, json!({ "op": "addrs" }))["addrs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().contains("/p2p-circuit")),
        "a found no relay to reserve on"
    );

    // settlement_chains needs no role; the contract ops answer as the JS node does with roles.contracts off.
    let chains = ok(&sock_a, json!({ "op": "settlement_chains" }));
    assert_eq!(chains["chains"], json!(["evm", "bitcoin", "solana", "sui"]));
    assert_eq!(chains["enforced_by"], json!("xmbl-seal"));
    for op in [
        "contracts",
        "contract_deploy",
        "contract_call",
        "settlement_seal",
    ] {
        assert_eq!(
            ask(&sock_a, json!({ "op": op })).unwrap(),
            json!({ "ok": false, "error": "contracts role not enabled (roles.contracts, which also requires roles.compute)" }),
            "{op}"
        );
    }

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

/// The JS gossip peer (tests/js_gossip.mjs), or `None` when node or the monorepo packages are missing — a failure
/// under XMBL_INTEROP_REQUIRED=1.
fn js_gossip_peer() -> Option<PathBuf> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = here.join("../..");
    let ok = root.join("packages/consensus/src/gossip.js").exists()
        && root.join("node_modules/libp2p").exists()
        && Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    if ok {
        return Some(here.join("tests/js_gossip.mjs"));
    }
    if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
        panic!("XMBL_INTEROP_REQUIRED=1 but node or the monorepo packages are missing");
    }
    eprintln!("skipping: node or the monorepo packages are missing");
    None
}

struct JsGossip {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    ready: Value,
    seq: u64,
}

impl JsGossip {
    fn spawn(script: &Path, address: &str) -> JsGossip {
        Self::spawn_with(script, address, &[])
    }

    fn spawn_with(script: &Path, address: &str, env: &[(&str, &str)]) -> JsGossip {
        use std::io::BufRead;
        let mut child = Command::new("node")
            .arg(script)
            .env("JS_ADDRESS", address)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = loop {
            let l = lines.next().expect("js peer exited").unwrap();
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                if v["ready"] == json!(true) {
                    break v;
                }
            }
        };
        JsGossip {
            child,
            stdin,
            lines,
            ready,
            seq: 0,
        }
    }

    fn call(&mut self, mut req: Value) -> Value {
        use std::io::Write;
        self.seq += 1;
        req["seq"] = json!(self.seq);
        writeln!(self.stdin, "{req}").unwrap();
        loop {
            let l = self.lines.next().expect("js peer exited").unwrap();
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                if v["seq"] == json!(self.seq) {
                    assert_eq!(v["ok"], json!(true), "{req} -> {v}");
                    return v["result"].clone();
                }
            }
        }
    }
}

impl Drop for JsGossip {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn js_address(public_key_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(public_key_bytes);
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    format!("xmb{}", &hex[..40])
}

#[test]
fn daemon_and_a_js_node_hear_each_others_presence() {
    let Some(script) = js_gossip_peer() else {
        return;
    };
    let root = scratch("gsp");
    let lock = root.join("a.lock");
    // The keystore record the JS node reads at identity_path; only its public half is read here.
    let rust_addr = js_address(b"RUST-PK");
    let id = root.join("keys/agent-r/xmbl.json");
    std::fs::create_dir_all(id.parent().unwrap()).unwrap();
    std::fs::write(
        &id,
        json!({ "address": rust_addr, "public_key": "UlVTVC1QSw==", "secret_key_encrypted": "not read" })
            .to_string(),
    )
    .unwrap();
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "a", roles)).unwrap())
            .unwrap();
    cfg["identity_path"] = json!(id.display().to_string());
    let cfg_path = root.join("a.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let sock = root.join("a/node.sock");
    let node = start(&cfg_path, &lock, &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "status" }))["address"],
        json!(rust_addr)
    );
    let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let p = ok(&sock, json!({ "op": "presence" }));
    assert_eq!(
        (p["announcing"].clone(), p["live"].clone()),
        (json!(true), json!(0))
    );

    let js_addr = js_address(b"JS-PK");
    let mut js = JsGossip::spawn(&script, &js_addr);
    assert_eq!(js.ready["address"], json!(js_addr));
    js.call(json!({ "cmd": "connect", "addr": addr }));

    // Rust hears JS: its address, roles and caps, and the version it states.
    let until = Instant::now() + Duration::from_secs(20);
    let mut p = json!({});
    while Instant::now() < until {
        p = ok(&sock, json!({ "op": "presence" }));
        if p["peers"][&js_addr].is_object() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let e = &p["peers"][&js_addr];
    assert_eq!(e["roles"]["validate"], json!(true), "{p}");
    assert_eq!(e["roles"]["lead"], json!(true));
    assert_eq!(e["caps"], json!(["batch"]));
    assert_eq!(e["version"], json!("0.1.31"));
    assert_eq!(e["publicKey"], json!("SlMtUEs="));
    assert_eq!(
        (p["live"].clone(), p["batch_ok"].clone()),
        (json!(1), json!(true))
    );
    // Where to dial it: the peer id that signed its presence, and the addresses identify listed for that peer id (a
    // JS presence states neither).
    let js_peer = js.ready["peer"].as_str().unwrap().to_string();
    let js_addrs: Vec<String> = js.ready["addrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            let a = a.as_str().unwrap();
            if a.contains("/p2p/") {
                a.to_string()
            } else {
                format!("{a}/p2p/{js_peer}")
            }
        })
        .collect();
    assert!(!js_addrs.is_empty());
    let has_all = |p: &Value| {
        let got = p["peers"][&js_addr]["multiaddrs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        js_addrs.iter().all(|a| got.contains(&json!(a)))
    };
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until && !has_all(&p) {
        std::thread::sleep(Duration::from_millis(200));
        p = ok(&sock, json!({ "op": "presence" }));
    }
    assert_eq!(p["peers"][&js_addr]["peerId"], json!(js_peer), "{p}");
    assert!(has_all(&p), "{js_addrs:?} in {p}");

    // JS hears Rust, through the real ConsensusGossip: the Rust node's roles, its key, caps ["batch"] (so JS peers
    // keep batching), and no version (a JS node would take a newer one for an @xmbl/core release to fetch).
    let until = Instant::now() + Duration::from_secs(20);
    let mut reg = json!({});
    while Instant::now() < until {
        reg = js.call(json!({ "cmd": "registry" }));
        if reg[&rust_addr].is_object() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let r = &reg[&rust_addr];
    assert_eq!(r["roles"]["storage"], json!(true), "{reg}");
    assert_eq!(r["roles"]["compute"], json!(true));
    assert_eq!(r["roles"]["validate"], json!(false));
    assert_eq!(r["roles"]["lead"], json!(false));
    assert_eq!(r["publicKey"], json!("UlVTVC1QSw=="));
    assert_eq!(r["caps"], json!(["batch"]));
    assert_eq!(
        (r["version"].clone(), r["seen"].clone()),
        (Value::Null, Value::Null)
    );
    assert_eq!(reg.as_object().unwrap().len(), 1);
    // The Rust presence on the wire states its peer id and the addresses it listens on.
    let rust_peer = ok(&sock, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let raw = js.call(json!({ "cmd": "raw_presence", "address": rust_addr }));
    assert_eq!(raw["peerId"], json!(rust_peer), "{raw}");
    assert!(
        raw["multiaddrs"].as_array().unwrap().contains(&json!(addr)),
        "{addr} in {raw}"
    );
    // ...its failure domain and what it offers: the shard store's disk_mb and the compute slots it leases (the same
    // total compute_capacity reports), and what it is built as, which is no `version`.
    let total = ok(&sock, json!({ "op": "compute_capacity" }))["totalSlots"].clone();
    assert!(total.as_u64().is_some_and(|t| t > 0), "{total}");
    assert_eq!(raw["failureDomain"], json!("rack-a"), "{raw}");
    assert_eq!(
        raw["resourceCaps"],
        json!({ "disk_mb": 64, "slots": total })
    );
    assert_eq!(
        (
            raw["implementation"].clone(),
            raw["implementation_version"].clone()
        ),
        (json!("rust"), json!(env!("CARGO_PKG_VERSION")))
    );
    assert!(raw.get("version").is_none(), "{raw}");
    assert_eq!(js.call(json!({ "cmd": "can_batch" })), json!(true));
    // JS core's validation-leader selection over that registry: the Rust node (lead false) is never a leader.
    assert_eq!(js.call(json!({ "cmd": "live_leads" })), json!([js_addr]));

    // A presence that lies about where it is: the stated peer id is ignored (the signer's stands), an address for
    // another peer id is dropped, and one with no peer id is kept as the signer's.
    // It also states a failure domain and resource caps, which the registry carries as stated.
    js.call(json!({ "cmd": "set_extra", "fields": { "peerId": rust_peer,
        "multiaddrs": ["/ip4/10.9.9.9/tcp/9", format!("/ip4/10.8.8.8/tcp/8/p2p/{rust_peer}")],
        "failureDomain": "dc-2", "resourceCaps": { "disk_mb": 512, "slots": 3, "cpus": 8 } } }));
    let stated = json!(format!("/ip4/10.9.9.9/tcp/9/p2p/{js_peer}"));
    let until = Instant::now() + Duration::from_secs(10);
    let mut p = json!({});
    while Instant::now() < until {
        p = ok(&sock, json!({ "op": "presence" }));
        if p["peers"][&js_addr]["multiaddrs"]
            .as_array()
            .is_some_and(|a| a.contains(&stated))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let e = &p["peers"][&js_addr];
    assert!(e["multiaddrs"].as_array().unwrap().contains(&stated), "{p}");
    assert_eq!(
        e["multiaddrs"][0], stated,
        "stated addresses come first: {p}"
    );
    assert_eq!(e["peerId"], json!(js_peer));
    assert!(!e["multiaddrs"].to_string().contains("10.8.8.8"), "{p}");
    assert!(has_all(&p), "identify's addresses stay: {p}");
    assert_eq!(e["failureDomain"], json!("dc-2"), "{p}");
    assert_eq!(e["resourceCaps"], json!({ "disk_mb": 512, "slots": 3 }));
    assert_eq!(
        (
            e["implementation"].clone(),
            e["implementationVersion"].clone()
        ),
        (Value::Null, Value::Null)
    );

    // Another node announcing the Rust node's address: the Rust node stops announcing, names the peer, and JS stops
    // hearing it (that entry's lastSeen no longer moves; JS does not hear its own impostor broadcasts).
    js.call(json!({ "cmd": "impersonate", "address": rust_addr }));
    let until = Instant::now() + Duration::from_secs(10);
    let mut p = json!({});
    while Instant::now() < until {
        p = ok(&sock, json!({ "op": "presence" }));
        if p["announcing"] == json!(false) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(p["announcing"], json!(false), "{p}");
    assert_eq!(p["address_conflict"]["peer"], js.ready["peer"]);
    assert!(
        p["peers"][&rust_addr].is_null(),
        "its own address is not a peer: {p}"
    );
    std::thread::sleep(Duration::from_millis(1000));
    let before = js.call(json!({ "cmd": "registry" }))[&rust_addr]["lastSeen"].clone();
    std::thread::sleep(Duration::from_millis(6000));
    let after = js.call(json!({ "cmd": "registry" }))[&rust_addr]["lastSeen"].clone();
    assert!(before.is_u64());
    assert_eq!(
        after, before,
        "no Rust presence in 6 s (it announced every 4 s before)"
    );
    js.call(json!({ "cmd": "quit" }));
    assert_eq!(run(&cfg_path, &lock, "stop").status.code(), Some(0));
    assert_eq!(node.exit_code(Duration::from_secs(2)), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// tests/js_mayo.mjs of xmbl-identity: the JS keystore and signer.
fn js_identity() -> Option<JsIdentity> {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../xmbl-identity/tests/js_mayo.mjs");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ok = root.join("packages/identity/mayo-cube/mayo.wasm").exists()
        && Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    if !ok {
        if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
            panic!("XMBL_INTEROP_REQUIRED=1 but node or the monorepo packages are missing");
        }
        eprintln!("skipping: node or the monorepo packages are missing");
        return None;
    }
    let mut child = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "js exited before ready"
        );
        if serde_json::from_str::<Value>(&line).is_ok_and(|v| v["ready"] == json!(true)) {
            break;
        }
    }
    Some(JsIdentity {
        child,
        stdin,
        out,
        seq: 0,
    })
}

struct JsIdentity {
    child: Child,
    stdin: std::process::ChildStdin,
    out: BufReader<std::process::ChildStdout>,
    seq: u64,
}

impl JsIdentity {
    fn call(&mut self, mut req: Value) -> Value {
        self.seq += 1;
        req["id"] = json!(self.seq);
        writeln!(self.stdin, "{req}").unwrap();
        loop {
            let mut line = String::new();
            assert!(self.out.read_line(&mut line).unwrap() > 0, "js exited");
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v["id"] == json!(self.seq) {
                    assert_eq!(v["ok"], json!(true), "js {req}: {v}");
                    return v;
                }
            }
        }
    }
}

impl Drop for JsIdentity {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A node started with no keystore record and no master key on the box mints both as the JS node's
/// `ensureIdentityAtPath` would (create-once, 0600), signs and announces as that identity, and the JS keystore opens
/// the record and signs with it. A restart keeps the identity; a record missing a field is never overwritten.
#[test]
fn daemon_mints_its_identity_as_the_js_keystore_would() {
    use std::os::unix::fs::PermissionsExt;
    let Some(mut js) = js_identity() else { return };
    let root = scratch("mint");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "m", roles)).unwrap())
            .unwrap();
    let id = root.join("agents/agent-m/xmbl.json");
    cfg["identity_path"] = json!(id.display().to_string());
    let cfg_path = root.join("m.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let sock = root.join("m/node.sock");
    let cmd = || {
        let mut c = node_cmd(&cfg_path, &root.join("m.lock"), "start");
        c.env("HOME", &root)
            .env_remove("HANDOFF_XMBL_MASTER_KEY")
            .env_remove("XMBL_MASTER_KEY");
        c
    };
    // A box with no master key gets one under ~/.xmbl, never under ~/.handoff.
    let kf = root.join(".xmbl/keys/xmbl-master.key");
    assert!(!kf.exists() && !id.exists());

    let run = start_cmd(cmd(), &sock);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&kf), mode(&id)), (0o600, 0o600));
    let rec: Value = serde_json::from_str(&std::fs::read_to_string(&id).unwrap()).unwrap();
    let keys: Vec<&str> = rec
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "version",
            "agent_id",
            "address",
            "public_key",
            "secret_key_encrypted",
            "created_at"
        ]
    );
    assert_eq!(rec["agent_id"], json!("agent-m"));
    assert_eq!(rec["secret_key_encrypted"]["alg"], json!("AES-256-GCM"));
    let s = ok(&sock, json!({ "op": "signing" }));
    assert_eq!(s["can_sign"], json!(true), "{s}");
    assert_eq!(s["address"], rec["address"]);
    let st = ok(&sock, json!({ "op": "status" }));
    assert_eq!(st["address"], rec["address"]);
    assert_eq!(
        ok(&sock, json!({ "op": "presence" }))["announcing"],
        json!(true)
    );
    let ch = ok(&sock, json!({ "op": "chain" }));
    assert!(xmbl_identity::mayo::verify_b64(
        ch["stmt"].as_str().unwrap().as_bytes(),
        ch["sig"].as_str().unwrap(),
        rec["public_key"].as_str().unwrap()
    ));
    drop(run);

    // The JS keystore opens it under the master key the node created, and what it signs the record's key verifies.
    let master: String =
        xmbl_identity::keystore::decode_master_key(&std::fs::read_to_string(&kf).unwrap())
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
    let before = std::fs::read(&id).unwrap();
    let j = js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
    assert_eq!(
        std::fs::read(&id).unwrap(),
        before,
        "the JS keystore left it as it was"
    );
    assert_eq!(
        (&j["address"], &j["publicKey"]),
        (&rec["address"], &rec["public_key"])
    );
    let msg = b64(b"minted in rust");
    let sig = js.call(json!({ "op": "sign", "msg": msg, "sk": j["privateKey"] }));
    assert!(xmbl_identity::mayo::verify_b64(
        b"minted in rust",
        sig["sig"].as_str().unwrap(),
        rec["public_key"].as_str().unwrap()
    ));

    // A restart is the same identity: nothing is minted twice.
    let key_before = std::fs::read(&kf).unwrap();
    let run = start_cmd(cmd(), &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "status" }))["address"],
        rec["address"]
    );
    drop(run);
    assert_eq!(std::fs::read(&id).unwrap(), before);
    assert_eq!(std::fs::read(&kf).unwrap(), key_before);

    // ensure_identity_at_path refuses a record missing a field, and leaves it as it was.
    let broken = root.join("agents/agent-b/xmbl.json");
    std::fs::create_dir_all(broken.parent().unwrap()).unwrap();
    std::fs::write(&broken, r#"{"address":"xmb0","public_key":""}"#).unwrap();
    let e = xmbl_identity::keystore::ensure_identity_at_path(&broken, Some(&kf), "t").unwrap_err();
    assert!(e.contains("missing fields"), "{e}");
    assert_eq!(
        std::fs::read_to_string(&broken).unwrap(),
        r#"{"address":"xmb0","public_key":""}"#
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_signs_as_the_identity_the_js_keystore_made() {
    let Some(mut js) = js_identity() else { return };
    let root = scratch("sig");
    let master = "5a".repeat(32);
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false });
    // A node: its record, made by the JS keystore under `master`, and a config naming it.
    let mut node = |name: &str, extra: Value| -> (PathBuf, PathBuf, PathBuf, Value) {
        let id = root.join(format!("keys/{name}/xmbl.json"));
        let made = js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
        let mut cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(write_config(&root, name, roles.clone())).unwrap(),
        )
        .unwrap();
        cfg["identity_path"] = json!(id.display().to_string());
        for (k, v) in extra.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let p = root.join(format!("{name}.json"));
        std::fs::write(&p, cfg.to_string()).unwrap();
        (p, id, root.join(format!("{name}/node.sock")), made)
    };
    // The daemon never sees this machine's real master key: HOME is the scratch dir.
    let cmd = |cfg: &Path, lock: &str, key: Option<&str>| {
        let mut c = node_cmd(cfg, &root.join(lock), "start");
        c.env("HOME", &root)
            .env_remove("HANDOFF_XMBL_MASTER_KEY")
            .env_remove("XMBL_MASTER_KEY");
        if let Some(k) = key {
            c.env("HANDOFF_XMBL_MASTER_KEY", k);
        }
        c
    };

    // Under the right master key it signs as the JS identity.
    let (cfg, _, sock, made) = node("agent-s", json!({}));
    let run = start_cmd(cmd(&cfg, "s.lock", Some(&master)), &sock);
    let s = ok(&sock, json!({ "op": "signing" }));
    assert_eq!(
        (
            s["can_sign"].clone(),
            s["keypair_consistent"].clone(),
            s["address_consistent"].clone(),
            s["holds_secret"].clone()
        ),
        (json!(true), json!(true), json!(true), json!(true)),
        "{s}"
    );
    assert_eq!(s["address"], made["address"]);
    let st = ok(&sock, json!({ "op": "status" }));
    assert_eq!(st["address"], made["address"]);
    assert_eq!(st["signing"]["can_sign"], json!(true));
    // `chain` carries the statement the broker checks (verifyChainClaim): v 1, this node's address, a fresh ts,
    // signed with the key that address derives from.
    let ch = ok(&sock, json!({ "op": "chain" }));
    let (stmt, sig, pk) = (
        ch["stmt"].as_str().unwrap(),
        ch["sig"].as_str().unwrap(),
        ch["pk"].as_str().unwrap(),
    );
    assert!(
        xmbl_identity::mayo::verify_b64(stmt.as_bytes(), sig, pk),
        "{ch}"
    );
    let claim: Value = serde_json::from_str(stmt).unwrap();
    assert_eq!(claim["v"], json!(1));
    assert_eq!(claim["node_address"], made["address"]);
    assert_eq!(
        json!(xmbl_identity::address_of(pk).unwrap().0),
        made["address"]
    );
    assert_eq!(claim["state_root"], ch["state_root"]);
    assert_eq!(claim["height"], ch["cube_curve"]["blocks_persisted"]);
    assert!(claim["ts"].as_str().unwrap().ends_with('Z'), "{claim}");
    assert_eq!(claim["build"].as_str().map(str::len), Some(64), "{claim}");
    drop(run);

    // From the master key file under HOME, with no env (where the JS keystore keeps it).
    let kf = root.join(".handoff/keys/xmbl-master.key");
    std::fs::create_dir_all(kf.parent().unwrap()).unwrap();
    std::fs::write(&kf, format!("{master}\n")).unwrap();
    let (cfg, _, sock, _) = node("agent-p", json!({}));
    let run = start_cmd(cmd(&cfg, "p.lock", None), &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "signing" }))["can_sign"],
        json!(true)
    );
    drop(run);
    std::fs::remove_file(&kf).unwrap();

    // From xmbl's own place under HOME, and from XMBL_MASTER_KEY with no file at all.
    let kf = root.join(".xmbl/keys/xmbl-master.key");
    std::fs::create_dir_all(kf.parent().unwrap()).unwrap();
    std::fs::write(&kf, format!("{master}\n")).unwrap();
    let (cfg, _, sock, _) = node("agent-x", json!({}));
    let run = start_cmd(cmd(&cfg, "x.lock", None), &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "signing" }))["can_sign"],
        json!(true)
    );
    drop(run);
    std::fs::remove_file(&kf).unwrap();
    let (cfg, _, sock, _) = node("agent-e", json!({}));
    let mut c = cmd(&cfg, "e.lock", Some(&"11".repeat(32)));
    c.env("XMBL_MASTER_KEY", &master);
    let run = start_cmd(c, &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "signing" }))["can_sign"],
        json!(true),
        "XMBL_MASTER_KEY outranks the legacy HANDOFF_XMBL_MASTER_KEY"
    );
    drop(run);

    // Under another master key it cannot open the secret, and says so; it still serves.
    let (cfg, _, sock, _) = node("agent-w", json!({}));
    let run = start_cmd(cmd(&cfg, "w.lock", Some(&"11".repeat(32))), &sock);
    let s = ok(&sock, json!({ "op": "signing" }));
    assert_eq!(
        (s["can_sign"].clone(), s["holds_secret"].clone()),
        (json!(false), json!(false))
    );
    assert!(
        s["reason"].as_str().unwrap().contains("does not open"),
        "{s}"
    );
    drop(run);

    // With no master key anywhere it does not make one.
    let (cfg, _, sock, _) = node("agent-n", json!({}));
    let run = start_cmd(cmd(&cfg, "n.lock", None), &sock);
    let s = ok(&sock, json!({ "op": "signing" }));
    assert_eq!(s["can_sign"], json!(false));
    assert!(
        s["reason"].as_str().unwrap().contains("no master key"),
        "{s}"
    );
    assert!(!root.join(".handoff/xmbl-master.key").exists());
    assert!(!root.join(".handoff/keys/xmbl-master.key").exists());
    assert!(!root.join(".xmbl/keys/xmbl-master.key").exists());
    drop(run);

    // A record whose public_key is another keypair's: the secret opens, the probe does not verify.
    let (cfg, id, sock, _) = node("agent-m", json!({}));
    let other = js.call(json!({ "op": "keygen" }));
    let mut rec: Value = serde_json::from_str(&std::fs::read_to_string(&id).unwrap()).unwrap();
    rec["public_key"] = other["publicKey"].clone();
    std::fs::write(&id, rec.to_string()).unwrap();
    let run = start_cmd(cmd(&cfg, "m.lock", Some(&master)), &sock);
    let s = ok(&sock, json!({ "op": "signing" }));
    assert_eq!(
        (
            s["can_sign"].clone(),
            s["keypair_consistent"].clone(),
            s["address_consistent"].clone()
        ),
        (json!(false), json!(false), json!(false)),
        "{s}"
    );
    assert_eq!(s["address"], other["address"]);
    assert_eq!(
        ok(&sock, json!({ "op": "status" }))["address"],
        other["address"]
    );
    drop(run);
    let _ = std::fs::remove_dir_all(&root);
}

/// A node repairs the placement records it is handed: a holder that stops has its shard rebuilt on a fresh peer by
/// the node (epoch + 1, `placedBy` the node), the object still reads with a second holder gone, an older record is
/// refused, and untracking with `delete` drops the node's ref on the shard it placed. Tracked with the peers to
/// re-place on.
#[test]
fn daemon_repairs_tracked_placements() {
    repairs_tracked_placements("rep", true);
}

/// The same, tracked without `peers`: the node re-places on the storage peers it is connected to (these daemons
/// announce no presence, so connected is all it has).
#[test]
fn daemon_repairs_tracked_placements_without_peers() {
    repairs_tracked_placements("rpn", false);
}

fn repairs_tracked_placements(name: &str, with_peers: bool) {
    use xmbl_storage_compute::net::{Placement, PlacementOptions};
    let root = scratch(name);
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false, "relay": false });
    // Each node: its own root (so its own identity), lock and socket.
    let node = |name: &str| {
        let r = root.join(name);
        std::fs::create_dir_all(&r).unwrap();
        let cfg = write_config(&r, "d", roles.clone());
        (cfg, r.join("lock"), r.join("d/node.sock"))
    };
    let (cfg_a, lock_a, sock_a) = node("a");
    let mut cmd = node_cmd(&cfg_a, &lock_a, "start");
    cmd.env("XMBL_REPAIR_INTERVAL_MS", "300");
    let _a = start_cmd(cmd, &sock_a);
    let me = ok(&sock_a, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let holders: Vec<_> = ["h0", "h1", "h2", "h3"]
        .iter()
        .map(|n| {
            let (cfg, lock, sock) = node(n);
            let run = start(&cfg, &lock, &sock);
            let id = ok(&sock, json!({ "op": "status" }))["peer_id"]
                .as_str()
                .unwrap()
                .to_string();
            let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
                .as_str()
                .unwrap()
                .to_string();
            ok(&sock_a, json!({ "op": "connect", "address": addr }));
            (cfg, lock, sock, Some(run), id, addr)
        })
        .collect();
    let mut holders = holders;
    let ids: Vec<String> = holders.iter().map(|h| h.4.clone()).collect();
    let shards_on = |sock: &Path| {
        ok(sock, json!({ "op": "xsc" }))["storage"]["shards"]
            .as_u64()
            .unwrap()
    };

    // A client places a k=2, m=1 object on three of the four holders and hands the record to a.
    let client = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    for h in &holders {
        block_on(client.dial(h.5.parse().unwrap())).unwrap();
    }
    let place = || {
        Placement::new(
            ShardClient::new(client.clone()),
            PlacementOptions {
                k: 2,
                m: 1,
                peers: Some(ids.clone()),
                ..PlacementOptions::default()
            },
        )
        .unwrap()
    };
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).collect();
    let rt = client.runtime();
    let p = place();
    let d2 = data.clone();
    let record = block_on(rt.spawn(async move { p.put("obj-r", &d2, None).await }))
        .unwrap()
        .unwrap();
    let placed: Vec<String> = record["shards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["peer"].as_str().unwrap().to_string())
        .collect();
    let fresh = ids
        .iter()
        .position(|i| !placed.contains(i))
        .expect("one holder holds nothing");
    assert_eq!(shards_on(&holders[fresh].2), 0);
    let mut track = json!({ "op": "placement_track", "record": record, "after_ms": 300 });
    if with_peers {
        track["peers"] = json!(ids);
    }
    let t = ok(&sock_a, track);
    assert_eq!(
        (t["tracked"].clone(), t["by"].clone()),
        (json!(["obj-r"]), json!(me)),
        "{t}"
    );
    assert_eq!(ok(&sock_a, json!({ "op": "repair" }))["tracking"], json!(1));

    // The holder of shard 0 stops: a rebuilds shard 0 on the fresh holder.
    let gone = ids.iter().position(|i| *i == placed[0]).unwrap();
    assert_eq!(
        run(&holders[gone].0, &holders[gone].1, "stop")
            .status
            .code(),
        Some(0)
    );
    holders[gone].3.take();
    let until = Instant::now() + Duration::from_secs(30);
    let repaired = loop {
        let r = ok(
            &sock_a,
            json!({ "op": "placement_get", "objectId": "obj-r" }),
        )["records"]["obj-r"]
            .clone();
        if r["epoch"] == json!(2) {
            break r;
        }
        assert!(
            Instant::now() < until,
            "not repaired: {}",
            ok(&sock_a, json!({ "op": "repair" }))
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let s0 = &repaired["shards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["i"] == json!(0))
        .unwrap()
        .clone();
    assert_eq!(
        (s0["peer"].as_str().unwrap(), &s0["placedBy"]),
        (ids[fresh].as_str(), &json!(me)),
        "{repaired}"
    );
    assert_eq!(shards_on(&holders[fresh].2), 1);
    // The client's own (older) record no longer replaces a's.
    let t = ok(
        &sock_a,
        json!({ "op": "placement_track", "record": record }),
    );
    assert!(
        t["refused"][0]["error"].as_str().unwrap().contains("newer"),
        "{t}"
    );

    // A second original holder stops: the object still reads from the repaired record.
    let gone2 = ids.iter().position(|i| *i == placed[1]).unwrap();
    assert_eq!(
        run(&holders[gone2].0, &holders[gone2].1, "stop")
            .status
            .code(),
        Some(0)
    );
    holders[gone2].3.take();
    let p = place();
    let r2 = repaired.clone();
    assert_eq!(
        block_on(rt.spawn(async move { p.get(&r2).await }))
            .unwrap()
            .unwrap(),
        data
    );

    // Untrack with delete: a's ref on the shard it placed goes, and so does the shard.
    let u = ok(
        &sock_a,
        json!({ "op": "placement_untrack", "objectId": "obj-r", "delete": true }),
    );
    assert_eq!(
        (u["untracked"].clone(), u["deleted"][0]["deleted"].clone()),
        (json!(["obj-r"]), json!(1)),
        "{u}"
    );
    assert_eq!(shards_on(&holders[fresh].2), 0);
    assert_eq!(ok(&sock_a, json!({ "op": "repair" }))["tracking"], json!(0));
    let survivor = ids.iter().position(|i| *i == placed[2]).unwrap();
    let p = place();
    let del = block_on(rt.spawn(async move { p.delete(&record, None).await })).unwrap();
    assert_eq!(del["deleted"], json!(1), "{del}");
    assert_eq!(shards_on(&holders[survivor].2), 0);
    for h in holders.iter().filter(|h| h.3.is_some()) {
        assert_eq!(run(&h.0, &h.1, "stop").status.code(), Some(0));
    }
    assert_eq!(run(&cfg_a, &lock_a, "stop").status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// The repairing node is a holder and a candidate like any peer: a pass with nothing missing is clean, a lost shard
/// can be rebuilt onto the node itself, and a shard it holds is checked and read from its own store.
#[test]
fn daemon_repairs_onto_and_checks_itself() {
    use xmbl_storage_compute::net::{Placement, PlacementOptions};
    let root = scratch("rps");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false, "relay": false });
    let node = |name: &str| {
        let r = root.join(name);
        std::fs::create_dir_all(&r).unwrap();
        let cfg = write_config(&r, "d", roles.clone());
        (cfg, r.join("lock"), r.join("d/node.sock"))
    };
    let (cfg_a, lock_a, sock_a) = node("a");
    let mut cmd = node_cmd(&cfg_a, &lock_a, "start");
    cmd.env("XMBL_REPAIR_INTERVAL_MS", "300");
    let _a = start_cmd(cmd, &sock_a);
    let me = ok(&sock_a, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let mut hs: Vec<_> = ["h0", "h1"]
        .iter()
        .map(|n| {
            let (cfg, lock, sock) = node(n);
            let run = start(&cfg, &lock, &sock);
            let id = ok(&sock, json!({ "op": "status" }))["peer_id"]
                .as_str()
                .unwrap()
                .to_string();
            let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
                .as_str()
                .unwrap()
                .to_string();
            ok(&sock_a, json!({ "op": "connect", "address": addr }));
            (cfg, lock, sock, Some(run), id, addr)
        })
        .collect();
    let shards_on = |sock: &Path| {
        ok(sock, json!({ "op": "xsc" }))["storage"]["shards"]
            .as_u64()
            .unwrap()
    };
    let client = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    for a in [&addr_a, &hs[0].5, &hs[1].5] {
        block_on(client.dial(a.parse().unwrap())).unwrap();
    }
    let rt = client.runtime();
    let place = |peers: Vec<String>| {
        Placement::new(
            ShardClient::new(client.clone()),
            PlacementOptions {
                k: 1,
                m: 1,
                peers: Some(peers),
                ..PlacementOptions::default()
            },
        )
        .unwrap()
    };
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 13 % 251) as u8).collect();
    let (p, d2) = (place(vec![hs[0].4.clone(), hs[1].4.clone()]), data.clone());
    let record = block_on(rt.spawn(async move { p.put("obj-s", &d2, None).await }))
        .unwrap()
        .unwrap();
    let all = vec![me.clone(), hs[0].4.clone(), hs[1].4.clone()];
    ok(
        &sock_a,
        json!({ "op": "placement_track", "record": record, "after_ms": 300, "peers": all }),
    );
    let clean = |sock: &Path| {
        let r = ok(sock, json!({ "op": "repair", "now": true, "after_ms": 0 }));
        assert_eq!(
            (r["errors"].clone(), r["reports"][0]["missing"].clone()),
            (json!(0), json!(0)),
            "{r}"
        );
    };
    clean(&sock_a);

    // h0 stops: the only fresh peer is a itself, so a rebuilds the shard into its own store.
    let s_h0 = record["shards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["peer"] == json!(hs[0].4))
        .unwrap()["i"]
        .clone();
    assert_eq!(shards_on(&sock_a), 0);
    assert_eq!(run(&hs[0].0, &hs[0].1, "stop").status.code(), Some(0));
    hs[0].3.take();
    let until = Instant::now() + Duration::from_secs(30);
    let repaired = loop {
        let r = ok(
            &sock_a,
            json!({ "op": "placement_get", "objectId": "obj-s" }),
        )["records"]["obj-s"]
            .clone();
        if r["epoch"] == json!(2) {
            break r;
        }
        assert!(
            Instant::now() < until,
            "not repaired: {}",
            ok(&sock_a, json!({ "op": "repair" }))
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let s = repaired["shards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["i"] == s_h0)
        .unwrap()
        .clone();
    assert_eq!(
        (s["peer"].clone(), s["placedBy"].clone()),
        (json!(me), json!(me)),
        "{repaired}"
    );
    assert_eq!(shards_on(&sock_a), 1);
    // a now holds a shard of the record: its own check of it finds it.
    clean(&sock_a);

    // h1 stops too: the object reads from a alone.
    assert_eq!(run(&hs[1].0, &hs[1].1, "stop").status.code(), Some(0));
    hs[1].3.take();
    let (p, r2) = (place(all.clone()), repaired.clone());
    assert_eq!(
        block_on(rt.spawn(async move { p.get(&r2).await }))
            .unwrap()
            .unwrap(),
        data
    );

    let u = ok(
        &sock_a,
        json!({ "op": "placement_untrack", "objectId": "obj-s", "delete": true }),
    );
    assert_eq!(u["deleted"][0]["deleted"], json!(1), "{u}");
    assert_eq!(shards_on(&sock_a), 0);
    assert_eq!(run(&cfg_a, &lock_a, "stop").status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A ref the node holds on a shard it no longer lists is dropped once the holder is back: a shard the node placed
/// moves twice (the holder it left was down), and a holder is down when the record is untracked with `delete`.
#[test]
fn daemon_drops_orphan_refs() {
    use xmbl_storage_compute::net::{Placement, PlacementOptions};
    type Holder = (PathBuf, PathBuf, PathBuf, Option<Running>, String, String);
    let root = scratch("rpo");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false, "relay": false });
    let node = |name: &str| {
        let r = root.join(name);
        std::fs::create_dir_all(&r).unwrap();
        let cfg = write_config(&r, "d", roles.clone());
        (cfg, r.join("lock"), r.join("d/node.sock"))
    };
    let (cfg_a, lock_a, sock_a) = node("a");
    let mut cmd = node_cmd(&cfg_a, &lock_a, "start");
    cmd.env("XMBL_REPAIR_INTERVAL_MS", "300");
    let _a = start_cmd(cmd, &sock_a);
    let me = ok(&sock_a, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let addr_of = |sock: &Path| {
        ok(sock, json!({ "op": "addrs" }))["addrs"][0]
            .as_str()
            .unwrap()
            .to_string()
    };
    let mut hs: Vec<_> = ["h0", "h1", "h2", "h3"]
        .iter()
        .map(|n| {
            let (cfg, lock, sock) = node(n);
            let run = start(&cfg, &lock, &sock);
            let id = ok(&sock, json!({ "op": "status" }))["peer_id"]
                .as_str()
                .unwrap()
                .to_string();
            let addr = addr_of(&sock);
            ok(&sock_a, json!({ "op": "connect", "address": addr }));
            (cfg, lock, sock, Some(run), id, addr)
        })
        .collect();
    let ids: Vec<String> = hs.iter().map(|h| h.4.clone()).collect();
    let at = |peer: &Value| ids.iter().position(|i| json!(i) == *peer).unwrap();
    let shards_on = |sock: &Path| {
        ok(sock, json!({ "op": "xsc" }))["storage"]["shards"]
            .as_u64()
            .unwrap()
    };
    let orphans = || ok(&sock_a, json!({ "op": "repair" }))["orphans"].clone();
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let until = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(
                Instant::now() < until,
                "{what}: {}",
                ok(&sock_a, json!({ "op": "repair" }))
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let get = || {
        ok(
            &sock_a,
            json!({ "op": "placement_get", "objectId": "obj-o" }),
        )["records"]["obj-o"]
            .clone()
    };
    let shard0 = |r: &Value| {
        r["shards"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["i"] == json!(0))
            .unwrap()
            .clone()
    };
    let client = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    for h in &hs {
        block_on(client.dial(h.5.parse().unwrap())).unwrap();
    }
    let p = Placement::new(
        ShardClient::new(client.clone()),
        PlacementOptions {
            k: 1,
            m: 1,
            peers: Some(ids.clone()),
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 11 % 251) as u8).collect();
    let record = block_on(
        client
            .runtime()
            .spawn(async move { p.put("obj-o", &data, None).await }),
    )
    .unwrap()
    .unwrap();
    ok(
        &sock_a,
        json!({ "op": "placement_track", "record": record, "after_ms": 300, "peers": ids }),
    );
    let stop = |hs: &mut [Holder], n: usize| {
        assert_eq!(run(&hs[n].0, &hs[n].1, "stop").status.code(), Some(0));
        hs[n].3.take();
    };
    let restart = |hs: &mut [Holder], n: usize| {
        hs[n].3 = Some(start(&hs[n].0, &hs[n].1, &hs[n].2));
        let addr = addr_of(&hs[n].2);
        ok(&sock_a, json!({ "op": "connect", "address": addr }));
    };

    // Shard 0's holder stops: a rebuilds it on f1. f1 stops: a rebuilds it on f2, and its ref on f1 is an orphan.
    stop(&mut hs, at(&shard0(&record)["peer"]));
    wait("first move", &|| get()["epoch"] == json!(2));
    let f1 = at(&shard0(&get())["peer"]);
    assert_eq!(shard0(&get())["placedBy"], json!(me));
    assert_eq!(shards_on(&hs[f1].2), 1);
    stop(&mut hs, f1);
    wait("second move", &|| get()["epoch"] == json!(3));
    let f2 = at(&shard0(&get())["peer"]);
    assert_ne!(f1, f2);
    let o = orphans();
    assert_eq!(
        (o.as_array().unwrap().len(), o[0]["peer"].clone()),
        (1, json!(ids[f1])),
        "{o}"
    );

    // f1 comes back with the shard still in its store: the next pass drops a's ref, and the shard goes.
    restart(&mut hs, f1);
    wait("f1 orphan dropped", &|| shards_on(&hs[f1].2) == 0);
    wait("orphan list empty", &|| orphans() == json!([]));

    // f2 is down when the record is untracked with delete: its ref is an orphan until f2 is back.
    stop(&mut hs, f2);
    let u = ok(
        &sock_a,
        json!({ "op": "placement_untrack", "objectId": "obj-o", "delete": true }),
    );
    assert_eq!(u["untracked"], json!(["obj-o"]), "{u}");
    let o = orphans();
    assert_eq!(
        (o.as_array().unwrap().len(), o[0]["peer"].clone()),
        (1, json!(ids[f2])),
        "{o}"
    );
    restart(&mut hs, f2);
    wait("f2 orphan dropped", &|| shards_on(&hs[f2].2) == 0);
    wait("orphan list empty", &|| orphans() == json!([]));
    for h in hs.iter().filter(|h| h.3.is_some()) {
        assert_eq!(run(&h.0, &h.1, "stop").status.code(), Some(0));
    }
    assert_eq!(run(&cfg_a, &lock_a, "stop").status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_admits_writers_granted_by_its_authorities() {
    use xmbl_storage_compute::writer_grant::WriterGrant;
    let root = scratch("grant");
    let lock = root.join("machine.lock");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false, "relay": false });
    let cfg = write_config(&root, "node-g", roles);
    let cp = Keypair::generate_ed25519();
    let cp_id = cp.public().to_peer_id().to_string();
    let mut c: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    c["storage_writers"] = json!(["12D3KooWsomeoneElse"]);
    c["storage_writer_authorities"] = json!([cp_id]);
    std::fs::write(&cfg, c.to_string()).unwrap();
    let sock = root.join("node-g/node.sock");
    let node = start(&cfg, &lock, &sock);
    let xsc = ok(&sock, json!({ "op": "xsc" }));
    assert_eq!(
        xsc["storage"]["writer_authorities"],
        json!([cp_id]),
        "{xsc}"
    );
    let peer_id = ok(&sock, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();

    let client = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    block_on(client.dial(addr.parse().unwrap())).unwrap();
    let shards = ShardClient::new(client.clone());
    let put = |s: &ShardClient| {
        block_on(s.push_shard(&peer_id, json!(0), vec![7u8; 2048], Map::new(), Some("box")))
    };
    let e = put(&shards).unwrap_err().to_string();
    assert!(e.contains("is not an allowed writer"), "{e}");
    let shards = shards
        .with_grant(WriterGrant::sign(&cp, &client.peer_id().to_string(), now() + 60_000).unwrap());
    let id = put(&shards).expect("granted put");
    assert_eq!(
        ok(&sock, json!({ "op": "xsc" }))["storage"]["shards"],
        json!(1)
    );
    let (_, back) = block_on(shards.fetch_shard(&peer_id, &id)).unwrap();
    assert_eq!(back, vec![7u8; 2048]);
    block_on(shards.unref_shard(&peer_id, &id, Some("box"))).expect("granted unref");
    assert_eq!(
        ok(&sock, json!({ "op": "xsc" }))["storage"]["shards"],
        json!(0)
    );

    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);
    // A malformed authorities field is refused at start.
    c["storage_writer_authorities"] = json!("not-a-list");
    std::fs::write(&cfg, c.to_string()).unwrap();
    let out = run(&cfg, &lock, "start");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("storage_writer_authorities"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    client.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Start the daemon under `sh`, which passes its own pid as `--ppid` and waits: the shell is the launcher.
fn start_under_shell(cfg: &Path, lock: &Path, sock: &Path) -> Running {
    let mut c = Command::new("sh");
    c.args([
        "-c",
        r#""$0" start --config "$1" --ppid $$ & wait"#,
        BIN,
        &cfg.display().to_string(),
    ])
    .env("XMBL_MACHINE_LOCK", lock)
    .env_remove("XMBL_ALLOW_COLOCATED_NODES")
    .env_remove("XMBL_RELAY_SERVER")
    // as node_cmd: a test node never dials the published seeds
    .env("XMBL_BOOTSTRAP_PEERS", "")
    .env("XPC_CONSENSUS_V2", "0")
    .env("XPC_TX_TTL_MS", "60000");
    start_cmd(c, sock)
}

fn gone_within(pid: i32, within: Duration) -> bool {
    let until = Instant::now() + within;
    while Instant::now() < until {
        // SAFETY: signal 0 only checks the pid.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn daemon_follows_its_launcher_unless_detached() {
    let root = scratch("ppid");
    let lock = root.join("machine.lock");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false });
    let cfg = write_config(&root, "node-p", roles);
    let sock = root.join("node-p/node.sock");

    // No --ppid: nothing to detach, which is a success for the caller.
    let node = start(&cfg, &lock, &sock);
    assert_eq!(
        ok(&sock, json!({ "op": "detach" })),
        json!({ "ok": true, "armed": false })
    );
    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);

    // The launcher dies: the node stops cleanly within a watch period or two.
    let shell = start_under_shell(&cfg, &lock, &sock);
    let pid = ok(&sock, json!({ "op": "status" }))["pid"]
        .as_i64()
        .unwrap() as i32;
    assert_ne!(pid, shell.pid as i32);
    unsafe { libc::kill(shell.pid as i32, libc::SIGKILL) };
    assert!(
        gone_within(pid, Duration::from_secs(10)),
        "the node outlived its launcher"
    );
    assert!(!root.join("node-p/node.pid").exists(), "a clean stop");
    assert!(!sock.exists(), "a clean stop");
    drop(shell);

    // Detached first: the node survives its launcher.
    let shell = start_under_shell(&cfg, &lock, &sock);
    let pid = ok(&sock, json!({ "op": "status" }))["pid"]
        .as_i64()
        .unwrap() as i32;
    assert_eq!(
        ok(&sock, json!({ "op": "detach" })),
        json!({ "ok": true, "armed": true, "was": shell.pid })
    );
    assert_eq!(
        ok(&sock, json!({ "op": "detach" })),
        json!({ "ok": true, "already": true })
    );
    unsafe { libc::kill(shell.pid as i32, libc::SIGKILL) };
    assert!(
        !gone_within(pid, Duration::from_secs(7)),
        "a detached node outlives its launcher"
    );
    ok(&sock, json!({ "op": "status" }));
    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    assert!(gone_within(pid, Duration::from_secs(5)));
    drop(shell);
    let _ = std::fs::remove_dir_all(&root);
}

fn anchors(n: usize, tag: &str) -> Vec<Value> {
    (0..n)
        .map(|i| json!({ "event": "task.created", "hash": format!("{tag}{i}"), "ts": i, "xid": format!("x-{tag}{i}") }))
        .collect()
}

/// The root a state machine holds after a canonical rebuild of `set`, computed here on its own store.
fn canonical_root(dir: &Path, set: &[Value]) -> String {
    let (mut p, _) = xmbl_state_machine::persist::PersistentStateMachine::open(dir, 4).unwrap();
    p.rebuild_from_canonical(&Value::Array(set.to_vec()), 1.0);
    let root = p.get_state_root();
    p.close().unwrap();
    root
}

/// The ledger ops the coordinator sends: `ledger_capabilities` vetoes a wipe, `apply_canonical` makes the tree the
/// canonical set less the durably evicted rows (and leaves the block store alone), a repeat answers `unchanged`,
/// one write at a time (a second set is refused `busy`, the same set joins, `chain` answers the settled reading
/// marked `during_write`), `apply_backfill` reads the block rows, `state_tree` reads the tree, `evict` removes keys
/// from both stores for good, and the tree and the evicted set are the same after a restart. A malformed stored
/// canonical cursor is deleted at boot.
/// The seeded anchor row's content key.
const BLK: &str = "task:872737ae8121bc1b984efcbd5f7931d3822326351a30518a018c4c502b95c533";

#[test]
fn daemon_answers_the_coordinators_ledger_ops() {
    let root = scratch("ldg");
    let lock = root.join("l.lock");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false });
    let cfg = write_config(&root, "n", roles);
    let sock = root.join("n/node.sock");
    // The ledger store as a JS node left it: one evicted anchor, one block row, a canonical cursor.
    {
        let lp = root.join("n/ledger");
        std::fs::create_dir_all(&lp).unwrap();
        let mut db = rusty_leveldb::DB::open(
            &lp,
            rusty_leveldb::Options {
                compressor: 1,
                ..rusty_leveldb::Options::default()
            },
        )
        .unwrap();
        db.put(b"evicted:task.created:c1", br#"{"reason":"test","at":1}"#)
            .unwrap();
        // a typed anchor row (an untyped one is deleted at boot, as the JS ledger does)
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../xmbl-cubic-ledger/tests/vectors/ledger.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let row = v["seed"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r[0] == json!("block:a7d87331fee259c0"))
            .unwrap()[1]
            .as_str()
            .unwrap()
            .to_string();
        db.put(b"block:a7d87331fee259c0", row.as_bytes()).unwrap();
        db.put(
            b"canon:cursor",
            br#"{"gen":"g","seq":3,"root":"r","at":"t","canon_n":3}"#,
        )
        .unwrap();
        db.close().unwrap();
    }
    // Every ledger write holds the lock 1.5 s first, so the second write below meets a running one.
    let mut cmd = node_cmd(&cfg, &lock, "start");
    cmd.env("XMBL_LEDGER_WRITE_HOLD_MS", "1500");
    let run = start_cmd(cmd, &sock);

    let caps = ok(&sock, json!({ "op": "ledger_capabilities" }));
    assert_eq!(
        caps["capabilities"]["rescues_non_anchor_blocks"],
        json!(true),
        "{caps}"
    );
    assert_eq!(caps["capabilities"]["appends_canonical"], json!(true));
    assert_eq!(caps["capabilities"]["requires_typed_anchors"], json!(true));
    assert_eq!(caps["capabilities"]["canon_digest"], json!("v1"));
    assert_eq!(
        caps["canon_cursor"],
        Value::Null,
        "the malformed stored cursor is refused: {caps}"
    );
    assert_eq!(caps["writing"], Value::Null);
    assert_eq!(caps["versions"]["state-machine"], caps["version"]);

    let c0 = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(c0["cube_curve"]["blocks_persisted"], json!(1), "{c0}");
    assert_eq!(c0["cube_curve"]["cubes_persisted"], json!(0));
    assert_eq!(c0["tx_count"], json!(0));
    assert!(c0.get("stmt").is_none(), "no identity, no signature: {c0}");

    let e = ask(&sock, json!({ "op": "apply_canonical", "anchors": [] })).unwrap();
    assert_eq!(
        (e["ok"].clone(), e["error"].clone()),
        (json!(false), json!("apply_canonical requires anchors[]"))
    );

    let set = anchors(3, "c");
    let r = ok(&sock, json!({ "op": "apply_canonical", "anchors": set }));
    let kept: Vec<Value> = set
        .iter()
        .filter(|a| a["hash"] != json!("c1"))
        .cloned()
        .collect();
    let want = canonical_root(&root.join("ref"), &kept);
    assert_eq!(
        (
            r["evicted_skipped"].clone(),
            r["applied"].clone(),
            r["state_root"].clone()
        ),
        (json!(1), json!(2), json!(want)),
        "{r}"
    );
    assert_eq!(r["state_root_before"], c0["state_root"]);
    let again = ok(&sock, json!({ "op": "apply_canonical", "anchors": set }));
    assert_eq!(again["unchanged"], json!(true), "{again}");
    assert_eq!(again["state_root"], json!(want));
    let c1 = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(c1["state_root"], json!(want));
    assert_eq!(
        c1["cube_curve"]["blocks_persisted"],
        json!(1),
        "the block store is untouched: {c1}"
    );

    let shape = ok(&sock, json!({ "op": "state_tree" }));
    assert_eq!(shape["total_keys"], json!(2), "{shape}");
    assert_eq!(shape["root"], json!(want));
    let key = ok(
        &sock,
        json!({ "op": "state_tree", "key": "anchor:task.created:c0" }),
    );
    assert_eq!(
        (key["mode"].clone(), key["present"].clone()),
        (json!("key"), json!(true)),
        "{key}"
    );
    let gone = ask(
        &sock,
        json!({ "op": "state_tree", "key": "anchor:task.created:c1" }),
    )
    .unwrap();
    assert_eq!(gone["present"], json!(false), "{gone}");

    // One write at a time: a large set holds the lock while a second set is refused and the same set joins.
    let big = anchors(8000, "z");
    let (s1, s2, b1, b2) = (sock.clone(), sock.clone(), big.clone(), big.clone());
    let first = std::thread::spawn(move || {
        ask(&s1, json!({ "op": "apply_canonical", "anchors": b1 })).unwrap()
    });
    let until = Instant::now() + Duration::from_secs(20);
    while ok(&sock, json!({ "op": "ledger_capabilities" }))["writing"].is_null() {
        assert!(Instant::now() < until, "the write never showed as running");
        std::thread::sleep(Duration::from_millis(5));
    }
    let joined = std::thread::spawn(move || {
        ask(&s2, json!({ "op": "apply_canonical", "anchors": b2 })).unwrap()
    });
    let busy = ask(
        &sock,
        json!({ "op": "apply_canonical", "anchors": anchors(2, "q") }),
    )
    .unwrap();
    let during = ok(&sock, json!({ "op": "chain" }));
    let (first, joined) = (first.join().unwrap(), joined.join().unwrap());
    assert_eq!(
        (
            busy["ok"].clone(),
            busy["busy"].clone(),
            busy["running"].clone()
        ),
        (json!(false), json!(true), json!("apply_canonical")),
        "{busy}"
    );
    assert_eq!(
        during["during_write"]["op"],
        json!("apply_canonical"),
        "{during}"
    );
    assert_eq!(
        during["state_root"],
        json!(want),
        "the settled reading, not a half-written tree"
    );
    assert_eq!(first["applied"], json!(8000), "{first}");
    // The JS VerkleStateTree's root for these 8000 keys (`anchor:task.created:z<i>` -> `{ts: i}`).
    assert_eq!(
        first["state_root"],
        json!("7af5528e52b90b7cb7bb12c72ca8d12156d760ed7aec8bed0700351943c7ba4a")
    );
    assert_eq!(joined, first);

    let bf = ok(&sock, json!({ "op": "apply_backfill" }));
    assert_eq!(
        (bf["scanned"].clone(), bf["failed"].clone()),
        (json!(1), json!(0)),
        "{bf}"
    );
    assert_eq!(bf["state_root_before"], first["state_root"]);
    assert_eq!(
        ok(&sock, json!({ "op": "chain" }))["state_root"],
        bf["state_root"]
    );

    // evict: the coordinator's xop channel opens on `evict_op`.
    assert_eq!(caps["capabilities"]["evict_op"], json!(true));
    assert_eq!(
        caps["capabilities"]["eviction_survives_rebuild"],
        json!(true)
    );
    let e = ask(&sock, json!({ "op": "evict" })).unwrap();
    assert_eq!(
        (e["ok"].clone(), e["error"].clone()),
        (
            json!(false),
            json!("evict requires keys[] (anchor:<event>:<hash> or <event>:<hash>)")
        )
    );
    let many: Vec<String> = (0..501).map(|i| format!("task.created:m{i}")).collect();
    let e = ask(&sock, json!({ "op": "evict", "keys": many })).unwrap();
    assert_eq!(
        e["error"],
        json!("evict capped at 500 keys per call (got 501)")
    );
    let ev = ok(
        &sock,
        json!({ "op": "evict", "keys": [BLK, "anchor:task.created:z0", 42], "reason": "bad" }),
    );
    assert_eq!(
        (
            ev["requested"].clone(),
            ev["evicted"].clone(),
            ev["blocks_deleted"].clone(),
            ev["state_keys_present"].clone(),
            ev["root_moved"].clone()
        ),
        (json!(3), json!(2), json!(1), json!(2), json!(true)),
        "{ev}"
    );
    assert_eq!(ev["state_root_before"], bf["state_root"]);
    assert_eq!(
        ev["keys"][0],
        json!({ "key": BLK, "content_key": BLK,
                "state_key": format!("anchor:{BLK}"), "evicted": true, "block_deleted": 1, "was_present": true })
    );
    assert_eq!(ev["keys"][1]["content_key"], json!("task.created:z0"));
    assert_eq!(ev["keys"][1]["block_deleted"], json!(0));
    assert_eq!(ev["keys"][2]["error"], json!("not a key"));
    // The same tree minus those two keys, built from scratch.
    assert_eq!(
        ev["state_root"],
        json!(canonical_root(&root.join("ref3"), &big[1..]))
    );
    let c2 = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(c2["state_root"], ev["state_root"]);
    assert_eq!(c2["cube_curve"]["blocks_persisted"], json!(0), "{c2}");
    let after = ev["state_root"].clone();

    // The tree and the evicted set are on disk: a restart reads back the same root and still refuses z0.
    let out = run_stop(&cfg, &lock);
    assert!(out.status.success(), "{out:?}");
    drop(run);
    let run = start(&cfg, &lock, &sock);
    assert_eq!(ok(&sock, json!({ "op": "chain" }))["state_root"], after);
    let r = ok(
        &sock,
        json!({ "op": "apply_canonical", "anchors": anchors(2, "z") }),
    );
    assert_eq!(
        (r["evicted_skipped"].clone(), r["applied"].clone()),
        (json!(1), json!(1)),
        "{r}"
    );
    assert_eq!(
        r["state_root"],
        json!(canonical_root(&root.join("ref2"), &anchors(2, "z")[1..]))
    );
    let _ = run_stop(&cfg, &lock);
    drop(run);
    let mut db = rusty_leveldb::DB::open(
        root.join("n/ledger"),
        rusty_leveldb::Options {
            compressor: 1,
            ..rusty_leveldb::Options::default()
        },
    )
    .unwrap();
    let row: Value =
        serde_json::from_slice(&db.get(format!("evicted:{BLK}").as_bytes()).unwrap()).unwrap();
    assert_eq!(row["reason"], json!("bad"));
    assert!(db.get(b"block:a7d87331fee259c0").is_none());
    assert!(
        db.get(b"canon:cursor").is_none(),
        "the refused cursor row is deleted"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// The canonical rows the ledger vectors chain (seq 1..9, typed, string ts), and the roots after 3 and 9 rows.
fn canon_rows() -> (Vec<Value>, String, String) {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../xmbl-cubic-ledger/tests/vectors/ledger.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let run = v["canon"]["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == json!("whole"))
        .unwrap()
        .clone();
    let tail = v["canon"]["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == json!("tail"))
        .unwrap()
        .clone();
    (
        run["rows"].as_array().unwrap().clone(),
        tail["prev"].as_str().unwrap().to_string(),
        run["out"]["root"].as_str().unwrap().to_string(),
    )
}

/// `rebuild_ledger` and `append_canonical`, as the coordinator drives them: a full set with a numbering rebuilds
/// the block store (keeping the rows that are not anchors) and takes the cursor, a repeat answers `unchanged`,
/// every delta that does not extend exactly the held set answers `reset` (or `stale`) and moves nothing, a
/// matching delta extends both stores and the cursor, the cursor comes back after a restart, and a set that
/// would empty the chain is refused and drops the cursor.
#[test]
fn daemon_rebuilds_and_appends_the_canonical_set() {
    let root = scratch("can");
    let lock = root.join("l.lock");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false });
    let cfg = write_config(&root, "n", roles);
    let sock = root.join("n/node.sock");
    let (rows, r3, r9) = canon_rows();
    assert_eq!(rows.len(), 9);
    // A block row that is not an anchor, as a JS node left it.
    let keep_id = "96fa077d603a00e8";
    {
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../xmbl-cubic-ledger/tests/vectors/ledger.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let row = v["seed"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r[0] == json!(format!("block:{keep_id}")))
            .unwrap()[1]
            .as_str()
            .unwrap()
            .to_string();
        let lp = root.join("n/ledger");
        std::fs::create_dir_all(&lp).unwrap();
        let mut db = rusty_leveldb::DB::open(
            &lp,
            rusty_leveldb::Options {
                compressor: 1,
                ..rusty_leveldb::Options::default()
            },
        )
        .unwrap();
        db.put(format!("block:{keep_id}").as_bytes(), row.as_bytes())
            .unwrap();
        db.close().unwrap();
    }
    let run = start(&cfg, &lock, &sock);
    let caps = ok(&sock, json!({ "op": "ledger_capabilities" }));
    assert_eq!(caps["canon_cursor"], Value::Null, "{caps}");

    let base = json!({ "op": "append_canonical", "gen": "g1", "since": 3, "prev_root": r3, "to_seq": 9,
                       "to_root": r9, "anchors": rows[3..].to_vec() });
    let reset = |req: Value, reason: &str| {
        let r = ask(&sock, req.clone()).unwrap();
        assert_eq!(
            (r["ok"].clone(), r["reset"].clone(), r["reason"].clone()),
            (json!(false), json!(true), json!(reason)),
            "{req} -> {r}"
        );
        assert_eq!(
            r["error"],
            json!(format!(
                "append refused: {reason} — send the full set (rebuild_ledger with gen and root)"
            ))
        );
        r
    };
    reset(
        base.clone(),
        "this node holds no canonical cursor (no full rebuild with a numbering since it booted)",
    );

    let e = ask(&sock, json!({ "op": "rebuild_ledger", "anchors": [] })).unwrap();
    assert_eq!(e["error"], json!("rebuild_ledger requires anchors[]"));
    let full =
        json!({ "op": "rebuild_ledger", "gen": "g1", "root": r3, "anchors": rows[..3].to_vec() });
    let r = ok(&sock, full.clone());
    let want3 = canonical_root(&root.join("ref3"), &rows[..3]);
    assert_eq!(
        (
            r["anchors"].clone(),
            r["preserved"].clone(),
            r["wiped"].clone(),
            r["blocks"].clone(),
            r["state_root"].clone(),
            r["canon_cursor_stored"].clone()
        ),
        (
            json!(3),
            json!(1),
            json!(1),
            json!(4),
            json!(want3),
            json!(true)
        ),
        "{r}"
    );
    assert_eq!(
        (
            r["canon_cursor"]["gen"].clone(),
            r["canon_cursor"]["seq"].clone(),
            r["canon_cursor"]["root"].clone()
        ),
        (json!("g1"), json!(3), json!(r3))
    );
    let again = ok(&sock, full.clone());
    assert_eq!(again["unchanged"], json!(true), "{again}");
    assert_eq!(again["canon_cursor"]["seq"], json!(3));
    assert_eq!(again["canon_cursor_stored"], json!(true));
    // a set whose rows do not chain to the root named rebuilds but takes no cursor
    let wrong = ok(
        &sock,
        json!({ "op": "rebuild_ledger", "gen": "g1", "root": r9, "anchors": rows[..3].to_vec() }),
    );
    assert_eq!(wrong["unchanged"], json!(true), "{wrong}");
    assert_eq!(wrong["canon_cursor"]["seq"], json!(3), "{wrong}");
    let held = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(held["canon_cursor"]["seq"], json!(3), "{held}");

    let with = |k: &str, v: Value| {
        let mut r = base.clone();
        r[k] = v;
        r
    };
    reset(
        with("gen", json!("g2")),
        "gen g2 is not the numbering this node holds (g1)",
    );
    reset(
        with("since", json!(-1)),
        "since must be a non-negative integer",
    );
    reset(
        with("since", json!("x")),
        "since must be a non-negative integer",
    );
    reset(
        with("since", json!(5)),
        "since 5 is past this node's cursor 3 — the rows between are missing",
    );
    let stale = ask(&sock, with("since", json!(1))).unwrap();
    assert_eq!(
        (
            stale["ok"].clone(),
            stale["stale"].clone(),
            stale["reason"].clone(),
            stale["error"].clone()
        ),
        (
            json!(false),
            json!(true),
            json!("since 1 is behind this node's cursor 3"),
            json!("stale delta: this node is at seq 3")
        ),
        "{stale}"
    );
    let mut held_req = with("since", json!(0));
    held_req["to_seq"] = json!(3);
    held_req["to_root"] = json!(r3.to_uppercase());
    let same = ok(&sock, held_req);
    assert_eq!(
        (
            same["unchanged"].clone(),
            same["appended"].clone(),
            same["canon_cursor"]["seq"].clone()
        ),
        (json!(true), json!(0), json!(3))
    );
    reset(
        with("prev_root", json!("ab")),
        "prev_root is not the root this node holds",
    );
    reset(
        with("anchors", json!(rows[4..].to_vec())),
        "row 0 carries seq 5 where 4 was expected",
    );
    reset(
        with("to_root", json!("0".repeat(64))),
        &format!(
            "the delta's rows chain to {}…, not to_root 0000000000000000…",
            &r9[..16]
        ),
    );
    let r = reset(
        with("to_seq", json!(8)),
        "to_seq 8 does not match the 6 row(s) sent",
    );
    assert_eq!(
        r["canon_cursor"]["seq"],
        json!(3),
        "a refused delta moves nothing"
    );

    let a = ok(&sock, base.clone());
    let want9 = canonical_root(&root.join("ref9"), &rows);
    assert_eq!(
        (
            a["appended"].clone(),
            a["state_root"].clone(),
            a["canon_cursor"]["seq"].clone(),
            a["canon_cursor"]["root"].clone(),
            a["canon_cursor_stored"].clone()
        ),
        (json!(6), json!(want9), json!(9), json!(r9), json!(true)),
        "{a}"
    );
    let c = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(c["state_root"], json!(want9));
    assert_eq!(c["canon_cursor"]["seq"], json!(9), "{c}");
    assert_eq!(
        c["cube_curve"]["blocks_in_memory"],
        json!(10),
        "9 anchors and the kept row: {c}"
    );
    let retry = ok(&sock, base.clone());
    assert_eq!(retry["unchanged"], json!(true), "{retry}");

    // The cursor is stored with both stores: a restart takes it back.
    assert!(run_stop(&cfg, &lock).status.success());
    drop(run);
    let run = start(&cfg, &lock, &sock);
    let caps = ok(&sock, json!({ "op": "ledger_capabilities" }));
    assert_eq!(
        (
            caps["canon_cursor"]["gen"].clone(),
            caps["canon_cursor"]["seq"].clone(),
            caps["canon_cursor"]["root"].clone()
        ),
        (json!("g1"), json!(9), json!(r9)),
        "{caps}"
    );
    assert_eq!(
        ok(&sock, json!({ "op": "chain" }))["state_root"],
        json!(want9)
    );

    // A set that would empty the chain is refused, and the cursor goes with it.
    let untyped: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut r = r.clone();
            r.as_object_mut().unwrap().remove("xid");
            r
        })
        .collect();
    let no = ask(
        &sock,
        json!({ "op": "rebuild_ledger", "gen": "g1", "anchors": untyped }),
    )
    .unwrap();
    assert_eq!(
        (
            no["ok"].clone(),
            no["refused"].clone(),
            no["untyped"].clone()
        ),
        (json!(false), json!("would-empty-the-chain"), json!(9)),
        "{no}"
    );
    assert!(no["error"]
        .as_str()
        .unwrap()
        .starts_with("refusing to rebuild"));
    let caps = ok(&sock, json!({ "op": "ledger_capabilities" }));
    assert_eq!(caps["canon_cursor"], Value::Null, "{caps}");
    let _ = run_stop(&cfg, &lock);
    drop(run);
    let mut db = rusty_leveldb::DB::open(
        root.join("n/ledger"),
        rusty_leveldb::Options {
            compressor: 1,
            ..rusty_leveldb::Options::default()
        },
    )
    .unwrap();
    assert!(
        db.get(format!("block:{keep_id}").as_bytes()).is_some(),
        "the row that is not an anchor survives"
    );
    assert!(db.get(b"canon:cursor").is_none());
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

fn run_stop(cfg: &Path, lock: &Path) -> Output {
    run(cfg, lock, "stop")
}

/// Poll `chain` on `sock` until `done` holds of it, or `secs` pass; the last reading.
fn chain_until(sock: &Path, secs: u64, done: impl Fn(&Value) -> bool) -> Value {
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        let ch = ok(sock, json!({ "op": "chain" }));
        if done(&ch) || Instant::now() > until {
            return ch;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The transaction pipeline the coordinator drives: `submit_tx` and `submit_batch` admit node-authored txs
/// (micromined with this node as `from`, then signed) and a tx that carries its own xid (signed as it is), with the
/// JS replies and error strings; the validation worker validates them, the lead finalizes and seals them (nine
/// blocks a face), and `chain` reports the mempool, the validations and the sealed faces. The mempool survives a
/// restart, and a second node bootstrapped to the first hears its raw txs.
#[test]
fn daemon_validates_leads_and_seals_submitted_txs() {
    let Some(mut js) = js_identity() else { return };
    let root = scratch("cons");
    let master = "5a".repeat(32);
    let roles = json!({ "storage": false, "compute": false, "validate": true, "lead": true, "contracts": false });
    let mut node = |name: &str, extra: Value| -> (PathBuf, PathBuf, Value) {
        let id = root.join(format!("keys/{name}/xmbl.json"));
        let made = js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
        let mut cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(write_config(&root, name, roles.clone())).unwrap(),
        )
        .unwrap();
        cfg["identity_path"] = json!(id.display().to_string());
        for (k, v) in extra.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let p = root.join(format!("{name}.json"));
        std::fs::write(&p, cfg.to_string()).unwrap();
        (p, root.join(format!("{name}/node.sock")), made)
    };
    let cmd = |cfg: &Path, lock: &str| {
        let mut c = node_cmd(cfg, &root.join(lock), "start");
        c.env("HOME", &root)
            .env("HANDOFF_XMBL_MASTER_KEY", &master)
            .env("XMBL_MDNS", "0")
            .env("XZK_COMMIT", "1");
        c
    };
    let (cfg_a, sock_a, made_a) = node("agent-a", json!({}));
    let a = start_cmd(cmd(&cfg_a, "a.lock"), &sock_a);
    assert_eq!(
        ok(&sock_a, json!({ "op": "roles" }))["roles"]["lead"],
        json!(true)
    );

    // the error replies
    let r = ask(&sock_a, json!({ "op": "submit_tx", "params": {} })).unwrap();
    assert_eq!(
        r,
        json!({ "ok": false, "error": "submit_tx requires a tx object" })
    );
    let r = ask(&sock_a, json!({ "op": "submit_batch", "params": {} })).unwrap();
    assert_eq!(
        r,
        json!({ "ok": false, "error": "submit_batch requires params.txs[]" })
    );
    let many: Vec<Value> = (0..501)
        .map(|i| json!({ "type": "anchor", "n": i }))
        .collect();
    let r = ask(
        &sock_a,
        json!({ "op": "submit_batch", "params": { "txs": many } }),
    )
    .unwrap();
    assert_eq!(
        r["error"],
        json!("submit_batch capped at 500 txs per call (got 501)")
    );
    let r = ask(
        &sock_a,
        json!({ "op": "submit_tx", "params": { "tx": { "hash": "untyped" } } }),
    )
    .unwrap();
    assert_eq!(
        r["ok"],
        json!(false),
        "an untyped tx cannot be micromined: {r}"
    );

    // one tx by submit_tx, eight by submit_batch beside a non-object; the ninth fills a face
    let anchor = |i: usize| {
        use sha2::Digest;
        let hash: String = sha2::Sha256::digest(format!("cons-{i}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({ "type": "anchor", "event": "task.created", "hash": hash, "ts": i })
    };
    let r = ok(
        &sock_a,
        json!({ "op": "submit_tx", "params": { "tx": anchor(0) } }),
    );
    let first = r["tx_id"].as_str().unwrap().to_string();
    // a tx that carries its own xid is signed as it is
    let mined = xmbl_cubic_ledger::tx_validator::micromine_tx(&anchor(1)).unwrap();
    let mut txs: Vec<Value> = vec![mined, json!(5)];
    txs.extend((2..9).map(anchor));
    let r = ask(
        &sock_a,
        json!({ "op": "submit_batch", "params": { "txs": txs } }),
    )
    .unwrap();
    assert_eq!(
        (
            r["ok"].clone(),
            r["accepted"].clone(),
            r["failed"].clone(),
            r["total"].clone()
        ),
        (json!(false), json!(8), json!(1), json!(9)),
        "{r}"
    );
    assert_eq!(
        r["results"][1],
        json!({ "ok": false, "tx_id": null, "error": "not a tx object" })
    );
    let ids: Vec<String> = r["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["tx_id"].as_str().map(String::from))
        .collect();
    assert_eq!(ids.len(), 8);

    let ch = chain_until(&sock_a, 60, |c| {
        c["tx_count"].as_u64() >= Some(9)
            && c["cube_curve"]["validations_completed"].as_u64() >= Some(9)
    });
    assert!(
        ch["cube_curve"]["faces_sealed_since_boot"].as_u64() >= Some(1),
        "{ch}"
    );
    assert!(
        ch["cube_curve"]["blocks_persisted"].as_u64() >= Some(9),
        "{ch}"
    );
    assert!(ch["tx_count"].as_u64() >= Some(9), "{ch}");
    assert!(
        ch["cube_curve"]["validations_completed"].as_u64() >= Some(9),
        "{ch}"
    );
    assert!(ch["mempool"]["final"].as_u64() >= Some(9), "{ch}");
    let claim: Value = serde_json::from_str(ch["stmt"].as_str().unwrap()).unwrap();
    assert_eq!(claim["tx_count"], ch["tx_count"]);
    assert_eq!(
        claim["faces_sealed"],
        ch["cube_curve"]["faces_sealed_since_boot"]
    );
    assert!(claim["mempool"]["final"].is_u64(), "{claim}");
    let v = ok(&sock_a, json!({ "op": "validations" }));
    let seen: Vec<&str> = v["validations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["tx_id"].as_str())
        .collect();
    assert!(seen.contains(&first.as_str()), "{v}");
    assert_eq!(v["validations"][0]["validator"], made_a["address"]);
    // the status reply carries the same list, as the JS status does
    let st = ok(&sock_a, json!({ "op": "status" }));
    assert!(st["validations"].is_array(), "{st}");
    assert!(
        st["validations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["tx_id"].as_str() == Some(first.as_str())),
        "{st}"
    );

    // XZK_COMMIT=1: each sealed face is committed and proved off the ledger thread
    let faces = ch["cube_curve"]["faces_sealed_since_boot"]
        .as_u64()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(300);
    let mut zk = ok(&sock_a, json!({ "op": "zk" }));
    while Instant::now() < until && zk["count"].as_u64() < Some(faces) {
        std::thread::sleep(Duration::from_millis(500));
        zk = ok(&sock_a, json!({ "op": "zk" }));
    }
    assert_eq!(zk["enabled"], json!(true), "{zk}");
    assert_eq!(zk["count"].as_u64(), Some(faces), "{zk}");
    assert_eq!(zk["verified"], zk["count"], "{zk}");
    let rec = &zk["recent"][0];
    let keys: Vec<&str> = rec
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "faceIndex",
            "cubeId",
            "rootP",
            "rootC",
            "verified",
            "blocks",
            "at"
        ],
        "{rec}"
    );
    assert_eq!(rec["blocks"], json!(9), "{rec}");
    assert!(
        rec["cubeId"].as_str().unwrap().starts_with("cube#"),
        "{rec}"
    );
    assert_eq!(rec["rootP"].as_str().unwrap().len(), 64, "{rec}");
    let one = ok(&sock_a, json!({ "op": "zk", "limit": 1 }));
    assert_eq!(one["recent"].as_array().unwrap().len(), 1, "{one}");

    // the mempool is on disk: a restart on the same data restores it
    let tx_count = ch["tx_count"].clone();
    assert_eq!(
        run(&cfg_a, &root.join("a.lock"), "stop").status.code(),
        Some(0)
    );
    assert_eq!(a.exit_code(Duration::from_secs(5)), Some(0));
    let a = start_cmd(cmd(&cfg_a, "a.lock"), &sock_a);
    let ch = ok(&sock_a, json!({ "op": "chain" }));
    assert_eq!(ch["tx_count"], tx_count, "{ch}");
    // a face the boot replays was committed when it was sealed
    assert_eq!(
        ok(&sock_a, json!({ "op": "zk" })),
        json!({ "ok": true, "enabled": true, "count": 0, "verified": 0, "recent": [] })
    );
    assert!(
        ch["cube_curve"]["blocks_persisted"].as_u64() >= Some(9),
        "{ch}"
    );

    // a second node bootstrapped to the first hears the raw txs it submits
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let (cfg_b, sock_b, _) = node("agent-b", json!({ "bootstrap_peers": [addr_a] }));
    let b = start_cmd(cmd(&cfg_b, "b.lock"), &sock_b);
    let st_a = ok(&sock_a, json!({ "op": "status" }));
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until
        && !ok(&sock_b, json!({ "op": "peers" }))["peers"]
            .as_array()
            .unwrap()
            .contains(&st_a["peer_id"])
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    // floodsub needs the subscription exchanged before the publish
    std::thread::sleep(Duration::from_secs(2));
    let before = ok(&sock_a, json!({ "op": "chain" }))["mempool"]["raw"].clone();
    let mut heard = false;
    for i in 0..5 {
        let r = ok(
            &sock_b,
            json!({ "op": "submit_tx", "params": { "tx": anchor(100 + i) } }),
        );
        assert!(r["tx_id"].is_string(), "{r}");
        let ch = chain_until(&sock_a, 6, |c| c["tx_count"].as_u64() > tx_count.as_u64());
        if ch["tx_count"].as_u64() > tx_count.as_u64() {
            heard = true;
            break;
        }
    }
    assert!(heard, "a heard none of b's raw txs (raw before: {before})");
    for (cfg, lock, n) in [(&cfg_b, "b.lock", b), (&cfg_a, "a.lock", a)] {
        assert_eq!(run(cfg, &root.join(lock), "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(5)), Some(0));
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// The ledger's block rows (`block:` .. `block;`), read from the stopped node's LevelDB store.
fn block_txs(ledger_dir: &Path) -> Vec<Value> {
    use rusty_leveldb::{LdbIterator, Options, DB};
    let mut db = DB::open(ledger_dir, Options::default()).unwrap();
    let mut it = db.new_iter().unwrap();
    let mut out = Vec::new();
    while let Some((k, v)) = it.next() {
        let k = String::from_utf8_lossy(&k).to_string();
        if k.starts_with("block:") {
            if let Ok(row) = serde_json::from_slice::<Value>(&v) {
                out.push(row["tx"].clone());
            }
        }
    }
    out
}

/// `packages/core/contract-ops.test.mjs` against the Rust node: the role gate, deploy from LNG source and from raw
/// wasm, state persisted across calls in the node's own tree, deploy and call anchored as blocks, a revert applying
/// nothing, the refusals, the settlement seal, and every contract and its state footprint replayed after a restart.
#[test]
fn daemon_runs_contracts() {
    use xmbl_storage_compute::lng::{compile, CompileOpts};
    const COUNTER: &str = "~contract `C {\n  ~state { ~public { `count ~u256 0 } }\n  ~on `bump(`n ~u256) { `count = `count + `n; return `count }\n}";
    const REVERT: &str = "~contract `R {\n  ~state { ~public { `v ~u256 1 } }\n  ~on `boom(`d ~u256) { `v = 99; return `v / `d }\n}";
    const SIG: &str = "~contract `S {\n  ~state { ~public { `okd ~u256 0 } }\n  ~on `att() { `okd = `xmbl.mayo.verify('0b16212c3742'); return `okd }\n}";
    let root = scratch("xcl");
    let lock = root.join("machine.lock");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": true });
    let cfg = write_config(&root, "c", roles);
    let sock = root.join("c/node.sock");
    let node = start(&cfg, &lock, &sock);

    let root_at_boot = ok(&sock, json!({ "op": "contracts" }))["state_root"].clone();
    let dep = ok(
        &sock,
        json!({ "op": "contract_deploy", "lng_source": COUNTER, "slots": [0] }),
    );
    let id = dep["contract_id"].as_str().unwrap().to_string();
    assert!(id.starts_with("xc1_"), "{dep}");
    assert_eq!(dep["compiled_from_lng"], json!(true));
    assert!(
        dep["bytes"].as_u64().unwrap() > 0 && dep["coordinates"].is_object(),
        "{dep}"
    );
    assert_eq!(dep["anchored"], json!(true), "{dep}");
    assert!(
        dep["tx_id"].is_string() && dep["duplicate"] == json!(false),
        "{dep}"
    );
    let keys: Vec<&str> = dep
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "ok",
            "contract_id",
            "coordinates",
            "bytes",
            "compiled_from_lng",
            "state_root",
            "anchored",
            "tx_id",
            "duplicate"
        ]
    );

    let c1 = ok(
        &sock,
        json!({ "op": "contract_call", "contract_id": id, "method": "bump", "params": [5] }),
    );
    assert_eq!(c1["result"], json!("5"), "{c1}");
    assert!(!c1["write_set"].as_array().unwrap().is_empty(), "{c1}");
    assert_eq!(
        c1["writes"],
        json!(c1["write_set"].as_array().unwrap().len())
    );
    assert_eq!(c1["write_set"][0]["kind"], json!("bytes"));
    assert_eq!(c1["write_set"][0]["contract"], json!(id));
    assert!(
        c1["root_moved"] == json!(true) && c1["state_root"] != c1["state_root_before"],
        "{c1}"
    );
    assert_eq!(c1["anchored"], json!(true), "{c1}");
    let keys: Vec<&str> = c1.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "ok",
            "contract_id",
            "method",
            "result",
            "write_set",
            "writes",
            "frames",
            "coordinates",
            "utxo",
            "state_root_before",
            "state_root",
            "root_moved",
            "anchored",
            "tx_id",
            "duplicate"
        ]
    );
    let c2 = ok(
        &sock,
        json!({ "op": "contract_call", "contract_id": id, "method": "bump", "params": [2] }),
    );
    assert_eq!(
        c2["result"],
        json!("7"),
        "state persisted across calls: {c2}"
    );
    let root_now = ok(&sock, json!({ "op": "contracts" }))["state_root"].clone();
    assert_ne!(root_now, root_at_boot);
    assert_eq!(
        c2["state_root"], root_now,
        "the reported root is the node's own"
    );

    let listed = ok(&sock, json!({ "op": "contracts" }));
    assert_eq!(listed["count"], json!(1));
    assert_eq!(listed["contracts"][0]["contract_id"], json!(id));
    assert_eq!(listed["contracts"][0]["hosts"]["byteState"], json!(true));
    assert_eq!(listed["contracts"][0]["slots"], json!([0]));
    assert_eq!(listed["contracts"][0]["byte_keys"], json!(1));
    let caps = &listed["capabilities"];
    for k in [
        "contract_ops",
        "anchors_receipts",
        "replays_from_blocks",
        "staged_bigints_tagged",
    ] {
        assert_eq!(caps[k], json!(true), "{k}");
    }
    assert_eq!(caps["hosts"]["crypto"], json!("lng"));
    for h in ["zk", "he", "fhe", "air"] {
        assert_eq!(
            caps["hosts"][h],
            json!("wasm"),
            "{h}: carried as on a JS node"
        );
    }
    assert_eq!(caps["wasm_max_bytes"], json!(262144));

    // raw wasm: the same bytes place at the same content-addressed id
    let raw = compile(
        COUNTER,
        &CompileOpts {
            host_state: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b64 = {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in raw.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for (i, sh) in [18, 12, 6, 0].into_iter().enumerate() {
                s.push(if i <= c.len() {
                    A[(n >> sh) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        s
    };
    let dep_raw = ok(
        &sock,
        json!({ "op": "contract_deploy", "wasm": b64, "slots": [0] }),
    );
    assert_eq!(dep_raw["compiled_from_lng"], json!(false));
    assert_eq!(dep_raw["contract_id"], json!(id));
    // a repeat deployment is a new tx (its `ts` differs), anchored again, as on the JS node
    assert_eq!(dep_raw["anchored"], json!(true), "{dep_raw}");
    assert_eq!(dep_raw["duplicate"], json!(false), "{dep_raw}");

    // a revert applies nothing
    let dep_rev = ok(
        &sock,
        json!({ "op": "contract_deploy", "lng_source": REVERT, "slots": [0] }),
    );
    let before = ok(&sock, json!({ "op": "contracts" }))["state_root"].clone();
    let rev = ask(&sock, json!({ "op": "contract_call", "contract_id": dep_rev["contract_id"], "method": "boom", "params": [0] })).unwrap();
    assert!(
        rev["ok"] == json!(false) && rev["reverted"] == json!(true),
        "{rev}"
    );
    assert_eq!(rev["state_root"], before);
    assert_eq!(
        ok(&sock, json!({ "op": "contracts" }))["state_root"],
        before
    );
    ok(&sock, json!({ "op": "status" }));

    // refusals
    let err = |req: Value| {
        ask(&sock, req).unwrap()["error"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(
        err(json!({ "op": "contract_deploy" })),
        "contract_deploy requires wasm (base64) or lng_source"
    );
    assert_eq!(
        err(json!({ "op": "contract_call", "contract_id": id })),
        "contract_call requires contract_id and method"
    );
    assert!(err(
        json!({ "op": "contract_call", "contract_id": "deadbeef", "method": "bump", "params": [1] })
    )
    .contains("unknown contract"));
    assert!(
        err(json!({ "op": "contract_deploy", "lng_source": "this is not lng" }))
            .starts_with("lng compile failed: ")
    );
    assert_eq!(
        err(json!({ "op": "contract_deploy", "wasm": "A".repeat(409600) })),
        "contract module capped at 262144 bytes (got 307200) — a block carries these bytes to every node"
    );
    for flag in ["zk_host", "he_host", "fhe_host", "air_host"] {
        let r = ask(
            &sock,
            json!({ "op": "contract_deploy", "lng_source": COUNTER, flag: true }),
        )
        .unwrap();
        assert!(
            r["ok"] == json!(false) && r["error"].as_str().unwrap().contains("cannot reach"),
            "{r}"
        );
        assert_eq!(
            r["lng_backends"],
            json!(["hostState", "compose", "crypto", "utxo"])
        );
    }
    let sig = ok(
        &sock,
        json!({ "op": "contract_deploy", "lng_source": SIG, "crypto_host": true, "slots": [0] }),
    );
    let listed = ok(&sock, json!({ "op": "contracts" }));
    let row = listed["contracts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["contract_id"] == sig["contract_id"])
        .unwrap();
    assert_eq!(row["hosts"]["crypto"], json!(true));

    // settlement_seal: bound to a contract this node holds and a committed state key
    let n = xmbl_identity::settlement::MAINNET_N;
    let pk = json!({ "n": n, "q": 3329, "A": vec![vec![7; n]; n], "b": vec![11; n] });
    assert_eq!(
        err(json!({ "op": "settlement_seal", "chain": "doge" })),
        "settlement_seal requires a supported chain (evm, bitcoin, solana, sui)"
    );
    assert!(err(json!({ "op": "settlement_seal", "chain": "evm", "contract_id": "xc1_nope", "receiver": "R", "receiver_pk": pk }))
        .contains("does not hold contract xc1_nope"));
    assert_eq!(
        err(
            json!({ "op": "settlement_seal", "chain": "evm", "contract_id": id, "receiver": "R", "receiver_pk": pk, "state_key": "no:such" })
        ),
        "settlement_seal: no:such is not committed on this node — nothing authorized this payout"
    );
    let state_key =
        xmbl_storage_compute::xcl::byte_key(&id, c1["write_set"][0]["key"].as_str().unwrap());
    let seal = ask(
        &sock,
        json!({ "op": "settlement_seal", "chain": "evm", "contract_id": id, "receiver": "XMBLreceiver01",
                "receiver_pk": pk, "method": "bump", "amount": 7, "state_key": state_key }),
    )
    .unwrap();
    assert_eq!(seal["ok"], json!(true), "{seal}");
    assert!(
        seal["address"].as_str().unwrap().starts_with("0x"),
        "{seal}"
    );
    assert!(
        seal["envelope"].is_object() && seal["public_key"].is_string(),
        "{seal}"
    );
    assert_eq!(
        seal["authorization"],
        json!({ "contract": id, "method": "bump", "payout_id": null, "amount": "7", "asset": null, "state_key": state_key })
    );
    assert_eq!(seal["anchored"], json!(true), "{seal}");

    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);

    // anchored: one contract block per distinct deployment, one receipt per applied call
    let txs = block_txs(&root.join("c/ledger"));
    let deploys: Vec<&Value> = txs
        .iter()
        .filter(|t| t["type"] == json!("contract"))
        .collect();
    assert_eq!(deploys.len(), 4, "counter (twice), revert, sig");
    let counter = deploys
        .iter()
        .find(|t| t["contractHash"] == json!(id))
        .unwrap();
    assert_eq!(
        counter["bytecode"],
        json!(b64),
        "the anchored bytes are the bytes the node runs"
    );
    assert_eq!(counter["abi"]["slots"], json!([0]));
    let receipts: Vec<&Value> = txs
        .iter()
        .filter(|t| {
            t["type"] == json!("state_diff")
                && t["contractAddress"] == json!(id)
                && t["function"] == json!("bump")
        })
        .collect();
    assert_eq!(receipts.len(), 2, "one receipt per call");
    assert_eq!(receipts[0]["caller"], json!("0"));
    assert!(!receipts[0]["args"]["writes"].as_array().unwrap().is_empty());

    // replay after a restart: the contracts and their state footprint come back, and state reads through
    let node = start(&cfg, &lock, &sock);
    let listed = ok(&sock, json!({ "op": "contracts" }));
    assert_eq!(listed["count"], json!(3), "{listed}");
    let row = listed["contracts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["contract_id"] == json!(id))
        .unwrap();
    assert_eq!(
        row["byte_keys"],
        json!(1),
        "the receipts re-registered the counter's key"
    );
    let c3 = ok(
        &sock,
        json!({ "op": "contract_call", "contract_id": id, "method": "bump", "params": [1] }),
    );
    assert_eq!(c3["result"], json!("8"), "the persisted 7 + 1: {c3}");
    assert_eq!(run(&cfg, &lock, "stop").status.code(), Some(0));
    drop(node);
    let _ = std::fs::remove_dir_all(&root);
}

/// The node as handoff's `coord-xmbl-node.mjs` launches it: every role it writes
/// (`validate,relay,storage,lead,compute,contracts`), `start --config <cfg> --ppid <launcher>`, and its env
/// (`XPC_CONSENSUS_V2=1`, `XPC_TX_TTL_MS=900000`). Contract traffic and submitted txs share one ledger: both seal,
/// both reach the state machine, and the ops the coordinator reads answer.
#[test]
fn daemon_runs_every_role_the_coordinator_turns_on() {
    const COUNTER: &str = "~contract `C {\n  ~state { ~public { `count ~u256 0 } }\n  ~on `bump(`n ~u256) { `count = `count + `n; return `count }\n}";
    let Some(mut js) = js_identity() else { return };
    let root = scratch("coord");
    let master = "5a".repeat(32);
    let id = root.join("keys/xmbl.json");
    let made = js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
    let roles = json!({ "validate": true, "relay": true, "storage": true, "lead": true, "compute": true, "contracts": true });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "n", roles)).unwrap())
            .unwrap();
    cfg["identity_path"] = json!(id.display().to_string());
    let cfg_path = root.join("n.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let sock = root.join("n/node.sock");
    let mut c = node_cmd(&cfg_path, &root.join("machine.lock"), "start");
    c.args(["--ppid", &std::process::id().to_string()])
        .env("HOME", &root)
        .env("HANDOFF_XMBL_MASTER_KEY", &master)
        .env("XMBL_MDNS", "0")
        .env("XPC_CONSENSUS_V2", "1")
        .env("XPC_TX_TTL_MS", "900000");
    let node = start_cmd(c, &sock);

    let st = ok(&sock, json!({ "op": "status" }));
    assert_eq!(st["address"], made["address"], "{st}");
    let r = ok(&sock, json!({ "op": "roles" }))["roles"].clone();
    for role in ["validate", "storage", "lead", "compute", "contracts"] {
        assert_eq!(r[role], json!(true), "{role}: {r}");
    }
    assert!(ok(&sock, json!({ "op": "ledger_capabilities" }))["capabilities"].is_object());
    assert!(ok(&sock, json!({ "op": "settlement_chains" }))["chains"].is_array());
    let inv = ok(&sock, json!({ "op": "contracts" }));
    let root0 = inv["state_root"].clone();
    let chain0 = ok(&sock, json!({ "op": "chain" }));

    // contracts: a deploy and eight calls, nine anchors on the ledger the lead seals into
    let dep = ok(
        &sock,
        json!({ "op": "contract_deploy", "lng_source": COUNTER, "slots": [0] }),
    );
    let cid = dep["contract_id"].as_str().unwrap().to_string();
    assert_eq!(dep["anchored"], json!(true), "{dep}");
    let mut sum = 0;
    for n in 1..=8 {
        sum += n;
        let r = ok(
            &sock,
            json!({ "op": "contract_call", "contract_id": cid, "method": "bump", "params": [n] }),
        );
        assert_eq!(r["result"], json!(sum.to_string()), "{r}");
        assert_eq!(r["anchored"], json!(true), "{r}");
    }

    // the validate and lead roles: eighteen anchors through the consensus pipeline. Under consensus v2 nothing
    // seals on a local count: the L1 round agrees each nine (quorum one, no allowlist) and the L2 round the cube.
    let anchor = |i: usize| {
        use sha2::Digest;
        let hash: String = sha2::Sha256::digest(format!("coord-{i}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({ "type": "anchor", "event": "task.created", "hash": hash, "ts": i })
    };
    let txs: Vec<Value> = (0..18).map(anchor).collect();
    let r = ok(
        &sock,
        json!({ "op": "submit_batch", "params": { "txs": txs } }),
    );
    assert_eq!(r["accepted"], json!(18), "{r}");
    let ch = chain_until(&sock, 120, |c| {
        c["cube_curve"]["validations_completed"].as_u64() >= Some(18)
            && c["cube_curve"]["cubes_in_memory"].as_u64() >= Some(1)
            && c["cube_curve"]["pooled_blocks"].as_u64() == Some(0)
    });
    assert_eq!(ch["cube_curve"]["cubes_in_memory"], json!(1), "{ch}");
    assert_eq!(ch["cube_curve"]["pooled_blocks"], json!(0), "{ch}");
    assert_eq!(ch["cube_curve"]["blocks_persisted"], json!(27), "{ch}");
    assert!(
        ch["cube_curve"]["cubes_persisted"].as_u64() >= Some(1),
        "{ch}"
    );
    // JS parity: an agreed face is not a lead batch, so `leadBatchesSealed` stays 0
    assert_eq!(
        ch["cube_curve"]["faces_sealed_since_boot"],
        json!(0),
        "{ch}"
    );
    assert!(
        ch["applied_tx_count"].as_u64() > chain0["applied_tx_count"].as_u64(),
        "agreed faces reach the state machine: {ch}"
    );
    assert_ne!(ch["state_root"], chain0["state_root"], "{ch}");
    let after = ok(&sock, json!({ "op": "contracts" }));
    assert_ne!(after["state_root"], root0, "{after}");
    assert_eq!(after["count"], json!(1), "{after}");
    let r = ok(
        &sock,
        json!({ "op": "contract_call", "contract_id": cid, "method": "bump", "params": [1] }),
    );
    assert_eq!(r["result"], json!((sum + 1).to_string()), "{r}");

    // a restart replays the agreed faces and the cube from the seal log
    let before = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(
        run(&cfg_path, &root.join("machine.lock"), "stop")
            .status
            .code(),
        Some(0)
    );
    assert!(node.exit_code(Duration::from_secs(20)).is_some());
    let mut c = node_cmd(&cfg_path, &root.join("machine.lock"), "start");
    c.args(["--ppid", &std::process::id().to_string()])
        .env("HOME", &root)
        .env("HANDOFF_XMBL_MASTER_KEY", &master)
        .env("XMBL_MDNS", "0")
        .env("XPC_CONSENSUS_V2", "1");
    let node = start_cmd(c, &sock);
    let ch = ok(&sock, json!({ "op": "chain" }));
    assert_eq!(ch["cube_curve"]["cubes_in_memory"], json!(1), "{ch}");
    assert_eq!(
        ch["cube_curve"]["blocks_in_memory"], before["cube_curve"]["blocks_in_memory"],
        "{ch}"
    );
    assert_eq!(
        ch["cube_curve"]["faces_in_memory"], before["cube_curve"]["faces_in_memory"],
        "{ch}"
    );
    assert_eq!(ch["state_root"], before["state_root"], "{ch}");
    drop(node);
    let _ = std::fs::remove_dir_all(&root);
}

/// Consensus v2 across two leads: with both in `XPC_LEAD_ALLOWLIST` the quorum is two, so neither seals alone;
/// anchors submitted to one are agreed by both, and both hold the same faces and cube.
#[test]
fn daemon_v2_two_leads_agree_each_seal() {
    let Some(mut js) = js_identity() else { return };
    let root = scratch("v2two");
    let master = "5a".repeat(32);
    let roles = json!({ "storage": false, "compute": false, "validate": true, "lead": true, "contracts": false });
    let mut made = Vec::new();
    for name in ["a", "b"] {
        let id = root.join(format!("keys/{name}/xmbl.json"));
        made.push(js.call(json!({ "op": "ensure_at_path", "path": id, "master": master })));
    }
    let allow = format!(
        "{},{}",
        made[0]["address"].as_str().unwrap(),
        made[1]["address"].as_str().unwrap()
    );
    let node = |name: &str, extra: Value| -> (PathBuf, PathBuf) {
        let mut cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(write_config(&root, name, roles.clone())).unwrap(),
        )
        .unwrap();
        cfg["identity_path"] = json!(root
            .join(format!("keys/{name}/xmbl.json"))
            .display()
            .to_string());
        for (k, v) in extra.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let p = root.join(format!("{name}.json"));
        std::fs::write(&p, cfg.to_string()).unwrap();
        (p, root.join(format!("{name}/node.sock")))
    };
    let cmd = |cfg: &Path, lock: &str| {
        let mut c = node_cmd(cfg, &root.join(lock), "start");
        c.env("HOME", &root)
            .env("HANDOFF_XMBL_MASTER_KEY", &master)
            .env("XMBL_MDNS", "0")
            .env("XPC_CONSENSUS_V2", "1")
            .env("XPC_SEAL_ROUND_MS", "500")
            .env("XPC_LEAD_ALLOWLIST", &allow);
        c
    };
    let (cfg_a, sock_a) = node("a", json!({}));
    let a = start_cmd(cmd(&cfg_a, "a.lock"), &sock_a);
    let anchor = |i: usize| {
        use sha2::Digest;
        let hash: String = sha2::Sha256::digest(format!("v2two-{i}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({ "type": "anchor", "event": "task.created", "hash": hash, "ts": i })
    };

    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let (cfg_b, sock_b) = node("b", json!({ "bootstrap_peers": [addr_a] }));
    let b = start_cmd(cmd(&cfg_b, "b.lock"), &sock_b);
    let st_a = ok(&sock_a, json!({ "op": "status" }));
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until
        && !ok(&sock_b, json!({ "op": "peers" }))["peers"]
            .as_array()
            .unwrap()
            .contains(&st_a["peer_id"])
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(3));
    // b announces caps ["batch"], so a may batch its raw txs to it
    let until = Instant::now() + Duration::from_secs(20);
    let mut pr = ok(&sock_a, json!({ "op": "presence" }));
    while Instant::now() < until
        && !(pr["live"].as_u64() >= Some(1) && pr["batch_ok"] == json!(true))
    {
        std::thread::sleep(Duration::from_millis(200));
        pr = ok(&sock_a, json!({ "op": "presence" }));
    }
    assert_eq!(pr["batch_ok"], json!(true), "{pr}");
    let gossip_before = pr["gossip"].clone();
    let txs: Vec<Value> = (0..27).map(anchor).collect();
    let r = ok(
        &sock_a,
        json!({ "op": "submit_batch", "params": { "txs": txs } }),
    );
    assert_eq!(r["accepted"], json!(27), "{r}");
    let done = |c: &Value| {
        c["cube_curve"]["cubes_in_memory"].as_u64() >= Some(1)
            && c["cube_curve"]["pooled_blocks"].as_u64() == Some(0)
    };
    let ca = chain_until(&sock_a, 90, done);
    let cb = chain_until(&sock_b, 30, done);
    for c in [&ca, &cb] {
        assert_eq!(c["cube_curve"]["cubes_in_memory"], json!(1), "{c}");
        assert_eq!(c["cube_curve"]["faces_in_memory"], json!(3), "{c}");
        assert_eq!(c["cube_curve"]["blocks_persisted"], json!(27), "{c}");
        assert_eq!(c["cube_curve"]["faces_sealed_since_boot"], json!(0), "{c}");
    }
    assert_eq!(ca["state_root"], cb["state_root"]);
    // the 27 raw txs left a in batch messages, not one message each
    let g = &ok(&sock_a, json!({ "op": "presence" }))["gossip"];
    let d = |k: &str| g[k].as_u64().unwrap() - gossip_before[k].as_u64().unwrap();
    assert!(d("batches") >= 1, "{gossip_before} -> {g}");
    assert!(d("batchedItems") >= 27, "{gossip_before} -> {g}");
    assert!(d("messages") < d("batchedItems"), "{gossip_before} -> {g}");
    // and `chain` reports the same counts where the JS does
    assert_eq!(&ok(&sock_a, json!({ "op": "chain" }))["perf"]["gossip"], g);
    // and the verify memo: one MAYO verify per signed tx, every later check of it a lookup, as the JS `perf.verify`
    for sock in [&sock_a, &sock_b] {
        let v = &ok(sock, json!({ "op": "chain" }))["perf"]["verify"];
        assert!(v["misses"].as_u64().unwrap() >= 27, "{v}");
        assert!(v["hits"].as_u64().unwrap() >= 1, "{v}");
        assert_eq!(v["max"], json!(16384), "{v}");
        assert!(
            v["size"].as_u64().unwrap() <= v["misses"].as_u64().unwrap(),
            "{v}"
        );
    }
    for (cfg, lock, n) in [(&cfg_b, "b.lock", b), (&cfg_a, "a.lock", a)] {
        assert_eq!(run(cfg, &root.join(lock), "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(5)), Some(0));
    }
    // both ledgers hold the same rows: the same blocks, faces, seal log and cube
    let rows = |dir: &Path| {
        use rusty_leveldb::{LdbIterator, Options, DB};
        let mut db = DB::open(dir, Options::default()).unwrap();
        let mut it = db.new_iter().unwrap();
        let mut out = Vec::new();
        while let Some((k, v)) = it.next() {
            out.push((
                String::from_utf8_lossy(&k).to_string(),
                String::from_utf8_lossy(&v).to_string(),
            ));
        }
        out
    };
    let (ra, rb) = (rows(&root.join("a/ledger")), rows(&root.join("b/ledger")));
    assert!(ra.iter().any(|(k, _)| k.starts_with("cube")), "{ra:?}");
    assert_eq!(ra, rb);

    // a lead alone has half the quorum: nine more validate and pool on a, and nothing seals
    let a = start_cmd(cmd(&cfg_a, "a.lock"), &sock_a);
    let txs: Vec<Value> = (27..36).map(anchor).collect();
    let r = ok(
        &sock_a,
        json!({ "op": "submit_batch", "params": { "txs": txs } }),
    );
    assert_eq!(r["accepted"], json!(9), "{r}");
    chain_until(&sock_a, 60, |c| {
        c["cube_curve"]["pooled_blocks"].as_u64() == Some(9)
    });
    std::thread::sleep(Duration::from_secs(3));
    let c = ok(&sock_a, json!({ "op": "chain" }));
    assert_eq!(c["cube_curve"]["pooled_blocks"], json!(9), "{c}");
    assert_eq!(c["cube_curve"]["faces_in_memory"], json!(3), "{c}");
    assert_eq!(c["cube_curve"]["cubes_in_memory"], json!(1), "{c}");
    assert_eq!(
        run(&cfg_a, &root.join("a.lock"), "stop").status.code(),
        Some(0)
    );
    assert_eq!(a.exit_code(Duration::from_secs(5)), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Every op the JS control socket answers (`case '<op>'` in packages/core/control-socket.js, and `subscribe`).
fn js_control_ops() -> Vec<String> {
    let src = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/core/control-socket.js"),
    )
    .unwrap();
    let mut ops: Vec<String> = src
        .split("case '")
        .skip(1)
        .filter_map(|s| s.split('\'').next())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .map(String::from)
        .collect();
    ops.push("subscribe".into());
    ops.sort();
    ops.dedup();
    ops
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// `(func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)`
const ADD_WASM: &[u8] = &[
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 7, 1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 3, 2, 1, 0, 7, 7, 1, 3,
    b'a', b'd', b'd', 0, 0, 0x0a, 9, 1, 7, 0, 0x20, 0, 0x20, 1, 0x6a, 0x0b,
];
/// `(func (export "spin") (loop br 0))`
const SPIN_WASM: &[u8] = &[
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 7, 8, 1, 4, b's', b'p', b'i',
    b'n', 0, 0, 0x0a, 9, 1, 7, 0, 3, 0x40, 0x0c, 0, 0x0b, 0x0b,
];
/// `(import "env" "f" (func))`
const IMPORT_WASM: &[u8] = &[
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 2, 9, 1, 3, b'e', b'n', b'v', 1, b'f', 0,
    0,
];

/// A `subscribe` stream: its lines, read on a thread.
fn subscribe(sock: &Path, topic: &str) -> std::sync::mpsc::Receiver<Value> {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    writeln!(s, "{}", json!({ "op": "subscribe", "topic": topic })).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(s).lines() {
            let Ok(line) = line else { return };
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if tx.send(v).is_err() {
                    return;
                }
            }
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        first,
        json!({ "ok": true, "event": "subscribed", "topic": topic })
    );
    rx
}

/// Publish `data` on `topic` from `sock` every 300 ms until `rx` hears a message whose data passes `want`.
fn publish_until(
    sock: &Path,
    topic: &str,
    data: &Value,
    rx: &std::sync::mpsc::Receiver<Value>,
    want: impl Fn(&Value) -> bool,
) -> Value {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        let r = ok(
            sock,
            json!({ "op": "publish", "topic": topic, "data": data }),
        );
        assert_eq!(r["topic"], json!(topic), "{r}");
        while let Ok(m) = rx.recv_timeout(Duration::from_millis(300)) {
            assert_eq!(m["event"], json!("message"), "{m}");
            if want(&m["data"]) {
                return m;
            }
        }
    }
    panic!("no message on {topic}");
}

/// The Rust node answers every op the JS control socket does, with the JS replies: the coordinator's ops and the
/// mesh instruments, `compute_job` (a metered wasm run, a kill, a refusal), and `publish`/`subscribe` between two
/// nodes, which also carries a compute job over `compute:job_request`.
#[test]
fn daemon_answers_every_js_control_op() {
    let Some(mut js) = js_identity() else { return };
    let root = scratch("ops");
    let master = "5a".repeat(32);
    let id = root.join("keys/xmbl/xmbl.json");
    let made = js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
    let me = made["address"].as_str().unwrap().to_string();
    let roles = json!({ "validate": true, "relay": true, "storage": true, "lead": true, "compute": true, "contracts": true });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "a", roles)).unwrap())
            .unwrap();
    cfg["identity_path"] = json!(id.display().to_string());
    cfg["resource_caps"] = json!({ "disk_mb": 64, "compute_cpu_ms": 400, "compute_mem_mb": 64 });
    let cfg_a = root.join("a.json");
    std::fs::write(&cfg_a, cfg.to_string()).unwrap();
    let sock_a = root.join("a/node.sock");
    let mut c = node_cmd(&cfg_a, &root.join("a.lock"), "start");
    c.args(["--ppid", &std::process::id().to_string()])
        .env("HOME", &root)
        .env("HANDOFF_XMBL_MASTER_KEY", &master)
        .env("XMBL_MDNS", "0")
        .env("XPC_CONSENSUS_V2", "1")
        .env_remove("XPC_LEAD_ALLOWLIST")
        .env_remove("XPC_VALIDATIONS");
    let a = start_cmd(c, &sock_a);

    // the sweep: no JS op is unknown here
    let ops = js_control_ops();
    assert!(ops.len() >= 36, "{ops:?}");
    let mut answered = 0;
    for op in &ops {
        if op == "subscribe" || op == "detach" {
            continue;
        }
        let r = ask(&sock_a, json!({ "op": op })).unwrap();
        assert_ne!(r["error"], json!("unknown op"), "{op}: {r}");
        answered += 1;
    }
    let _ = subscribe(&sock_a, "sweep");
    answered += 1;
    assert_eq!(ok(&sock_a, json!({ "op": "detach" }))["ok"], json!(true));
    answered += 1;
    assert_eq!(answered, ops.len());
    eprintln!("js control ops answered: {answered} of {}", ops.len());

    let w = ok(&sock_a, json!({ "op": "wallet" }));
    assert_eq!(w["address"], json!(me), "{w}");
    assert!(
        w["public_key"].as_str().is_some_and(|k| !k.is_empty()),
        "{w}"
    );
    let s = ok(&sock_a, json!({ "op": "identity_status" }));
    assert_eq!(
        (
            &s["can_sign"],
            &s["keypair_consistent"],
            &s["missing"],
            &s["verify_only"]
        ),
        (&json!(true), &json!(true), &json!([]), &json!(false)),
        "{s}"
    );
    assert_eq!(s["address"], json!(me), "{s}");
    assert!(
        !s.to_string().contains("secret") && !s.to_string().contains("private_key"),
        "{s}"
    );
    let l = ok(&sock_a, json!({ "op": "leaders" }));
    assert_eq!(l["self"], json!(me), "{l}");
    assert_eq!(l["live_leaders"], json!([me]), "{l}");
    assert_eq!(
        (
            &l["live_lead_count"],
            &l["seal_quorum"],
            &l["required_validations"]
        ),
        (&json!(1), &json!(1), &json!(3)),
        "{l}"
    );
    assert_eq!(
        (&l["lead_allowlist"], &l["lead_allowlist_active"]),
        (&Value::Null, &json!(false)),
        "{l}"
    );
    let m = ok(&sock_a, json!({ "op": "modules" }));
    let rows = m["modules"].as_array().unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "identity",
            "networking",
            "cubic-ledger",
            "state-machine",
            "consensus",
            "storage",
            "compute",
            "contracts",
            "validate",
            "lead",
            "relay"
        ]
    );
    for r in rows {
        // every row live, relay included: roles.relay runs the circuit-relay server (JS `xn.relayServer`)
        assert_eq!(
            (&r["enabled"], &r["live"], &r["ok"]),
            (&json!(true), &json!(true), &json!(true)),
            "{r}"
        );
    }
    let z = ok(&sock_a, json!({ "op": "zk" }));
    assert_eq!(
        (&z["enabled"], &z["count"]),
        (&json!(false), &json!(0)),
        "{z}"
    );
    let k = ok(&sock_a, json!({ "op": "list_cube_keys" }));
    assert_eq!(k["count"], json!(0), "{k}");
    assert_eq!(
        k["set_digest"],
        json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "{k}"
    );

    // compute_job: a metered run, a kill at compute_cpu_ms, refusals
    let r = ok(
        &sock_a,
        json!({ "op": "compute_job", "job": { "jobId": "j-add", "wasmCode": b64(ADD_WASM), "functionName": "add", "args": [2, 3] } }),
    );
    assert_eq!(
        (&r["jobId"], &r["result"]),
        (&json!("j-add"), &json!(5)),
        "{r}"
    );
    assert_eq!(r["metrics"]["killed"], json!(false), "{r}");
    assert!(
        r["price"].as_f64().is_some() && r["metrics"]["cpuMs"].as_f64().is_some(),
        "{r}"
    );
    let t0 = Instant::now();
    let r = ask(
        &sock_a,
        json!({ "op": "compute_job", "job": { "jobId": "j-spin", "wasmCode": b64(SPIN_WASM), "functionName": "spin" } }),
    )
    .unwrap();
    assert_eq!(
        (&r["ok"], &r["killed"], &r["billed"], &r["error"]),
        (
            &json!(false),
            &json!(true),
            &json!(true),
            &json!("Execution time limit exceeded")
        ),
        "{r}"
    );
    assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
    let r = ask(
        &sock_a,
        json!({ "op": "compute_job", "job": { "jobId": "j-imp", "wasmCode": b64(IMPORT_WASM), "functionName": "f" } }),
    )
    .unwrap();
    assert_eq!(
        r,
        json!({ "jobId": "j-imp", "ok": false, "error": "denied import: env.f" })
    );
    let r = ask(
        &sock_a,
        json!({ "op": "compute_job", "job": { "jobId": "x" } }),
    )
    .unwrap();
    assert_eq!(
        r["error"],
        json!("runJob requires wasmCode and functionName"),
        "{r}"
    );
    let r = ask(&sock_a, json!({ "op": "compute_job" })).unwrap();
    assert_eq!(
        r["error"],
        json!("compute_job requires a job object"),
        "{r}"
    );
    let x = ok(&sock_a, json!({ "op": "xsc" }));
    assert_eq!(x["compute"]["jobs_run"], json!(2), "{x}");
    let e = ok(&sock_a, json!({ "op": "earnings" }));
    let keys: Vec<&String> = e["by_role"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["validate", "storage", "compute", "lead"], "{e}");
    assert_eq!(e["currency"], json!("paper"), "{e}");
    assert_eq!(
        e["by_role"]["compute"],
        json!({ "units": 2, "rate": 1, "earned": 2 }),
        "{e}"
    );
    assert_eq!(e["by_role"]["lead"]["rate"], json!(5), "{e}");

    // publish with no subscribed peer is not an error
    let r = ok(
        &sock_a,
        json!({ "op": "publish", "topic": "nobody", "data": { "x": 1 } }),
    );
    assert_eq!(r, json!({ "ok": true, "topic": "nobody" }));
    let r = ask(&sock_a, json!({ "op": "publish" })).unwrap();
    assert_eq!(
        r,
        json!({ "ok": false, "error": "publish requires a topic" })
    );

    // a second node: publish/subscribe both ways, and a compute job over pubsub
    let mut cfg_b: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "b", json!({ "storage": true }))).unwrap(),
    )
    .unwrap();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    cfg_b["bootstrap_peers"] = json!([addr_a]);
    let cfg_b_path = root.join("b.json");
    std::fs::write(&cfg_b_path, cfg_b.to_string()).unwrap();
    let sock_b = root.join("b/node.sock");
    let mut c = node_cmd(&cfg_b_path, &root.join("b.lock"), "start");
    c.args(["--ppid", &std::process::id().to_string()])
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env_remove("HANDOFF_XMBL_MASTER_KEY")
        .env_remove("XMBL_MASTER_KEY");
    let b = start_cmd(c, &sock_b);
    let r = ask(&sock_b, json!({ "op": "wallet" })).unwrap();
    assert_eq!(
        r,
        json!({ "ok": false, "error": "identity not initialized" })
    );
    let r = ask(&sock_b, json!({ "op": "compute_job", "job": {} })).unwrap();
    assert_eq!(
        r,
        json!({ "ok": false, "error": "compute role not enabled (roles.compute)" })
    );

    let rx_b = subscribe(&sock_b, "relay:xmbl-test");
    let m = publish_until(
        &sock_a,
        "relay:xmbl-test",
        &json!({ "env": "a->b" }),
        &rx_b,
        |d| d["env"] == "a->b",
    );
    assert_eq!(
        m,
        json!({ "ok": true, "event": "message", "topic": "relay:xmbl-test", "data": { "env": "a->b" } })
    );
    let rx_a = subscribe(&sock_a, "relay:xmbl-back");
    publish_until(
        &sock_b,
        "relay:xmbl-back",
        &json!({ "env": "b->a" }),
        &rx_a,
        |d| d["env"] == "b->a",
    );
    let rx_resp = subscribe(&sock_b, "compute:job_response");
    let job = json!({ "jobId": "j-net", "wasmCode": b64(ADD_WASM), "functionName": "add", "args": [40, 2] });
    let m = publish_until(&sock_b, "compute:job_request", &job, &rx_resp, |d| {
        d["jobId"] == "j-net"
    });
    assert_eq!(
        (&m["data"]["ok"], &m["data"]["result"]),
        (&json!(true), &json!(42)),
        "{m}"
    );
    drop(b);
    drop(a);
    let _ = std::fs::remove_dir_all(&root);
}

/// The daemon's `publish` / `subscribe` and its compute topics with a JS node's floodsub (XNNode, as the JS control
/// socket uses it): JS hears what the daemon publishes, the daemon's `subscribe` stream hears what JS publishes, and
/// a JS `compute:job_request` is run by the daemon and answered on `compute:job_response`.
#[test]
fn daemon_pubsub_and_compute_jobs_with_a_js_node() {
    let Some(script) = js_gossip_peer() else {
        return;
    };
    let root = scratch("jspub");
    let roles = json!({ "storage": true, "compute": true });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "a", roles)).unwrap())
            .unwrap();
    cfg["resource_caps"] = json!({ "disk_mb": 64, "compute_cpu_ms": 400, "compute_mem_mb": 64 });
    let cfg_a = root.join("a.json");
    std::fs::write(&cfg_a, cfg.to_string()).unwrap();
    let sock = root.join("a/node.sock");
    let mut c = node_cmd(&cfg_a, &root.join("a.lock"), "start");
    c.args(["--ppid", &std::process::id().to_string()])
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env_remove("HANDOFF_XMBL_MASTER_KEY")
        .env_remove("XMBL_MASTER_KEY");
    let a = start_cmd(c, &sock);
    // no roles.relay and only a loopback address: no relay server, and the relay row says so
    let m = ok(&sock, json!({ "op": "modules" }));
    let relay = m["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "relay")
        .unwrap()
        .clone();
    assert_eq!(
        relay,
        json!({ "name": "relay", "kind": "optional", "enabled": false, "live": false, "ok": true })
    );
    let mut js = JsGossip::spawn(&script, "xmbjs0000000000000000000000000000000000000");
    let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    js.call(json!({ "cmd": "connect", "addr": addr }));
    js.call(json!({ "cmd": "sub", "topic": "relay:xmbl-js" }));
    js.call(json!({ "cmd": "sub", "topic": "compute:job_response" }));
    let heard = |js: &mut JsGossip, want: &dyn Fn(&Value) -> bool| -> Option<Value> {
        js.call(json!({ "cmd": "heard" }))
            .as_array()
            .unwrap()
            .iter()
            .find(|m| want(m))
            .cloned()
    };

    // daemon -> JS
    let until = Instant::now() + Duration::from_secs(30);
    let got = loop {
        assert!(Instant::now() < until, "JS never heard the daemon");
        ok(
            &sock,
            json!({ "op": "publish", "topic": "relay:xmbl-js", "data": { "from": "rust" } }),
        );
        std::thread::sleep(Duration::from_millis(300));
        if let Some(m) = heard(&mut js, &|m| m["topic"] == "relay:xmbl-js") {
            break m;
        }
    };
    assert_eq!(got["data"], json!({ "from": "rust" }));

    // JS -> daemon's subscribe stream
    let rx = subscribe(&sock, "relay:xmbl-rs");
    let until = Instant::now() + Duration::from_secs(30);
    let got = loop {
        assert!(Instant::now() < until, "the daemon never heard JS");
        js.call(json!({ "cmd": "pub", "topic": "relay:xmbl-rs", "data": { "from": "js" } }));
        if let Ok(m) = rx.recv_timeout(Duration::from_millis(300)) {
            break m;
        }
    };
    assert_eq!(
        got,
        json!({ "ok": true, "event": "message", "topic": "relay:xmbl-rs", "data": { "from": "js" } })
    );

    // a JS client's compute job, run by the daemon
    let job = json!({ "jobId": "j-js", "wasmCode": b64(ADD_WASM), "functionName": "add", "args": [20, 22] });
    let until = Instant::now() + Duration::from_secs(30);
    let got = loop {
        assert!(Instant::now() < until, "no compute:job_response for JS");
        js.call(json!({ "cmd": "pub", "topic": "compute:job_request", "data": job }));
        std::thread::sleep(Duration::from_millis(300));
        if let Some(m) = heard(&mut js, &|m| m["data"]["jobId"] == "j-js") {
            break m;
        }
    };
    assert_eq!(
        (&got["data"]["ok"], &got["data"]["result"]),
        (&json!(true), &json!(42)),
        "{got}"
    );
    assert_eq!(got["data"]["metrics"]["killed"], json!(false), "{got}");
    let x = ok(&sock, json!({ "op": "xsc" }));
    assert!(x["compute"]["jobs_run"].as_u64().unwrap() >= 1, "{x}");
    drop(js);
    drop(a);
    let _ = std::fs::remove_dir_all(&root);
}

/// Wait up to `secs` for `sock`'s peers to include `peer`.
fn sees_peer(sock: &Path, peer: &Value, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if ok(sock, json!({ "op": "peers" }))["peers"]
            .as_array()
            .unwrap()
            .contains(peer)
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// The port of the first `/ws` address in `addrs`.
fn ws_port(addrs: &Value) -> u16 {
    let a = addrs
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a.as_str())
        .find(|a| a.contains("/ws"))
        .unwrap_or_else(|| panic!("no /ws address in {addrs}"));
    let i = a.find("/tcp/").unwrap() + 5;
    a[i..].split('/').next().unwrap().parse().unwrap()
}

/// A throwaway CA and a `localhost` server certificate it signed (CA, leaf key, leaf cert), or `None` without openssl
/// — a failure under XMBL_INTEROP_REQUIRED=1.
fn test_certs(dir: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let p = |f: &str| dir.join(f).display().to_string();
    std::fs::write(
        dir.join("leaf.ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    let steps: [Vec<String>; 3] = [
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
        ]
        .iter()
        .map(|s| s.to_string())
        .chain(["-keyout".into(), p("ca.key"), "-out".into(), p("ca.pem")])
        .chain(["-days", "2", "-subj", "/CN=xmbl-test-ca"].map(String::from))
        .collect(),
        [
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
        ]
        .iter()
        .map(|s| s.to_string())
        .chain([
            "-keyout".into(),
            p("leaf.key"),
            "-out".into(),
            p("leaf.csr"),
        ])
        .chain(["-subj", "/CN=localhost"].map(String::from))
        .collect(),
        [
            "x509",
            "-req",
            "-in",
            &p("leaf.csr"),
            "-CA",
            &p("ca.pem"),
            "-CAkey",
            &p("ca.key"),
        ]
        .iter()
        .map(|s| s.to_string())
        .chain(["-CAcreateserial".into(), "-out".into(), p("leaf.pem")])
        .chain(["-days".into(), "2".into(), "-extfile".into(), p("leaf.ext")])
        .collect(),
    ];
    for args in steps {
        let ran = Command::new("openssl")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(ran, Ok(s) if s.success()) {
            if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
                panic!("XMBL_INTEROP_REQUIRED=1 but openssl {args:?} failed: {ran:?}");
            }
            eprintln!("skipping: openssl is missing or failed");
            return None;
        }
    }
    Some((
        dir.join("ca.pem"),
        dir.join("leaf.key"),
        dir.join("leaf.pem"),
    ))
}

/// The broker path a NAT'd coordinator takes: a Rust daemon dials `/dns4/localhost/tcp/<443>/tls/ws/http-path/xmbl-p2p/
/// p2p/<id>` (the JS `/http-path` form) through a TLS WebSocket reverse proxy to another daemon's `/ws` listener,
/// checking the proxy's certificate; and a JS node and the daemons reach each other over plain `/ws`, both ways.
#[test]
fn daemon_dials_tls_ws_http_path_and_listens_on_ws() {
    let Some(script) = js_gossip_peer() else {
        return;
    };
    let root = scratch("wss");
    let Some((ca, leaf_key, leaf)) = test_certs(&root) else {
        let _ = std::fs::remove_dir_all(&root);
        return;
    };
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false });
    let (lock_a, lock_b) = (root.join("a.lock"), root.join("b.lock"));
    let cfg_a = write_config(&root, "a", roles.clone());
    let mut cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "b", roles.clone())).unwrap(),
    )
    .unwrap();
    cfg["identity_path"] = json!(root.join("keys-b/identity.json").display().to_string());
    let cfg_b = root.join("b.json");
    std::fs::write(&cfg_b, cfg.to_string()).unwrap();
    let (sock_a, sock_b) = (root.join("a/node.sock"), root.join("b/node.sock"));
    // a trusts the test CA; b trusts only the webpki roots.
    let mut cmd_a = node_cmd(&cfg_a, &lock_a, "start");
    cmd_a.env("XMBL_TLS_CA_FILE", &ca);
    let a = start_cmd(cmd_a, &sock_a);
    let mut cmd_b = node_cmd(&cfg_b, &lock_b, "start");
    cmd_b.env_remove("XMBL_TLS_CA_FILE");
    let b = start_cmd(cmd_b, &sock_b);
    let (id_a, id_b) = (
        ok(&sock_a, json!({ "op": "status" }))["peer_id"].clone(),
        ok(&sock_b, json!({ "op": "status" }))["peer_id"].clone(),
    );
    // Both listen on the /ws address in their listen_addrs.
    let (ws_a, ws_b) = (
        ws_port(&ok(&sock_a, json!({ "op": "addrs" }))["addrs"]),
        ws_port(&ok(&sock_b, json!({ "op": "addrs" }))["addrs"]),
    );

    let mut proxy = Command::new("node")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/wss_proxy.mjs"))
        .args([&leaf_key, &leaf])
        .arg(json!({ "/xmbl-p2p": ws_b, "/to-a": ws_a }).to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(proxy.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = serde_json::from_str::<Value>(&line).unwrap()["port"]
        .as_u64()
        .unwrap();

    // b does not trust the proxy's certificate: its dial fails, and a and b stay apart.
    let to_a = format!(
        "/dns4/localhost/tcp/{port}/tls/ws/http-path/to-a/p2p/{}",
        id_a.as_str().unwrap()
    );
    let r = ask(&sock_b, json!({ "op": "connect", "address": to_a })).unwrap();
    assert_eq!(
        r["ok"],
        json!(false),
        "an untrusted certificate is refused: {r}"
    );
    assert!(
        r["error"].as_str().unwrap().contains("UnknownIssuer"),
        "refused for its certificate: {r}"
    );
    assert!(!sees_peer(&sock_a, &id_b, 1));

    // a does: the JS mesh_join form reaches b's /ws listener through the proxy.
    let to_b = format!(
        "/dns4/localhost/tcp/{port}/tls/ws/http-path/xmbl-p2p/p2p/{}",
        id_b.as_str().unwrap()
    );
    assert_eq!(
        ok(&sock_a, json!({ "op": "connect", "address": to_b }))["address"],
        json!(to_b)
    );
    assert!(sees_peer(&sock_a, &id_b, 15), "a reached b over tls/ws");
    assert!(sees_peer(&sock_b, &id_a, 15), "b sees a over tls/ws");
    let _ = proxy.kill();
    let _ = proxy.wait();

    // A JS node listening on /ws only: it dials a's /ws listener, and b dials its /ws listener.
    let mut js = JsGossip::spawn_with(
        &script,
        "xmbjsws000000000000000000000000000000000",
        &[("JS_LISTEN", "/ip4/127.0.0.1/tcp/0/ws")],
    );
    let js_peer = js.ready["peer"].clone();
    let js_ws = js.ready["addrs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a.as_str())
        .find(|a| a.contains("/ws"))
        .unwrap_or_else(|| panic!("js node has no /ws address: {}", js.ready))
        .to_string();
    js.call(json!({ "cmd": "connect", "addr": format!("/ip4/127.0.0.1/tcp/{ws_a}/ws/p2p/{}", id_a.as_str().unwrap()) }));
    assert!(sees_peer(&sock_a, &js_peer, 15), "js reached a over /ws");
    assert_eq!(
        ok(&sock_b, json!({ "op": "connect", "address": js_ws }))["address"],
        json!(js_ws)
    );
    assert!(sees_peer(&sock_b, &js_peer, 15), "b reached js over /ws");
    drop(js);

    for (cfg, lock, n) in [(&cfg_b, &lock_b, b), (&cfg_a, &lock_a, a)] {
        assert_eq!(run(cfg, lock, "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(1)), Some(0));
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Regression for the intermittent node-repair flake: while node `a`'s background repairer hammers the two surviving
/// holders `b` and `c` after `d` goes down, concurrent client `Placement::get` reads must not hit dropped inbound
/// streams (which previously tripped the client's PeerBreaker and failed with "only 1 of the needed 2 shards").
#[test]
fn daemon_repair_does_not_drop_concurrent_client_reads_with_holder_down() {
    use xmbl_storage_compute::net::{Placement, PlacementOptions};
    let root = scratch("repconc");
    let roles = json!({ "storage": true, "compute": true, "validate": false, "lead": false, "contracts": false, "relay": false });
    let mk = |name: &str| {
        let r = root.join(name);
        std::fs::create_dir_all(&r).unwrap();
        let cfg = write_config(&r, "d", roles.clone());
        (cfg, r.join("lock"), r.join("d/node.sock"))
    };
    let (cfg_a, lock_a, sock_a) = mk("a");
    let mut cmd_a = node_cmd(&cfg_a, &lock_a, "start");
    cmd_a.env("XMBL_REPAIR_INTERVAL_MS", "200");
    let _a = start_cmd(cmd_a, &sock_a);

    let mut holders: Vec<_> = ["b", "c", "d"]
        .iter()
        .map(|n| {
            let (cfg, lock, sock) = mk(n);
            let run = start(&cfg, &lock, &sock);
            let id = ok(&sock, json!({ "op": "status" }))["peer_id"]
                .as_str()
                .unwrap()
                .to_string();
            let addr = ok(&sock, json!({ "op": "addrs" }))["addrs"][0]
                .as_str()
                .unwrap()
                .to_string();
            ok(&sock_a, json!({ "op": "connect", "address": addr }));
            (cfg, lock, sock, Some(run), id, addr)
        })
        .collect();
    let ids: Vec<String> = holders.iter().map(|h| h.4.clone()).collect();

    let writer = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    for h in &holders {
        block_on(writer.dial(h.5.parse().unwrap())).unwrap();
    }
    let place = Placement::new(
        ShardClient::new(writer.clone()),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            ..PlacementOptions::default()
        },
    )
    .unwrap();

    let mut objs = Vec::new();
    let mut recs = Vec::new();
    for i in 0..30usize {
        let data: Vec<u8> = (0..16 * 1024)
            .map(|b| ((b + i * 31) & 0xff) as u8)
            .collect();
        let rec = block_on(place.put(&format!("conc-{i}"), &data, Some("mbx:conc"))).unwrap();
        objs.push((rec.clone(), data));
        recs.push(rec);
    }
    ok(
        &sock_a,
        json!({ "op": "placement_track", "records": recs, "after_ms": 500, "peers": ids }),
    );
    writer.shutdown();

    // Stop holder d: only b and c remain (exact k=2), and a's 200ms repair loop actively fetches from both.
    let (cfg_d, lock_d, _, d_run, _, _) = holders.pop().unwrap();
    assert_eq!(run(&cfg_d, &lock_d, "stop").status.code(), Some(0));
    drop(d_run);
    std::thread::sleep(Duration::from_millis(800));

    // Read every object across 3 rounds from a fresh client connected only to b and c while a repairs in parallel.
    let reader = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..NodeOptions::default()
        },
    )
    .unwrap();
    for h in &holders {
        block_on(reader.dial(h.5.parse().unwrap())).unwrap();
    }
    let rplace = Placement::new(
        ShardClient::new(reader.clone()),
        PlacementOptions {
            k: 2,
            m: 1,
            peers: Some(ids.clone()),
            ..PlacementOptions::default()
        },
    )
    .unwrap();
    for round in 0..3 {
        for (idx, (rec, expected)) in objs.iter().enumerate() {
            let got = block_on(rplace.get(rec))
                .unwrap_or_else(|e| panic!("round {round} obj {idx} failed with d down: {e}"));
            assert_eq!(&got, expected);
        }
    }
    reader.shutdown();
    drop(holders);
    drop(_a);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn presence_drops_stale_addresses_after_peer_restart() {
    let root = scratch("prs");
    let roles = json!({ "storage": true, "compute": false, "validate": false, "lead": false, "contracts": false, "relay": false });
    let mk_id = |name: &str, pk_bytes: &[u8], pk_b64: &str| {
        let p = root.join(format!("keys/{name}/xmbl.json"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            json!({
                "address": js_address(pk_bytes),
                "public_key": pk_b64,
                "secret_key_encrypted": "not read"
            })
            .to_string(),
        )
        .unwrap();
        p
    };
    let id_a = mk_id("a", b"NODE-A-PK", "Tk9ERS1BLVBL");
    let id_b = mk_id("b", b"NODE-B-PK", "Tk9ERS1CLVBL");

    let mut cfg_a_val: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "a", roles.clone())).unwrap(),
    )
    .unwrap();
    cfg_a_val["identity_path"] = json!(id_a.display().to_string());
    cfg_a_val["listen_addrs"] = json!(["/ip4/127.0.0.1/tcp/0"]);
    let cfg_a = root.join("a.json");
    std::fs::write(&cfg_a, cfg_a_val.to_string()).unwrap();
    let (lock_a, sock_a) = (root.join("a.lock"), root.join("a/node.sock"));
    let a = start(&cfg_a, &lock_a, &sock_a);
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();

    // b bootstraps onto a and listens on an ephemeral port; restarting b keeps its identity and peer key on a new port.
    let mut cfg_b_val: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "b", roles)).unwrap())
            .unwrap();
    cfg_b_val["identity_path"] = json!(id_b.display().to_string());
    cfg_b_val["listen_addrs"] = json!(["/ip4/127.0.0.1/tcp/0"]);
    cfg_b_val["bootstrap_peers"] = json!([addr_a]);
    let cfg_b = root.join("b.json");
    std::fs::write(&cfg_b, cfg_b_val.to_string()).unwrap();
    let (lock_b, sock_b) = (root.join("b.lock"), root.join("b/node.sock"));

    let b1 = start(&cfg_b, &lock_b, &sock_b);
    let b_xmbl_addr = ok(&sock_b, json!({ "op": "status" }))["address"]
        .as_str()
        .unwrap()
        .to_string();
    let b_peer_id = ok(&sock_b, json!({ "op": "status" }))["peer_id"]
        .as_str()
        .unwrap()
        .to_string();
    let addr_b1 = ok(&sock_b, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();

    // Wait until a sees b1's presence with addr_b1.
    let wait_presence = |want: &str| -> Vec<String> {
        let until = Instant::now() + Duration::from_secs(25);
        let mut last = Vec::new();
        while Instant::now() < until {
            let p = ok(&sock_a, json!({ "op": "presence" }));
            if let Some(arr) = p["peers"][&b_xmbl_addr]["multiaddrs"].as_array() {
                last = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                if last.iter().any(|s| s == want) {
                    return last;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("presence for {b_xmbl_addr} never showed {want}; last={last:?}");
    };
    let seen1 = wait_presence(&addr_b1);
    assert_eq!(seen1, vec![addr_b1.clone()]);

    // Stop b1 cleanly and restart b2 on the same data_dir/config (same peer_id, new port).
    assert_eq!(run(&cfg_b, &lock_b, "stop").status.code(), Some(0));
    assert_eq!(b1.exit_code(Duration::from_secs(5)), Some(0));
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        let peers = ok(&sock_a, json!({ "op": "peers" }))["peers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !peers.iter().any(|p| p.as_str() == Some(b_peer_id.as_str())) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let b2 = start(&cfg_b, &lock_b, &sock_b);
    assert_eq!(
        ok(&sock_b, json!({ "op": "status" }))["peer_id"],
        json!(b_peer_id)
    );
    let addr_b2 = ok(&sock_b, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(addr_b1, addr_b2, "restarted peer got a new port");

    let seen2 = wait_presence(&addr_b2);
    assert_eq!(
        seen2,
        vec![addr_b2.clone()],
        "restarted peer must be announced with only its live address (stale={addr_b1})"
    );

    for (cfg, lock, n) in [(&cfg_b, &lock_b, b2), (&cfg_a, &lock_a, a)] {
        assert_eq!(run(cfg, lock, "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(5)), Some(0));
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Following the chain from peers, with no coordinator: a lead seals a whole cube alone, then a node that was not
/// there for any of it starts, bootstrapped to the lead, and gets that cube over cube sync (`sync:digest`,
/// `sync:list`, `sync:cube`): verified, adopted, and its 27 members persisted, until both list the same cube set.
#[test]
fn daemon_follows_the_chain_from_peers() {
    let Some(mut js) = js_identity() else { return };
    let root = scratch("sync");
    let master = "5a".repeat(32);
    let mut node = |name: &str, roles: Value, extra: Value| -> (PathBuf, PathBuf) {
        let id = root.join(format!("keys/{name}/xmbl.json"));
        js.call(json!({ "op": "ensure_at_path", "path": id, "master": master }));
        let mut cfg: Value = serde_json::from_str(
            &std::fs::read_to_string(write_config(&root, name, roles)).unwrap(),
        )
        .unwrap();
        cfg["identity_path"] = json!(id.display().to_string());
        for (k, v) in extra.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let p = root.join(format!("{name}.json"));
        std::fs::write(&p, cfg.to_string()).unwrap();
        (p, root.join(format!("{name}/node.sock")))
    };
    let cmd = |cfg: &Path, lock: &str| {
        let mut c = node_cmd(cfg, &root.join(lock), "start");
        c.env("HOME", &root)
            .env("HANDOFF_XMBL_MASTER_KEY", &master)
            .env("XMBL_MDNS", "0")
            .env("XPC_CONSENSUS_V2", "1")
            .env("XCS_SYNC_DIGEST_MS", "500");
        c
    };
    let lead = json!({ "storage": false, "compute": false, "validate": true, "lead": true, "contracts": false });
    let (cfg_a, sock_a) = node("sync-a", lead, json!({}));
    let a = start_cmd(cmd(&cfg_a, "a.lock"), &sock_a);
    let anchor = |i: usize| {
        use sha2::Digest;
        let hash: String = sha2::Sha256::digest(format!("sync-{i}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({ "type": "anchor", "event": "task.created", "hash": hash, "ts": i })
    };
    // faces land in cube slots by their geometry, so a cube completes after some number of faces: seal a face
    // at a time until one has
    let mut cubes_a = ok(&sock_a, json!({ "op": "list_cube_keys" }));
    let mut sent = 0;
    while cubes_a["count"].as_u64() < Some(1) && sent < 270 {
        let txs: Vec<Value> = (sent..sent + 9).map(anchor).collect();
        let r = ok(
            &sock_a,
            json!({ "op": "submit_batch", "params": { "txs": txs } }),
        );
        assert_eq!(r["accepted"], json!(9), "{r}");
        sent += 9;
        let faces = (sent / 9) as u64;
        chain_until(&sock_a, 60, |c| {
            c["cube_curve"]["faces_sealed_since_boot"].as_u64() >= Some(faces)
        });
        cubes_a = ok(&sock_a, json!({ "op": "list_cube_keys" }));
    }
    eprintln!("a sealed {} faces before its first cube", sent / 9);
    assert!(
        cubes_a["count"].as_u64() >= Some(1),
        "the lead sealed no cube: {cubes_a} {}",
        ok(&sock_a, json!({ "op": "chain" }))
    );

    // b validates nothing and leads nothing: the only way it can hold a's cube is to fetch it
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let follower = json!({ "storage": false, "compute": false, "validate": false, "lead": false, "contracts": false });
    let (cfg_b, sock_b) = node("sync-b", follower, json!({ "bootstrap_peers": [addr_a] }));
    let b = start_cmd(cmd(&cfg_b, "b.lock"), &sock_b);
    let until = Instant::now() + Duration::from_secs(60);
    let mut cubes_b = ok(&sock_b, json!({ "op": "list_cube_keys" }));
    while Instant::now() < until && cubes_b["set_digest"] != cubes_a["set_digest"] {
        std::thread::sleep(Duration::from_millis(250));
        cubes_b = ok(&sock_b, json!({ "op": "list_cube_keys" }));
    }
    assert_eq!(
        cubes_b["cubes"], cubes_a["cubes"],
        "b did not converge on a's cubes"
    );
    let ch = ok(&sock_b, json!({ "op": "chain" }));
    let want = 27 * cubes_a["count"].as_u64().unwrap();
    assert!(
        ch["cube_curve"]["blocks_persisted"].as_u64() >= Some(want),
        "{ch}"
    );

    for (cfg, lock, n) in [(&cfg_b, "b.lock", b), (&cfg_a, "a.lock", a)] {
        assert_eq!(run(cfg, &root.join(lock), "stop").status.code(), Some(0));
        assert_eq!(n.exit_code(Duration::from_secs(5)), Some(0));
    }
    // b's adopted cube survives its restart
    let b = start_cmd(cmd(&cfg_b, "b.lock"), &sock_b);
    assert_eq!(
        ok(&sock_b, json!({ "op": "list_cube_keys" }))["cubes"],
        cubes_a["cubes"]
    );
    assert_eq!(
        run(&cfg_b, &root.join("b.lock"), "stop").status.code(),
        Some(0)
    );
    assert_eq!(b.exit_code(Duration::from_secs(5)), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// A node started with nothing in its environment from a launcher still runs the network's consensus: v2, from
/// xmbl's own defaults, not from what handoff's coordinator used to inject.
#[test]
fn daemon_runs_consensus_v2_with_no_launcher_env() {
    let root = scratch("netdef");
    let roles = json!({ "storage": false, "compute": false, "validate": true, "lead": true, "contracts": false });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "d", roles)).unwrap())
            .unwrap();
    cfg["identity_path"] = json!(root.join("agents/d/xmbl.json").display().to_string());
    let cfg_path = root.join("d.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let mut c = node_cmd(&cfg_path, &root.join("d.lock"), "start");
    c.env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env_remove("XMBL_MASTER_KEY")
        .env_remove("HANDOFF_XMBL_MASTER_KEY")
        .env_remove("XPC_CONSENSUS_V2")
        .env_remove("XPC_TX_TTL_MS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let err = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    // Reaped as soon as it exits, so `stop` sees it go rather than waiting out its 15 s on a zombie.
    let pid = child.id();
    let (done_tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(child.wait().ok().and_then(|s| s.code()));
    });
    let until = Instant::now() + Duration::from_secs(60);
    let mut seen = Vec::new();
    while Instant::now() < until && !seen.iter().any(|l: &String| l.contains("consensus v2")) {
        if let Ok(l) = rx.recv_timeout(Duration::from_millis(200)) {
            seen.push(l);
        }
    }
    // Boot logs "consensus v2" before the pidfile is written: stop only once the control socket (served after
    // the pidfile) is up, or `stop` finds no pid and signals nothing.
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until && !root.join("d/node.sock").exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let stop = run(&cfg_path, &root.join("d.lock"), "stop");
    // Never wait on the node unbounded: one that will not exit fails this test, not the whole suite.
    let exited = done.recv_timeout(Duration::from_secs(20)).is_ok();
    if !exited {
        // SAFETY: our own child, still unreaped (its reaper has not answered), so the pid is still ours.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        let _ = done.recv_timeout(Duration::from_secs(5));
    }
    seen.extend(rx.try_iter());
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        seen.iter().any(|l| l.contains("consensus v2 (seal rounds")),
        "a bare node did not run consensus v2: {seen:?}"
    );
    assert!(
        exited,
        "the node did not exit within 20 s of stop ({}): {seen:?}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert_eq!(
        stop.status.code(),
        Some(0),
        "stop: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
}

/// A real `xmbl-node` booted with no `bootstrap_peers` in its config and `XMBL_BOOTSTRAP_PEERS` unset dials
/// `PUBLISHED_SEEDS` and nothing else.
#[test]
fn daemon_dials_published_seeds_when_bootstrap_unset() {
    let root = scratch("pubseeds");
    let roles = json!({
        "storage": false,
        "compute": false,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": false
    });
    let cfg_path = write_config(&root, "d", roles);
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(
        !cfg.as_object().unwrap().contains_key("bootstrap_peers"),
        "config must omit bootstrap_peers"
    );
    let mut c = node_cmd(&cfg_path, &root.join("d.lock"), "start");
    c.env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XCS_SYNC", "0")
        .env_remove("XMBL_BOOTSTRAP_PEERS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let err = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let pid = child.id();
    let (done_tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(child.wait().ok().and_then(|s| s.code()));
    });
    let prefix = "xmbl-node: bootstrap dialing ";
    let expected: Vec<String> = xmbl_core::daemon::PUBLISHED_SEEDS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut seen = Vec::new();
    let mut dialed = Vec::new();
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until && dialed.len() < expected.len() {
        if let Ok(l) = rx.recv_timeout(Duration::from_millis(200)) {
            if let Some(addr) = l.strip_prefix(prefix) {
                dialed.push(addr.trim().to_string());
            }
            seen.push(l);
        }
    }
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until && !root.join("d/node.sock").exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let stop = run(&cfg_path, &root.join("d.lock"), "stop");
    let exited = done.recv_timeout(Duration::from_secs(20)).is_ok();
    if !exited {
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        let _ = done.recv_timeout(Duration::from_secs(5));
    }
    for l in rx.try_iter() {
        if let Some(addr) = l.strip_prefix(prefix) {
            dialed.push(addr.trim().to_string());
        }
        seen.push(l);
    }
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        dialed, expected,
        "node without bootstrap_peers or XMBL_BOOTSTRAP_PEERS must dial PUBLISHED_SEEDS and nothing else: {seen:?}"
    );
    assert!(
        exited,
        "the node did not exit within 20 s of stop ({}): {seen:?}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert_eq!(
        stop.status.code(),
        Some(0),
        "stop: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
}

/// Current Resident Set Size of `pid` in KiB.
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

/// Build a self-certifying cube whose 27 anchor txs each carry `pad_bytes` of payload (~27 * pad_bytes JSON).
/// True physical footprint in KiB: `VmRSS` on Linux, `ri_phys_footprint` (`proc_pid_rusage`) on macOS
/// (includes compressed pages so macOS's VM compressor cannot hide retained heap).
fn process_footprint_kib(pid: u32) -> u64 {
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(n) = rest.split_whitespace().next().and_then(|v| v.parse().ok()) {
                    return n;
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn proc_pid_rusage(
                pid: libc::c_int,
                flavor: libc::c_int,
                buffer: *mut u8,
            ) -> libc::c_int;
        }
        const RUSAGE_INFO_V2: libc::c_int = 2;
        let mut buf = [0u8; 512];
        // SAFETY: `rusage_info_v2` is <= 296 bytes; `ri_phys_footprint` is u64 at byte offset 72.
        if unsafe { proc_pid_rusage(pid as libc::c_int, RUSAGE_INFO_V2, buf.as_mut_ptr()) } == 0 {
            let bytes = u64::from_ne_bytes(buf[72..80].try_into().unwrap());
            return bytes / 1024;
        }
    }
    process_rss_kib(pid)
}

/// Generate `total` unique, cryptographically valid cubes for cube-sync RSS testing.
/// Mines 27 base anchor txs once (<20 ms) and varies `ts` per cube so every block hash, block id,
/// face root, and cube id across all `total` cubes is unique and passes `verify_cube`.
fn synth_sync_cubes(total: usize, pad_bytes: usize) -> Vec<(String, String, Value)> {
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

    let pad = "x".repeat(pad_bytes);
    let base: Vec<Value> = (0..27usize)
        .map(|j| {
            let ev_hash = sha256_hex(format!("rss-base-{j}").as_bytes());
            let stub = json!({
                "type": "anchor",
                "event": "task.created",
                "hash": ev_hash,
                "ts": 1_700_000_000_000u64,
                "prior": "",
            });
            let body = micromine_body(&stub).unwrap();
            let mined = micromine(&xmbl_identity::jsjson::stringify(&body), 7).unwrap();
            let mut tx = stub;
            tx["xid"] = json!(mined.xid);
            tx["nonce"] = json!(mined.nonce);
            tx["payload"] = json!(pad);
            tx
        })
        .collect();

    (0..total)
        .map(|cube_seq| {
            let mut blocks: Vec<(String, Value)> = Vec::with_capacity(27);
            for (j, btx) in base.iter().enumerate() {
                let mut tx = btx.clone();
                tx["ts"] = json!(1_700_000_000_000u64 + (cube_seq as u64) * 100 + (j as u64));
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
        })
        .collect()
}

/// Syncing 3,000 cubes (81,000 blocks) with default cache settings persists every cube to disk,
/// keeps `blocks_in_memory` capped, holds daemon RSS/footprint under an absolute 150 MiB ceiling,
/// plots RSS at 1,000, 2,000, and 3,000 cubes asserting a flat slope (no linear/superlinear growth),
/// serves evicted cubes back from disk, and restarts bounded.
#[test]
fn daemon_cube_sync_rss_stays_bounded_past_cache_cap() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use xmbl_cubic_ledger::cube_sync::{
        set_digest, verify_cube, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST,
    };
    use xmbl_cubic_ledger::ledger::DEFAULT_ADOPTED_CACHE_CUBES;

    const CHECKPOINTS: [usize; 3] = [1000, 2000, 3000];
    const TOTAL_CUBES: usize = CHECKPOINTS[2];
    // 27 blocks * ~400 B payload ≈ ~20 KiB JSON/cube (~26 MiB snappy on disk at 3,000 cubes, matching prod).
    const PAD_BYTES: usize = 400;
    const RSS_CEILING_KIB: u64 = 150 * 1024;
    const SEGMENT_MAX_GROWTH_KIB: u64 = 15 * 1024;
    const TOTAL_SLOPE_MAX_GROWTH_KIB: u64 = 20 * 1024;

    let root = scratch("syncrss");
    let cubes = synth_sync_cubes(TOTAL_CUBES, PAD_BYTES);
    let cube_map: Arc<HashMap<String, Value>> = Arc::new(
        cubes
            .iter()
            .map(|(id, _, payload)| (id.clone(), payload["faces"].clone()))
            .collect(),
    );
    let mut all_meta: Vec<(String, String)> = cubes
        .iter()
        .map(|(id, mr, _)| (id.clone(), mr.clone()))
        .collect();
    all_meta.sort_by(|a, b| a.0.cmp(&b.0));
    drop(cubes);
    let exposed: Arc<Mutex<Vec<(String, String)>>> =
        Arc::new(Mutex::new(all_meta[..CHECKPOINTS[0]].to_vec()));
    let served_back: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));

    // In-process libp2p peer serving cubes on sync:digest / sync:list / sync:cube.
    let peer_key = Keypair::generate_ed25519();
    let peer = NetNode::start(
        peer_key,
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let peer_id = peer.peer_id().to_string();
    let peer_addr = block_on(peer.addrs()).unwrap()[0].to_string();
    for topic in [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE] {
        block_on(peer.subscribe(topic)).unwrap();
    }
    let mut rx = peer.messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
    let p_in = peer.clone();
    let p_id = peer_id.clone();
    let exp_in = exposed.clone();
    let map_in = cube_map.clone();
    let back_in = served_back.clone();
    let target_evicted_id = all_meta[0].0.clone();
    let stop_peer = Arc::new(AtomicBool::new(false));
    let stop_in = stop_peer.clone();
    let peer_thread = std::thread::spawn(move || {
        use tokio::sync::broadcast::error::TryRecvError;
        while !stop_in.load(Ordering::Relaxed) {
            match rx.try_recv() {
                Ok(m) => {
                    let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                        continue;
                    };
                    if msg.get("nodeId").and_then(Value::as_str) == Some(p_id.as_str()) {
                        continue;
                    }
                    match m.topic.as_str() {
                        TOPIC_DIGEST => {
                            let list = exp_in.lock().unwrap().clone();
                            let dig = set_digest(&list);
                            if msg.get("digest").and_then(Value::as_str) != Some(dig.as_str()) {
                                let body = json!({
                                    "nodeId": p_id,
                                    "count": list.len(),
                                    "digest": dig,
                                });
                                let _ = block_on(p_in.publish(
                                    TOPIC_DIGEST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_LIST => {
                            if msg.get("req").and_then(Value::as_str).is_some() {
                                let list = exp_in.lock().unwrap().clone();
                                let rows: Vec<Value> = list
                                    .into_iter()
                                    .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
                                    .collect();
                                let body = json!({ "nodeId": p_id, "cubes": rows });
                                let _ = block_on(p_in.publish(
                                    TOPIC_LIST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_CUBE => {
                            if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                                if msg.get("req").and_then(Value::as_str).is_some() {
                                    if let Some(faces) = map_in.get(req_id) {
                                        let body =
                                            json!({ "nodeId": p_id, "id": req_id, "faces": faces });
                                        let _ = block_on(p_in.publish(
                                            TOPIC_CUBE,
                                            xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                        ));
                                    }
                                } else if req_id == target_evicted_id
                                    && msg.get("faces").is_some_and(Value::is_array)
                                {
                                    *back_in.lock().unwrap() = Some(msg);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(TryRecvError::Closed) => break,
            }
        }
    });

    let roles = json!({
        "storage": false,
        "compute": false,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": false
    });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "n", roles)).unwrap())
            .unwrap();
    cfg["bootstrap_peers"] = json!([peer_addr]);
    let cfg_path = root.join("n.json");
    let sock = root.join("n/node.sock");
    let lock = root.join("n.lock");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();

    let make_cmd = || {
        let mut c = node_cmd(&cfg_path, &lock, "start");
        c.env("HOME", &root)
            .env("XMBL_MDNS", "0")
            .env("XCS_SYNC", "1")
            .env("XCS_SYNC_DIGEST_MS", "250")
            .env("XCS_SYNC_MAX_INFLIGHT", "32")
            .env_remove("XCS_SYNC_CACHE_CUBES");
        c
    };

    let node = start_cmd(make_cmd(), &sock);

    let wait_count = |want: u64, secs: u64| {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            let r = ok(&sock, json!({ "op": "list_cube_keys" }));
            if r["count"].as_u64() == Some(want) {
                return r;
            }
            assert!(
                Instant::now() < until,
                "timed out waiting for {want} synced cubes: last={r}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    };

    let max_cached_blocks = (DEFAULT_ADOPTED_CACHE_CUBES * 27) as u64;
    let mut mem_at = [0u64; 3];
    let mut ch_after = Value::Null;

    // Sync in three checkpoints (1,000 -> 2,000 -> 3,000 cubes / 81,000 blocks) and plot RSS/footprint.
    for (idx, &target) in CHECKPOINTS.iter().enumerate() {
        if idx > 0 {
            let slice = all_meta[..target].to_vec();
            let pub_dig = json!({
                "nodeId": peer_id,
                "count": slice.len(),
                "digest": set_digest(&slice),
            });
            *exposed.lock().unwrap() = slice;
            let _ = block_on(peer.publish(
                TOPIC_DIGEST,
                xmbl_identity::jsjson::stringify(&pub_dig).into_bytes(),
            ));
        }
        wait_count(target as u64, 180);
        let ch = ok(&sock, json!({ "op": "chain" }));
        let mem = process_footprint_kib(node.pid);
        mem_at[idx] = mem;
        assert!(
            ch["cube_curve"]["blocks_in_memory"].as_u64().unwrap() <= max_cached_blocks,
            "blocks_in_memory exceeded default cap at {target} cubes: {ch}"
        );
        assert!(
            mem <= RSS_CEILING_KIB,
            "RSS/footprint at {target} cubes ({:.1} MiB) exceeded 150 MiB ceiling",
            mem as f64 / 1024.0
        );
        ch_after = ch;
    }

    let delta_1k_2k = mem_at[1].saturating_sub(mem_at[0]);
    let delta_2k_3k = mem_at[2].saturating_sub(mem_at[1]);
    let delta_1k_3k = mem_at[2].saturating_sub(mem_at[0]);
    eprintln!(
        "sync RSS curve (cubes -> MiB): 1000={:.1}, 2000={:.1}, 3000={:.1} | slopes: 1k->2k={:+.1} MiB ({:+.2} KiB/cube), 2k->3k={:+.1} MiB ({:+.2} KiB/cube), 1k->3k={:+.1} MiB | blocks_in_memory={}, blocks_persisted={}",
        mem_at[0] as f64 / 1024.0,
        mem_at[1] as f64 / 1024.0,
        mem_at[2] as f64 / 1024.0,
        (mem_at[1] as f64 - mem_at[0] as f64) / 1024.0,
        (mem_at[1] as f64 - mem_at[0] as f64) / 1000.0,
        (mem_at[2] as f64 - mem_at[1] as f64) / 1024.0,
        (mem_at[2] as f64 - mem_at[1] as f64) / 1000.0,
        (mem_at[2] as f64 - mem_at[0] as f64) / 1024.0,
        ch_after["cube_curve"]["blocks_in_memory"],
        ch_after["cube_curve"]["blocks_persisted"],
    );

    assert_eq!(
        ch_after["cube_curve"]["cubes_persisted"],
        json!(TOTAL_CUBES),
        "{ch_after}"
    );
    assert_eq!(
        ch_after["cube_curve"]["blocks_persisted"],
        json!(TOTAL_CUBES * 27),
        "{ch_after}"
    );
    assert!(
        delta_1k_2k <= SEGMENT_MAX_GROWTH_KIB,
        "RSS/footprint slope 1000->2000 not flat: grew by {:.1} MiB ({:.1} -> {:.1} MiB)",
        delta_1k_2k as f64 / 1024.0,
        mem_at[0] as f64 / 1024.0,
        mem_at[1] as f64 / 1024.0
    );
    assert!(
        delta_2k_3k <= SEGMENT_MAX_GROWTH_KIB,
        "RSS/footprint slope 2000->3000 not flat: grew by {:.1} MiB ({:.1} -> {:.1} MiB)",
        delta_2k_3k as f64 / 1024.0,
        mem_at[1] as f64 / 1024.0,
        mem_at[2] as f64 / 1024.0
    );
    assert!(
        delta_1k_3k <= TOTAL_SLOPE_MAX_GROWTH_KIB,
        "RSS/footprint did not stay flat from 1000 to 3000 cubes: grew by {:.1} MiB ({:.1} -> {:.1} -> {:.1} MiB)",
        delta_1k_3k as f64 / 1024.0,
        mem_at[0] as f64 / 1024.0,
        mem_at[1] as f64 / 1024.0,
        mem_at[2] as f64 / 1024.0
    );

    // Proof that evicted cube #0 is still served back from disk on sync:cube.
    let req = json!({ "req": peer_id, "id": all_meta[0].0 });
    let _ = block_on(peer.publish(
        TOPIC_CUBE,
        xmbl_identity::jsjson::stringify(&req).into_bytes(),
    ));
    let until = Instant::now() + Duration::from_secs(30);
    let fetched = loop {
        if let Some(m) = served_back.lock().unwrap().take() {
            break m;
        }
        assert!(
            Instant::now() < until,
            "daemon did not serve evicted cube {} from disk",
            all_meta[0].0
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        verify_cube(&fetched, Some(&all_meta[0].0)).unwrap().id,
        all_meta[0].0
    );

    // Stop and restart: rehydration from 3,000 persisted cubes must also stay under the ceiling.
    assert_eq!(run(&cfg_path, &lock, "stop").status.code(), Some(0));
    assert_eq!(node.exit_code(Duration::from_secs(15)), Some(0));

    let restarted = start_cmd(make_cmd(), &sock);
    let ch_boot = ok(&sock, json!({ "op": "chain" }));
    let mem_boot = process_footprint_kib(restarted.pid);
    eprintln!(
        "sync RSS after restart on {TOTAL_CUBES} cubes: {:.1} MiB, blocks_in_memory={}",
        mem_boot as f64 / 1024.0,
        ch_boot["cube_curve"]["blocks_in_memory"],
    );
    assert_eq!(
        ok(&sock, json!({ "op": "list_cube_keys" }))["count"],
        json!(TOTAL_CUBES)
    );
    assert!(
        ch_boot["cube_curve"]["blocks_in_memory"].as_u64().unwrap() <= max_cached_blocks,
        "blocks_in_memory exceeded default cap after restart: {ch_boot}"
    );
    assert!(
        mem_boot <= RSS_CEILING_KIB,
        "post-restart RSS/footprint ({:.1} MiB) exceeded 150 MiB ceiling",
        mem_boot as f64 / 1024.0
    );

    assert_eq!(run(&cfg_path, &lock, "stop").status.code(), Some(0));
    assert_eq!(restarted.exit_code(Duration::from_secs(15)), Some(0));
    stop_peer.store(true, Ordering::Relaxed);
    peer.shutdown();
    let _ = peer_thread.join();
    let _ = std::fs::remove_dir_all(&root);
}

/// Time-driven gossip/sync soak test: once a node holds a large cube set (2,000 cubes), simulate 60+ minutes
/// of continuous `sync:digest` + `sync:list` (both inbound full lists and outbound `sync:list {req}` serving)
/// plus `consensus:raw_tx` presence/report traffic with ZERO new cubes adopted, and assert RSS stays flat.
#[test]
fn daemon_cube_sync_soak_rss_stays_flat_with_zero_new_cubes() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use xmbl_consensus::gossip::TOPIC as GOSSIP_TOPIC;
    use xmbl_cubic_ledger::cube_sync::{set_digest, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};

    const HELD_CUBES: usize = 2000;
    const PAD_BYTES: usize = 200;
    // 160 digest/list rounds = 80 simulated minutes at default 30s XCS_SYNC_DIGEST_MS.
    const SOAK_ROUNDS: usize = 160;
    const WARMUP_ROUND: usize = 40;
    const SOAK_TOTAL_MAX_GROWTH_KIB: u64 = 15 * 1024;
    const SOAK_SLOPE_MAX_GROWTH_KIB: u64 = 8 * 1024;
    const RSS_CEILING_KIB: u64 = 150 * 1024;

    let root = scratch("syncsoak");
    let cubes = synth_sync_cubes(HELD_CUBES, PAD_BYTES);
    let cube_map: Arc<HashMap<String, Value>> = Arc::new(
        cubes
            .iter()
            .map(|(id, _, payload)| (id.clone(), payload["faces"].clone()))
            .collect(),
    );
    let mut all_meta: Vec<(String, String)> = cubes
        .iter()
        .map(|(id, mr, _)| (id.clone(), mr.clone()))
        .collect();
    all_meta.sort_by(|a, b| a.0.cmp(&b.0));
    drop(cubes);

    // Extra unservable cube id so the peer's digest permanently differs from the daemon's during soak.
    let mut soak_meta = all_meta.clone();
    soak_meta.push(("deadbeef00000000".to_string(), "0".repeat(64)));
    let soak_digest = set_digest(&soak_meta);
    let soak_rows: Vec<Value> = soak_meta
        .iter()
        .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
        .collect();

    let exposed: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(all_meta.clone()));
    let soak_active = Arc::new(AtomicBool::new(false));
    let lists_heard = Arc::new(AtomicU64::new(0));

    let peer = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let peer_id = peer.peer_id().to_string();
    let peer_addr = block_on(peer.addrs()).unwrap()[0].to_string();
    for topic in [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE, GOSSIP_TOPIC] {
        block_on(peer.subscribe(topic)).unwrap();
    }
    let mut rx = peer.messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
    let p_in = peer.clone();
    let p_id = peer_id.clone();
    let exp_in = exposed.clone();
    let map_in = cube_map.clone();
    let soak_in = soak_active.clone();
    let lists_in = lists_heard.clone();
    let stop_peer = Arc::new(AtomicBool::new(false));
    let stop_in = stop_peer.clone();
    let peer_thread = std::thread::spawn(move || {
        use tokio::sync::broadcast::error::TryRecvError;
        while !stop_in.load(Ordering::Relaxed) {
            match rx.try_recv() {
                Ok(m) => {
                    let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                        continue;
                    };
                    if msg.get("nodeId").and_then(Value::as_str) == Some(p_id.as_str()) {
                        continue;
                    }
                    match m.topic.as_str() {
                        TOPIC_DIGEST => {
                            if !soak_in.load(Ordering::Relaxed) {
                                let list = exp_in.lock().unwrap().clone();
                                let dig = set_digest(&list);
                                if msg.get("digest").and_then(Value::as_str) != Some(dig.as_str()) {
                                    let body = json!({
                                        "nodeId": p_id,
                                        "count": list.len(),
                                        "digest": dig,
                                    });
                                    let _ = block_on(p_in.publish(
                                        TOPIC_DIGEST,
                                        xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                    ));
                                }
                            }
                        }
                        TOPIC_LIST => {
                            if msg.get("cubes").is_some() {
                                lists_in.fetch_add(1, Ordering::Relaxed);
                            } else if msg.get("req").and_then(Value::as_str).is_some() {
                                let list = exp_in.lock().unwrap().clone();
                                let rows: Vec<Value> = list
                                    .into_iter()
                                    .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
                                    .collect();
                                let body = json!({ "nodeId": p_id, "cubes": rows });
                                let _ = block_on(p_in.publish(
                                    TOPIC_LIST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_CUBE if !soak_in.load(Ordering::Relaxed) => {
                            if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                                if msg.get("req").and_then(Value::as_str).is_some() {
                                    if let Some(faces) = map_in.get(req_id) {
                                        let body = json!({
                                            "nodeId": p_id,
                                            "id": req_id,
                                            "faces": faces,
                                        });
                                        let _ = block_on(p_in.publish(
                                            TOPIC_CUBE,
                                            xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(TryRecvError::Closed) => break,
            }
        }
    });

    let roles = json!({
        "storage": true,
        "compute": true,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": true
    });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "n", roles)).unwrap())
            .unwrap();
    // Create a real MAYO-1 identity so Consensus, Presence, and signing are active (matching field nodes).
    let master_path = root.join(".xmbl/keys/xmbl-master.key");
    let master = xmbl_identity::keystore::ensure_master_key(Some(&master_path)).unwrap();
    let id_path = root.join("keys/soaknode/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_path,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    cfg["identity_path"] = json!(id_path.display().to_string());
    cfg["bootstrap_peers"] = json!([peer_addr]);
    let cfg_path = root.join("n.json");
    let sock = root.join("n/node.sock");
    let lock = root.join("n.lock");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();

    let mut cmd = node_cmd(&cfg_path, &lock, "start");
    cmd.env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XMBL_MALLOC_TRIM_MS", "2000")
        .env("XCS_SYNC", "1")
        .env("XCS_SYNC_DIGEST_MS", "250")
        .env("XCS_SYNC_MAX_INFLIGHT", "32")
        .env("XCS_SYNC_PENDING_TTL_MS", "5000")
        .env("XCS_SYNC_MAX_ATTEMPTS", "10")
        .env_remove("XCS_SYNC_CACHE_CUBES");
    let node = start_cmd(cmd, &sock);

    // Phase 1: sync the initial 2,000 cubes.
    let until = Instant::now() + Duration::from_secs(180);
    loop {
        let r = ok(&sock, json!({ "op": "list_cube_keys" }));
        if r["count"].as_u64() == Some(HELD_CUBES as u64) {
            break;
        }
        assert!(
            Instant::now() < until,
            "timed out syncing initial cubes: {r}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    // Phase 2: switch peer to soak mode (1 extra unservable cube, zero new cubes adopted).
    *exposed.lock().unwrap() = soak_meta.clone();
    soak_active.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(500));

    let mem_start = process_footprint_kib(node.pid);
    let mut mem_warmup = 0u64;
    let mut samples = vec![(0usize, mem_start)];

    let digest_msg = xmbl_identity::jsjson::stringify(&json!({
        "nodeId": peer_id,
        "count": soak_meta.len(),
        "digest": soak_digest,
    }))
    .into_bytes();
    let list_req_msg = xmbl_identity::jsjson::stringify(&json!({
        "req": peer_id,
    }))
    .into_bytes();
    let full_list_msg = xmbl_identity::jsjson::stringify(&json!({
        "nodeId": peer_id,
        "cubes": soak_rows,
    }))
    .into_bytes();
    let dup_cube_msg = xmbl_identity::jsjson::stringify(&json!({
        "nodeId": peer_id,
        "id": all_meta[0].0,
        "faces": cube_map.get(&all_meta[0].0).unwrap(),
    }))
    .into_bytes();
    let evicted_cube_req = xmbl_identity::jsjson::stringify(&json!({
        "req": peer_id,
        "id": all_meta[0].0,
    }))
    .into_bytes();

    // Signer key for MAYO-signed raw_tx gossip during soak.
    let tx_id_path = root.join("keys/soaktx/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &tx_id_path,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    let tx_rec = xmbl_identity::keystore::Record::read(&tx_id_path).unwrap();
    let tx_pk_b64 = tx_rec.public_key.clone();
    let tx_sk_b64 = tx_rec.secret_key(&master).unwrap();
    let tx_addr = tx_rec.address().unwrap();

    for round in 1..=SOAK_ROUNDS {
        // Simulate differing peer digest + unsolicited full list + list request + dup cube + evicted cube request + consensus gossip.
        let _ = block_on(peer.publish(TOPIC_DIGEST, digest_msg.clone()));
        let _ = block_on(peer.publish(TOPIC_LIST, full_list_msg.clone()));
        let _ = block_on(peer.publish(TOPIC_LIST, list_req_msg.clone()));
        let _ = block_on(peer.publish(TOPIC_CUBE, dup_cube_msg.clone()));
        if round % 10 == 0 {
            let _ = block_on(peer.publish(TOPIC_CUBE, evicted_cube_req.clone()));
        }
        // Consensus gossip: 5 validation_reports for unseen txs + 2 MAYO-signed raw_txs per round.
        for k in 0..5 {
            let report_msg = serde_json::to_vec(&json!({
                "type": "validation_report",
                "rawTxId": format!("unseen-raw-tx-{round}-{k}"),
                "taskId": format!("unseen-raw-tx-{round}-{k}:v1:validate"),
                "validatorId": "xmbl_validator_soak_1",
                "timestamp": 1_700_000_000_000u64 + (round * 10 + k) as u64,
            }))
            .unwrap();
            let _ = block_on(peer.publish(GOSSIP_TOPIC, report_msg));
        }
        for k in 0..2 {
            let raw_tx = json!({
                "type": "transfer",
                "from": tx_addr,
                "to": "xmbl_recipient_soak",
                "amount": 1,
                "nonce": round * 10 + k,
                "timestamp": 1_700_000_000_000u64 + (round * 10 + k) as u64,
            });
            let tx = xmbl_identity::tx::sign_transaction(&raw_tx, &tx_pk_b64, &tx_sk_b64).unwrap();
            let raw_msg = serde_json::to_vec(&json!({
                "type": "raw_tx",
                "leaderId": tx_addr,
                "tx": tx,
                "leaders": [tx_addr],
                "signerKey": tx_pk_b64,
            }))
            .unwrap();
            let _ = block_on(peer.publish(GOSSIP_TOPIC, raw_msg));
        }
        std::thread::sleep(Duration::from_millis(80));
        if round % 40 == 0 {
            let m = process_footprint_kib(node.pid);
            if round == WARMUP_ROUND {
                mem_warmup = m;
            }
            samples.push((round, m));
        }
    }
    // Wait past gossipsub mcache history_length (3s) + one trim cycle before final reading.
    std::thread::sleep(Duration::from_millis(3500));
    let mem_end = process_footprint_kib(node.pid);
    let after_cubes = ok(&sock, json!({ "op": "list_cube_keys" }))["count"]
        .as_u64()
        .unwrap();
    let total_growth_kib = mem_end.saturating_sub(mem_start);
    let slope_growth_kib = mem_end.saturating_sub(mem_warmup);
    let curve: String = samples
        .iter()
        .map(|(r, k)| format!("r{r}={:.1}MiB", *k as f64 / 1024.0))
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!(
        "soak RSS ({SOAK_ROUNDS} rounds, 0 new cubes, held={after_cubes}, lists_served_to_peer={}): {curve}, end={:.1}MiB, total_delta={:+.1}MiB, post_warmup_delta={:+.1}MiB",
        lists_heard.load(Ordering::Relaxed),
        mem_end as f64 / 1024.0,
        (mem_end as f64 - mem_start as f64) / 1024.0,
        (mem_end as f64 - mem_warmup as f64) / 1024.0,
    );

    assert_eq!(after_cubes, HELD_CUBES as u64);
    assert!(
        mem_end <= RSS_CEILING_KIB,
        "soak RSS ({:.1} MiB) exceeded 150 MiB ceiling",
        mem_end as f64 / 1024.0
    );
    assert!(
        total_growth_kib <= SOAK_TOTAL_MAX_GROWTH_KIB,
        "soak RSS grew by {:.1} MiB ({:.1} -> {:.1} MiB) with 0 new cubes: {curve}",
        total_growth_kib as f64 / 1024.0,
        mem_start as f64 / 1024.0,
        mem_end as f64 / 1024.0
    );
    assert!(
        slope_growth_kib <= SOAK_SLOPE_MAX_GROWTH_KIB,
        "soak RSS slope after warmup (r{WARMUP_ROUND} -> r{SOAK_ROUNDS}) not flat: grew by {:.1} MiB ({:.1} -> {:.1} MiB): {curve}",
        slope_growth_kib as f64 / 1024.0,
        mem_warmup as f64 / 1024.0,
        mem_end as f64 / 1024.0
    );

    assert_eq!(run(&cfg_path, &lock, "stop").status.code(), Some(0));
    assert_eq!(node.exit_code(Duration::from_secs(15)), Some(0));
    stop_peer.store(true, Ordering::Relaxed);
    peer.shutdown();
    let _ = peer_thread.join();
    let _ = std::fs::remove_dir_all(&root);
}

/// Spawn a loopback TCP proxy that throttles bytes flowing from `upstream` -> `client` to `bytes_per_sec`
/// (simulating a peer behind a slow/throttled circuit relay). Returns the proxy's local port.
fn spawn_throttled_tcp_proxy(
    upstream: std::net::SocketAddr,
    bytes_per_sec: usize,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> u16 {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::Ordering;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((client, _)) => {
                    let stop_c = stop.clone();
                    std::thread::spawn(move || {
                        let Ok(server) = TcpStream::connect(upstream) else {
                            return;
                        };
                        let _ = client.set_nonblocking(false);
                        let _ = server.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = server.set_read_timeout(Some(Duration::from_millis(200)));
                        let (Ok(mut c_rd), Ok(mut c_wr)) = (client.try_clone(), client.try_clone())
                        else {
                            return;
                        };
                        let (Ok(mut s_rd), Ok(mut s_wr)) = (server.try_clone(), server.try_clone())
                        else {
                            return;
                        };
                        let stop_up = stop_c.clone();
                        let up = std::thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            while !stop_up.load(Ordering::Relaxed) {
                                match c_rd.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if s_wr.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                                    Err(_) => break,
                                }
                            }
                        });
                        // Downlink (relay -> slow peer): strictly rate-limited to `bytes_per_sec`.
                        let mut buf = [0u8; 1024];
                        while !stop_c.load(Ordering::Relaxed) {
                            match s_rd.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if c_wr.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let delay_ms =
                                        ((n as u64) * 1000 / (bytes_per_sec.max(1) as u64)).max(1);
                                    std::thread::sleep(Duration::from_millis(delay_ms));
                                }
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                                Err(_) => break,
                            }
                        }
                        let _ = up.join();
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    port
}

/// Reproduces the field superlinear RSS leak on a peer behind a throttled circuit-relay hop:
/// 1. Seeds 600 cubes into the daemon via a fast peer and verifies paginated `sync:list` (`<= 256` ids/page).
/// 2. Connects a slow peer behind a real `relay_server: true` hop throttled to 8 KiB/s via TCP proxy.
/// 3. Pumps continuous `sync:list`, `sync:cube`, and `consensus:raw_tx` gossip traffic through the daemon.
/// 4. Exercises `xmbl-node call debug.mem` CLI shorthand, verifies bounded per-peer gossipsub queues +
///    non-zero `blocked_forward_msgs` + `dropped_peer_msgs`, and asserts flat RSS.
#[test]
fn daemon_throttled_relay_and_debug_mem_rss_stays_flat() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use xmbl_consensus::gossip::TOPIC as GOSSIP_TOPIC;
    use xmbl_core::compute_ops::REQUEST_TOPIC as COMPUTE_TOPIC;
    use xmbl_cubic_ledger::cube_sync::{set_digest, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};
    use xmbl_networking::net::{Multiaddr, Protocol};

    const HELD_CUBES: usize = 600;
    const PAD_BYTES: usize = 200;
    const PAGE_SIZE: usize = 256;
    const RSS_CEILING_KIB: u64 = 150 * 1024;
    const MAX_GROWTH_KIB: u64 = 15 * 1024;

    let root = scratch("throttledrelay");
    let cubes = synth_sync_cubes(HELD_CUBES, PAD_BYTES);
    let cube_map: Arc<HashMap<String, Value>> = Arc::new(
        cubes
            .iter()
            .map(|(id, _, payload)| (id.clone(), payload["faces"].clone()))
            .collect(),
    );
    let mut all_meta: Vec<(String, String)> = cubes
        .iter()
        .map(|(id, mr, _)| (id.clone(), mr.clone()))
        .collect();
    all_meta.sort_by(|a, b| a.0.cmp(&b.0));
    drop(cubes);

    // 1. Real circuit-relay server on loopback with 10 MiB circuit limit so the throttled circuit stays open.
    let relay = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            relay_server: true,
            relay_data_limit: Some(10 * 1024 * 1024),
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let relay_id = relay.peer_id();
    let relay_addr_ma = block_on(relay.addrs()).unwrap()[0].clone();
    let relay_addr = relay_addr_ma.to_string();
    let relay_port = relay_addr_ma
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();

    // 2. Fast seeder peer (also inspects every sync:list emitted by the daemon to assert pagination).
    let seeder = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let seeder_id = seeder.peer_id().to_string();
    let seeder_addr = block_on(seeder.addrs()).unwrap()[0].to_string();
    for topic in [
        TOPIC_DIGEST,
        TOPIC_LIST,
        TOPIC_CUBE,
        GOSSIP_TOPIC,
        COMPUTE_TOPIC,
    ] {
        block_on(seeder.subscribe(topic)).unwrap();
    }
    let mut srx = seeder.messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
    let stop_all = Arc::new(AtomicBool::new(false));
    let max_list_page_seen = Arc::new(AtomicUsize::new(0));
    let next_cursor_seen = Arc::new(AtomicBool::new(false));
    let seeding_done = Arc::new(AtomicBool::new(false));

    let s_node = seeder.clone();
    let s_id = seeder_id.clone();
    let s_meta = all_meta.clone();
    let s_map = cube_map.clone();
    let s_stop = stop_all.clone();
    let s_max_page = max_list_page_seen.clone();
    let s_next = next_cursor_seen.clone();
    let s_done = seeding_done.clone();
    let seeder_thread = std::thread::spawn(move || {
        use tokio::sync::broadcast::error::TryRecvError;
        let dig = set_digest(&s_meta);
        while !s_stop.load(Ordering::Relaxed) {
            match srx.try_recv() {
                Ok(m) => {
                    let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                        continue;
                    };
                    if msg.get("nodeId").and_then(Value::as_str) == Some(s_id.as_str()) {
                        continue;
                    }
                    match m.topic.as_str() {
                        TOPIC_DIGEST if !s_done.load(Ordering::Relaxed) => {
                            if msg.get("digest").and_then(Value::as_str) != Some(dig.as_str()) {
                                let body = json!({
                                    "nodeId": s_id,
                                    "count": s_meta.len(),
                                    "digest": dig,
                                });
                                let _ = block_on(s_node.publish(
                                    TOPIC_DIGEST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_LIST => {
                            if let Some(arr) = msg.get("cubes").and_then(Value::as_array) {
                                s_max_page.fetch_max(arr.len(), Ordering::Relaxed);
                                if msg
                                    .get("nextCursor")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.is_empty())
                                {
                                    s_next.store(true, Ordering::Relaxed);
                                }
                            } else if !s_done.load(Ordering::Relaxed)
                                && msg.get("req").and_then(Value::as_str).is_some()
                            {
                                // Serve paginated slices of 256 cubes matching the new cursor protocol.
                                let after = msg.get("cursor").and_then(Value::as_str).unwrap_or("");
                                let matching: Vec<&(String, String)> = s_meta
                                    .iter()
                                    .filter(|(id, _)| after.is_empty() || id.as_str() > after)
                                    .collect();
                                let has_more = matching.len() > PAGE_SIZE;
                                let slice = &matching[..matching.len().min(PAGE_SIZE)];
                                let next = if has_more {
                                    slice.last().map(|(id, _)| id.clone())
                                } else {
                                    None
                                };
                                let rows: Vec<Value> = slice
                                    .iter()
                                    .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
                                    .collect();
                                let mut body = json!({
                                    "nodeId": s_id,
                                    "cubes": rows,
                                    "total": s_meta.len(),
                                });
                                if let Some(nc) = next {
                                    body["nextCursor"] = json!(nc);
                                }
                                let _ = block_on(s_node.publish(
                                    TOPIC_LIST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_CUBE if !s_done.load(Ordering::Relaxed) => {
                            if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                                if msg.get("req").and_then(Value::as_str).is_some() {
                                    if let Some(faces) = s_map.get(req_id) {
                                        let body = json!({
                                            "nodeId": s_id,
                                            "id": req_id,
                                            "faces": faces,
                                        });
                                        let _ = block_on(s_node.publish(
                                            TOPIC_CUBE,
                                            xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(TryRecvError::Closed) => break,
            }
        }
    });

    // 3. Boot daemon connected to relay + seeder, with tight per-peer queue cap so drops trigger quickly in test.
    let roles = json!({
        "storage": true,
        "compute": true,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": false
    });
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "n", roles)).unwrap())
            .unwrap();
    let master_path = root.join(".xmbl/keys/xmbl-master.key");
    let _master = xmbl_identity::keystore::ensure_master_key(Some(&master_path)).unwrap();
    let id_path = root.join("keys/relaynode/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_path,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    cfg["identity_path"] = json!(id_path.display().to_string());
    cfg["bootstrap_peers"] = json!([relay_addr, seeder_addr]);
    let cfg_path = root.join("n.json");
    let sock = root.join("n/node.sock");
    let lock = root.join("n.lock");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();

    let mut cmd = node_cmd(&cfg_path, &lock, "start");
    cmd.env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XMBL_MALLOC_TRIM_MS", "2000")
        .env("XMBL_GOSSIPSUB_PEER_QUEUE_MAX_MSGS", "48")
        .env("XMBL_GOSSIPSUB_PEER_QUEUE_MAX_BYTES", "131072")
        .env("XCS_SYNC", "1")
        .env("XCS_SYNC_DIGEST_MS", "250")
        .env("XCS_SYNC_MAX_INFLIGHT", "16")
        .env("XCS_SYNC_SERVE_COOLDOWN_MS", "0")
        .env_remove("XCS_SYNC_CACHE_CUBES");
    let node = start_cmd(cmd, &sock);

    // Wait for daemon to sync all 600 cubes across 3 paginated pages (256 + 256 + 88) AND reserve on relay.
    let until = Instant::now() + Duration::from_secs(120);
    let daemon_peer_id = loop {
        let count = ok(&sock, json!({ "op": "list_cube_keys" }))["count"]
            .as_u64()
            .unwrap_or(0);
        let addrs_resp = ok(&sock, json!({ "op": "addrs" }));
        let pid = addrs_resp["peer_id"].as_str().unwrap_or("").to_string();
        let circuit_ready = addrs_resp["addrs"].as_array().is_some_and(|a| {
            a.iter()
                .any(|x| x.as_str().is_some_and(|s| s.contains("/p2p-circuit")))
        });
        if count == HELD_CUBES as u64 && circuit_ready {
            break pid;
        }
        assert!(
            Instant::now() < until,
            "timed out waiting for paginated sync ({count}/{HELD_CUBES}) and relay reservation (circuit_ready={circuit_ready})"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    seeding_done.store(true, Ordering::Relaxed);

    // Ask daemon for page 1 of its catalog via sync:list and verify it serves <= 256 cubes with nextCursor.
    let _ = block_on(seeder.publish(
        TOPIC_LIST,
        xmbl_identity::jsjson::stringify(&json!({ "req": seeder_id })).into_bytes(),
    ));
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until && max_list_page_seen.load(Ordering::Relaxed) == 0 {
        std::thread::sleep(Duration::from_millis(50));
    }
    let seen_len = max_list_page_seen.load(Ordering::Relaxed);
    assert!(
        seen_len > 0 && seen_len <= PAGE_SIZE,
        "daemon must serve bounded paginated sync:list (<= {PAGE_SIZE}), got {seen_len}"
    );
    assert!(
        next_cursor_seen.load(Ordering::Relaxed),
        "daemon must include nextCursor when holding {HELD_CUBES} > {PAGE_SIZE} cubes"
    );

    // 4. Connect a slow peer behind the throttled 4 KiB/s TCP proxy -> circuit-relay -> daemon.
    let proxy_port = spawn_throttled_tcp_proxy(
        std::net::SocketAddr::from(([127, 0, 0, 1], relay_port)),
        4 * 1024,
        stop_all.clone(),
    );
    // Empty listen list + dcutr=false simulates symmetric NAT so slow_peer stays on /p2p-circuit.
    let slow_peer = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec![],
            mdns: false,
            dcutr: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let slow_peer_id = slow_peer.peer_id().to_string();
    let proxy_relay_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{proxy_port}/p2p/{relay_id}")
        .parse()
        .unwrap();
    block_on(slow_peer.dial(proxy_relay_addr)).unwrap();
    let circuit_to_daemon: Multiaddr =
        format!("/ip4/127.0.0.1/tcp/{proxy_port}/p2p/{relay_id}/p2p-circuit/p2p/{daemon_peer_id}")
            .parse()
            .unwrap();
    block_on(slow_peer.dial(circuit_to_daemon)).unwrap();
    for topic in [
        TOPIC_DIGEST,
        TOPIC_LIST,
        TOPIC_CUBE,
        GOSSIP_TOPIC,
        COMPUTE_TOPIC,
    ] {
        block_on(slow_peer.subscribe(topic)).unwrap();
    }
    // Keep slow_peer's inbox drained locally so the bottleneck is strictly the 4 KiB/s throttled relay link,
    // and count priority consensus messages received while bulk gossip is being dropped.
    let mut slow_rx = slow_peer.messages();
    let slow_consensus_rx = Arc::new(AtomicUsize::new(0));
    let slow_consensus_in = slow_consensus_rx.clone();
    let stop_slow = stop_all.clone();
    let slow_drain = std::thread::spawn(move || {
        while !stop_slow.load(Ordering::Relaxed) {
            match slow_rx.try_recv() {
                Ok(m) => {
                    if m.topic == GOSSIP_TOPIC
                        && serde_json::from_slice::<Value>(&m.data)
                            .ok()
                            .is_some_and(|v| {
                                v["rawTxId"]
                                    .as_str()
                                    .is_some_and(|s| s.starts_with("priority-probe-"))
                            })
                    {
                        slow_consensus_in.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    // Wait for daemon's gossipsub to see slow_peer subscribed on consensus:raw_tx.
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        let mem = ok(&sock, json!({ "op": "debug.mem" }));
        if mem["gossipsub"]["peers"].get(&slow_peer_id).is_some()
            || ok(&sock, json!({ "op": "peers" }))["peers"]
                .as_array()
                .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(slow_peer_id.as_str())))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(500));

    let mem_before = process_footprint_kib(node.pid);

    // 5. Flood ~6.4 MiB of bulk non-priority gossip (`compute:job_request` without jobId) + sync requests
    // through daemon toward the 4 KiB/s relayed slow_peer, while sending priority `consensus:raw_tx` probes
    // that must bypass the bulk drop.
    let big_pad = "a".repeat(32 * 1024);
    for round in 0..200usize {
        // Trigger daemon -> slow_peer forwarded bulk mesh gossip (32 KiB each -> ~6.4 MiB total).
        let msg = serde_json::to_vec(&json!({
            "kind": "bulk_flood",
            "round": round,
            "pad": big_pad,
        }))
        .unwrap();
        let _ = block_on(seeder.publish(COMPUTE_TOPIC, msg));
        // Interleave small priority consensus messages that must be exempt from bulk queue drops.
        if round % 50 == 10 {
            let prio = serde_json::to_vec(&json!({
                "type": "validation_report",
                "rawTxId": format!("priority-probe-{round}"),
                "taskId": format!("priority-probe-{round}:v1:validate"),
                "validatorId": "xmbl_validator_relay_test",
                "timestamp": 1_700_000_000_000u64 + round as u64,
            }))
            .unwrap();
            let _ = block_on(seeder.publish(GOSSIP_TOPIC, prio));
        }
        // Also ask daemon for paginated sync:list and sync:cube (which daemon publishes directly, never forwards).
        if round % 3 == 0 {
            let _ = block_on(seeder.publish(
                TOPIC_LIST,
                xmbl_identity::jsjson::stringify(&json!({ "req": seeder_id })).into_bytes(),
            ));
            let _ = block_on(
                seeder.publish(
                    TOPIC_CUBE,
                    xmbl_identity::jsjson::stringify(&json!({
                        "req": seeder_id,
                        "id": all_meta[round % all_meta.len()].0,
                    }))
                    .into_bytes(),
                ),
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    std::thread::sleep(Duration::from_millis(2500));
    let mem_after = process_footprint_kib(node.pid);

    // 6. Exercise the exact CLI shorthand `xmbl-node call debug.mem --config <cfg>`.
    let out = std::process::Command::new(BIN)
        .args(["call", "debug.mem", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "xmbl-node call debug.mem failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dbg: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid debug.mem json: {e}: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(dbg["ok"], json!(true), "{dbg}");

    // Verify every required structure is reported and bounded.
    assert!(dbg["ledger"]["arena"].is_u64(), "{dbg}");
    assert!(dbg["ledger"]["blocks"].is_u64(), "{dbg}");
    assert!(
        dbg["ledger"]["adopted_cache_blocks"].as_u64().unwrap() <= 16 * 27,
        "adopted cache exceeded cap: {dbg}"
    );
    assert!(dbg["ledger"]["pool"].is_u64(), "{dbg}");
    assert!(dbg["ledger"]["anchor_keys"].is_u64(), "{dbg}");
    assert_eq!(dbg["ledger"]["cube_index"], json!(HELD_CUBES), "{dbg}");
    assert!(dbg["cube_sync"]["pending"].is_u64(), "{dbg}");
    assert!(dbg["cube_sync"]["unservable"].is_u64(), "{dbg}");
    assert_eq!(dbg["cube_sync"]["page_size"], json!(PAGE_SIZE), "{dbg}");
    assert!(dbg["pubsub_hub"]["queues"].is_array(), "{dbg}");
    assert!(
        dbg["pubsub_hub"]["total_bytes"].as_u64().unwrap() <= 16 * 1024 * 1024,
        "PubsubHub queues unbounded: {dbg}"
    );
    assert_eq!(
        dbg["gossipsub"]["max_transmit_size"],
        json!(xmbl_networking::net::MAX_PUBSUB_BYTES),
        "{dbg}"
    );
    assert!(
        dbg["gossipsub"]["blocked_forward_msgs"].as_u64().unwrap() > 0,
        "expected sync:list/sync:cube forwarding to be blocked: {dbg}"
    );
    assert!(
        dbg["gossipsub"]["published_msgs"].as_u64().unwrap() > 0,
        "expected published_msgs > 0: {dbg}"
    );
    assert!(
        dbg["gossipsub"]["forwarded_msgs"].as_u64().unwrap() > 0,
        "expected forwarded_msgs > 0: {dbg}"
    );
    assert!(
        dbg["gossipsub"]["dropped_peer_msgs"].as_u64().unwrap() > 0,
        "expected per-peer queue cap to drop excess bulk RPCs to 4 KiB/s relayed peer: {dbg}"
    );
    assert!(
        dbg["gossipsub"]["priority_sent_msgs"].as_u64().unwrap() > 0,
        "expected priority consensus/head messages to be exempted from bulk drop: {dbg}"
    );
    let max_peer_msgs = dbg["gossipsub"]["peer_queue_max_msgs"].as_u64().unwrap();
    let max_peer_bytes = dbg["gossipsub"]["peer_queue_max_bytes"].as_u64().unwrap();
    // Allow a small slack over the bulk cap for the tiny priority consensus probes exempted above.
    for (pid, pstats) in dbg["gossipsub"]["peers"].as_object().unwrap() {
        let qm = pstats["queued_msgs"].as_u64().unwrap();
        let qb = pstats["queued_bytes"].as_u64().unwrap();
        assert!(
            qm <= max_peer_msgs + 16 && qb <= max_peer_bytes + 64 * 1024,
            "peer {pid} exceeded queue cap ({qm} msgs / {qb} bytes vs {max_peer_msgs} / {max_peer_bytes}): {dbg}"
        );
    }

    let growth_kib = mem_after.saturating_sub(mem_before);
    let priority_received = slow_consensus_rx.load(Ordering::Relaxed);
    eprintln!(
        "throttled-relay RSS: before={:.1}MiB -> after={:.1}MiB (delta={:+.1}MiB), dropped_peer_msgs={}, priority_sent_msgs={}, priority_received={}, blocked_forward_msgs={}, max_list_page={}",
        mem_before as f64 / 1024.0,
        mem_after as f64 / 1024.0,
        (mem_after as f64 - mem_before as f64) / 1024.0,
        dbg["gossipsub"]["dropped_peer_msgs"],
        dbg["gossipsub"]["priority_sent_msgs"],
        priority_received,
        dbg["gossipsub"]["blocked_forward_msgs"],
        max_list_page_seen.load(Ordering::Relaxed),
    );
    assert!(
        priority_received >= 1,
        "expected at least 1 priority consensus probe to reach slow_peer over the 4 KiB/s relay during bulk drop"
    );
    assert!(
        mem_after <= RSS_CEILING_KIB,
        "throttled-relay RSS ({:.1} MiB) exceeded 150 MiB ceiling",
        mem_after as f64 / 1024.0
    );
    assert!(
        growth_kib <= MAX_GROWTH_KIB,
        "throttled-relay RSS grew by {:.1} MiB ({:.1} -> {:.1} MiB)",
        growth_kib as f64 / 1024.0,
        mem_before as f64 / 1024.0,
        mem_after as f64 / 1024.0
    );

    assert_eq!(run(&cfg_path, &lock, "stop").status.code(), Some(0));
    assert_eq!(node.exit_code(Duration::from_secs(15)), Some(0));
    stop_all.store(true, Ordering::Relaxed);
    slow_peer.shutdown();
    seeder.shutdown();
    relay.shutdown();
    let _ = slow_drain.join();
    let _ = seeder_thread.join();
    let _ = std::fs::remove_dir_all(&root);
}

/// Times a full catch-up of 600 cubes between two real `xmbl-node` daemons running with production
/// defaults (`XCS_SYNC_DIGEST_MS` unset = 30s, `XCS_SYNC_MAX_INFLIGHT` unset = 4).
///
/// Before direct `/xmbl/cube-sync/1.0.0` streaming, adaptive windowing, and immediate page chaining,
/// default 4 cubes / 30s digest took ~75 minutes for 600 cubes (~8-9 hours for 3,462 cubes).
/// Asserts that `node_b` catches up all 600 cubes well within budget (extrapolating to < 30 min for
/// 3,462 cubes), stays under 150 MiB RSS, and reports peak catch-up RSS via `debug.mem`.
#[test]
fn daemon_fast_catchup_500_plus_cubes_between_two_nodes() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use xmbl_cubic_ledger::cube_sync::{set_digest, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};

    const TOTAL_CUBES: usize = 600;
    const PAD_BYTES: usize = 200;
    const RSS_CEILING_KIB: u64 = 150 * 1024;
    // 600 cubes must finish well under 90s even on a busy 2-vCPU CI runner (extrapolates to < 9 min for 3,462).
    const CATCHUP_BUDGET_SECS: u64 = 90;

    let root = scratch("fastcatchup");
    let cubes = synth_sync_cubes(TOTAL_CUBES, PAD_BYTES);
    let cube_map: Arc<HashMap<String, Value>> = Arc::new(
        cubes
            .iter()
            .map(|(id, _, payload)| (id.clone(), payload["faces"].clone()))
            .collect(),
    );
    let mut all_meta: Vec<(String, String)> = cubes
        .iter()
        .map(|(id, mr, _)| (id.clone(), mr.clone()))
        .collect();
    all_meta.sort_by(|a, b| a.0.cmp(&b.0));
    drop(cubes);

    // 1. Seed `node_a` with 600 cubes via a temporary fast mock peer, then shut down the mock peer.
    let seeder = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let seeder_id = seeder.peer_id().to_string();
    let seeder_addr = block_on(seeder.addrs()).unwrap()[0].to_string();
    for topic in [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE] {
        block_on(seeder.subscribe(topic)).unwrap();
    }
    let mut srx = seeder.messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
    let stop_seeder = Arc::new(AtomicBool::new(false));
    let s_stop = stop_seeder.clone();
    let s_node = seeder.clone();
    let s_id = seeder_id.clone();
    let s_meta = all_meta.clone();
    let s_map = cube_map.clone();
    let seeder_thread = std::thread::spawn(move || {
        use tokio::sync::broadcast::error::TryRecvError;
        let dig = set_digest(&s_meta);
        while !s_stop.load(Ordering::Relaxed) {
            match srx.try_recv() {
                Ok(m) => {
                    let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                        continue;
                    };
                    if msg.get("nodeId").and_then(Value::as_str) == Some(s_id.as_str()) {
                        continue;
                    }
                    match m.topic.as_str() {
                        TOPIC_DIGEST => {
                            if msg.get("digest").and_then(Value::as_str) != Some(dig.as_str()) {
                                let body = json!({
                                    "nodeId": s_id,
                                    "count": s_meta.len(),
                                    "digest": dig,
                                });
                                let _ = block_on(s_node.publish(
                                    TOPIC_DIGEST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_LIST if msg.get("req").and_then(Value::as_str).is_some() => {
                            let after = msg.get("cursor").and_then(Value::as_str).unwrap_or("");
                            let matching: Vec<&(String, String)> = s_meta
                                .iter()
                                .filter(|(id, _)| after.is_empty() || id.as_str() > after)
                                .collect();
                            let has_more = matching.len() > 256;
                            let slice = &matching[..matching.len().min(256)];
                            let rows: Vec<Value> = slice
                                .iter()
                                .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
                                .collect();
                            let mut body = json!({
                                "nodeId": s_id,
                                "cubes": rows,
                                "total": s_meta.len(),
                            });
                            if has_more {
                                if let Some((last, _)) = slice.last() {
                                    body["nextCursor"] = json!(last);
                                }
                            }
                            let _ = block_on(s_node.publish(
                                TOPIC_LIST,
                                xmbl_identity::jsjson::stringify(&body).into_bytes(),
                            ));
                        }
                        TOPIC_CUBE => {
                            if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                                if msg.get("req").and_then(Value::as_str).is_some() {
                                    if let Some(faces) = s_map.get(req_id) {
                                        let body = json!({
                                            "nodeId": s_id,
                                            "id": req_id,
                                            "faces": faces,
                                        });
                                        let _ = block_on(s_node.publish(
                                            TOPIC_CUBE,
                                            xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(TryRecvError::Closed) => break,
            }
        }
    });

    let master_path = root.join(".xmbl/keys/xmbl-master.key");
    let _master = xmbl_identity::keystore::ensure_master_key(Some(&master_path)).unwrap();
    let roles = json!({
        "storage": true,
        "compute": false,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": false
    });

    // Boot node_a (seeded peer) and sync all 600 cubes into it.
    let id_a = root.join("keys/nodea/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_a,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    let mut cfg_a: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "a", roles.clone())).unwrap(),
    )
    .unwrap();
    cfg_a["identity_path"] = json!(id_a.display().to_string());
    cfg_a["bootstrap_peers"] = json!([seeder_addr]);
    let cfg_a_path = root.join("a.json");
    let sock_a = root.join("a/node.sock");
    let lock_a = root.join("a.lock");
    std::fs::write(&cfg_a_path, cfg_a.to_string()).unwrap();

    let mut cmd_a = node_cmd(&cfg_a_path, &lock_a, "start");
    cmd_a
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XCS_SYNC", "1")
        .env("XCS_SYNC_DIGEST_MS", "500")
        .env_remove("XCS_SYNC_MAX_INFLIGHT")
        .env_remove("XCS_SYNC_CACHE_CUBES");
    let node_a = start_cmd(cmd_a, &sock_a);

    // Wait for node_a to finish seeding (also exercises accelerated gossip fallback!).
    let seed_start = Instant::now();
    let until = Instant::now() + Duration::from_secs(120);
    loop {
        let r = ok(&sock_a, json!({ "op": "list_cube_keys" }));
        if r["count"].as_u64() == Some(TOTAL_CUBES as u64) {
            break;
        }
        assert!(
            Instant::now() < until,
            "timed out seeding node_a via accelerated gossip: {r}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let seed_elapsed = seed_start.elapsed();
    let digest_a = ok(&sock_a, json!({ "op": "list_cube_keys" }))["set_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();

    // Shut down the mock seeder so node_b syncs strictly from node_a.
    stop_seeder.store(true, Ordering::Relaxed);
    seeder.shutdown();
    let _ = seeder_thread.join();

    // 2. Boot empty `node_b` with PRODUCTION DEFAULTS (XCS_SYNC_DIGEST_MS unset = 30s, XCS_SYNC_MAX_INFLIGHT unset = 4).
    let id_b = root.join("keys/nodeb/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_b,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    let mut cfg_b: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "b", roles)).unwrap())
            .unwrap();
    cfg_b["identity_path"] = json!(id_b.display().to_string());
    cfg_b["bootstrap_peers"] = json!([addr_a]);
    let cfg_b_path = root.join("b.json");
    let sock_b = root.join("b/node.sock");
    let lock_b = root.join("b.lock");
    std::fs::write(&cfg_b_path, cfg_b.to_string()).unwrap();

    let mut cmd_b = node_cmd(&cfg_b_path, &lock_b, "start");
    cmd_b
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XCS_SYNC", "1")
        .env_remove("XCS_SYNC_DIGEST_MS")
        .env_remove("XCS_SYNC_MAX_INFLIGHT")
        .env_remove("XCS_SYNC_MAX_INFLIGHT_MAX")
        .env_remove("XCS_SYNC_CACHE_CUBES");

    let catchup_start = Instant::now();
    let node_b = start_cmd(cmd_b, &sock_b);

    let deadline = catchup_start + Duration::from_secs(CATCHUP_BUDGET_SECS);
    let mut peak_observed_kib = 0u64;
    loop {
        let r = ok(&sock_b, json!({ "op": "list_cube_keys" }));
        peak_observed_kib = peak_observed_kib.max(process_footprint_kib(node_b.pid));
        if r["count"].as_u64() == Some(TOTAL_CUBES as u64) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node_b did not catch up {TOTAL_CUBES} cubes within {CATCHUP_BUDGET_SECS}s (got {}): {}",
            r["count"],
            ok(&sock_b, json!({ "op": "debug.mem" }))
        );
        std::thread::sleep(Duration::from_millis(150));
    }
    let catchup_elapsed = catchup_start.elapsed();
    let digest_b = ok(&sock_b, json!({ "op": "list_cube_keys" }))["set_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(digest_a, digest_b, "node_b cube set must match node_a");

    let dbg_b = ok(&sock_b, json!({ "op": "debug.mem" }));
    let dbg_a = ok(&sock_a, json!({ "op": "debug.mem" }));
    let rss_b_kib = process_footprint_kib(node_b.pid);
    let rss_a_kib = process_footprint_kib(node_a.pid);
    let reported_peak_b = dbg_b["process"]["peak_rss_kib"].as_u64().unwrap_or(0);
    let catchup_peak_b = dbg_b["cube_sync"]["catchup_peak_rss_kib"]
        .as_u64()
        .unwrap_or(0);
    let stream_fetched = dbg_b["cube_sync"]["stats"]["streamCubesFetched"]
        .as_u64()
        .unwrap_or(0);
    let cubes_per_sec = TOTAL_CUBES as f64 / catchup_elapsed.as_secs_f64().max(0.001);
    let est_3462_secs = 3462.0 / cubes_per_sec;

    eprintln!(
        "fast-catchup ({TOTAL_CUBES} cubes, default 30s digest / 4 base in-flight): \
         gossip_seed={:.2}s, stream_catchup={:.2}s ({:.1} cubes/s, est_3462={:.1}s), \
         stream_cubes_fetched={stream_fetched}, adaptive_in_flight={}, \
         node_b_rss={:.1}MiB (peak_obs={:.1}MiB, debug.mem_peak={:.1}MiB, catchup_peak={:.1}MiB), \
         node_a_rss={:.1}MiB",
        seed_elapsed.as_secs_f64(),
        catchup_elapsed.as_secs_f64(),
        cubes_per_sec,
        est_3462_secs,
        dbg_b["cube_sync"]["adaptive_in_flight"],
        rss_b_kib as f64 / 1024.0,
        peak_observed_kib as f64 / 1024.0,
        reported_peak_b as f64 / 1024.0,
        catchup_peak_b as f64 / 1024.0,
        rss_a_kib as f64 / 1024.0,
    );

    assert!(
        stream_fetched >= TOTAL_CUBES as u64,
        "expected node_b to fetch cubes over /xmbl/cube-sync/1.0.0 stream: {dbg_b}"
    );
    assert!(
        dbg_b["cube_sync"]["adaptive_in_flight"]
            .as_u64()
            .unwrap_or(0)
            > 4,
        "expected adaptive_in_flight to ramp above default 4 during catch-up: {dbg_b}"
    );
    assert!(
        reported_peak_b > 0 && catchup_peak_b > 0,
        "debug.mem must report positive process.peak_rss_kib and cube_sync.catchup_peak_rss_kib: {dbg_b}"
    );
    assert!(
        rss_b_kib <= RSS_CEILING_KIB && peak_observed_kib <= RSS_CEILING_KIB,
        "node_b RSS ({:.1} MiB) or peak ({:.1} MiB) exceeded 150 MiB ceiling: {dbg_b}",
        rss_b_kib as f64 / 1024.0,
        peak_observed_kib as f64 / 1024.0,
    );
    assert!(
        catchup_peak_b <= RSS_CEILING_KIB,
        "node_b catchup_peak_rss_kib ({:.1} MiB) exceeded 150 MiB ceiling: {dbg_b}",
        catchup_peak_b as f64 / 1024.0,
    );
    assert!(
        rss_a_kib <= RSS_CEILING_KIB,
        "node_a (server) RSS ({:.1} MiB) exceeded 150 MiB ceiling: {dbg_a}",
        rss_a_kib as f64 / 1024.0,
    );
    assert!(
        est_3462_secs < 1800.0,
        "extrapolated 3,462-cube catch-up ({est_3462_secs:.1}s) exceeded 30-minute target"
    );

    assert_eq!(run(&cfg_b_path, &lock_b, "stop").status.code(), Some(0));
    assert_eq!(node_b.exit_code(Duration::from_secs(15)), Some(0));
    assert_eq!(run(&cfg_a_path, &lock_a, "stop").status.code(), Some(0));
    assert_eq!(node_a.exit_code(Duration::from_secs(15)), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}

/// Verifies that peers opening `/xmbl/cube-sync/1.0.0` streams, sending large `cubes` requests
/// (> 256 KiB yamux window), and never reading a single byte cannot exhaust the server's 8 stream
/// permits or block a second honest peer's catch-up.
#[test]
fn daemon_stalled_stream_readers_cannot_block_honest_catchup() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use xmbl_core::cube_sync_ops::CUBE_SYNC_PROTOCOL;
    use xmbl_cubic_ledger::cube_sync::{set_digest, TOPIC_CUBE, TOPIC_DIGEST, TOPIC_LIST};
    use xmbl_storage_compute::frames::write_frame;

    const TOTAL_CUBES: usize = 64;
    // Large enough padding so a 16-cube batch (~550 KiB) exceeds yamux's 256 KiB receive window
    // and guarantees `write_frame` blocks when the remote peer never reads.
    const PAD_BYTES: usize = 900;

    let root = scratch("stallreaders");
    let cubes = synth_sync_cubes(TOTAL_CUBES, PAD_BYTES);
    let cube_map: Arc<HashMap<String, Value>> = Arc::new(
        cubes
            .iter()
            .map(|(id, _, payload)| (id.clone(), payload["faces"].clone()))
            .collect(),
    );
    let mut all_meta: Vec<(String, String)> = cubes
        .iter()
        .map(|(id, mr, _)| (id.clone(), mr.clone()))
        .collect();
    all_meta.sort_by(|a, b| a.0.cmp(&b.0));
    drop(cubes);

    // 1. Seed `node_a` with 64 cubes, then stop the temporary mock seeder.
    let seeder = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let seeder_id = seeder.peer_id().to_string();
    let seeder_addr = block_on(seeder.addrs()).unwrap()[0].to_string();
    for topic in [TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE] {
        block_on(seeder.subscribe(topic)).unwrap();
    }
    let mut srx = seeder.messages_for(&[TOPIC_DIGEST, TOPIC_LIST, TOPIC_CUBE]);
    let stop_seeder = Arc::new(AtomicBool::new(false));
    let s_stop = stop_seeder.clone();
    let s_node = seeder.clone();
    let s_id = seeder_id.clone();
    let s_meta = all_meta.clone();
    let s_map = cube_map.clone();
    let seeder_thread = std::thread::spawn(move || {
        use tokio::sync::broadcast::error::TryRecvError;
        let dig = set_digest(&s_meta);
        while !s_stop.load(Ordering::Relaxed) {
            match srx.try_recv() {
                Ok(m) => {
                    let Ok(msg) = serde_json::from_slice::<Value>(&m.data) else {
                        continue;
                    };
                    if msg.get("nodeId").and_then(Value::as_str) == Some(s_id.as_str()) {
                        continue;
                    }
                    match m.topic.as_str() {
                        TOPIC_DIGEST => {
                            if msg.get("digest").and_then(Value::as_str) != Some(dig.as_str()) {
                                let body = json!({
                                    "nodeId": s_id,
                                    "count": s_meta.len(),
                                    "digest": dig,
                                });
                                let _ = block_on(s_node.publish(
                                    TOPIC_DIGEST,
                                    xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                ));
                            }
                        }
                        TOPIC_LIST if msg.get("req").and_then(Value::as_str).is_some() => {
                            let rows: Vec<Value> = s_meta
                                .iter()
                                .map(|(id, mr)| json!({ "id": id, "merkleRoot": mr }))
                                .collect();
                            let body =
                                json!({ "nodeId": s_id, "cubes": rows, "total": s_meta.len() });
                            let _ = block_on(s_node.publish(
                                TOPIC_LIST,
                                xmbl_identity::jsjson::stringify(&body).into_bytes(),
                            ));
                        }
                        TOPIC_CUBE => {
                            if let Some(req_id) = msg.get("id").and_then(Value::as_str) {
                                if msg.get("req").and_then(Value::as_str).is_some() {
                                    if let Some(faces) = s_map.get(req_id) {
                                        let body = json!({
                                            "nodeId": s_id,
                                            "id": req_id,
                                            "faces": faces,
                                        });
                                        let _ = block_on(s_node.publish(
                                            TOPIC_CUBE,
                                            xmbl_identity::jsjson::stringify(&body).into_bytes(),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(TryRecvError::Closed) => break,
            }
        }
    });

    let master_path = root.join(".xmbl/keys/xmbl-master.key");
    let _master = xmbl_identity::keystore::ensure_master_key(Some(&master_path)).unwrap();
    let roles = json!({
        "storage": true,
        "compute": false,
        "validate": false,
        "lead": false,
        "contracts": false,
        "relay": false
    });

    let id_a = root.join("keys/nodea/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_a,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    let mut cfg_a: Value = serde_json::from_str(
        &std::fs::read_to_string(write_config(&root, "a", roles.clone())).unwrap(),
    )
    .unwrap();
    cfg_a["identity_path"] = json!(id_a.display().to_string());
    cfg_a["bootstrap_peers"] = json!([seeder_addr]);
    let cfg_a_path = root.join("a.json");
    let sock_a = root.join("a/node.sock");
    let lock_a = root.join("a.lock");
    std::fs::write(&cfg_a_path, cfg_a.to_string()).unwrap();

    // Configure a short write timeout (1s) and stream cap (4s) on node_a so stalled readers
    // hit the write timeout deterministically inside the test window.
    let mut cmd_a = node_cmd(&cfg_a_path, &lock_a, "start");
    cmd_a
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XCS_SYNC", "1")
        .env("XCS_SYNC_DIGEST_MS", "500")
        .env("XCS_SYNC_STREAM_WRITE_TIMEOUT_MS", "1000")
        .env("XCS_SYNC_STREAM_MAX_MS", "4000");
    let node_a = start_cmd(cmd_a, &sock_a);

    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if ok(&sock_a, json!({ "op": "list_cube_keys" }))["count"].as_u64()
            == Some(TOTAL_CUBES as u64)
        {
            break;
        }
        assert!(Instant::now() < until, "timed out seeding node_a");
        std::thread::sleep(Duration::from_millis(150));
    }
    let addr_a = ok(&sock_a, json!({ "op": "addrs" }))["addrs"][0]
        .as_str()
        .unwrap()
        .to_string();
    let digest_a = ok(&sock_a, json!({ "op": "list_cube_keys" }))["set_digest"]
        .as_str()
        .unwrap()
        .to_string();

    stop_seeder.store(true, Ordering::Relaxed);
    seeder.shutdown();
    let _ = seeder_thread.join();

    // 2. Spawn 4 stalled peers that open 2 streams each (8 streams total = 100% of server permits),
    // send a 16-cube batch request (~550 KiB reply > 256 KiB yamux window), and NEVER read a byte.
    let batch_ids: Vec<&str> = all_meta
        .iter()
        .take(16)
        .map(|(id, _)| id.as_str())
        .collect();
    let batch_req = serde_json::to_vec(&json!({ "op": "cubes", "ids": batch_ids })).unwrap();
    let mut stalled_nodes = Vec::new();
    let mut pinned_streams = Vec::new();
    for _ in 0..4 {
        let p = NetNode::start(
            Keypair::generate_ed25519(),
            NodeOptions {
                listen: vec![],
                mdns: false,
                ..NodeOptions::default()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let (mut s, _) = block_on(p.open_stream(&addr_a, CUBE_SYNC_PROTOCOL)).unwrap();
            block_on(write_frame(&mut s, &batch_req)).unwrap();
            // Intentionally hold `s` open and NEVER read from it.
            pinned_streams.push(s);
        }
        stalled_nodes.push(p);
    }

    // 3. Boot honest empty `node_b` while all 8 stalled streams are held open without reading.
    // `node_a`'s write_frame timeout (1s) must reclaim permits so `node_b` catches up cleanly over stream.
    let id_b = root.join("keys/nodeb/xmbl.json");
    xmbl_identity::keystore::ensure_identity_at_path(
        &id_b,
        Some(&master_path),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    let mut cfg_b: Value =
        serde_json::from_str(&std::fs::read_to_string(write_config(&root, "b", roles)).unwrap())
            .unwrap();
    cfg_b["identity_path"] = json!(id_b.display().to_string());
    cfg_b["bootstrap_peers"] = json!([addr_a]);
    let cfg_b_path = root.join("b.json");
    let sock_b = root.join("b/node.sock");
    let lock_b = root.join("b.lock");
    std::fs::write(&cfg_b_path, cfg_b.to_string()).unwrap();

    let mut cmd_b = node_cmd(&cfg_b_path, &lock_b, "start");
    cmd_b
        .env("HOME", &root)
        .env("XMBL_MDNS", "0")
        .env("XCS_SYNC", "1")
        .env_remove("XCS_SYNC_DIGEST_MS")
        .env_remove("XCS_SYNC_MAX_INFLIGHT");
    let node_b = start_cmd(cmd_b, &sock_b);

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let r = ok(&sock_b, json!({ "op": "list_cube_keys" }));
        if r["count"].as_u64() == Some(TOTAL_CUBES as u64) {
            assert_eq!(r["set_digest"].as_str(), Some(digest_a.as_str()));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stalled readers blocked honest node_b catch-up (got {}): {}",
            r["count"],
            ok(&sock_b, json!({ "op": "debug.mem" }))
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    let dbg_b = ok(&sock_b, json!({ "op": "debug.mem" }));
    assert!(
        dbg_b["cube_sync"]["stats"]["streamCubesFetched"]
            .as_u64()
            .unwrap_or(0)
            >= TOTAL_CUBES as u64,
        "expected honest node_b to catch up over /xmbl/cube-sync/1.0.0 after write timeout reclaimed permits: {dbg_b}"
    );

    drop(pinned_streams);
    for p in stalled_nodes {
        p.shutdown();
    }
    assert_eq!(run(&cfg_b_path, &lock_b, "stop").status.code(), Some(0));
    assert_eq!(node_b.exit_code(Duration::from_secs(15)), Some(0));
    assert_eq!(run(&cfg_a_path, &lock_a, "stop").status.code(), Some(0));
    assert_eq!(node_a.exit_code(Duration::from_secs(15)), Some(0));
    let _ = std::fs::remove_dir_all(&root);
}
