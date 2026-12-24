//! The storage and compute node daemon (feature `net`, unix only) — the `xmbl-node` binary. Port of the storage and
//! compute half of `packages/core/bin/xmbl-node.js` and `control-socket.js`.
//!
//! `xmbl-node start --config <path>` reads the JS node config (same schema, same refusals), loads or creates the
//! libp2p key at `<dir of identity_path>/libp2p-peer.key` (the file the JS node uses, so the peer id is the same),
//! listens on the config's TCP `listen_addrs`, dials `bootstrap_peers` (the published seed nodes when it names none,
//! see [`bootstrap_peers`]), and serves. It runs the network's own defaults ([`NETWORK_ENV_DEFAULTS`]: consensus v2,
//! a 15-minute finalized-tx TTL) unless its environment says otherwise, follows the chain from its peers by cube sync
//! (`crate::cube_sync_ops`), and needs nothing from whatever launched it:
//!
//! - `/xmbl/shard/1.0.0` from a durable shard store in `<data_dir>/xsc-shards` (never the JS LevelDB at
//!   `<data_dir>/storage`), capacity `resource_caps.disk_mb`, taking peers' shards when `roles.storage` is on, from
//!   `storage_writers` when that list is set, and from any peer presenting a grant signed by one of
//!   `storage_writer_authorities` (see `xmbl_storage_compute::writer_grant`);
//! - `/xmbl/compute/1.0.0` from `compute_slots` when `roles.compute` is on and `compute_slots.slot_mem_mb > 0`,
//!   leasable by `compute_lessees` when that list is set.
//!
//! It keeps `node.pid` and `node.status.json` in `data_dir`, takes the same one-node-per-machine lock as the JS
//! daemon, and answers newline-delimited JSON on `<data_dir>/node.sock`: `status`, `release`, `roles`, `peers`,
//! `addrs`, `connect`, `compute_capacity` (the slots and live leases, and the data dir's disk free and total
//! bytes and whether `/dev/kvm` opens, for the host software that runs leased workloads; peers read the same in the
//! `cap` reply), `xsc`, `store_shard` and `presence` (the peer registry presence gossip filled), with the JS replies, and the Rust-only
//! `placement_track`, `placement_get`, `placement_untrack` and `repair` (see [`crate::repair`]: the node keeps the
//! placement records it is handed in `<data_dir>/placements` and repairs them every `XMBL_REPAIR_INTERVAL_MS`). A
//! socket some live process answers on is never unlinked.
//!
//! It speaks consensus gossip on `consensus:raw_tx` (floodsub-compatible, see xmbl-networking): it announces its
//! presence every 4 s and on each new connection — the address its `public_key` derives (as the JS `Identity` derives
//! it, whatever `address` the record stores) and the `public_key` of the keystore record at `identity_path`, its `roles`, `caps: ["batch"]`, its libp2p `peerId`, the `multiaddrs` it listens on, its `failureDomain` (when its config names one) and `resourceCaps` (`disk_mb`, what its shard store holds, and `slots`, the compute slots it leases, 0 without compute) — and keeps the registry of
//! every peer's presence. Each entry's `peerId` is the peer id that signed that presence (never the one it states), and
//! its `multiaddrs` are the stated ones for that peer id plus those identify listed for it ([`peer_addrs`]), so a
//! `presence` reply says where to dial every live peer, a JS one included. Its presence
//! carries no `version` (a JS node hands a newer version it hears to its OTA loop, and this is not a JS release); it
//! names itself in `implementation` and `implementation_version` instead (a registry entry's `implementationVersion`). Without a keystore record it listens but
//! does not announce. It listens through one presence round before its first announce, and does not announce while
//! another node announces its address (two nodes on one keystore would flip that address's roles for every peer). `validate` or `lead` without a keystore record to validate or lead as makes it refuse to
//! start, and so does `contracts` without `compute`, as the JS node refuses it.
//!
//! With `roles.contracts` it runs the XCL contract host (see [`crate::contract_ops`]): `contract_deploy`,
//! `contract_call`, `contracts` and `settlement_seal`, each deployment and receipt anchored in its cubic ledger and
//! replayed from the block store at boot.
//!
//! With a keystore record it runs the transaction pipeline (see [`crate::consensus_ops`]): the mempool at
//! `<data_dir>/xpc/mempool`, the validation worker when `roles.validate` is on, finalize and seal when `roles.lead` is
//! on, the `raw_tx` and `validation_report` gossip, and the `submit_tx`, `submit_batch` and `validations` ops.
//!
//! At boot a `<dir>/<agent_id>/xmbl.json` `identity_path` that does not exist is minted, as the JS node's
//! `ensureIdentityAtPath` does: a MAYO-1 keypair sealed under the machine master key (`XMBL_MASTER_KEY`, else
//! the first of `~/.xmbl/keys/xmbl-master.key` and the legacy places a box may already keep it, where the JS node looks;
//! `xmbl_identity::keystore::master_key_path`), the key file created 0600 on the box's first keygen with one exclusive create. It then opens the record's sealed secret and signs and verifies
//! `xmbl-signing-self-test:<address>` with MAYO-1, as the JS `Identity.verifySigning` does. `status` and the `signing`
//! op report the verdict: `can_sign`, `keypair_consistent`, `address_consistent`, `reason`. A node that cannot sign
//! still serves storage and compute.
use crate::compute_ops::{self, ComputeJobs};
use crate::consensus_ops::{self, Consensus};
use crate::contract_ops::{self, Contracts};
use crate::cube_sync_ops::{CubeSync, SyncConfig};
use crate::ledger_ops::{self, LedgerOps, Signer};
use crate::lite_state::{self, LiteState};
use crate::node_config::{apply_mode_override, is_lite, normalize_config, validate_config};
use crate::repair::{Repairer, DEFAULT_AFTER_MS, DEFAULT_INTERVAL_MS};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmbl_consensus::gossip::{
    decode, encode_presence, presence_domain, Gossip, PeerRegistry, Presence, ResourceCaps, CAPS,
    MAX_PRESENCE_ADDRS, PRESENCE_INTERVAL_MS, PRESENCE_TTL_MS, TOPIC,
};
use xmbl_identity::keystore::{load_master_key, Record};
use xmbl_identity::mayo;
use xmbl_networking::net::{
    load_or_create_peer_key, parse_addr, peer_of, Multiaddr, NetNode, NodeOptions, PeerId, Protocol,
};
use xmbl_storage_compute::compute_slots::{ComputeSlots, SlotConfig};
use xmbl_storage_compute::host_memory::LiveHost;
use xmbl_storage_compute::net::{now_ms, serve_compute, serve_shards, ShardClient};
use xmbl_storage_compute::shard_store::{ShardStore, StoreOptions};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MACHINE_LOCK: &str = "/var/tmp/xmbl-node.machine.lock";

/// The environment a node on the xmbl network runs with unless its own environment says otherwise: consensus v2
/// (validators agree each face and cube before any node seals it; `XPC_CONSENSUS_V2=0` turns it off) and a
/// finalized-tx TTL of 15 minutes, long enough for nine finalized txs to make a face at low throughput. A node
/// gets these from xmbl itself, not from whatever launched it.
pub const NETWORK_ENV_DEFAULTS: [(&str, &str); 2] =
    [("XPC_CONSENSUS_V2", "1"), ("XPC_TX_TTL_MS", "900000")];

/// The xmbl network's published seed nodes: where a node whose config names no `bootstrap_peers` dials first.
/// `XMBL_BOOTSTRAP_PEERS` (comma-separated multiaddrs) replaces the list; set empty, it means no seeds.
pub const PUBLISHED_SEEDS: [&str; 1] =
    ["/ip4/173.255.233.69/tcp/4001/p2p/12D3KooWFDF857ySmf1xGb9Mk3LPzCVPi6gGhavDCJfg9WpKoYd1"];

/// Set each of [`NETWORK_ENV_DEFAULTS`] that the environment does not already set. Called once at `start`,
/// before any thread exists.
pub fn apply_network_env_defaults() {
    for (k, v) in NETWORK_ENV_DEFAULTS {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
}

/// The peers a node dials at boot: the config's `bootstrap_peers` when it names any, else `env` (the value of
/// `XMBL_BOOTSTRAP_PEERS`, comma-separated) when that is set, else [`PUBLISHED_SEEDS`]. Only multiaddrs that name
/// a peer (`/…/p2p/<id>`) are kept, so a typo never becomes a dial target.
pub fn bootstrap_peers(cfg: &Value, env: Option<&str>) -> Vec<String> {
    let usable = |m: &str| m.starts_with('/') && m.contains("/p2p/");
    let named: Vec<String> = cfg["bootstrap_peers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|m| usable(m))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    if !named.is_empty() {
        return named;
    }
    match env {
        Some(e) => e
            .split(',')
            .map(str::trim)
            .filter(|m| usable(m))
            .map(String::from)
            .collect(),
        None => PUBLISHED_SEEDS.iter().map(|s| s.to_string()).collect(),
    }
}

/// `loadConfig`: read, normalize, validate (applying optional `XMBL_NODE_MODE` / `--lite` overrides).
pub fn load_config_with_mode(
    path: &Path,
    env_mode: Option<&str>,
    cli_lite: bool,
) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let raw: Value = serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut cfg = normalize_config(&raw);
    apply_mode_override(&mut cfg, env_mode, cli_lite)
        .map_err(|e| format!("invalid xmbl-node config at {}: {e}", path.display()))?;
    Ok(cfg)
}

/// `loadConfig`: read, normalize, validate. The error is the JS one.
pub fn load_config(path: &Path) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let raw: Value = serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg = normalize_config(&raw);
    let errors = validate_config(&cfg);
    if !errors.is_empty() {
        return Err(format!(
            "invalid xmbl-node config at {}: {}",
            path.display(),
            errors.join("; ")
        ));
    }
    Ok(cfg)
}

fn data_dir(cfg: &Value) -> PathBuf {
    let d = PathBuf::from(cfg["data_dir"].as_str().unwrap_or("./xmbl-data"));
    std::fs::create_dir_all(&d).ok();
    d.canonicalize().unwrap_or(d)
}

pub fn sock_file(dir: &Path) -> PathBuf {
    dir.join("node.sock")
}
fn pid_file(dir: &Path) -> PathBuf {
    dir.join("node.pid")
}
fn status_file(dir: &Path) -> PathBuf {
    dir.join("node.status.json")
}

fn read_pid(dir: &Path) -> Option<i32> {
    std::fs::read_to_string(pid_file(dir))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// `process.kill(pid, 0)`: alive, or alive but not ours to signal.
pub fn is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill with signal 0 only checks the pid.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn iso_now() -> String {
    xmbl_storage_compute::shard_index::iso8601_ms(now_ms())
}

/// Is some live process answering on this socket? Never unlink one that is.
fn live_owner(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

/// The one-node-per-machine lock the JS daemon takes (same file, same JSON). `XMBL_ALLOW_COLOCATED_NODES=1` skips it.
struct MachineLock(Option<PathBuf>);

impl MachineLock {
    fn take(dir: &Path) -> Result<MachineLock, String> {
        if std::env::var("XMBL_ALLOW_COLOCATED_NODES").as_deref() == Ok("1") {
            return Ok(MachineLock(None));
        }
        let path = PathBuf::from(
            std::env::var("XMBL_MACHINE_LOCK").unwrap_or_else(|_| MACHINE_LOCK.into()),
        );
        let me = std::process::id() as i32;
        for _ in 0..2 {
            let body = json!({ "pid": me, "data_dir": dir.display().to_string(), "at": iso_now() })
                .to_string();
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    f.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
                    return Ok(MachineLock(Some(path)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let held: Option<Value> = std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok());
                    if let Some(h) = held {
                        let pid = h["pid"].as_i64().unwrap_or(0) as i32;
                        if is_alive(pid) {
                            return Err(format!(
                                "another node is ALREADY RUNNING ON THIS MACHINE (pid {pid}, data_dir {}).\nOne node per machine. For a multi-node testnet give each node its own container/IP.",
                                h["data_dir"].as_str().unwrap_or("?")
                            ));
                        }
                    }
                    let _ = std::fs::remove_file(&path);
                }
                Err(e) => {
                    eprintln!(
                        "xmbl-node: could not take the machine lock at {} ({e}) — continuing",
                        path.display()
                    );
                    return Ok(MachineLock(None));
                }
            }
        }
        Ok(MachineLock(None))
    }
}

impl Drop for MachineLock {
    fn drop(&mut self) {
        let Some(p) = &self.0 else { return };
        let ours = std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .is_some_and(|h| h["pid"].as_i64() == Some(std::process::id() as i64));
        if ours {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A running node: the network, its shard store and compute slots, and its control socket.
pub struct Daemon {
    pub cfg: Value,
    pub dir: PathBuf,
    pub node: NetNode,
    /// `None` in lite mode (no shard store).
    pub store: Option<Arc<Mutex<ShardStore>>>,
    pub slots: Option<Arc<Mutex<ComputeSlots<LiveHost>>>>,
    pub shards: ShardClient,
    /// Every peer's presence, by xmbl address.
    pub registry: Arc<Mutex<PeerRegistry>>,
    /// The placement records this node repairs (see [`crate::repair`]); `None` in lite mode.
    pub repairer: Option<Arc<Repairer>>,
    /// This node's presence, from the keystore record at `identity_path`; `None` when there is none to read.
    pub presence: Option<Presence>,
    /// When another node last announced this node's own address, and its peer id: while that is inside the
    /// presence TTL this node does not announce (two nodes on one keystore would flip each other's roles).
    pub address_conflict: Arc<Mutex<Option<(u64, String)>>>,
    /// The signing self-test's verdict (see the module docs).
    pub signing: Value,
    /// The base64 MAYO secret key, when the self-test passed.
    secret_key: Option<String>,
    started_at: String,
    /// The `--ppid` launcher watch: the pid watched (0 when none was armed) and whether `detach` cancelled it.
    ppid_watch: Arc<Mutex<(i32, bool)>>,
    /// The cubic ledger and state machine stores, and the ledger ops over them (see [`crate::ledger_ops`]);
    /// `None` in lite mode.
    pub ledger: Option<Arc<LedgerOps>>,
    /// Lite node head + bounded verified state cache (see [`crate::lite_state`]); `Some` only in lite mode.
    pub lite: Option<Arc<LiteState>>,
    /// The transaction pipeline (see [`crate::consensus_ops`]); `None` without a keystore record or in lite mode.
    pub consensus: Option<Arc<Consensus>>,
    /// The contracts role (see [`crate::contract_ops`]), when `roles.contracts` is on.
    pub contracts: Option<Arc<Contracts>>,
    /// The compute role's job runner (see [`crate::compute_ops`]), when `roles.compute` is on.
    pub compute: Option<Arc<ComputeJobs>>,
    /// Cube sync with peers (see [`crate::cube_sync_ops`]): how this node gets the cubes it missed. Set once the
    /// network is up; `None` until then, when `XCS_SYNC=0`, and always `None` in lite mode.
    pub cube_sync: Option<Arc<CubeSync>>,
    /// Whether this node runs the circuit-relay server (forced, `roles.relay`, `mode=lite`, or self-elected).
    pub relay_server: bool,
}

/// The public half of the keystore record at `identity_path` (`<dir>/<agent_id>/xmbl.json`): the address its
/// `public_key` derives, and the `public_key`. The secret is not opened.
pub fn read_public_record(identity_path: &Path) -> Result<(String, String), String> {
    let rec = Record::read(identity_path)?;
    Ok((rec.address()?, rec.public_key))
}

/// Can this node sign as the record at `identity_path`? Opens the sealed secret with the master key and signs and
/// verifies `xmbl-signing-self-test:<address>`, the JS `Identity.verifySigning` probe. Returns the verdict and, when
/// it passed, the secret key.
pub fn signing_check(
    identity_path: &Path,
    master_key_path: Option<&Path>,
) -> (Value, Option<String>) {
    let no = |reason: String, consistent: Value, extra: Map<String, Value>| {
        let mut m = Map::new();
        m.insert("can_sign".into(), json!(false));
        m.insert("keypair_consistent".into(), consistent);
        m.insert("reason".into(), json!(reason));
        m.extend(extra);
        (Value::Object(m), None)
    };
    let rec = match Record::read(identity_path) {
        Ok(r) => r,
        Err(e) => return no(format!("cannot sign: {e}"), Value::Null, Map::new()),
    };
    let address = match rec.address() {
        Ok(a) => a,
        Err(e) => return no(format!("cannot sign: {e}"), Value::Null, Map::new()),
    };
    let mut base = Map::new();
    base.insert("address".into(), json!(address));
    base.insert("address_consistent".into(), json!(rec.address_consistent()));
    if !rec.address_consistent() {
        base.insert("stored_address".into(), json!(rec.stored_address));
    }
    if rec.secret_key_encrypted.is_none() {
        return no(
            "cannot sign: missing secret_key_encrypted".into(),
            Value::Null,
            base,
        );
    }
    let sk = match load_master_key(master_key_path).and_then(|m| rec.secret_key(&m)) {
        Ok(sk) => sk,
        Err(e) => return no(format!("cannot sign: {e}"), Value::Null, base),
    };
    let probe = format!("xmbl-signing-self-test:{address}");
    match mayo::sign_b64(probe.as_bytes(), &sk) {
        Err(e) => no(format!("signing self-test threw: {e}"), json!(false), base),
        Ok(sig) if !mayo::verify_b64(probe.as_bytes(), &sig, &rec.public_key) => no(
            "publicKey and privateKey are not from the same keypair — signatures will be refused as bad_signature while the address still resolves".into(),
            json!(false),
            base,
        ),
        Ok(_) => {
            base.insert("can_sign".into(), json!(true));
            base.insert("keypair_consistent".into(), json!(true));
            base.insert("reason".into(), Value::Null);
            (Value::Object(base), Some(sk))
        }
    }
}

fn strs(v: &Value) -> Option<Vec<String>> {
    let a: Vec<String> = v
        .as_array()?
        .iter()
        .filter_map(|s| s.as_str().map(String::from))
        .collect();
    (!a.is_empty()).then_some(a)
}

fn f(v: &Value, d: f64) -> f64 {
    v.as_f64().unwrap_or(d)
}

/// The addresses a presence signed by `peer` leaves this node to dial it on: each `announced` one that parses and is
/// for `peer` (one with no `/p2p/` gets `/p2p/<peer>`; one for another peer id is dropped), then each it already
/// `known` for `peer` (dialled, or listed by the peer's identify), each once, at most [`MAX_PRESENCE_ADDRS`].
pub fn peer_addrs(announced: &[String], peer: PeerId, known: &[Multiaddr]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let stated = announced.iter().filter_map(|a| {
        let a = parse_addr(a).ok()?;
        match peer_of(&a) {
            None => Some(a.with(Protocol::P2p(peer))),
            Some(p) if p == peer => Some(a),
            Some(_) => None,
        }
    });
    for a in stated.chain(known.iter().filter(|a| peer_of(a) == Some(peer)).cloned()) {
        let a = a.to_string();
        if out.len() < MAX_PRESENCE_ADDRS && !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Whether this node runs the circuit relay server, and why, as the JS node decides it: `XMBL_RELAY_SERVER=1`
/// forces it on and `0` off; otherwise `roles.relay` turns it on, and so does a public address among the node's own
/// `announce` and `listen` addresses (the JS self-election: a box the mesh can already dial relays for the rest).
pub fn relay_server(
    env: Option<&str>,
    role: bool,
    announce: &[String],
    listen: &[String],
) -> Option<String> {
    if env == Some("1") {
        return Some("forced by XMBL_RELAY_SERVER=1".into());
    }
    if env == Some("0") {
        return None;
    }
    if role {
        return Some("roles.relay".into());
    }
    let public = announce
        .iter()
        .chain(listen)
        .find(|a| is_public_multiaddr(a))?;
    Some(format!("self-elected: public address {public}"))
}

/// The JS `isPublicMultiaddr`: an ip4 outside the private, loopback, link-local, CGNAT, unspecified and multicast
/// ranges, an ip6 that is not loopback, unspecified, link-local or unique-local, or a dns name.
pub fn is_public_multiaddr(ma: &str) -> bool {
    if let Some(rest) = ma.strip_prefix("/ip4/") {
        let ip: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if ip.is_empty() {
            return false;
        }
        // The JS ranges are prefix patterns on the address text, so they are matched as text here: each dotted
        // part below must be followed by a dot, as the patterns require.
        let parts: Vec<&str> = ip.split('.').collect();
        let part = |i: usize| {
            if i + 1 < parts.len() {
                Some(parts[i])
            } else {
                None
            }
        };
        let d = |c: u8| c.is_ascii_digit();
        let (a, b) = (part(0).unwrap_or(""), part(1).unwrap_or(""));
        let bb = b.as_bytes();
        let ab = a.as_bytes();
        let private = a == "10"
            || a == "127"
            || (a == "169" && b == "254")
            || (a == "192" && b == "168")
            || (a == "172"
                && bb.len() == 2
                && ((bb[0] == b'1' && (b'6'..=b'9').contains(&bb[1]))
                    || (bb[0] == b'2' && d(bb[1]))
                    || (bb[0] == b'3' && (bb[1] == b'0' || bb[1] == b'1'))))
            || (a == "100"
                && ((bb.len() == 2
                    && ((bb[0] == b'6' && (b'4'..=b'9').contains(&bb[1]))
                        || ((b'7'..=b'9').contains(&bb[0]) && d(bb[1]))))
                    || (bb.len() == 3
                        && bb[0] == b'1'
                        && ((matches!(bb[1], b'0' | b'1') && d(bb[2]))
                            || (bb[1] == b'2' && (b'0'..=b'7').contains(&bb[2]))))))
            || a == "0"
            || (ab.len() == 3
                && ab[0] == b'2'
                && ((ab[1] == b'2' && (b'4'..=b'9').contains(&ab[2]))
                    || (matches!(ab[1], b'3' | b'4') && d(ab[2]))));
        return !private;
    }
    if let Some(rest) = ma.strip_prefix("/ip6/") {
        let a: String = rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit() || *c == ':')
            .collect::<String>()
            .to_lowercase();
        if a.is_empty() {
            return false;
        }
        return !(a == "::1"
            || a == "::"
            || a.starts_with("fe80")
            || a.starts_with("fc")
            || a.starts_with("fd"));
    }
    ["/dns/", "/dns4/", "/dns6/", "/dnsaddr/"]
        .iter()
        .any(|p| ma.starts_with(p))
}

/// The JS node's reply to a contract op when `roles.contracts` is off.
pub const CONTRACTS_OFF: &str =
    "contracts role not enabled (roles.contracts, which also requires roles.compute)";

/// The chains a settlement key can be sealed for (`@xmbl/identity` SUPPORTED_CHAINS, in its key order) and how the
/// release is enforced — the JS `settlement_chains` reply, which needs no role.
pub fn settlement_chains() -> Value {
    json!({ "ok": true, "chains": ["evm", "bitcoin", "solana", "sui"], "enforced_by": "xmbl-seal",
        "escrow_on_chain": false,
        "note": "key release gated by an XMBL authorization — the settling chain verifies nothing about XMBL" })
}

/// The TCP and WebSocket (`/ws`) addresses of `addrs` this node can listen on, and those it cannot (`/wss` needs a
/// server certificate; `/p2p-circuit` is the relay client's own).
pub fn split_listen(addrs: &[String]) -> (Vec<Multiaddr>, Vec<String>) {
    let (mut ok, mut skipped) = (Vec::new(), Vec::new());
    for a in addrs {
        match a.parse::<Multiaddr>() {
            Ok(m)
                if m.iter().all(|p| {
                    matches!(
                        p,
                        Protocol::Ip4(_)
                            | Protocol::Ip6(_)
                            | Protocol::Tcp(_)
                            | Protocol::Ws(_)
                            | Protocol::P2p(_)
                    )
                }) =>
            {
                ok.push(m)
            }
            _ => skipped.push(a.clone()),
        }
    }
    (ok, skipped)
}

/// Configure glibc malloc on Linux to avoid unbounded multi-arena fragmentation and start a
/// time-based `malloc_trim(0)` loop (default every 60 s, `XMBL_MALLOC_TRIM_MS=0` disables).
fn init_allocator_hygiene() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use std::sync::Once;
        static STARTED: Once = Once::new();
        STARTED.call_once(|| {
            extern "C" {
                fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
                fn malloc_trim(pad: libc::size_t) -> libc::c_int;
            }
            // M_ARENA_MAX = -8 on glibc: cap per-thread arenas unless the operator explicitly set MALLOC_ARENA_MAX.
            if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
                unsafe {
                    mallopt(-8, 2);
                }
            }
            let interval_ms: u64 = std::env::var("XMBL_MALLOC_TRIM_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(60_000);
            if interval_ms > 0 {
                let _ = std::thread::Builder::new()
                    .name("xmbl-mem-trim".into())
                    .spawn(move || loop {
                        std::thread::sleep(Duration::from_millis(interval_ms));
                        unsafe {
                            malloc_trim(0);
                        }
                    });
            }
        });
    }
}

impl Daemon {
    /// Boot from a normalized config. Refuses roles it does not run.
    pub fn boot(mut cfg: Value) -> Result<Daemon, String> {
        init_allocator_hygiene();
        let lite_mode = is_lite(&cfg);
        if lite_mode {
            if let Some(roles) = cfg.get_mut("roles").and_then(Value::as_object_mut) {
                roles.insert("relay".into(), json!(true));
            }
        }
        let cfg_errs = validate_config(&cfg);
        if !cfg_errs.is_empty() {
            return Err(format!("invalid xmbl-node config: {}", cfg_errs.join("; ")));
        }
        let roles = &cfg["roles"];
        if roles["contracts"] == json!(true) && roles["compute"] != json!(true) {
            return Err("roles.contracts requires roles.compute — the ComputeRuntime is the sandbox contracts execute in".into());
        }
        let dir = data_dir(&cfg);
        let identity = PathBuf::from(cfg["identity_path"].as_str().unwrap_or(""));
        // The JS node's `ensureIdentityAtPath` before start: a `<dir>/<agent_id>/xmbl.json` that is not there yet is
        // minted (create-once, 0600, sealed under the machine master key, which is created on the box's first
        // keygen), so a node needs nothing but this binary to have an identity, sign and announce presence.
        if !identity.as_os_str().is_empty()
            && !identity.exists()
            && xmbl_identity::keystore::agent_id_of(&identity).is_ok()
        {
            let made =
                xmbl_identity::keystore::ensure_identity_at_path(&identity, None, &iso_now())?;
            eprintln!(
                "xmbl-node: minted identity {} at {}",
                made.address,
                identity.display()
            );
        }
        let key_path = identity
            .parent()
            .unwrap_or(Path::new("."))
            .join("libp2p-peer.key");
        if let Some(p) = key_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        let (key, _created) = load_or_create_peer_key(&key_path)?;
        let listen: Vec<String> = cfg["listen_addrs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let (listen, skipped) = split_listen(&listen);
        // `/p2p-circuit` is the relay client's own listener: it opens on the first relay this node reaches.
        for s in skipped.iter().filter(|s| s.as_str() != "/p2p-circuit") {
            eprintln!("xmbl-node: not listening on {s}: this daemon listens on TCP and /ws only");
        }
        if listen.is_empty() {
            return Err("no TCP or /ws address in listen_addrs to listen on".into());
        }
        let announce = strs(&cfg["announce_addrs"]).unwrap_or_default();
        let listed = strs(&cfg["listen_addrs"]).unwrap_or_default();
        let env = std::env::var("XMBL_RELAY_SERVER").ok();
        let relay = if lite_mode {
            Some("mode=lite".into())
        } else {
            relay_server(
                env.as_deref(),
                roles["relay"] == json!(true),
                &announce,
                &listed,
            )
        };
        if let Some(why) = &relay {
            eprintln!("xmbl-node: circuit-relay SERVER enabled ({why})");
        }
        let node = NetNode::start(
            key,
            NodeOptions {
                listen,
                relay_server: relay.is_some(),
                ..NodeOptions::default()
            },
        )?;

        let caps = &cfg["resource_caps"];
        let (store, slots) = if lite_mode {
            // Lite nodes hold no shard/cube store and advertise no storage or compute capacity;
            // inbound shard/cube store requests on /xmbl/shard/1.0.0 are refused explicitly.
            lite_state::serve_lite_refuse_shards(&node)?;
            (None, None)
        } else {
            let mut store = ShardStore::open(StoreOptions {
                capacity: (f(&caps["disk_mb"], 1024.0) * 1024.0 * 1024.0) as u64,
                accept_peer_puts: roles["storage"] == json!(true),
                writers: strs(&cfg["storage_writers"]),
                failure_domain: cfg["failure_domain"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                dir: Some(dir.join("xsc-shards")),
            });
            store.set_writer_authorities(
                strs(&cfg["storage_writer_authorities"]).unwrap_or_default(),
            );
            if !store.durable() {
                return Err(format!(
                    "shard store at {} did not open: {}",
                    dir.join("xsc-shards").display(),
                    store.init_error().unwrap_or("unknown error")
                ));
            }
            let store = Arc::new(Mutex::new(store));
            serve_shards(&node, store.clone())?;

            let cs = &cfg["compute_slots"];
            let slots = if roles["compute"] == json!(true) && f(&cs["slot_mem_mb"], 0.0) > 0.0 {
                let max = f(&cs["max_slots"], 0.0);
                let sc = SlotConfig {
                    slot_mem_mb: f(&cs["slot_mem_mb"], 0.0),
                    slot_cpus: f(&cs["slot_cpus"], 1.0),
                    reserve_mem_mb: f(&cs["reserve_mem_mb"], 1024.0),
                    reserve_cpus: f(&cs["reserve_cpus"], 0.0),
                    max_slots: (max > 0.0).then_some(max),
                    lessees: strs(&cfg["compute_lessees"]),
                    max_ttl_ms: f(&cs["max_ttl_ms"], 600000.0),
                    failure_domain: cfg["failure_domain"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    ..SlotConfig::default()
                };
                let s = ComputeSlots::new(sc, LiveHost::default().with_disk(&dir), now_ms())
                    .map_err(|e| e.message)?;
                let s = Arc::new(Mutex::new(s));
                serve_compute(&node, s.clone())?;
                Some(s)
            } else {
                None
            };
            (Some(store), slots)
        };

        let disk_mb = f(&caps["disk_mb"], 1024.0).max(0.0) as u64;
        let total_slots = slots.as_ref().map_or(0, |s| {
            s.lock().unwrap_or_else(|p| p.into_inner()).total_slots()
        });
        let presence_roles = if lite_mode {
            let mut m = Map::new();
            m.insert("validate".into(), json!(false));
            m.insert("storage".into(), json!(false));
            m.insert("compute".into(), json!(false));
            m.insert("relay".into(), json!(true));
            m.insert("lead".into(), json!(false));
            m.insert("contracts".into(), json!(false));
            m
        } else {
            cfg["roles"].as_object().cloned().unwrap_or_default()
        };
        let presence = match read_public_record(&identity) {
            Ok((address, public_key)) => Some(Presence {
                address,
                public_key: Some(public_key),
                roles: presence_roles,
                caps: CAPS.iter().map(|c| c.to_string()).collect(),
                version: None,
                seen: None,
                peer_id: Some(node.peer_id().to_string()),
                multiaddrs: Vec::new(),
                failure_domain: cfg["failure_domain"]
                    .as_str()
                    .filter(|s| presence_domain(&json!(s)).is_some())
                    .map(String::from),
                // Lite nodes never advertise storage or compute capacity in presence.
                resource_caps: if lite_mode {
                    None
                } else {
                    Some(ResourceCaps {
                        disk_mb: Some(disk_mb),
                        slots: Some(total_slots),
                    })
                },
                implementation: Some("rust".into()),
                implementation_version: Some(VERSION.into()),
            }),
            Err(e) => {
                eprintln!("xmbl-node: no presence announced ({e}); listening to gossip only");
                None
            }
        };
        let (signing, secret_key) = signing_check(&identity, None);
        if signing["address_consistent"] == json!(false) {
            eprintln!(
                "xmbl-node: {} stores address {} but its public_key derives {}; this node is {}",
                identity.display(),
                signing["stored_address"].as_str().unwrap_or(""),
                signing["address"].as_str().unwrap_or(""),
                signing["address"].as_str().unwrap_or("")
            );
        }
        if signing["can_sign"] != json!(true) {
            eprintln!(
                "xmbl-node: this node cannot sign ({})",
                signing["reason"].as_str().unwrap_or("")
            );
        }
        let registry = Arc::new(Mutex::new(PeerRegistry::new(
            presence.as_ref().map(|p| p.address.clone()),
        )));

        if lite_mode {
            let cap_bytes = lite_state::state_cap_bytes(&cfg);
            let trusted = lite_state::resolve_trusted_validators(&cfg);
            let trusted_n = trusted.len();
            let lite = LiteState::open(&dir, cap_bytes, trusted, node.clone(), registry.clone());
            lite_state::serve_lite_state(&node, lite.clone())?;
            lite.start_head_follower()?;
            let d = Daemon {
                repairer: None,
                shards: ShardClient::new(node.clone()),
                cfg,
                dir,
                node,
                store: None,
                slots: None,
                registry,
                presence,
                address_conflict: Arc::new(Mutex::new(None)),
                signing,
                secret_key,
                started_at: iso_now(),
                ppid_watch: Arc::new(Mutex::new((0, false))),
                ledger: None,
                lite: Some(lite),
                consensus: None,
                contracts: None,
                compute: None,
                cube_sync: None,
                relay_server: relay.is_some(),
            };
            d.gossip()?;
            // Cube sync stays off for lite nodes regardless of XCS_SYNC.
            d.bootstrap();
            eprintln!(
                "xmbl-node: lite mode active (relay=on, cube_sync=off, trusted_validators={trusted_n}, state_cap={cap_bytes} bytes)"
            );
            return Ok(d);
        }

        let ledger = Arc::new(LedgerOps::open(
            &dir,
            Signer {
                address: presence.as_ref().map(|p| p.address.clone()),
                public_key: presence.as_ref().and_then(|p| p.public_key.clone()),
                secret_key: secret_key.clone(),
            },
        )?);
        let _ = futures::executor::block_on(node.subscribe(lite_state::HEAD_TOPIC));
        {
            let n_pub = node.clone();
            ledger.set_head_publisher(move |head| {
                lite_state::publish_head(&n_pub, &head);
            });
        }
        lite_state::serve_full_state(&node, ledger.clone())?;
        let (validates, leads) = (
            roles["validate"] == json!(true),
            roles["lead"] == json!(true),
        );
        let consensus = match &presence {
            Some(p) => Some(Arc::new(Consensus::start(
                consensus_ops::Config {
                    dir: dir.clone(),
                    address: p.address.clone(),
                    public_key: p.public_key.clone(),
                    secret_key: secret_key.clone(),
                    validates,
                    leads,
                },
                ledger.clone(),
                registry.clone(),
                node.clone(),
            )?)),
            None if validates || leads => {
                return Err(format!(
                    "roles.validate and roles.lead need a keystore record at identity_path ({}) to validate and lead as",
                    identity.display()
                ))
            }
            None => None,
        };
        let contracts = if roles["contracts"] == json!(true) {
            Some(Arc::new(Contracts::start(
                contract_ops::limits(&cfg),
                ledger.clone(),
                presence.as_ref().map(|p| p.address.clone()),
            )?))
        } else {
            None
        };
        let compute =
            (roles["compute"] == json!(true)).then(|| Arc::new(ComputeJobs::from_config(&cfg)));
        let interval = match std::env::var("XMBL_REPAIR_INTERVAL_MS") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("XMBL_REPAIR_INTERVAL_MS={v} is not a whole number of ms"))?,
            Err(_) => DEFAULT_INTERVAL_MS,
        };
        let repairer = Repairer::new(
            &dir.join("placements"),
            node.clone(),
            store.clone().expect("full mode shard store"),
            registry.clone(),
            interval,
        )?;
        let mut d = Daemon {
            repairer: Some(repairer),
            shards: ShardClient::new(node.clone()),
            cfg,
            dir,
            node,
            store,
            slots,
            registry,
            presence,
            address_conflict: Arc::new(Mutex::new(None)),
            signing,
            secret_key,
            started_at: iso_now(),
            ppid_watch: Arc::new(Mutex::new((0, false))),
            ledger: Some(ledger),
            lite: None,
            consensus,
            contracts,
            compute,
            cube_sync: None,
            relay_server: relay.is_some(),
        };
        d.gossip()?;
        d.start_cube_sync()?;
        d.serve_compute_jobs()?;
        d.bootstrap();
        if let Some(r) = &d.repairer {
            r.start()?;
        }
        Ok(d)
    }

    /// Follow the chain from peers: advertise this node's cube set and fetch, verify and adopt the cubes it lacks
    /// (JS: `CubeSyncManager`, with `nodeId` this node's xmbl address, `'node'` without one).
    fn start_cube_sync(&mut self) -> Result<(), String> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        let id = self
            .presence
            .as_ref()
            .map(|p| p.address.clone())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| "node".into());
        let sync = CubeSync::new(
            self.node.clone(),
            ledger.clone(),
            id,
            SyncConfig::from_env(),
        );
        if sync.start()? {
            self.cube_sync = Some(sync);
        }
        Ok(())
    }

    /// `ComputeNode`'s pubsub half: each job heard on `compute:job_request` (one with a `jobId`) is run and its reply
    /// published on `compute:job_response`.
    fn serve_compute_jobs(&self) -> Result<(), String> {
        let Some(jobs) = self.compute.clone() else {
            return Ok(());
        };
        let mut rx = self.node.messages_for(&[compute_ops::REQUEST_TOPIC]);
        futures::executor::block_on(self.node.subscribe(compute_ops::REQUEST_TOPIC))?;
        let net = self.node.clone();
        std::thread::Builder::new()
            .name("xmbl-compute-in".into())
            .spawn(move || loop {
                use tokio::sync::broadcast::error::RecvError;
                match futures::executor::block_on(rx.recv()) {
                    Ok(m) if m.topic == compute_ops::REQUEST_TOPIC => {
                        let Ok(job) = serde_json::from_slice::<Value>(&m.data) else {
                            continue;
                        };
                        if !xmbl_consensus::js::truthy(job.get("jobId")) {
                            continue;
                        }
                        let (jobs, net) = (jobs.clone(), net.clone());
                        let _ = std::thread::Builder::new()
                            .name("xmbl-compute-req".into())
                            .spawn(move || {
                                let reply = jobs.run(&job);
                                if let Ok(bytes) = serde_json::to_vec(&reply) {
                                    let _ = futures::executor::block_on(
                                        net.publish(compute_ops::RESPONSE_TOPIC, bytes),
                                    );
                                }
                            });
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return,
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The `publish` op: `req.data` (`{}` when absent) as JSON onto pubsub `topic`. No subscribed peer is not an
    /// error (the JS floodsub sends to none and returns).
    fn publish(&self, req: &Value) -> Value {
        let Some(topic) = req["topic"].as_str().filter(|t| !t.is_empty()) else {
            return json!({ "ok": false, "error": "publish requires a topic" });
        };
        let data = match &req["data"] {
            Value::Null => json!({}),
            d => d.clone(),
        };
        let Ok(bytes) = serde_json::to_vec(&data) else {
            return json!({ "ok": false, "error": "publish data is not JSON" });
        };
        let (n, t) = (self.node.clone(), topic.to_string());
        let r = futures::executor::block_on(self.node.runtime().spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), n.publish(&t, bytes)).await
        }));
        match r {
            Ok(Ok(Ok(()))) => json!({ "ok": true, "topic": topic }),
            Ok(Ok(Err(e))) if e.ends_with("InsufficientPeers") => {
                json!({ "ok": true, "topic": topic })
            }
            Ok(Ok(Err(e))) => json!({ "ok": false, "error": e }),
            _ => json!({ "ok": false, "error": "publish timed out" }),
        }
    }

    /// The `subscribe` op, which holds its connection: `{event:'subscribed'}`, then one `{event:'message', topic,
    /// data}` line per message heard on `topic` (its JSON-parsed payload; one that does not parse is dropped) until
    /// the client goes away. The topic stays subscribed, as the JS leaves it.
    fn subscribe(
        &self,
        req: &Value,
        w: Arc<Mutex<UnixStream>>,
        gone: Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::sync::atomic::Ordering;
        let write = |v: Value| -> bool {
            let mut w = w.lock().unwrap_or_else(|p| p.into_inner());
            writeln!(w, "{v}").is_ok()
        };
        let Some(topic) = req["topic"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(String::from)
        else {
            write(json!({ "ok": false, "error": "subscribe requires a topic" }));
            return;
        };
        let mut rx = self.node.messages_for(&[&topic]);
        if let Err(e) = futures::executor::block_on(self.node.subscribe(&topic)) {
            write(json!({ "ok": false, "error": e }));
            return;
        }
        if !write(json!({ "ok": true, "event": "subscribed", "topic": topic })) {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("xmbl-subscribe".into())
            .spawn(move || {
                use tokio::sync::broadcast::error::TryRecvError;
                while !gone.load(Ordering::Relaxed) {
                    match rx.try_recv() {
                        Ok(m) if m.topic == topic => {
                            let Ok(data) = serde_json::from_slice::<Value>(&m.data) else {
                                continue;
                            };
                            let line = json!({ "ok": true, "event": "message", "topic": topic, "data": data });
                            let mut w = w.lock().unwrap_or_else(|p| p.into_inner());
                            if writeln!(w, "{line}").is_err() {
                                return;
                            }
                        }
                        Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                        Err(TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(20)),
                        Err(TryRecvError::Closed) => return,
                    }
                }
            });
    }

    /// The `leaders` op: the live lead set a validation task goes to, both quorum numbers, the allowlist in force
    /// and the presence registry behind them.
    fn leaders(&self) -> Value {
        let me = self.presence.as_ref().map(|p| p.address.clone());
        let live = self.consensus.as_ref().map(|c| c.live_leaders());
        let reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        let registry: Vec<Value> = reg
            .peers
            .iter()
            .map(|(addr, p)| {
                json!({ "address": addr, "self": Some(addr) == me.as_ref(),
                    "lead": p.roles.get("lead").is_some_and(|v| xmbl_consensus::js::truthy(Some(v))),
                    "validate": p.roles.get("validate").is_some_and(|v| xmbl_consensus::js::truthy(Some(v))),
                    "last_seen": p.last_seen })
            })
            .collect();
        drop(reg);
        let allow = self
            .consensus
            .as_ref()
            .and_then(|_| Consensus::lead_allowlist());
        json!({ "ok": true, "self": me,
            "live_leaders": live,
            "live_lead_count": live.as_ref().map(|l| l.len()),
            "required_validations": self.consensus.as_ref().map(|c| c.required_validations()),
            "seal_quorum": live.as_ref().map(|l| l.len().max(1) / 2 + 1),
            "lead_allowlist_active": allow.is_some(),
            "lead_allowlist": allow,
            "peer_registry_count": registry.len(),
            "peer_registry": registry })
    }

    /// The `list_cube_keys` op: every persisted cube's `{id, merkleRoot}`, sorted by id, and a sha256 over the set
    /// to compare across nodes.
    fn list_cube_keys(&self) -> Value {
        use sha2::{Digest, Sha256};
        use xmbl_cubic_ledger::tx_validator::js_string;
        let Some(ledger) = &self.ledger else {
            let digest: String = Sha256::digest(b"")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            return json!({ "ok": true, "count": 0, "cubes": [], "set_digest": digest });
        };
        let cubes = match ledger.cube_keys() {
            Ok(c) => c,
            Err(e) => return json!({ "ok": false, "error": format!("cube scan failed: {e}") }),
        };
        let joined = cubes
            .iter()
            .map(|(id, root)| format!("{}:{}", js_string(id), js_string(root)))
            .collect::<Vec<_>>()
            .join("|");
        let digest: String = Sha256::digest(joined.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let list: Vec<Value> = cubes
            .into_iter()
            .map(|(id, root)| json!({ "id": id, "merkleRoot": root }))
            .collect();
        json!({ "ok": true, "count": list.len(), "cubes": list, "set_digest": digest })
    }

    /// The `earnings` op: paper units per role from the counters those roles keep (`collectEarnings`).
    fn earnings(&self) -> Value {
        let roles = &self.cfg["roles"];
        let on = |r: &str| roles[r] == json!(true);
        let shards = if on("storage") {
            self.store.as_ref().map_or(0, |st| {
                st.lock().unwrap_or_else(|p| p.into_inner()).shards_stored
            })
        } else {
            0
        };
        let units = [
            (
                "validate",
                self.ledger
                    .as_ref()
                    .map_or(0, |l| l.validations_completed()),
                1u64,
            ),
            ("storage", shards, 1),
            (
                "compute",
                self.compute.as_ref().map_or(0, |c| c.jobs_run()),
                1,
            ),
            (
                "lead",
                self.ledger.as_ref().map_or(0, |l| l.faces_sealed()),
                5,
            ),
        ];
        let mut by_role = Map::new();
        let mut total = 0u64;
        for (role, n, rate) in units {
            by_role.insert(
                role.into(),
                json!({ "units": n, "rate": rate, "earned": n * rate }),
            );
            total += n * rate;
        }
        json!({ "ok": true, "currency": "paper", "by_role": by_role, "total_earned": total })
    }

    /// The `modules` op (`moduleStatus`): each module, whether the config enables it and whether it is live here.
    fn modules(&self) -> Value {
        let live = |name: &str| -> bool {
            match name {
                "identity" => self.presence.is_some(),
                "networking" => true,
                "cubic-ledger" | "state-machine" => self.ledger.is_some(),
                "consensus" => self.consensus.is_some(),
                "storage" => self.store.as_ref().is_some_and(|st| {
                    st.lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .index
                        .accept_peer_puts
                }),
                "compute" => self.compute.is_some(),
                "contracts" => self.contracts.is_some(),
                "validate" | "lead" => {
                    self.consensus.is_some() && self.cfg["roles"][name] == json!(true)
                }
                "relay" => self.relay_server,
                _ => false,
            }
        };
        let rows: Vec<Value> = crate::modules::list_modules(&self.cfg)
            .iter()
            .map(|r| {
                let (name, enabled) = (r.module.name, r.enabled);
                let l = live(name);
                let ok = if name == "relay" { !enabled || l } else { enabled == l };
                json!({ "name": name, "kind": r.module.kind.as_str(), "enabled": enabled, "live": l, "ok": ok })
            })
            .collect();
        json!({ "ok": true, "modules": rows })
    }

    /// The `identity_status` op: the present-field check and a real sign→verify of
    /// `xmbl-signing-self-test:<address>` with the key this node signs with. Never returns key material.
    fn identity_status(&self) -> Value {
        let Some(p) = &self.presence else {
            return json!({ "ok": false, "error": "identity not initialized" });
        };
        let mut missing = Vec::new();
        if p.public_key.is_none() {
            missing.push("publicKey");
        }
        if self.secret_key.is_none() {
            missing.push("privateKey");
        }
        let mut m = Map::new();
        m.insert("ok".into(), json!(true));
        m.insert("can_sign".into(), json!(missing.is_empty()));
        m.insert("missing".into(), json!(missing));
        m.insert("address".into(), json!(p.address));
        m.insert("scheme".into(), json!("mayo"));
        m.insert(
            "verify_only".into(),
            json!(p.public_key.is_some() && self.secret_key.is_none()),
        );
        match (&p.public_key, &self.secret_key) {
            (Some(pk), Some(sk)) => {
                let probe = format!("xmbl-signing-self-test:{}", p.address);
                match mayo::sign_b64(probe.as_bytes(), sk) {
                    Ok(sig) if mayo::verify_b64(probe.as_bytes(), &sig, pk) => {
                        m.insert("keypair_consistent".into(), json!(true));
                        m.insert("reason".into(), Value::Null);
                    }
                    Ok(_) => {
                        m.insert("can_sign".into(), json!(false));
                        m.insert("keypair_consistent".into(), json!(false));
                        m.insert("reason".into(), json!("publicKey and privateKey are not from the same keypair — signatures will be refused as bad_signature while the address still resolves"));
                    }
                    Err(e) => {
                        m.insert("can_sign".into(), json!(false));
                        m.insert("keypair_consistent".into(), json!(false));
                        m.insert(
                            "reason".into(),
                            json!(format!("signing self-test threw: {e}")),
                        );
                    }
                }
            }
            _ => {
                m.insert("keypair_consistent".into(), Value::Null);
                m.insert(
                    "reason".into(),
                    json!(format!("cannot sign: missing {}", missing.join(", "))),
                );
            }
        }
        m.insert("source".into(), json!("identity.verifySigning()"));
        Value::Object(m)
    }

    /// Subscribe to consensus gossip, record every presence heard, and announce this node's own.
    fn gossip(&self) -> Result<(), String> {
        let mut rx = self.node.messages_for(&[TOPIC]);
        futures::executor::block_on(self.node.subscribe(TOPIC))?;
        let reg = self.registry.clone();
        let conflict = self.address_conflict.clone();
        let me_addr = self.presence.as_ref().map(|p| p.address.clone());
        let net = self.node.clone();
        let consensus = self.consensus.clone();
        std::thread::Builder::new()
            .name("xmbl-gossip-in".into())
            .spawn(move || loop {
                use tokio::sync::broadcast::error::RecvError;
                match futures::executor::block_on(rx.recv()) {
                    Ok(m) if m.topic == TOPIC => {
                        for g in decode(&m.data) {
                            let mut p = match g {
                                Gossip::Presence(p) => p,
                                // raw txs, validation reports and seal proposals
                                g => {
                                    if let Some(c) = &consensus {
                                        c.gossip(g);
                                    }
                                    continue;
                                }
                            };
                            // The node never hears its own messages back, so its address from anyone is another
                            // node on the same keystore.
                            if me_addr.as_deref() == Some(p.address.as_str()) {
                                let by = m.from.unwrap_or(m.via).to_string();
                                let was = conflict
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .replace((now_ms(), by.clone()));
                                if was.is_none() {
                                    eprintln!("xmbl-node: peer {by} announces this node's address {}: not announcing presence while it does (give this node its own identity_path)", p.address);
                                }
                                continue;
                            }
                            // The peer id is the one that signed the message, whatever the presence says, and an
                            // address is kept only for that peer id. Only addresses from a live connection augment a
                            // presence that already states its own addresses, so a disconnected peerstore entry from
                            // before a restart is never appended to a fresh presence.
                            p.peer_id = m.from.map(|f| f.to_string());
                            p.multiaddrs = match m.from {
                                Some(f) => {
                                    let live = futures::executor::block_on(net.live_addrs(f))
                                        .unwrap_or_default();
                                    let out = peer_addrs(&p.multiaddrs, f, &live);
                                    if out.is_empty() {
                                        let known = futures::executor::block_on(net.known_addrs(f))
                                            .unwrap_or_default();
                                        peer_addrs(&[], f, &known)
                                    } else {
                                        out
                                    }
                                }
                                None => Vec::new(),
                            };
                            reg.lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .observe(&p, now_ms());
                        }
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            })
            .map_err(|e| e.to_string())?;
        let Some(mut me) = self.presence.clone() else {
            return Ok(());
        };
        let node = self.node.clone();
        let conflict = self.address_conflict.clone();
        std::thread::Builder::new()
            .name("xmbl-gossip-out".into())
            .spawn(move || {
                let (mut known, mut last) = (Vec::new(), 0u64);
                let mut listening_since: Option<u64> = None;
                loop {
                    let peers: Vec<String> = futures::executor::block_on(node.peers())
                        .unwrap_or_default()
                        .iter()
                        .map(|p| p.to_string())
                        .collect();
                    let now = now_ms();
                    if !peers.is_empty() && listening_since.is_none() {
                        listening_since = Some(now);
                    }
                    // Listen through one presence round before the first announce, so a node already holding this
                    // address is heard before this one ever contradicts it.
                    let listened = listening_since
                        .is_some_and(|t| now.saturating_sub(t) > PRESENCE_INTERVAL_MS + 1000);
                    let contested = conflict
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                        .is_some_and(|(at, _)| now.saturating_sub(*at) <= PRESENCE_TTL_MS);
                    if !listened || contested {
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                    let greeted = peers.iter().any(|p| !known.contains(p));
                    known = peers;
                    if greeted || now.saturating_sub(last) >= PRESENCE_INTERVAL_MS {
                        // No subscribed peer yet (a new link whose subscriptions have not arrived) is not worth a
                        // line: try again next tick rather than in 4 s.
                        me.multiaddrs = futures::executor::block_on(node.addrs())
                            .unwrap_or_default()
                            .iter()
                            .take(MAX_PRESENCE_ADDRS)
                            .map(|a| a.to_string())
                            .collect();
                        let sent = futures::executor::block_on(
                            node.publish(TOPIC, encode_presence(&me, now, None)),
                        );
                        last = if sent.is_ok() { now } else { 0 };
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Dial every bootstrap peer now and again every 30 s while it is not connected.
    fn bootstrap(&self) {
        let peers: Vec<Multiaddr> = self.cfg["bootstrap_peers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| parse_addr(s.as_str()?).ok())
                    .collect()
            })
            .unwrap_or_default();
        if peers.is_empty() {
            return;
        }
        let node = self.node.clone();
        std::thread::Builder::new()
            .name("xmbl-bootstrap".into())
            .spawn(move || loop {
                let connected: Vec<String> = futures::executor::block_on(node.peers())
                    .unwrap_or_default()
                    .iter()
                    .map(|p| p.to_string())
                    .collect();
                for a in &peers {
                    let known = xmbl_networking::net::peer_of(a)
                        .is_some_and(|p| connected.contains(&p.to_string()));
                    if !known {
                        eprintln!("xmbl-node: bootstrap dialing {a}");
                        let n = node.clone();
                        let a = a.clone();
                        let r = futures::executor::block_on(node.runtime().spawn(async move {
                            tokio::time::timeout(Duration::from_secs(20), n.dial(a)).await
                        }));
                        if let Ok(Ok(Err(e))) = r {
                            eprintln!("xmbl-node: bootstrap dial failed: {e}");
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(30));
            })
            .ok();
    }

    /// Watch the launcher `ppid` every 3 s: once this process is reparented or that pid is gone, stop the node the
    /// way SIGTERM does (no orphan outlives its coordinator). `detach` cancels it.
    pub fn arm_ppid_watch(&self, ppid: i32) {
        if ppid <= 0 {
            return;
        }
        *self.ppid_watch.lock().unwrap_or_else(|p| p.into_inner()) = (ppid, false);
        let watch = self.ppid_watch.clone();
        let _ = std::thread::Builder::new()
            .name("xmbl-ppid-watch".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(3));
                if watch.lock().unwrap_or_else(|p| p.into_inner()).1 {
                    return;
                }
                // SAFETY: getppid has no preconditions.
                let parent = unsafe { libc::getppid() };
                if parent != ppid || !is_alive(ppid) {
                    println!("xmbl-node: launcher pid {ppid} is gone — shutting down (no orphan)");
                    // SAFETY: signals this process, which catches SIGTERM for a clean stop.
                    unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
                    return;
                }
            });
    }

    /// The `detach` op: cancel the `--ppid` watch so this node survives its coordinator restarting.
    fn detach(&self) -> Value {
        let mut w = self.ppid_watch.lock().unwrap_or_else(|p| p.into_inner());
        if w.1 {
            return json!({ "ok": true, "already": true });
        }
        if w.0 == 0 {
            return json!({ "ok": true, "armed": false });
        }
        w.1 = true;
        println!(
            "xmbl-node: ppid watch DETACHED (was pid {}) — surviving a coordinator restart",
            w.0
        );
        json!({ "ok": true, "armed": true, "was": w.0 })
    }

    fn status(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("pid".into(), json!(std::process::id()));
        m.insert("peer_id".into(), json!(self.node.peer_id().to_string()));
        m.insert(
            "address".into(),
            json!(self.presence.as_ref().map(|p| p.address.clone())),
        );
        m.insert("roles".into(), self.cfg["roles"].clone());
        m.insert(
            "mode".into(),
            json!(if self.lite.is_some() { "lite" } else { "full" }),
        );
        m.insert("signing".into(), self.signing.clone());
        m.insert("listen_addrs".into(), self.cfg["listen_addrs"].clone());
        m.insert("metrics_url".into(), Value::Null);
        m.insert("started_at".into(), json!(self.started_at));
        m.insert("implementation".into(), json!("rust"));
        m.insert("version".into(), json!(VERSION));
        m
    }

    fn slots_json(s: &Mutex<ComputeSlots<LiveHost>>) -> Map<String, Value> {
        let mut s = s.lock().unwrap_or_else(|p| p.into_inner());
        let now = now_ms();
        let mut m = match s.capacity(now).to_json() {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        m.insert(
            "leases".into(),
            Value::Array(s.leases(now).iter().map(|l| l.to_json()).collect()),
        );
        m
    }

    /// The `debug.mem` op: live sizes of every in-memory structure across the ledger, cube sync,
    /// consensus, `PubsubHub` subscriber queues, `BoundedGossipsub` per-peer queues/counters, and
    /// process RSS.
    fn debug_mem(&self) -> Value {
        let ledger = match &self.ledger {
            Some(l) => l.mem_stats().unwrap_or_else(|e| json!({ "error": e })),
            None => Value::Null,
        };
        let cube_sync = self
            .cube_sync
            .as_ref()
            .map_or(Value::Null, |cs| cs.mem_stats());
        let consensus = self
            .consensus
            .as_ref()
            .map_or(Value::Null, |c| c.mem_stats());
        let net = futures::executor::block_on(self.node.mem_stats())
            .unwrap_or_else(|e| json!({ "error": e }));
        let peer_registry_peers = self
            .registry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peers
            .len();
        json!({
            "ok": true,
            "process": process_mem_stats(),
            "ledger": ledger,
            "cube_sync": cube_sync,
            "consensus": consensus,
            "pubsub_hub": net.get("pubsub_hub").cloned().unwrap_or(Value::Null),
            "gossipsub": net.get("gossipsub").cloned().unwrap_or(Value::Null),
            "peer_registry": { "peers": peer_registry_peers },
        })
    }

    /// Answer one control request.
    pub fn handle(&self, req: &Value) -> Value {
        let ok = |mut m: Map<String, Value>| {
            let mut out = Map::new();
            out.insert("ok".into(), json!(true));
            out.append(&mut m);
            Value::Object(out)
        };
        match req["op"].as_str().unwrap_or("") {
            "status" => {
                let mut m = self.status();
                // The JS node's version proof: `versions` under its package names, `build` the running code's digest
                // (here the binary's sha256, the digest `chain` signs).
                m.insert("versions".into(), ledger_ops::running_versions());
                m.insert("build".into(), json!(ledger_ops::build_digest()));
                m.insert("implementation".into(), json!("rust"));
                m.insert("suspended".into(), Value::Null);
                m.insert("ota".into(), Value::Null);
                // The JS status carries the recent validations too (newest first, as the `validations` op).
                let v = match &self.consensus {
                    Some(c) => c.handle(&json!({ "op": "validations" }))["validations"].clone(),
                    None => json!([]),
                };
                m.insert("validations".into(), v);
                if let Some(lite) = &self.lite {
                    m.insert("lite_state".into(), lite.summary());
                }
                ok(m)
            }
            "get_state" => {
                let Some(key) = req["key"].as_str().filter(|k| !k.is_empty()) else {
                    return json!({ "ok": false, "error": "get_state requires a non-empty key" });
                };
                if let Some(lite) = &self.lite {
                    lite.get_state(key)
                } else if let Some(ledger) = &self.ledger {
                    ledger
                        .state_with_proof(key)
                        .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
                } else {
                    json!({ "ok": false, "error": "state store unavailable" })
                }
            }
            "lite_state" => match &self.lite {
                Some(lite) => lite.summary(),
                None => json!({ "ok": false, "error": "node is not running in lite mode" }),
            },
            "head" => {
                if let Some(lite) = &self.lite {
                    json!({ "ok": true, "mode": "lite", "head": lite.head() })
                } else if let Some(ledger) = &self.ledger {
                    match ledger.head_commitment() {
                        Ok(h) => json!({ "ok": true, "mode": "full", "head": h }),
                        Err(e) => json!({ "ok": false, "error": e }),
                    }
                } else {
                    json!({ "ok": false, "error": "state store unavailable" })
                }
            }
            "store_cube" | "adopt_cube" => {
                if self.lite.is_some() {
                    json!({ "ok": false, "error": "lite node refuses cube store and sync requests" })
                } else {
                    json!({ "ok": false, "error": "unknown op" })
                }
            }
            "release" => json!({
                "ok": true,
                "versions": ledger_ops::running_versions(),
                "build": { "digest": ledger_ops::build_digest(), "kind": "binary-sha256" },
                "implementation": "rust",
                "suspended": null,
                "ota": null,
            }),
            "roles" => json!({ "ok": true, "roles": self.cfg["roles"] }),
            "detach" => self.detach(),
            op if ledger_ops::OPS.contains(&op) => {
                if let Some(lite) = &self.lite {
                    match op {
                        "chain" => {
                            let head = lite.head();
                            let root = head.as_ref().map(|h| h.state_root.clone());
                            json!({
                                "ok": true,
                                "mode": "lite",
                                "state_root": root,
                                "head": head,
                                "cube_curve": {
                                    "blocks_in_memory": 0,
                                    "cubes_in_memory": 0,
                                    "faces_in_memory": 0,
                                    "pooled_blocks": 0,
                                    "blocks_persisted": 0,
                                    "cubes_persisted": 0,
                                    "faces_sealed_since_boot": 0,
                                    "validations_completed": 0,
                                },
                                "versions": ledger_ops::running_versions(),
                                "build": ledger_ops::build_digest(),
                                "implementation": "rust",
                            })
                        }
                        "state_tree" => match req["key"].as_str().filter(|k| !k.is_empty()) {
                            Some(k) => lite.get_state(k),
                            None => json!({
                                "ok": false,
                                "error": "lite node holds only watched state entries; pass key or use get_state",
                            }),
                        },
                        _ => json!({
                            "ok": false,
                            "error": "lite node does not store cubes or full ledger history",
                        }),
                    }
                } else if let Some(ledger) = &self.ledger {
                    let mut r = ledger.handle(req);
                    // the JS `chain` reports the gossip sender's counts under perf.gossip (null with no consensus)
                    if op == "chain" && r["perf"].is_object() {
                        r["perf"]["gossip"] = self
                            .consensus
                            .as_ref()
                            .map_or(Value::Null, |c| c.gossip_stats());
                    }
                    r
                } else {
                    json!({ "ok": false, "error": "ledger unavailable" })
                }
            }
            op if consensus_ops::OPS.contains(&op) => match &self.consensus {
                Some(c) => c.handle(req),
                None => json!({ "ok": false, "error": "Identity not initialized" }),
            },
            "signing" => {
                let mut m = self.signing.as_object().cloned().unwrap_or_default();
                m.insert("scheme".into(), json!("mayo"));
                m.insert("holds_secret".into(), json!(self.secret_key.is_some()));
                ok(m)
            }
            "presence" => {
                let now = now_ms();
                let reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
                let conflict = self
                    .address_conflict
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .filter(|(at, _)| now.saturating_sub(*at) <= PRESENCE_TTL_MS);
                json!({ "ok": true, "address": self.presence.as_ref().map(|p| p.address.clone()),
                    "announcing": self.presence.is_some() && conflict.is_none(), "ttl_ms": PRESENCE_TTL_MS,
                    "address_conflict": conflict.map(|(at, peer)| json!({ "peer": peer, "last_heard": at })),
                    "live": reg.live(PRESENCE_TTL_MS, now).count(),
                    "batch_ok": reg.every_live_peer_has("batch", PRESENCE_TTL_MS, now),
                    "gossip": self.consensus.as_ref().map(|c| c.gossip_stats()),
                    "peers": reg.to_json(PRESENCE_TTL_MS, now) })
            }
            "peers" => {
                let peers: Vec<String> = futures::executor::block_on(self.node.peers())
                    .unwrap_or_default()
                    .iter()
                    .map(|p| p.to_string())
                    .collect();
                json!({ "ok": true, "count": peers.len(), "peers": peers })
            }
            "addrs" => {
                let addrs: Vec<String> = futures::executor::block_on(self.node.addrs())
                    .unwrap_or_default()
                    .iter()
                    .map(|a| a.to_string())
                    .collect();
                json!({ "ok": true, "peer_id": self.node.peer_id().to_string(), "addrs": addrs })
            }
            "connect" => {
                let Some(addr) = req["address"].as_str() else {
                    return json!({ "ok": false, "error": "connect requires an address (multiaddr)" });
                };
                let a = match parse_addr(addr) {
                    Ok(a) => a,
                    Err(e) => return json!({ "ok": false, "error": format!("bad multiaddr: {e}") }),
                };
                let n = self.node.clone();
                let r = futures::executor::block_on(self.node.runtime().spawn(async move {
                    tokio::time::timeout(Duration::from_secs(30), n.dial(a)).await
                }));
                match r {
                    Ok(Ok(Ok(_))) => json!({ "ok": true, "address": addr }),
                    Ok(Ok(Err(e))) => json!({ "ok": false, "error": e }),
                    _ => json!({ "ok": false, "error": "connect timed out" }),
                }
            }
            "compute_capacity" => match &self.slots {
                None => {
                    json!({ "ok": false, "error": "no compute slots on this node (roles.compute with compute_slots.slot_mem_mb > 0)" })
                }
                Some(s) => ok(Self::slots_json(s)),
            },
            "xsc" => {
                let Some(store) = &self.store else {
                    return json!({
                        "ok": true,
                        "mode": "lite",
                        "storage": {
                            "enabled": false,
                            "shards_stored": 0,
                            "capacity_bytes": 0,
                            "used_bytes": 0,
                            "used_pct": 0.0,
                            "accept_peer_puts": false,
                            "shards": 0,
                        },
                        "compute": { "enabled": false, "reason": "lite mode" },
                        "roles": self.cfg["roles"],
                    });
                };
                let st = store.lock().unwrap_or_else(|p| p.into_inner());
                let (cap, used) = (st.index.capacity, st.index.used());
                let down: Vec<Value> = self
                    .shards
                    .down_peers()
                    .into_iter()
                    .map(|(p, until, e)| json!({ "peer": p, "until": until, "error": e }))
                    .collect();
                let storage = json!({
                    "enabled": true, "shards_stored": st.shards_stored, "capacity_bytes": cap, "used_bytes": used,
                    "used_pct": if cap > 0 { (used as f64 / cap as f64 * 1000.0).round() / 10.0 } else { 0.0 },
                    "accept_peer_puts": st.index.accept_peer_puts, "writers": self.cfg["storage_writers"].as_array().filter(|a| !a.is_empty()),
                    "writer_authorities": st.writer_authorities(),
                    "down_peers": down, "ops_served": st.ops_served, "shards": st.index.len(),
                });
                drop(st);
                let compute = match &self.slots {
                    Some(s) => {
                        json!({ "enabled": true, "jobs_run": self.compute.as_ref().map_or(0, |c| c.jobs_run()), "slots": Self::slots_json(s) })
                    }
                    None => {
                        json!({ "enabled": false, "reason": "roles.compute is false on this node, or compute_slots.slot_mem_mb is 0" })
                    }
                };
                json!({ "ok": true, "storage": storage, "compute": compute, "roles": self.cfg["roles"] })
            }
            "store_shard" => {
                let Some(store) = &self.store else {
                    return json!({ "ok": false, "error": "lite node does not store shards or cubes" });
                };
                let payload = req["data"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| format!("xmbl-storage-proof:{}", now_ms()));
                if payload.len() > 65536 {
                    return json!({ "ok": false, "error": "proof payload capped at 64KB" });
                }
                let mut st = store.lock().unwrap_or_else(|p| p.into_inner());
                let (before, used_before) = (st.shards_stored, st.index.used());
                let bytes = payload.as_bytes();
                match st.store_shard(Map::new(), Some(&json!(0)), bytes, None, None) {
                    Err(e) => json!({ "ok": false, "error": e, "shards_stored": st.shards_stored }),
                    Ok(id) => {
                        let round = st.get_shard(&id).map(|(_, d)| d == bytes).unwrap_or(false);
                        json!({ "ok": true, "shard_id": id, "bytes": bytes.len(), "round_tripped": round,
                            "durable": st.durable(), "volatile": st.volatile(),
                            "storage_path": self.dir.join("xsc-shards").display().to_string(),
                            "storage_error": st.init_error(), "shards_stored_before": before,
                            "shards_stored_after": st.shards_stored, "used_bytes_before": used_before,
                            "used_bytes_after": st.index.used(), "capacity_bytes": st.index.capacity })
                    }
                }
            }
            "placement_track" => self.placement_track(req),
            "placement_get" => {
                let Some(repairer) = &self.repairer else {
                    return json!({ "ok": false, "error": "lite node does not track or repair placements" });
                };
                let ids = ids_of(req);
                let tr = repairer.tracker.lock().unwrap_or_else(|p| p.into_inner());
                match ids {
                    None => {
                        let objects: Vec<Value> = tr
                            .records
                            .iter()
                            .map(|(id, t)| json!({ "objectId": id, "epoch": t.record["epoch"],
                                "missing": t.record["shards"].as_array().map_or(0, |a| a.iter().filter(|s| !s["missingSince"].is_null()).count()) }))
                            .collect();
                        json!({ "ok": true, "objects": objects })
                    }
                    Some(ids) => {
                        let mut records = Map::new();
                        let mut missing = Vec::new();
                        for id in ids {
                            match tr.records.get(&id) {
                                Some(t) => {
                                    records.insert(id, t.record.clone());
                                }
                                None => missing.push(id),
                            }
                        }
                        json!({ "ok": true, "records": records, "missing": missing })
                    }
                }
            }
            "placement_untrack" => {
                let Some(repairer) = &self.repairer else {
                    return json!({ "ok": false, "error": "lite node does not track or repair placements" });
                };
                let Some(ids) = ids_of(req) else {
                    return json!({ "ok": false, "error": "placement_untrack needs objectId or objectIds" });
                };
                let delete = req["delete"] == json!(true);
                let (mut untracked, mut missing, mut deleted) =
                    (Vec::new(), Vec::new(), Vec::new());
                for id in ids {
                    match repairer.untrack(&id, delete) {
                        Some(r) => {
                            if delete {
                                deleted.push(r);
                            }
                            untracked.push(id);
                        }
                        None => missing.push(id),
                    }
                }
                json!({ "ok": true, "untracked": untracked, "missing": missing, "deleted": deleted })
            }
            "repair" => {
                let Some(repairer) = &self.repairer else {
                    return json!({ "ok": false, "error": "lite node does not track or repair placements" });
                };
                if req["now"] == json!(true) {
                    let ids = ids_of(req);
                    let mut out = repairer.pass(ids.as_deref(), req["after_ms"].as_u64());
                    out["ok"] = json!(true);
                    return out;
                }
                let tr = repairer.tracker.lock().unwrap_or_else(|p| p.into_inner());
                let mut records = Map::new();
                for (id, t) in &tr.records {
                    records.insert(
                        id.clone(),
                        json!({ "epoch": t.record["epoch"], "afterMs": t.after_ms, "peers": t.peers,
                        "last": t.last, "lastAt": t.last_at }),
                    );
                }
                json!({ "ok": true, "tracking": tr.records.len(), "interval_ms": repairer.interval_ms,
                    "last_pass": tr.last_pass, "records": records, "orphans": tr.orphans })
            }
            "settlement_chains" => settlement_chains(),
            "wallet" => match &self.presence {
                Some(p) => json!({ "ok": true, "address": p.address, "public_key": p.public_key }),
                None => json!({ "ok": false, "error": "identity not initialized" }),
            },
            "leaders" => self.leaders(),
            "list_cube_keys" => self.list_cube_keys(),
            "debug.mem" | "debug_mem" => self.debug_mem(),
            "earnings" => self.earnings(),
            "modules" => self.modules(),
            "identity_status" => self.identity_status(),
            "zk" => match &self.ledger {
                Some(l) => l.zk(req),
                None => {
                    json!({ "ok": false, "error": "lite node does not run ledger or zk commitments" })
                }
            },
            "publish" => self.publish(req),
            "compute_job" => match &self.compute {
                Some(c) => c.op(req),
                None => json!({ "ok": false, "error": compute_ops::COMPUTE_OFF }),
            },
            op if contract_ops::OPS.contains(&op) => match &self.contracts {
                Some(c) => c.handle(req),
                None => json!({ "ok": false, "error": CONTRACTS_OFF }),
            },
            _ => json!({ "ok": false, "error": "unknown op" }),
        }
    }

    /// `placement_track`: `record` or `records`, with `after_ms` and `peers` for all of them.
    fn placement_track(&self, req: &Value) -> Value {
        let Some(repairer) = &self.repairer else {
            return json!({ "ok": false, "error": "lite node does not track or repair placements" });
        };
        let records: Vec<Value> = match (&req["records"], &req["record"]) {
            (Value::Array(a), _) => a.clone(),
            (_, r) if r.is_object() => vec![r.clone()],
            _ => return json!({ "ok": false, "error": "placement_track needs record or records" }),
        };
        let after = match &req["after_ms"] {
            Value::Null => DEFAULT_AFTER_MS,
            v => match v.as_u64() {
                Some(n) => n,
                None => {
                    return json!({ "ok": false, "error": "after_ms must be a whole number of ms" })
                }
            },
        };
        let peers = match &req["peers"] {
            Value::Null => None,
            Value::Array(a) => {
                let ps: Vec<String> = a
                    .iter()
                    .filter_map(|p| p.as_str().map(String::from))
                    .collect();
                if ps.len() != a.len() || ps.iter().any(|p| p.parse::<PeerId>().is_err()) {
                    return json!({ "ok": false, "error": "peers must be peer ids" });
                }
                Some(ps)
            }
            _ => return json!({ "ok": false, "error": "peers must be peer ids" }),
        };
        let mut tr = repairer.tracker.lock().unwrap_or_else(|p| p.into_inner());
        let (mut tracked, mut unchanged, mut refused) = (Vec::new(), Vec::new(), Vec::new());
        for r in &records {
            let id = r["objectId"].clone();
            match tr.track(r, after, peers.clone()) {
                Ok(true) => tracked.push(id),
                Ok(false) => unchanged.push(id),
                Err(e) => refused.push(json!({ "objectId": id, "error": e })),
            }
        }
        json!({ "ok": true, "tracked": tracked, "unchanged": unchanged, "refused": refused, "by": self.node.peer_id().to_string() })
    }

    /// Bind `<data_dir>/node.sock` (0600) and answer it on a thread per connection. Refuses a socket a live process
    /// answers on.
    pub fn serve_control(self: &Arc<Self>) -> Result<PathBuf, String> {
        let path = sock_file(&self.dir);
        if live_owner(&path) {
            return Err(format!(
                "control socket {} is already owned by a LIVE daemon — refusing to unlink and rebind (that would orphan the running node's socket)",
                path.display()
            ));
        }
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let me = self.clone();
        std::thread::Builder::new()
            .name("xmbl-control".into())
            .spawn(move || {
                for c in l.incoming().flatten() {
                    let me = me.clone();
                    let _ = std::thread::Builder::new()
                        .name("xmbl-control-conn".into())
                        .spawn(move || me.conn(c));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(path)
    }

    fn conn(&self, c: UnixStream) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let Ok(w) = c.try_clone() else { return };
        let w = Arc::new(Mutex::new(w));
        // set when the client goes away, to end this connection's `subscribe` streams
        let gone = Arc::new(AtomicBool::new(false));
        for line in BufReader::new(c).lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            let Ok(req) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if req["op"] == "subscribe" {
                self.subscribe(&req, w.clone(), gone.clone());
                continue;
            }
            let reply = self.handle(&req);
            let mut w = w.lock().unwrap_or_else(|p| p.into_inner());
            if writeln!(w, "{reply}").is_err() {
                break;
            }
        }
        gone.store(true, Ordering::Relaxed);
    }
}

/// Read current process RSS (`VmRSS` / `RssAnon` on Linux; `ru_maxrss` on other Unix platforms)
/// for `debug.mem`.
static PEAK_RSS_KIB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Read current process resident memory in KiB (`VmRSS` on Linux, `ri_phys_footprint` on macOS,
/// `ru_maxrss` fallback elsewhere) and update the process-wide high-water mark.
pub fn sample_rss_kib() -> (Option<u64>, Option<u64>) {
    use std::sync::atomic::Ordering;
    let mut rss_kib: Option<u64> = None;
    let mut os_peak_kib: Option<u64> = None;

    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                let parse_kb = |prefix: &str| {
                    line.strip_prefix(prefix)
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|v| v.parse::<u64>().ok())
                };
                if let Some(v) = parse_kb("VmRSS:") {
                    rss_kib = Some(v);
                } else if let Some(v) = parse_kb("VmHWM:") {
                    os_peak_kib = Some(v);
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
        let pid = std::process::id() as libc::c_int;
        // SAFETY: `rusage_info_v2` is <= 296 bytes; `ri_phys_footprint` is u64 at byte offset 72.
        if unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V2, buf.as_mut_ptr()) } == 0 {
            let bytes = u64::from_ne_bytes(buf[72..80].try_into().unwrap());
            rss_kib = Some(bytes / 1024);
        }
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } == 0 {
            os_peak_kib = Some((ru.ru_maxrss as u64) / 1024);
        }
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
    {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } == 0 {
            let v = ru.ru_maxrss as u64;
            rss_kib = Some(v);
            os_peak_kib = Some(v);
        }
    }

    let candidate = rss_kib.into_iter().chain(os_peak_kib).max();
    let peak = candidate.map(|c| {
        let prev = PEAK_RSS_KIB.fetch_max(c, Ordering::Relaxed);
        prev.max(c)
    });
    (rss_kib, peak)
}

fn process_mem_stats() -> Value {
    let pid = std::process::id();
    let (rss_kib, peak_rss_kib) = sample_rss_kib();
    #[cfg(target_os = "linux")]
    {
        let mut rss_anon_kib: Option<u64> = None;
        let mut rss_file_kib: Option<u64> = None;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                let parse_kb = |prefix: &str| {
                    line.strip_prefix(prefix)
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|v| v.parse::<u64>().ok())
                };
                if let Some(v) = parse_kb("RssAnon:") {
                    rss_anon_kib = Some(v);
                } else if let Some(v) = parse_kb("RssFile:") {
                    rss_file_kib = Some(v);
                }
            }
        }
        return json!({
            "pid": pid,
            "rss_kib": rss_kib,
            "peak_rss_kib": peak_rss_kib,
            "rss_anon_kib": rss_anon_kib,
            "rss_file_kib": rss_file_kib,
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        json!({
            "pid": pid,
            "rss_kib": rss_kib,
            "peak_rss_kib": peak_rss_kib,
            "max_rss_kib": peak_rss_kib,
        })
    }
}

/// The object ids a request names: `objectIds`, or `objectId`; `None` when it names none.
fn ids_of(req: &Value) -> Option<Vec<String>> {
    if let Some(a) = req["objectIds"].as_array() {
        return Some(
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
        );
    }
    req["objectId"].as_str().map(|s| vec![s.to_string()])
}

/// One request/reply on a node's control socket.
pub fn control_request(sock: &Path, req: &Value, timeout: Duration) -> Result<Value, String> {
    let mut c = UnixStream::connect(sock)
        .map_err(|e| format!("node not reachable at {}: {e}", sock.display()))?;
    c.set_read_timeout(Some(timeout)).ok();
    writeln!(c, "{req}").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(c).read_line(&mut line).map_err(|_| {
        format!(
            "no answer from {} in {} ms",
            sock.display(),
            timeout.as_millis()
        )
    })?;
    serde_json::from_str(&line).map_err(|e| e.to_string())
}

/// `xmbl-node start`: boot, write the pid and status files, serve until SIGTERM or SIGINT, then clean up.
pub fn cmd_start(cfg_path: &Path, ppid: Option<i32>) -> Result<(), String> {
    cmd_start_with_mode(cfg_path, ppid, false)
}

/// `xmbl-node start [--lite]`: same as [`cmd_start`], applying `XMBL_NODE_MODE` and CLI `--lite`.
pub fn cmd_start_with_mode(
    cfg_path: &Path,
    ppid: Option<i32>,
    cli_lite: bool,
) -> Result<(), String> {
    apply_network_env_defaults();
    let env_mode = std::env::var("XMBL_NODE_MODE").ok();
    let mut cfg = load_config_with_mode(cfg_path, env_mode.as_deref(), cli_lite)?;
    cfg["bootstrap_peers"] = json!(bootstrap_peers(
        &cfg,
        std::env::var("XMBL_BOOTSTRAP_PEERS").ok().as_deref()
    ));
    let dir = data_dir(&cfg);
    if let Some(pid) = read_pid(&dir) {
        if is_alive(pid) {
            return Err(format!("xmbl-node already running (pid {pid})"));
        }
        let _ = std::fs::remove_file(pid_file(&dir));
    }
    let signals = Signals::catch()?;
    let _lock = MachineLock::take(&dir)?;
    let d = Arc::new(Daemon::boot(cfg)?);
    if let Some(p) = ppid {
        d.arm_ppid_watch(p);
    }
    let up = (|| {
        std::fs::write(pid_file(&dir), std::process::id().to_string())
            .map_err(|e| e.to_string())?;
        let status = Value::Object(d.status());
        std::fs::write(
            status_file(&dir),
            serde_json::to_string_pretty(&status).unwrap_or_default(),
        )
        .map_err(|e| e.to_string())?;
        d.serve_control()
    })();
    let sock = match up {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(pid_file(&dir));
            let _ = std::fs::remove_file(status_file(&dir));
            return Err(e);
        }
    };
    let addrs = futures::executor::block_on(d.node.addrs()).unwrap_or_default();
    println!(
        "xmbl-node (rust {VERSION}) up: peer {} on {}",
        d.node.peer_id(),
        addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("xmbl-node: control socket {}", sock.display());
    let sig = signals.wait();
    println!("xmbl-node: {sig}, stopping");
    d.node.shutdown();
    if let Some(l) = &d.ledger {
        l.flush();
    }
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(pid_file(&dir));
    let _ = std::fs::remove_file(status_file(&dir));
    Ok(())
}

/// SIGTERM and SIGINT, caught from before the pidfile exists, so a `stop` that lands while the node is still
/// coming up is a clean stop rather than the default kill that leaves the pidfile, socket and lock behind.
struct Signals {
    rt: tokio::runtime::Runtime,
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

impl Signals {
    fn catch() -> Result<Signals, String> {
        use tokio::signal::unix::{signal, SignalKind};
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("signal runtime: {e}"))?;
        let (term, int) = rt
            .block_on(async {
                Ok::<_, std::io::Error>((
                    signal(SignalKind::terminate())?,
                    signal(SignalKind::interrupt())?,
                ))
            })
            .map_err(|e| format!("signal handlers: {e}"))?;
        Ok(Signals { rt, term, int })
    }

    fn wait(mut self) -> &'static str {
        let (term, int) = (&mut self.term, &mut self.int);
        self.rt.block_on(async {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            }
        })
    }
}

/// `xmbl-node stop`: SIGTERM the running node and wait up to 15 s for it to exit.
pub fn cmd_stop(cfg_path: &Path) -> Result<String, String> {
    let cfg = load_config(cfg_path)?;
    let dir = data_dir(&cfg);
    let pid = read_pid(&dir).filter(|p| is_alive(*p));
    let Some(pid) = pid else {
        let _ = std::fs::remove_file(pid_file(&dir));
        return Err("xmbl-node not running".into());
    };
    // SAFETY: signals a pid read from our own pidfile.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let until = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < until && is_alive(pid) {
        std::thread::sleep(Duration::from_millis(100));
    }
    if is_alive(pid) {
        return Err(format!("xmbl-node (pid {pid}) did not stop within 15s"));
    }
    Ok(format!("xmbl-node stopped (pid {pid})"))
}

/// `xmbl-node status`: liveness and the status file, as JSON.
pub fn cmd_status(cfg_path: &Path) -> Result<Value, String> {
    let cfg = load_config(cfg_path)?;
    let dir = data_dir(&cfg);
    let Some(pid) = read_pid(&dir) else {
        return Ok(json!({ "running": false, "reason": "no pidfile" }));
    };
    if !is_alive(pid) {
        return Ok(json!({ "running": false, "reason": "stale pidfile", "pid": pid }));
    }
    let mut out = Map::new();
    out.insert("running".into(), json!(true));
    if let Some(Value::Object(mut s)) = std::fs::read_to_string(status_file(&dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
    {
        out.append(&mut s);
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_finds_the_network_without_its_launcher() {
        let seeds: Vec<String> = PUBLISHED_SEEDS.iter().map(|s| s.to_string()).collect();
        let none = json!({ "bootstrap_peers": [] });
        assert_eq!(
            bootstrap_peers(&none, None),
            seeds,
            "no peers named: the published seeds"
        );
        assert_eq!(bootstrap_peers(&json!({}), None), seeds);
        assert!(
            bootstrap_peers(&none, Some("")).is_empty(),
            "XMBL_BOOTSTRAP_PEERS empty: no seeds"
        );
        let one = "/ip4/10.0.0.1/tcp/4001/p2p/12D3KooWFDF857ySmf1xGb9Mk3LPzCVPi6gGhavDCJfg9WpKoYd1";
        assert_eq!(
            bootstrap_peers(&none, Some(&format!(" {one} ,junk,/ip4/1.2.3.4/tcp/1"))),
            [one]
        );
        let named = json!({ "bootstrap_peers": [one, "not-an-addr"] });
        assert_eq!(
            bootstrap_peers(&named, Some("")),
            [one],
            "the config's own peers win"
        );
        assert_eq!(bootstrap_peers(&named, None), [one]);
        for s in PUBLISHED_SEEDS {
            assert!(parse_addr(s).is_ok(), "{s}");
        }
        assert_eq!(
            NETWORK_ENV_DEFAULTS,
            [("XPC_CONSENSUS_V2", "1"), ("XPC_TX_TTL_MS", "900000")]
        );
    }

    #[test]
    fn iso_now_is_iso() {
        let s = iso_now();
        assert_eq!(s.len(), 24, "{s}");
        assert!(s.starts_with("20") && s.ends_with('Z'), "{s}");
    }

    #[test]
    fn keeps_only_addresses_for_the_signing_peer() {
        let me = PeerId::random();
        let other = PeerId::random();
        let known: Vec<Multiaddr> = vec![
            format!("/ip4/10.0.0.9/tcp/9/p2p/{me}").parse().unwrap(),
            format!("/ip4/10.0.0.8/tcp/8/p2p/{other}").parse().unwrap(),
            format!("/ip4/10.0.0.1/tcp/1/p2p/{me}").parse().unwrap(),
        ];
        let got = peer_addrs(
            &[
                "/ip4/10.0.0.1/tcp/1".into(),
                format!("/ip4/10.0.0.2/tcp/2/p2p/{me}"),
                format!("/ip4/10.0.0.3/tcp/3/p2p/{other}"),
                "/not-a-protocol/x".into(),
            ],
            me,
            &known,
        );
        assert_eq!(
            got,
            vec![
                format!("/ip4/10.0.0.1/tcp/1/p2p/{me}"),
                format!("/ip4/10.0.0.2/tcp/2/p2p/{me}"),
                format!("/ip4/10.0.0.9/tcp/9/p2p/{me}"),
            ]
        );
        let many: Vec<String> = (0..40).map(|i| format!("/ip4/10.1.0.{i}/tcp/1")).collect();
        assert_eq!(peer_addrs(&many, me, &known).len(), MAX_PRESENCE_ADDRS);
        assert!(peer_addrs(&[], me, &[]).is_empty());
    }

    #[test]
    fn listens_on_tcp_and_ws() {
        let (ok, skipped) = split_listen(&[
            "/ip4/0.0.0.0/tcp/4001".into(),
            "/ip4/0.0.0.0/tcp/4002/ws".into(),
            "/ip4/0.0.0.0/tcp/4003/wss".into(),
            "/p2p-circuit".into(),
            "nonsense".into(),
        ]);
        assert_eq!(ok.len(), 2);
        assert_eq!(
            skipped,
            vec![
                "/ip4/0.0.0.0/tcp/4003/wss".to_string(),
                "/p2p-circuit".to_string(),
                "nonsense".to_string()
            ]
        );
    }
}
