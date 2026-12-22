//! Peer discovery as the JS node runs it: kad-dht on `/xmbl/kad/1.0.0` finds a peer no one gave this node, between
//! Rust nodes and across to the JS node both ways; `connect` to a peer with no known address asks the DHT; mDNS finds
//! a LAN peer when on, and holds no socket when `XMBL_MDNS=0` turns it off.
#![cfg(feature = "net")]

use futures::executor::block_on;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use xmbl_networking::net::{
    mdns_enabled, Keypair, Multiaddr, NetNode, NodeOptions, PeerId, Protocol, XMBL_KAD_PROTOCOL,
};

fn opts(mdns: bool) -> NodeOptions {
    NodeOptions {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        mdns,
        ..NodeOptions::default()
    }
}

fn node() -> NetNode {
    NetNode::start(Keypair::generate_ed25519(), opts(false)).expect("start node")
}

fn tcp_addr(n: &NetNode) -> Multiaddr {
    block_on(n.addrs()).unwrap()[0].clone()
}

fn sees(n: &NetNode, peer: PeerId, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if block_on(n.peers()).unwrap().contains(&peer) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn the_switch_reads_xmbl_mdns_as_the_js_node() {
    assert!(mdns_enabled(None), "no env: on");
    assert!(mdns_enabled(Some("1")));
    assert!(!mdns_enabled(Some("0")));
    assert_eq!(XMBL_KAD_PROTOCOL, "/xmbl/kad/1.0.0");
}

#[test]
fn a_node_finds_a_peer_it_was_never_given_through_the_dht() {
    let hub = node();
    let a = node();
    let b = node();
    block_on(a.dial(tcp_addr(&hub))).expect("a dials the hub");
    block_on(b.dial(tcp_addr(&hub))).expect("b dials the hub");
    // a and b were given only the hub; the DHT gives each the other, and each is dialled.
    assert!(sees(&a, b.peer_id(), 20), "a reached b through the DHT");
    assert!(sees(&b, a.peer_id(), 5));

    // connect to a peer with no address known: the DHT is asked for it.
    let c = node();
    let d = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            dial_discovered_only: Some(HashSet::new()),
            ..opts(false)
        },
    )
    .unwrap();
    block_on(c.dial(tcp_addr(&hub))).expect("c dials the hub");
    assert!(sees(&hub, c.peer_id(), 5));
    block_on(d.dial(tcp_addr(&hub))).expect("d dials the hub");
    assert!(
        block_on(d.known_addrs(c.peer_id())).unwrap().is_empty(),
        "d holds no address for c"
    );
    block_on(d.connect(c.peer_id())).expect("d connects to c by peer id alone");
    assert!(sees(&d, c.peer_id(), 5));
    // a peer no one knows fails, and says why
    let nobody = PeerId::random();
    let err = block_on(d.connect(nobody)).unwrap_err();
    assert!(err.contains("DHT does not know it"), "{err}");
    for n in [hub, a, b, c, d] {
        n.shutdown();
    }
}

fn js_ready() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ok = root.join("node_modules/@libp2p/kad-dht").exists()
        && Command::new("node").arg("--version").output().is_ok();
    if !ok {
        assert!(
            std::env::var("XMBL_INTEROP_REQUIRED").ok().as_deref() != Some("1"),
            "XMBL_INTEROP_REQUIRED=1 but node or node_modules is missing"
        );
        eprintln!("skip: node or node_modules missing");
        return None;
    }
    Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/js_kad.mjs"))
}

struct Js {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    addr: Multiaddr,
}

impl Js {
    fn spawn(script: &PathBuf) -> Js {
        let mut child = Command::new("node")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = loop {
            let l = lines.next().expect("js node exited").unwrap();
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                if v["ready"] == json!(true) {
                    break v;
                }
            }
        };
        let peer: PeerId = ready["peer"].as_str().unwrap().parse().unwrap();
        let addr: Multiaddr = ready["addrs"][0].as_str().unwrap().parse().unwrap();
        let addr = if addr.iter().any(|p| matches!(p, Protocol::P2p(_))) {
            addr
        } else {
            addr.with(Protocol::P2p(peer))
        };
        Js {
            child,
            stdin,
            lines,
            addr,
        }
    }

    fn call(&mut self, req: Value) -> Result<Value, String> {
        writeln!(self.stdin, "{req}").unwrap();
        loop {
            let l = self.lines.next().expect("js node exited").unwrap();
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                if v.get("ok").is_some() {
                    return if v["ok"] == json!(true) {
                        Ok(v["result"].clone())
                    } else {
                        Err(v["error"].to_string())
                    };
                }
            }
        }
    }

    fn sees(&mut self, peer: PeerId, secs: u64) -> bool {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            let peers = self.call(json!({"cmd": "peers"})).unwrap();
            if peers
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == &json!(peer.to_string()))
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        false
    }
}

impl Drop for Js {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "{}", json!({"cmd": "quit"}));
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_dht_works_across_rust_and_js_both_ways() {
    let Some(script) = js_ready() else { return };
    // A JS node answers the Rust nodes' DHT queries: two Rust nodes given only the JS node find each other.
    let js = Js::spawn(&script);
    let a = node();
    let b = node();
    block_on(a.dial(js.addr.clone())).expect("a dials the js node");
    block_on(b.dial(js.addr.clone())).expect("b dials the js node");
    assert!(
        sees(&a, b.peer_id(), 25),
        "a reached b through the JS node's DHT"
    );

    // A Rust node answers a JS node's DHT queries: a JS node given only a Rust node resolves a peer through it.
    let hub = node();
    let c = node();
    block_on(c.dial(tcp_addr(&hub))).expect("c dials the rust hub");
    assert!(sees(&hub, c.peer_id(), 5));
    let mut js2 = Js::spawn(&script);
    js2.call(json!({"cmd": "connect", "addr": tcp_addr(&hub).to_string()}))
        .expect("js2 dials the rust hub");
    let found = js2.call(json!({"cmd": "find", "peer": c.peer_id().to_string()}));
    let found = found.expect("the JS node finds c through the Rust node's DHT");
    let c_port = tcp_addr(&c)
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    assert!(
        found
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().contains(&format!("/tcp/{c_port}"))),
        "{found}"
    );
    assert!(js2.sees(c.peer_id(), 20), "and dials it");
    drop(js);
    drop(js2);
    for n in [a, b, hub, c] {
        n.shutdown();
    }
}

fn udp5353_sockets() -> Option<usize> {
    let out = Command::new("lsof")
        .args([
            "-nP",
            "-a",
            "-p",
            &std::process::id().to_string(),
            "-iUDP:5353",
        ])
        .output()
        .ok()?;
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(":5353"))
            .count(),
    )
}

/// Whether a datagram this process sends to the mDNS group comes back to a socket of its own on 5353.
fn hears_multicast() -> bool {
    use socket2::{Domain, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    let group = Ipv4Addr::new(224, 0, 0, 251);
    // The LAN interface: the source address of a (never sent) route to a public address.
    let Ok(probe) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    let Ok(()) = probe.connect("8.8.8.8:53") else {
        return false;
    };
    let Ok(std::net::SocketAddr::V4(local)) = probe.local_addr() else {
        return false;
    };
    let iface = *local.ip();
    let Ok(r) = Socket::new(Domain::IPV4, Type::DGRAM, None) else {
        return false;
    };
    let _ = r.set_reuse_address(true);
    let _ = r.set_reuse_port(true);
    if r.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5353).into())
        .is_err()
        || r.join_multicast_v4(&group, &iface).is_err()
    {
        return false;
    }
    let r: UdpSocket = r.into();
    let _ = r.set_read_timeout(Some(Duration::from_millis(500)));
    let Ok(s) = UdpSocket::bind(SocketAddrV4::new(iface, 0)) else {
        return false;
    };
    let _ = s.set_multicast_loop_v4(true);
    let tag = format!("xmbl-probe-{}", std::process::id());
    let mut buf = [0u8; 9000];
    for _ in 0..3 {
        let _ = s.send_to(tag.as_bytes(), SocketAddrV4::new(group, 5353));
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            if let Ok((n, _)) = r.recv_from(&mut buf) {
                if &buf[..n] == tag.as_bytes() {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn mdns_finds_a_lan_peer_when_on_and_holds_no_socket_when_off() {
    // Off: no UDP 5353 socket in this process, and no peer.
    let off = node();
    std::thread::sleep(Duration::from_secs(2));
    if let Some(n) = udp5353_sockets() {
        assert_eq!(n, 0, "mdns off holds no UDP 5353 socket");
    }
    assert!(block_on(off.peers()).unwrap().is_empty());
    off.shutdown();

    // Each dials only the other, so the test never dials a live node on this LAN.
    let (ka, kb) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (pa, pb) = (ka.public().to_peer_id(), kb.public().to_peer_id());
    let both: HashSet<PeerId> = [pa, pb].into();
    let on = |k: Keypair| {
        NetNode::start(
            k,
            NodeOptions {
                // mDNS states a listen address at the ip the answer came from, so the node listens on every interface.
                listen: vec!["/ip4/0.0.0.0/tcp/0".parse().unwrap()],
                dial_discovered_only: Some(both.clone()),
                ..opts(true)
            },
        )
        .unwrap()
    };
    let a = on(ka);
    let b = on(kb);
    if let Some(n) = udp5353_sockets() {
        assert!(n > 0, "mdns on holds a UDP 5353 socket");
    }
    // On: two nodes given nothing find and dial each other, where this process can hear multicast at all (macOS
    // drops it for a process without Local Network permission). XMBL_MDNS_REQUIRED=1 (CI) makes that a failure.
    if !hears_multicast() {
        assert!(
            std::env::var("XMBL_MDNS_REQUIRED").ok().as_deref() != Some("1"),
            "XMBL_MDNS_REQUIRED=1 but this process hears no multicast"
        );
        eprintln!("skip: this process hears no multicast on the LAN interface");
        a.shutdown();
        b.shutdown();
        return;
    }
    assert!(sees(&a, pb, 20), "a found b over mDNS and dialled it");
    assert!(sees(&b, pa, 5));
    a.shutdown();
    b.shutdown();
}

#[test]
fn restarted_peer_drops_stale_known_addrs() {
    let a = node();
    let key_b = Keypair::generate_ed25519();
    let peer_b = key_b.public().to_peer_id();

    let b1 = NetNode::start(key_b.clone(), opts(false)).unwrap();
    let addr_b1 = tcp_addr(&b1);
    block_on(b1.dial(tcp_addr(&a))).expect("b1 dials a");
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if block_on(a.known_addrs(peer_b)).unwrap().contains(&addr_b1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        block_on(a.known_addrs(peer_b)).unwrap().contains(&addr_b1),
        "a learned b1's address"
    );

    b1.shutdown();
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until && block_on(a.peers()).unwrap().contains(&peer_b) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        block_on(a.live_addrs(peer_b)).unwrap().is_empty(),
        "live_addrs is empty while disconnected"
    );

    // Restart b with the same peer key on a new port; b2 dials a.
    let b2 = NetNode::start(key_b, opts(false)).unwrap();
    let addr_b2 = tcp_addr(&b2);
    assert_ne!(addr_b1, addr_b2);
    block_on(b2.dial(tcp_addr(&a))).expect("b2 dials a");

    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if block_on(a.live_addrs(peer_b)).unwrap().contains(&addr_b2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let known = block_on(a.known_addrs(peer_b)).unwrap();
    let live = block_on(a.live_addrs(peer_b)).unwrap();
    assert!(
        known.contains(&addr_b2) && !known.contains(&addr_b1),
        "known_addrs kept only live addr: known={known:?} old={addr_b1} new={addr_b2}"
    );
    assert!(
        live.contains(&addr_b2) && !live.contains(&addr_b1),
        "live_addrs kept only live addr: live={live:?} old={addr_b1} new={addr_b2}"
    );

    b2.shutdown();
    a.shutdown();
}
