//! Circuit relay v2: a node that reached a relay server reserves on it and lists the `/p2p-circuit` address that
//! gives; a third node dials that address and reaches it through the relay, and a protocol opens over the circuit.
#![cfg(feature = "net")]

use futures::executor::block_on;
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use std::time::{Duration, Instant};
use xmbl_networking::net::{
    peer_of, Keypair, Multiaddr, NetNode, NodeOptions, Protocol, StreamProtocol,
};

fn node(relay_server: bool) -> NetNode {
    NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            relay_server,
            ..NodeOptions::default()
        },
    )
    .expect("start node")
}

fn tcp_addr(n: &NetNode) -> Multiaddr {
    block_on(n.addrs()).unwrap()[0].clone()
}

fn circuit(n: &NetNode) -> Option<Multiaddr> {
    block_on(n.addrs())
        .unwrap()
        .into_iter()
        .find(|a| a.iter().any(|p| p == Protocol::P2pCircuit))
}

#[test]
fn a_node_reserves_on_a_relay_and_is_reached_through_it() {
    let relay = node(true);
    let a = node(false);
    let b = node(false);
    assert_eq!(peer_of(&tcp_addr(&relay)), Some(relay.peer_id()));

    // a plain node is no relay: a node that reached only it lists no circuit address
    let plain = node(false);
    block_on(b.dial(tcp_addr(&plain))).expect("b dials plain");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(circuit(&b), None);

    block_on(a.dial(tcp_addr(&relay))).expect("a dials the relay");
    let until = Instant::now() + Duration::from_secs(15);
    let mut via = None;
    while Instant::now() < until && via.is_none() {
        via = circuit(&a);
        std::thread::sleep(Duration::from_millis(100));
    }
    let via = via.expect("a lists a /p2p-circuit address after reaching the relay");
    // the circuit address names the relay, then a, once each
    let relay_at = tcp_addr(&relay)
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(a.peer_id()));
    assert_eq!(via, relay_at);
    assert_eq!(peer_of(&via), Some(a.peer_id()), "{via}");
    // the relay part alone names no peer
    let relay_only: xmbl_networking::net::Multiaddr = tcp_addr(&relay).with(Protocol::P2pCircuit);
    assert_eq!(peer_of(&relay_only), None);

    // b knows a only by its circuit address: the dial goes through the relay
    let target = via;
    const PROTO: &str = "/xmbl/relay-test/1.0.0";
    let mut incoming = a
        .control()
        .accept(StreamProtocol::new(PROTO))
        .expect("a serves the protocol");
    let got = std::thread::spawn(move || {
        block_on(async {
            let (_, mut s) = incoming.next().await.expect("a stream");
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            buf
        })
    });
    assert_eq!(
        block_on(b.dial(target)).expect("b dials a's circuit address"),
        a.peer_id()
    );
    assert!(block_on(b.peers()).unwrap().contains(&a.peer_id()));
    let (mut s, peer) =
        block_on(b.open_stream(&a.peer_id().to_string(), PROTO)).expect("b opens a stream to a");
    assert_eq!(peer, a.peer_id());
    block_on(async {
        s.write_all(b"over the circuit").await.unwrap();
        s.close().await.unwrap();
    });
    assert_eq!(got.join().unwrap(), b"over the circuit");
}
