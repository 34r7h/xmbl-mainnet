//! A redial to an address this node already used from its listen port must not fail with EADDRINUSE. libp2p dials
//! from the listen port by default, so every dial to one address has the same 4-tuple; while the last connection
//! sits in TIME_WAIT, macOS refuses that tuple with EADDRINUSE (os error 48), and libp2p-tcp only retries on a new
//! port for EADDRNOTAVAIL. This is how a Mac node's bootstrap dial to a tunnel on 127.0.0.1 failed every 30 s.
#![cfg(feature = "net")]

use futures::executor::block_on;
use socket2::{Domain, Socket, Type};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;
use xmbl_networking::net::{Keypair, NetNode, NodeOptions};

#[test]
fn a_redial_does_not_reuse_the_listen_port_tuple() {
    let opts = NodeOptions {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        ..NodeOptions::default()
    };
    let node = NetNode::start(Keypair::generate_ed25519(), opts).expect("start node");
    let port = block_on(node.addrs()).unwrap()[0]
        .iter()
        .find_map(|p| match p {
            libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("tcp port");

    // A remote that is not libp2p: the dial is expected to fail its handshake, but never at connect.
    let remote = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();

    // Leave the 4-tuple (listen port -> remote) in TIME_WAIT on this side: connect from the listen port, then close first.
    let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    s.set_reuse_address(true).unwrap();
    s.set_reuse_port(true).unwrap();
    let local: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    s.bind(&local.into()).unwrap();
    s.connect(&remote_addr.into()).unwrap();
    let (accepted, _) = remote.accept().unwrap();
    drop(s);
    std::thread::sleep(Duration::from_millis(100));
    drop(accepted);

    let addr = format!("/ip4/127.0.0.1/tcp/{}", remote_addr.port())
        .parse()
        .unwrap();
    let r = block_on(node.runtime().spawn({
        let n = node.clone();
        async move { tokio::time::timeout(Duration::from_secs(3), n.dial(addr)).await }
    }))
    .unwrap();
    if let Ok(Err(e)) = &r {
        assert!(
            !e.contains("Address already in use")
                && !e.contains("os error 48")
                && !e.contains("os error 98"),
            "the redial reused the listen port's tuple: {e}"
        );
    }
    node.shutdown();
}
