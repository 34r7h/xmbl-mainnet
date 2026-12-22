//! ⚠ NON-PRODUCTION (pre-mainnet stub) — this crate has NOT reached parity with its JS reference
//! in `packages/`; crates.io consumers must not rely on it. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL peer-to-peer networking layer.
//!
//! Node discovery, gossip (floodsub), routing, and NAT traversal (circuit-relay v2 + dcutr).
//! The JS reference (`packages/networking`) runs on libp2p; the Rust port targets rust-libp2p.
//! This crate is the API-surface stub for that port.
//!
//! PORTED against vectors the JS emits (`tests/vectors/`): [`dial::dial_timeouts`]. With feature `net` (Rust
//! 1.88+): [`net::NetNode`], a rust-libp2p node (TCP, noise, yamux, identify, ping, gossipsub, circuit relay v2
//! server and client, dcutr) that dials, accepts and opens protocol streams, interoperable with the JS nodes, and
//! the JS node's peer-key file format. The relay election lives in the daemon (`xmbl_core::daemon::relay_server`).
//! NOT ported: random walk, mDNS / WAN discovery and the peer cache.

pub mod dial;
#[cfg(feature = "net")]
pub mod net;
#[cfg(feature = "net")]
pub mod stream;
pub use dial::{dial_timeouts, DialTimeouts};

/// A libp2p peer id (base58btc multihash string in the JS reference).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerId(pub String);

/// Transports the node listens on / dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    WebSockets,
    WebSocketsSecure,
    CircuitRelay,
}

/// Node role in the mesh. Leadership is about task distribution, not who may validate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Peer,
    RelayServer,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transports_distinct() {
        assert_ne!(Transport::Tcp, Transport::WebSockets);
    }
}
