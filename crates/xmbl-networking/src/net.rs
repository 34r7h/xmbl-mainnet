//! The libp2p node: tcp + noise + yamux, identify and ping, and raw protocol streams. It speaks the same wire as the
//! JS `XmblNetwork` (`packages/networking/src/node.js`) on those transports, so a Rust node and a JS node dial each
//! other, and a protocol served on one is opened from the other.
//!
//! Its peer key is the JS node's: [`load_or_create_peer_key`] reads and writes `libp2p-peer.key` in libp2p's
//! protobuf encoding (an Ed25519 key), so a node keeps its peer id whichever runtime starts it.
//!
//! The swarm runs on a tokio runtime of its own, on its own thread. [`NetNode`] is a handle to it: cheap to clone,
//! callable from any thread and any executor. The node stops when the last handle is dropped or [`NetNode::shutdown`]
//! is called.
//!
//! Pubsub is the JS node's floodsub (`/floodsub/1.0.0`, every message signed by its sender, the JS `StrictSign`): the
//! node runs libp2p gossipsub with floodsub support, so it publishes to and receives from JS floodsub peers on the
//! same topics. [`NetNode::subscribe`], [`NetNode::publish`] and [`NetNode::messages`].
//!
//! Circuit relay v2, as the JS node runs it: with [`NodeOptions::relay_server`] the node hops connections for peers
//! that reserve on it (no reservation cap, circuits up to 10 minutes, `XMBL_RELAY_DATA_LIMIT` bytes when set). Every
//! node runs the relay client: the first connected peer whose identify lists the hop protocol is reserved on (the JS
//! `discoverRelays: 1`), and the `/p2p-circuit` address that gives is one of [`NetNode::addrs`]; a dial to such an
//! address goes through the relay, and dcutr tries to turn a relayed connection into a direct one.
//!
//! WebSockets, as the JS node runs them: a `/ws` address in [`NodeOptions::listen`] opens a WebSocket listener, and
//! the node dials `/ws`, `/wss` and `/tls/ws` addresses, by IP or by DNS name (the TLS server name is the DNS name,
//! checked against the webpki roots and any certificate in the PEM file `XMBL_TLS_CA_FILE`). [`parse_addr`] reads the
//! JS `/http-path/<path>` form, e.g. a broker's `/dns4/h/tcp/443/tls/ws/http-path/xmbl-p2p/p2p/<id>`.
//!
//! Peer discovery, as the JS node runs it: kad-dht on the mesh's own protocol [`XMBL_KAD_PROTOCOL`] (not the public
//! IPFS DHT), in server mode, every address kept (the JS `passthroughMapper`: a NAT'd member is reachable only at a
//! `/p2p-circuit` or private address); and mDNS on the LAN unless [`NodeOptions::mdns`] is off (by default
//! `XMBL_MDNS=0` turns it off, as [`mdns_enabled`]). Every peer either finds is dialled once (the JS auto-dial on
//! `peer:discovery`), and [`NetNode::connect`] to a peer with no known address asks the DHT for it.
pub use crate::stream::{
    AlreadyRegistered, Control, IncomingStreams, OpenStreamError, MAX_YAMUX_STREAMS,
};
use futures::io::{AsyncRead, AsyncWrite};
use futures::StreamExt;
use libp2p::core::transport::{ListenerId, PortUse};
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use libp2p::core::Endpoint;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::derive_prelude::Either;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler,
    SwarmEvent, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{autonat, dcutr, gossipsub, identify, kad, mdns, noise, ping, relay, tcp, yamux};
pub use libp2p::{
    identity::Keypair, identity::PublicKey, multiaddr::Protocol, Multiaddr, PeerId, Stream,
    StreamProtocol,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{broadcast::error as broadcast_err, mpsc, oneshot, Notify};

/// Read the node's libp2p key from `path` (libp2p protobuf encoding), or make an Ed25519 key and write it there
/// (mode 0600, never over an existing file). Returns the key and whether it was created.
pub fn load_or_create_peer_key(path: &Path) -> Result<(Keypair, bool), String> {
    let decode = |bytes: &[u8]| {
        Keypair::from_protobuf_encoding(bytes)
            .map_err(|e| format!("{}: not a libp2p private key: {e}", path.display()))
    };
    if let Ok(bytes) = std::fs::read(path) {
        tighten(path);
        return decode(&bytes).map(|k| (k, false));
    }
    let key = Keypair::generate_ed25519();
    let bytes = key.to_protobuf_encoding().map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(&bytes)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            tighten(path);
            Ok((key, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            decode(&bytes).map(|k| (k, false))
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn tighten(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_path, std::fs::Permissions::from_mode(0o600));
    }
}

/// How to start a node.
#[derive(Debug, Clone)]
pub struct NodeOptions {
    /// Addresses to listen on, e.g. `/ip4/0.0.0.0/tcp/4001`. Port 0 picks a free port.
    pub listen: Vec<Multiaddr>,
    /// The identify agent string.
    pub agent: String,
    /// How long a connection with no open stream is kept.
    pub idle_timeout: Duration,
    /// Run the circuit relay v2 server (the JS `circuitRelayServer`), hopping connections for peers that reserve.
    pub relay_server: bool,
    /// Find peers on the LAN by mDNS. LAN multicast reaches every node on the segment, a live one included, so a node
    /// a test starts keeps it off: the default is [`mdns_enabled`] of the environment (`XMBL_MDNS=0` is off).
    pub mdns: bool,
    /// Dial only these of the peers mDNS or the DHT finds; `None` dials every one. A test on a shared LAN names its
    /// own nodes here, so a discovery test never dials a live node.
    pub dial_discovered_only: Option<HashSet<PeerId>>,
    /// Require global (non-private, non-loopback) IPs in AutoNAT probes. Default `true`; loopback tests set `false`.
    pub autonat_only_global_ips: bool,
    /// Delay before AutoNAT starts its first automatic probe.
    pub autonat_boot_delay: Duration,
    /// Enable DCUtR direct hole-punching upgrades for relayed connections. Default `true`; tests simulating
    /// symmetric NAT set `false` on a test peer so traffic stays on `/p2p-circuit`.
    pub dcutr: bool,
    /// Optional per-circuit byte limit when `relay_server` is enabled; defaults to `XMBL_RELAY_DATA_LIMIT`
    /// (or libp2p's 128 KiB when unset).
    pub relay_data_limit: Option<u64>,
}

/// The mesh's own Kademlia protocol, the JS `XMBL_KAD_PROTOCOL`.
pub const XMBL_KAD_PROTOCOL: &str = "/xmbl/kad/1.0.0";

/// Whether mDNS is on when no option says: on, unless `XMBL_MDNS` is `0` (the JS `mdnsEnabled`).
pub fn mdns_enabled(xmbl_mdns: Option<&str>) -> bool {
    xmbl_mdns != Some("0")
}

impl Default for NodeOptions {
    fn default() -> Self {
        NodeOptions {
            listen: vec!["/ip4/0.0.0.0/tcp/0".parse().expect("static addr")],
            agent: format!("xmbl-node-rs/{}", env!("CARGO_PKG_VERSION")),
            idle_timeout: Duration::from_secs(3600),
            relay_server: false,
            mdns: mdns_enabled(std::env::var("XMBL_MDNS").ok().as_deref()),
            dial_discovered_only: None,
            autonat_only_global_ips: true,
            autonat_boot_delay: Duration::from_secs(15),
            dcutr: true,
            relay_data_limit: relay_data_limit(),
        }
    }
}

/// Maximum tracked connection entries in [`GuardEither`], bounding memory even if a sibling
/// behaviour denies a connection without a subsequent `ConnectionClosed` / failure event.
const GUARD_EITHER_MAX_CONNS: usize = 16_384;

/// Wraps a [`NetworkBehaviour`] whose `ConnectionHandler` is `Either<L, R>` and guards against
/// mismatched `ToSwarm::NotifyHandler` events that would otherwise hit `unreachable!()` in
/// `libp2p-swarm`'s `handler/either.rs:106`.
///
/// Specifically works around a bug in `libp2p-relay 0.18.0` (`priv_client.rs`) where an outbound
/// connection established over a relayed address returns `Either::Right(dummy::ConnectionHandler)`
/// without clearing `pending_handler_commands`, and `ConnectionEstablished` then dispatches
/// `Either::Left(cmd)` to that `Either::Right` handler.
struct GuardEither<B> {
    inner: B,
    /// `true` when the established handler for `ConnectionId` was `Either::Left`, `false` for `Either::Right`.
    is_left: HashMap<ConnectionId, bool>,
    /// Insertion order for bounded FIFO eviction of stale entries.
    order: VecDeque<ConnectionId>,
    dropped: u64,
}

impl<B> GuardEither<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            is_left: HashMap::new(),
            order: VecDeque::new(),
            dropped: 0,
        }
    }

    fn record(&mut self, cid: ConnectionId, left: bool) {
        if self.is_left.insert(cid, left).is_none() {
            self.order.push_back(cid);
            while self.is_left.len() > GUARD_EITHER_MAX_CONNS {
                let Some(old) = self.order.pop_front() else {
                    break;
                };
                self.is_left.remove(&old);
            }
            // Keep order bounded against churn from removed connections.
            if self.order.len() > GUARD_EITHER_MAX_CONNS * 2 {
                self.order.retain(|id| self.is_left.contains_key(id));
            }
        }
    }

    fn forget(&mut self, cid: ConnectionId) {
        self.is_left.remove(&cid);
    }
}

impl<B, L, R> NetworkBehaviour for GuardEither<B>
where
    B: NetworkBehaviour<ConnectionHandler = Either<L, R>>,
    L: ConnectionHandler,
    R: ConnectionHandler,
{
    type ConnectionHandler = Either<L, R>;
    type ToSwarm = B::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let handler = self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )?;
        self.record(connection_id, matches!(handler, Either::Left(_)));
        Ok(handler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let handler = self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )?;
        self.record(connection_id, matches!(handler, Either::Left(_)));
        Ok(handler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        let gone = match &event {
            FromSwarm::ConnectionClosed(c) => Some(c.connection_id),
            FromSwarm::DialFailure(f) => Some(f.connection_id),
            FromSwarm::ListenFailure(f) => Some(f.connection_id),
            _ => None,
        };
        self.inner.on_swarm_event(event);
        if let Some(cid) = gone {
            self.forget(cid);
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            match self.inner.poll(cx) {
                std::task::Poll::Ready(ToSwarm::NotifyHandler {
                    peer_id,
                    handler: NotifyHandler::One(cid),
                    event,
                }) => {
                    let event_is_left = matches!(event, Either::Left(_));
                    if let Some(&handler_is_left) = self.is_left.get(&cid) {
                        if handler_is_left != event_is_left {
                            self.dropped = self.dropped.saturating_add(1);
                            eprintln!(
                                "[xmbl-net] dropped mismatched Either handler event for {peer_id} conn={cid:?} (handler_left={handler_is_left}, event_left={event_is_left}, total_dropped={})",
                                self.dropped
                            );
                            continue;
                        }
                    }
                    return std::task::Poll::Ready(ToSwarm::NotifyHandler {
                        peer_id,
                        handler: NotifyHandler::One(cid),
                        event,
                    });
                }
                std::task::Poll::Ready(ToSwarm::NotifyHandler {
                    peer_id,
                    handler: NotifyHandler::Any,
                    event,
                }) => {
                    // No specific ConnectionId to verify; pass through unchanged and drop only recorded mismatches.
                    return std::task::Poll::Ready(ToSwarm::NotifyHandler {
                        peer_id,
                        handler: NotifyHandler::Any,
                        event,
                    });
                }
                other => return other,
            }
        }
    }
}

/// Topics that are point-to-point by nature and must never be re-forwarded over gossip.
/// Local subscribers still receive them, while gossipsub immediately removes them from `mcache`
/// (`MessageAcceptance::Ignore`) without forwarding or penalising the sender.
pub fn is_no_forward_topic(topic: &str) -> bool {
    matches!(topic, "sync:list" | "sync:cube")
}

/// Consensus-critical topics (`consensus:*` and `xmbl:head`) exempted from the bulk per-peer
/// outbound queue drop so sync/app congestion can never starve XPC consensus or lite head updates.
pub fn is_priority_topic(topic: &str) -> bool {
    topic.starts_with("consensus:") || topic == "xmbl:head"
}

/// Default per-peer outbound gossipsub queue cap (messages). Prevents slow or circuit-relayed
/// peers from piling up unbounded `Publish`/`Forward` RPCs inside `libp2p-gossipsub`'s unbounded
/// `handler.send_queue`.
pub const GOSSIPSUB_PEER_QUEUE_MAX_MSGS: usize = 64;
/// Default per-peer outbound gossipsub queue cap (bytes).
pub const GOSSIPSUB_PEER_QUEUE_MAX_BYTES: usize = 2 * 1024 * 1024;
const GOSSIPSUB_MAX_TRACKED_TOPICS: usize = 64;

fn gossipsub_peer_queue_limits() -> (usize, usize) {
    let max_msgs = std::env::var("XMBL_GOSSIPSUB_PEER_QUEUE_MAX_MSGS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(4, 4096))
        .unwrap_or(GOSSIPSUB_PEER_QUEUE_MAX_MSGS);
    let max_bytes = std::env::var("XMBL_GOSSIPSUB_PEER_QUEUE_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(64 * 1024, 32 * 1024 * 1024))
        .unwrap_or(GOSSIPSUB_PEER_QUEUE_MAX_BYTES);
    (max_msgs, max_bytes)
}

/// Per-peer atomic counters of actual encrypted bytes flushed to the underlying TCP / WebSocket /
/// circuit-relay stream via [`MeteredNoise`]. Used by [`BoundedGossipsub`] to measure real wire
/// drain rate per peer without throttling fast links.
#[derive(Clone, Default)]
struct PeerWireCounters(Arc<Mutex<HashMap<PeerId, Arc<AtomicU64>>>>);

impl PeerWireCounters {
    fn counter(&self, peer: PeerId) -> Arc<AtomicU64> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(peer)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone()
    }

    fn read(&self, peer: &PeerId) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .map_or(0, |c| c.load(AtomicOrdering::Relaxed))
    }

    fn remove(&self, peer: &PeerId) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
    }
}

/// Async stream wrapper that counts actual outbound bytes accepted by the underlying transport.
struct MeteredIo<T> {
    inner: T,
    tx_bytes: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for MeteredIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }

    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read_vectored(cx, bufs)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for MeteredIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.tx_bytes.fetch_add(*n as u64, AtomicOrdering::Relaxed);
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &res {
            self.tx_bytes.fetch_add(*n as u64, AtomicOrdering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

/// Noise security upgrade that wraps each negotiated connection stream in [`MeteredIo`].
#[derive(Clone)]
struct MeteredNoise {
    inner: noise::Config,
    counters: PeerWireCounters,
}

impl MeteredNoise {
    fn new(inner: noise::Config, counters: PeerWireCounters) -> Self {
        Self { inner, counters }
    }
}

impl UpgradeInfo for MeteredNoise {
    type Info = <noise::Config as UpgradeInfo>::Info;
    type InfoIter = <noise::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

impl<T> InboundConnectionUpgrade<T> for MeteredNoise
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, MeteredIo<noise::Output<T>>);
    type Error = noise::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Output, Self::Error>> + Send>>;

    fn upgrade_inbound(self, socket: T, info: Self::Info) -> Self::Future {
        let counters = self.counters;
        let fut = self.inner.upgrade_inbound(socket, info);
        Box::pin(async move {
            let (peer, io) = fut.await?;
            let tx_bytes = counters.counter(peer);
            Ok((
                peer,
                MeteredIo {
                    inner: io,
                    tx_bytes,
                },
            ))
        })
    }
}

impl<T> OutboundConnectionUpgrade<T> for MeteredNoise
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, MeteredIo<noise::Output<T>>);
    type Error = noise::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Output, Self::Error>> + Send>>;

    fn upgrade_outbound(self, socket: T, info: Self::Info) -> Self::Future {
        let counters = self.counters;
        let fut = self.inner.upgrade_outbound(socket, info);
        Box::pin(async move {
            let (peer, io) = fut.await?;
            let tx_bytes = counters.counter(peer);
            Ok((
                peer,
                MeteredIo {
                    inner: io,
                    tx_bytes,
                },
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GossipEventKind {
    Publish,
    Forward,
    Control,
}

/// Zero-allocation prefix probe for `libp2p_gossipsub::HandlerIn`'s `Debug` representation.
/// Captures only the first 24 bytes (enough to distinguish `Message(Publish..`, `Message(Forward..`,
/// and control/mesh events) and stops formatting immediately so payloads are never traversed.
struct PrefixProbe {
    buf: [u8; 24],
    len: usize,
}

impl std::fmt::Write for PrefixProbe {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let rem = self.buf.len() - self.len;
        if rem == 0 {
            return Err(std::fmt::Error);
        }
        let n = s.len().min(rem);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        if self.len >= self.buf.len() {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

fn classify_gossipsub_event<E: std::fmt::Debug>(event: &E) -> GossipEventKind {
    use std::fmt::Write as _;
    let mut probe = PrefixProbe {
        buf: [0; 24],
        len: 0,
    };
    let _ = write!(&mut probe, "{event:?}");
    let prefix = &probe.buf[..probe.len];
    if prefix.starts_with(b"Message(Publish(") {
        GossipEventKind::Publish
    } else if prefix.starts_with(b"Message(Forward(") {
        GossipEventKind::Forward
    } else {
        GossipEventKind::Control
    }
}

#[derive(Default)]
struct PeerGossipQueue {
    in_flight: VecDeque<usize>,
    in_flight_bytes: usize,
    last_wire_tx: u64,
    sent_msgs: u64,
    sent_bytes: u64,
    dropped_msgs: u64,
    dropped_bytes: u64,
}

impl PeerGossipQueue {
    fn new(wire_tx_now: u64) -> Self {
        Self {
            last_wire_tx: wire_tx_now,
            ..Self::default()
        }
    }

    fn reconcile(&mut self, wire_tx_now: u64) {
        let mut drained = wire_tx_now.saturating_sub(self.last_wire_tx) as usize;
        self.last_wire_tx = wire_tx_now;
        while drained > 0 {
            let Some(front) = self.in_flight.front_mut() else {
                break;
            };
            if drained >= *front {
                drained -= *front;
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(*front);
                self.in_flight.pop_front();
            } else {
                *front -= drained;
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(drained);
                drained = 0;
            }
        }
        if self.in_flight.is_empty() && self.in_flight.capacity() > 64 {
            self.in_flight.shrink_to_fit();
        }
    }

    fn try_admit(
        &mut self,
        msg_bytes: usize,
        priority: bool,
        max_msgs: usize,
        max_bytes: usize,
    ) -> bool {
        if !priority
            && (self.in_flight.len() >= max_msgs
                || (self.in_flight_bytes.saturating_add(msg_bytes) > max_bytes
                    && !self.in_flight.is_empty()))
        {
            self.dropped_msgs = self.dropped_msgs.saturating_add(1);
            self.dropped_bytes = self.dropped_bytes.saturating_add(msg_bytes as u64);
            return false;
        }
        self.in_flight.push_back(msg_bytes);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(msg_bytes);
        self.sent_msgs = self.sent_msgs.saturating_add(1);
        self.sent_bytes = self.sent_bytes.saturating_add(msg_bytes as u64);
        true
    }
}

#[derive(Default)]
struct TopicTelemetry {
    published_msgs: u64,
    published_bytes: u64,
    forwarded_msgs: u64,
    forwarded_bytes: u64,
    blocked_forward_msgs: u64,
    blocked_forward_bytes: u64,
}

/// Wraps [`gossipsub::Behaviour`] with a hard per-peer outbound queue cap (reconciled against real
/// socket TX bytes from [`MeteredNoise`]) and live counters for `debug.mem`.
struct BoundedGossipsub {
    inner: gossipsub::Behaviour,
    wire_tx: PeerWireCounters,
    max_transmit_size: usize,
    max_msgs: usize,
    max_bytes: usize,
    peers: HashMap<PeerId, PeerGossipQueue>,
    /// `(estimated_bytes, is_priority)` of the Publish/Forward RPCs just pushed into `inner`.
    pending_rpc: Option<(usize, bool)>,
    published_msgs: u64,
    published_bytes: u64,
    forwarded_msgs: u64,
    forwarded_bytes: u64,
    blocked_forward_msgs: u64,
    blocked_forward_bytes: u64,
    priority_sent_msgs: u64,
    dropped_peer_msgs: u64,
    dropped_peer_bytes: u64,
    by_topic: HashMap<String, TopicTelemetry>,
}

impl BoundedGossipsub {
    fn new(
        inner: gossipsub::Behaviour,
        wire_tx: PeerWireCounters,
        max_transmit_size: usize,
    ) -> Self {
        let (max_msgs, max_bytes) = gossipsub_peer_queue_limits();
        Self {
            inner,
            wire_tx,
            max_transmit_size,
            max_msgs,
            max_bytes,
            peers: HashMap::new(),
            pending_rpc: None,
            published_msgs: 0,
            published_bytes: 0,
            forwarded_msgs: 0,
            forwarded_bytes: 0,
            blocked_forward_msgs: 0,
            blocked_forward_bytes: 0,
            priority_sent_msgs: 0,
            dropped_peer_msgs: 0,
            dropped_peer_bytes: 0,
            by_topic: HashMap::new(),
        }
    }

    fn topic_entry(&mut self, topic: &str) -> Option<&mut TopicTelemetry> {
        if !self.by_topic.contains_key(topic) && self.by_topic.len() >= GOSSIPSUB_MAX_TRACKED_TOPICS
        {
            return None;
        }
        Some(self.by_topic.entry(topic.to_string()).or_default())
    }

    fn subscribe(
        &mut self,
        topic: &gossipsub::IdentTopic,
    ) -> Result<bool, gossipsub::SubscriptionError> {
        self.inner.subscribe(topic)
    }

    fn unsubscribe(
        &mut self,
        topic: &gossipsub::IdentTopic,
    ) -> Result<bool, gossipsub::PublishError> {
        self.inner.unsubscribe(topic)
    }

    fn publish(
        &mut self,
        topic: gossipsub::IdentTopic,
        data: Vec<u8>,
    ) -> Result<gossipsub::MessageId, gossipsub::PublishError> {
        let topic_str = topic.to_string();
        let data_len = data.len();
        let rpc_bytes = data_len + topic_str.len() + 128;
        self.pending_rpc = Some((rpc_bytes, is_priority_topic(&topic_str)));
        let res = self.inner.publish(topic, data);
        if res.is_ok() {
            self.published_msgs = self.published_msgs.saturating_add(1);
            self.published_bytes = self.published_bytes.saturating_add(data_len as u64);
            if let Some(t) = self.topic_entry(&topic_str) {
                t.published_msgs = t.published_msgs.saturating_add(1);
                t.published_bytes = t.published_bytes.saturating_add(data_len as u64);
            }
        } else {
            self.pending_rpc = None;
        }
        res
    }

    fn report_validation(
        &mut self,
        message_id: &gossipsub::MessageId,
        propagation_source: &PeerId,
        acceptance: gossipsub::MessageAcceptance,
        topic: &str,
        data_len: usize,
    ) {
        let rpc_bytes = data_len + topic.len() + 128;
        let is_accept = matches!(acceptance, gossipsub::MessageAcceptance::Accept);
        let is_ignore = matches!(acceptance, gossipsub::MessageAcceptance::Ignore);
        if is_accept {
            self.pending_rpc = Some((rpc_bytes, is_priority_topic(topic)));
        }
        let ok = self
            .inner
            .report_message_validation_result(message_id, propagation_source, acceptance)
            .unwrap_or(false);
        if is_accept {
            if ok {
                self.forwarded_msgs = self.forwarded_msgs.saturating_add(1);
                self.forwarded_bytes = self.forwarded_bytes.saturating_add(data_len as u64);
                if let Some(t) = self.topic_entry(topic) {
                    t.forwarded_msgs = t.forwarded_msgs.saturating_add(1);
                    t.forwarded_bytes = t.forwarded_bytes.saturating_add(data_len as u64);
                }
            } else {
                self.pending_rpc = None;
            }
        } else if is_ignore {
            self.blocked_forward_msgs = self.blocked_forward_msgs.saturating_add(1);
            self.blocked_forward_bytes = self.blocked_forward_bytes.saturating_add(data_len as u64);
            if let Some(t) = self.topic_entry(topic) {
                t.blocked_forward_msgs = t.blocked_forward_msgs.saturating_add(1);
                t.blocked_forward_bytes = t.blocked_forward_bytes.saturating_add(data_len as u64);
            }
        }
    }

    fn all_peers(&self) -> impl Iterator<Item = (&PeerId, Vec<&gossipsub::TopicHash>)> {
        self.inner.all_peers()
    }

    fn mem_stats(&mut self) -> Value {
        let mut peers_map = Map::new();
        let mut total_queued_msgs: usize = 0;
        let mut total_queued_bytes: usize = 0;
        for (peer_id, pq) in &mut self.peers {
            let wire_now = self.wire_tx.read(peer_id);
            pq.reconcile(wire_now);
            total_queued_msgs = total_queued_msgs.saturating_add(pq.in_flight.len());
            total_queued_bytes = total_queued_bytes.saturating_add(pq.in_flight_bytes);
            peers_map.insert(
                peer_id.to_string(),
                json!({
                    "queued_msgs": pq.in_flight.len(),
                    "queued_bytes": pq.in_flight_bytes,
                    "sent_msgs": pq.sent_msgs,
                    "sent_bytes": pq.sent_bytes,
                    "dropped_msgs": pq.dropped_msgs,
                    "dropped_bytes": pq.dropped_bytes,
                    "wire_tx_bytes": wire_now,
                }),
            );
        }
        let mut topics_map = Map::new();
        for (topic, t) in &self.by_topic {
            topics_map.insert(
                topic.clone(),
                json!({
                    "published_msgs": t.published_msgs,
                    "published_bytes": t.published_bytes,
                    "forwarded_msgs": t.forwarded_msgs,
                    "forwarded_bytes": t.forwarded_bytes,
                    "blocked_forward_msgs": t.blocked_forward_msgs,
                    "blocked_forward_bytes": t.blocked_forward_bytes,
                }),
            );
        }
        json!({
            "max_transmit_size": self.max_transmit_size,
            "peer_queue_max_msgs": self.max_msgs,
            "peer_queue_max_bytes": self.max_bytes,
            "published_msgs": self.published_msgs,
            "published_bytes": self.published_bytes,
            "forwarded_msgs": self.forwarded_msgs,
            "forwarded_bytes": self.forwarded_bytes,
            "blocked_forward_msgs": self.blocked_forward_msgs,
            "blocked_forward_bytes": self.blocked_forward_bytes,
            "priority_topics": ["consensus:*", "xmbl:head"],
            "priority_sent_msgs": self.priority_sent_msgs,
            "dropped_peer_msgs": self.dropped_peer_msgs,
            "dropped_peer_bytes": self.dropped_peer_bytes,
            "peer_count": peers_map.len(),
            "total_peer_queued_msgs": total_queued_msgs,
            "total_peer_queued_bytes": total_queued_bytes,
            "peers": peers_map,
            "by_topic": topics_map,
        })
    }
}

impl NetworkBehaviour for BoundedGossipsub {
    type ConnectionHandler = THandler<gossipsub::Behaviour>;
    type ToSwarm = gossipsub::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        if let FromSwarm::ConnectionClosed(c) = &event {
            if c.remaining_established == 0 {
                self.peers.remove(&c.peer_id);
                self.wire_tx.remove(&c.peer_id);
            }
        }
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            match self.inner.poll(cx) {
                Poll::Ready(ToSwarm::NotifyHandler {
                    peer_id,
                    handler,
                    event,
                }) => match classify_gossipsub_event(&event) {
                    GossipEventKind::Control => {
                        return Poll::Ready(ToSwarm::NotifyHandler {
                            peer_id,
                            handler,
                            event,
                        });
                    }
                    GossipEventKind::Publish | GossipEventKind::Forward => {
                        let (msg_bytes, priority) = self.pending_rpc.unwrap_or((4096, false));
                        let wire_now = self.wire_tx.read(&peer_id);
                        let pq = self
                            .peers
                            .entry(peer_id)
                            .or_insert_with(|| PeerGossipQueue::new(wire_now));
                        pq.reconcile(wire_now);
                        if !pq.try_admit(msg_bytes, priority, self.max_msgs, self.max_bytes) {
                            self.dropped_peer_msgs = self.dropped_peer_msgs.saturating_add(1);
                            self.dropped_peer_bytes =
                                self.dropped_peer_bytes.saturating_add(msg_bytes as u64);
                            continue;
                        }
                        if priority {
                            self.priority_sent_msgs = self.priority_sent_msgs.saturating_add(1);
                        }
                        return Poll::Ready(ToSwarm::NotifyHandler {
                            peer_id,
                            handler,
                            event,
                        });
                    }
                },
                Poll::Pending => {
                    self.pending_rpc = None;
                    return Poll::Pending;
                }
                other => return other,
            }
        }
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    stream: crate::stream::Behaviour,
    pubsub: BoundedGossipsub,
    relay: Toggle<GuardEither<relay::Behaviour>>,
    relay_client: GuardEither<relay::client::Behaviour>,
    dcutr: Toggle<GuardEither<dcutr::Behaviour>>,
    kad: kad::Behaviour<kad::store::MemoryStore>,
    mdns: Toggle<mdns::tokio::Behaviour>,
    autonat: autonat::Behaviour,
}

/// Yamux config shared by TCP, WebSocket, and circuit-relay transports. Explicitly caps concurrent substreams per
/// connection at [`MAX_YAMUX_STREAMS`]; `crate::stream`'s unbounded inbound queue relies on this cap.
fn yamux_config() -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(MAX_YAMUX_STREAMS);
    cfg
}

/// The relay server's limits, as the JS node sets them: no reservation cap and no rate limits (a first-party mesh,
/// not an open relay), circuits up to 10 minutes, and `data_limit` bytes per circuit when given (libp2p's 128 KiB
/// otherwise).
fn relay_config(data_limit: Option<u64>) -> relay::Config {
    let mut c = relay::Config {
        max_reservations: usize::MAX,
        max_reservations_per_peer: usize::MAX,
        max_circuit_duration: Duration::from_secs(600),
        ..relay::Config::default()
    };
    c.reservation_rate_limiters.clear();
    c.circuit_src_rate_limiters.clear();
    if let Some(n) = data_limit {
        c.max_circuit_bytes = n;
    }
    c
}

/// `XMBL_RELAY_DATA_LIMIT`: digits only, as the JS node reads it.
fn relay_data_limit() -> Option<u64> {
    let v = std::env::var("XMBL_RELAY_DATA_LIMIT").ok()?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// Parse a multiaddr, reading the `/http-path/<url-encoded path>` the JS node writes after `/ws` or `/wss` (e.g.
/// `/dns4/h/tcp/443/tls/ws/http-path/xmbl-p2p/p2p/<id>`) as the WebSocket path it names: this multiaddr has no
/// `http-path`, its WebSocket protocols carry the path themselves.
pub fn parse_addr(s: &str) -> Result<Multiaddr, String> {
    const HP: &str = "/http-path/";
    let Some(at) = s.find(HP) else {
        return s.parse().map_err(|e| format!("{s}: {e}"));
    };
    let (head, rest) = (&s[..at], &s[at + HP.len()..]);
    let (enc, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = format!("/{}", percent_decode(enc)?.trim_start_matches('/'));
    let mut addr: Multiaddr = head.parse().map_err(|e| format!("{s}: {e}"))?;
    match addr.pop() {
        Some(Protocol::Ws(_)) => addr.push(Protocol::Ws(path.into())),
        Some(Protocol::Wss(_)) => addr.push(Protocol::Wss(path.into())),
        _ => return Err(format!("{s}: http-path must follow /ws or /wss")),
    }
    if !tail.is_empty() {
        let tail: Multiaddr = tail.parse().map_err(|e| format!("{s}: {e}"))?;
        tail.iter().for_each(|p| addr.push(p));
    }
    Ok(addr)
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| format!("{s}: bad percent escape"))?;
            out.push(h);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("{s}: {e}"))
}

/// The TLS client config for `/wss` and `/tls/ws` dials: the webpki roots, and every certificate in the PEM file
/// `XMBL_TLS_CA_FILE` when it is set.
fn ws_tls() -> std::io::Result<libp2p::websocket::tls::Config> {
    let Some(file) = std::env::var_os("XMBL_TLS_CA_FILE").filter(|f| !f.is_empty()) else {
        return Ok(libp2p::websocket::tls::Config::client());
    };
    let pem = std::fs::read_to_string(&file)
        .map_err(|e| std::io::Error::new(e.kind(), format!("XMBL_TLS_CA_FILE: {e}")))?;
    let mut b = libp2p::websocket::tls::Config::builder();
    let mut n = 0;
    for der in pem_certs(&pem) {
        b.add_trust(&libp2p::websocket::tls::Certificate::new(der))
            .map_err(|e| std::io::Error::other(format!("XMBL_TLS_CA_FILE: {e}")))?;
        n += 1;
    }
    if n == 0 {
        return Err(std::io::Error::other(
            "XMBL_TLS_CA_FILE: no CERTIFICATE in it",
        ));
    }
    Ok(b.finish())
}

/// WebSockets (with the [`ws_tls`] client config) over DNS-resolving TCP, authenticated by noise and multiplexed by
/// yamux, as the TCP transport is.
fn ws_transport(
    key: &Keypair,
    wire_tx: PeerWireCounters,
) -> std::io::Result<
    impl libp2p::Transport<
            Output = (
                PeerId,
                impl libp2p::core::muxing::StreamMuxer<
                        Substream = impl Send,
                        Error = impl Send + Sync,
                    > + Send,
            ),
            Error = impl std::error::Error + Send + Sync + 'static,
            Dial = impl Send,
            ListenerUpgrade = impl Send,
        > + Send
        + Unpin
        + 'static,
> {
    use libp2p::Transport as _;
    let tcp = libp2p::tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    let mut ws = libp2p::websocket::WsConfig::new(libp2p::dns::tokio::Transport::system(tcp)?);
    ws.set_tls_config(ws_tls()?);
    let noise = MeteredNoise::new(
        noise::Config::new(key).map_err(std::io::Error::other)?,
        wire_tx,
    );
    Ok(ws
        .upgrade(libp2p::core::upgrade::Version::V1Lazy)
        .authenticate(noise)
        .multiplex(yamux_config()))
}

/// The DER bytes of each `CERTIFICATE` block of a PEM text.
fn pem_certs(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(der) = body.take().and_then(|b| base64_decode(&b)) {
                out.push(der);
            }
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    out
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Default maximum gossipsub transmit frame size (1 MiB, tightened from 4 MiB; override via `XMBL_MAX_PUBSUB_BYTES`).
pub const MAX_PUBSUB_BYTES: usize = 1 << 20;

fn max_pubsub_bytes() -> usize {
    std::env::var("XMBL_MAX_PUBSUB_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(64 * 1024, 4 << 20))
        .unwrap_or(MAX_PUBSUB_BYTES)
}

/// A pubsub message the node received on a topic it is subscribed to.
#[derive(Debug, Clone)]
pub struct PubsubMessage {
    pub topic: String,
    /// The peer that signed and first published it.
    pub from: Option<PeerId>,
    /// The peer it arrived from (the publisher, or a peer forwarding it).
    pub via: PeerId,
    pub data: Vec<u8>,
}

/// Result of asking a connected peer to dial back our observed address over libp2p AutoNAT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatProbeOutcome {
    /// `"public"`, `"private"`, or `"unknown"`.
    pub nat_status: String,
    pub inbound_reachable: bool,
    pub observed_addr: Option<String>,
    pub public_addr: Option<String>,
    pub detail: Option<String>,
}

/// Per-subscriber pubsub queue limits: drops oldest on overflow (`RecvError::Lagged`) and frees every
/// `PubsubMessage` immediately when popped by subscribers (unlike `tokio::sync::broadcast`, which pins all
/// ring-buffer slots in RAM until overwritten thousands of messages later).
const PUBSUB_SUB_MAX_MSGS: usize = 128;
const PUBSUB_SUB_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct SubQueue {
    items: VecDeque<(Arc<PubsubMessage>, usize)>,
    bytes: usize,
    lagged: u64,
    closed: bool,
}

struct SubState {
    q: Mutex<SubQueue>,
    notify: Notify,
}

struct SubSlot {
    topics: Option<HashSet<String>>,
    state: Arc<SubState>,
}

#[derive(Default)]
struct HubInner {
    subs: Vec<SubSlot>,
    closed: bool,
}

/// Fan-out pubsub dispatcher that shares one `Arc<PubsubMessage>` across matching subscribers without copying
/// payloads and releases payloads as soon as subscribers consume them.
#[derive(Clone, Default)]
struct PubsubHub(Arc<Mutex<HubInner>>);

impl PubsubHub {
    fn subscribe(&self, topics: Option<HashSet<String>>) -> PubsubReceiver {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let state = Arc::new(SubState {
            q: Mutex::new(SubQueue {
                closed: inner.closed,
                ..SubQueue::default()
            }),
            notify: Notify::new(),
        });
        if !inner.closed {
            inner.subs.push(SubSlot {
                topics,
                state: state.clone(),
            });
        }
        PubsubReceiver { state }
    }

    fn send(&self, msg: PubsubMessage) {
        let msg_bytes = msg.data.len() + msg.topic.len() + 64;
        let arc = Arc::new(msg);
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return;
        }
        inner.subs.retain(|s| Arc::strong_count(&s.state) > 1);
        for sub in &inner.subs {
            if let Some(filter) = &sub.topics {
                if !filter.contains(&arc.topic) {
                    continue;
                }
            }
            let mut q = sub.state.q.lock().unwrap_or_else(|e| e.into_inner());
            if q.closed {
                continue;
            }
            while q.items.len() >= PUBSUB_SUB_MAX_MSGS
                || (q.bytes.saturating_add(msg_bytes) > PUBSUB_SUB_MAX_BYTES && !q.items.is_empty())
            {
                if let Some((_, sz)) = q.items.pop_front() {
                    q.bytes = q.bytes.saturating_sub(sz);
                    q.lagged = q.lagged.saturating_add(1);
                }
            }
            q.bytes = q.bytes.saturating_add(msg_bytes);
            q.items.push_back((arc.clone(), msg_bytes));
            drop(q);
            sub.state.notify.notify_one();
        }
    }

    fn close(&self) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        for sub in inner.subs.drain(..) {
            sub.state.q.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
            sub.state.notify.notify_waiters();
        }
    }

    fn mem_stats(&self) -> Value {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.subs.retain(|s| Arc::strong_count(&s.state) > 1);
        let mut queues = Vec::with_capacity(inner.subs.len());
        let mut total_msgs: usize = 0;
        let mut total_bytes: usize = 0;
        for sub in &inner.subs {
            let q = sub.state.q.lock().unwrap_or_else(|e| e.into_inner());
            let msgs = q.items.len();
            let bytes = q.bytes;
            let lagged = q.lagged;
            drop(q);
            total_msgs = total_msgs.saturating_add(msgs);
            total_bytes = total_bytes.saturating_add(bytes);
            let topics = match &sub.topics {
                Some(set) => {
                    let mut v: Vec<&str> = set.iter().map(String::as_str).collect();
                    v.sort_unstable();
                    json!(v)
                }
                None => json!("*"),
            };
            queues.push(json!({
                "topics": topics,
                "msgs": msgs,
                "bytes": bytes,
                "lagged": lagged,
            }));
        }
        json!({
            "subscriber_count": queues.len(),
            "total_msgs": total_msgs,
            "total_bytes": total_bytes,
            "max_msgs_per_sub": PUBSUB_SUB_MAX_MSGS,
            "max_bytes_per_sub": PUBSUB_SUB_MAX_BYTES,
            "queues": queues,
        })
    }
}

/// A receiver of pubsub messages from [`NetNode::messages`] or [`NetNode::messages_for`]. Pops each
/// `Arc<PubsubMessage>` out of its bounded queue on receive so payloads are freed immediately after handling.
pub struct PubsubReceiver {
    state: Arc<SubState>,
}

impl PubsubReceiver {
    fn try_recv_inner(&self) -> Result<Arc<PubsubMessage>, broadcast_err::TryRecvError> {
        let mut q = self.state.q.lock().unwrap_or_else(|e| e.into_inner());
        if q.lagged > 0 {
            let n = std::mem::take(&mut q.lagged);
            return Err(broadcast_err::TryRecvError::Lagged(n));
        }
        if let Some((msg, sz)) = q.items.pop_front() {
            q.bytes = q.bytes.saturating_sub(sz);
            if q.items.is_empty() && q.items.capacity() > 64 {
                q.items.shrink_to_fit();
            }
            return Ok(msg);
        }
        if q.closed {
            Err(broadcast_err::TryRecvError::Closed)
        } else {
            Err(broadcast_err::TryRecvError::Empty)
        }
    }

    pub fn try_recv(&mut self) -> Result<Arc<PubsubMessage>, broadcast_err::TryRecvError> {
        self.try_recv_inner()
    }

    pub async fn recv(&mut self) -> Result<Arc<PubsubMessage>, broadcast_err::RecvError> {
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_recv_inner() {
                Ok(m) => return Ok(m),
                Err(broadcast_err::TryRecvError::Lagged(n)) => {
                    return Err(broadcast_err::RecvError::Lagged(n));
                }
                Err(broadcast_err::TryRecvError::Closed) => {
                    return Err(broadcast_err::RecvError::Closed);
                }
                Err(broadcast_err::TryRecvError::Empty) => {
                    notified.await;
                }
            }
        }
    }
}

enum Cmd {
    Dial(Multiaddr, oneshot::Sender<Result<PeerId, String>>),
    Connect(PeerId, oneshot::Sender<Result<(), String>>),
    Addrs(oneshot::Sender<Vec<Multiaddr>>),
    Peers(oneshot::Sender<Vec<PeerId>>),
    KnownAddrs(PeerId, oneshot::Sender<Vec<Multiaddr>>),
    LiveAddrs(PeerId, oneshot::Sender<Vec<Multiaddr>>),
    ObservedAddrs(oneshot::Sender<Vec<Multiaddr>>),
    MdnsPeers(oneshot::Sender<Vec<PeerId>>),
    ProbeNat {
        server: PeerId,
        candidate: Option<Multiaddr>,
        tx: oneshot::Sender<NatProbeOutcome>,
    },
    Subscribe(String, oneshot::Sender<Result<(), String>>),
    Unsubscribe(String, oneshot::Sender<()>),
    Publish(String, Vec<u8>, oneshot::Sender<Result<(), String>>),
    TopicPeers(String, oneshot::Sender<Vec<PeerId>>),
    MemStats(oneshot::Sender<Value>),
    Shutdown,
}

/// A handle to a running node.
#[derive(Clone)]
pub struct NetNode {
    peer_id: PeerId,
    cmd: mpsc::UnboundedSender<Cmd>,
    control: Control,
    rt: tokio::runtime::Handle,
    inbox: PubsubHub,
    /// Set once the node's runtime is shut down: every connection and task of the node gone.
    stopped: Stopped,
}

type Stopped = std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

/// The peer id at the end of a multiaddr (`…/p2p/<id>`), if there is one.
pub fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    // A circuit address names the relay first and the peer after `/p2p-circuit`; one that ends at `/p2p-circuit`
    // (a relay listen address) names no peer.
    let mut peer = None;
    for p in addr.iter() {
        match p {
            Protocol::P2p(id) => peer = Some(id),
            Protocol::P2pCircuit => peer = None,
            _ => {}
        }
    }
    peer
}

impl NetNode {
    /// Start a node with `key`: build the swarm on a runtime of its own and wait until every listen address is bound.
    /// Blocks the calling thread for that long; from async code call it on a blocking thread.
    pub fn start(key: Keypair, opts: NodeOptions) -> Result<NetNode, String> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let stopped: Stopped = Default::default();
        let done = stopped.clone();
        std::thread::Builder::new()
            .name("xmbl-net".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("xmbl-net-rt")
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let handle = rt.handle().clone();
                rt.block_on(run(key, opts, handle, stopped, ready_tx));
                // Drop every task, and with them the connections, before telling `shutdown` the node is gone; a
                // blocking task still running is not waited for past a second.
                rt.shutdown_timeout(Duration::from_secs(1));
                *done.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
                done.1.notify_all();
            })
            .map_err(|e| e.to_string())?;
        ready_rx
            .recv()
            .map_err(|_| "the network thread ended before it was ready".to_string())?
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The node's runtime: spawn work that needs tokio timers or IO here.
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.rt
    }

    /// A handle to the stream behaviour: `accept` a protocol, `open_stream` to a connected peer.
    pub fn control(&self) -> Control {
        self.control.clone()
    }

    async fn ask<T>(&self, f: impl FnOnce(oneshot::Sender<T>) -> Cmd) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(f(tx))
            .map_err(|_| "network node stopped".to_string())?;
        rx.await.map_err(|_| "network node stopped".to_string())
    }

    /// Dial `addr` (it must end in `/p2p/<id>` or the peer id is learned from the handshake) and wait for the
    /// connection. Returns the remote peer id.
    pub async fn dial(&self, addr: Multiaddr) -> Result<PeerId, String> {
        self.ask(|tx| Cmd::Dial(addr, tx)).await?
    }

    /// Make sure there is a connection to `peer`, dialling an address learned earlier if there is none.
    pub async fn connect(&self, peer: PeerId) -> Result<(), String> {
        self.ask(|tx| Cmd::Connect(peer, tx)).await?
    }

    /// The addresses the node listens on, each ending in `/p2p/<its id>`.
    pub async fn addrs(&self) -> Result<Vec<Multiaddr>, String> {
        let me = self.peer_id;
        Ok(self
            .ask(Cmd::Addrs)
            .await?
            .into_iter()
            .map(|a| {
                if peer_of(&a) == Some(me) {
                    a
                } else {
                    a.with(Protocol::P2p(me))
                }
            })
            .collect())
    }

    /// The addresses this node knows for `peer`, each ending in `/p2p/<peer>`: those it dialled it on and those the
    /// peer's identify listed (at most 16 of them per identify). Empty for a peer it never met. Replaced on reconnect
    /// and on each identify so addresses from before a peer restart do not linger.
    pub async fn known_addrs(&self, peer: PeerId) -> Result<Vec<Multiaddr>, String> {
        self.ask(|tx| Cmd::KnownAddrs(peer, tx)).await
    }

    /// Like [`NetNode::known_addrs`], but only while `peer` currently has an open connection; empty when disconnected.
    pub async fn live_addrs(&self, peer: PeerId) -> Result<Vec<Multiaddr>, String> {
        self.ask(|tx| Cmd::LiveAddrs(peer, tx)).await
    }

    /// The peers with an open connection.
    pub async fn peers(&self) -> Result<Vec<PeerId>, String> {
        self.ask(Cmd::Peers).await
    }

    /// Observed external addresses reported by connected peers via libp2p identify.
    pub async fn observed_addrs(&self) -> Result<Vec<Multiaddr>, String> {
        self.ask(Cmd::ObservedAddrs).await
    }

    /// Peers discovered on the LAN via mDNS (excluding this node).
    pub async fn mdns_peers(&self) -> Result<Vec<PeerId>, String> {
        self.ask(Cmd::MdnsPeers).await
    }

    /// Ask a connected AutoNAT server (e.g. a seed node) to dial back our observed address (or `candidate`)
    /// and wait up to `timeout` for the reachability verdict.
    pub async fn probe_nat(
        &self,
        server: PeerId,
        candidate: Option<Multiaddr>,
        timeout: Duration,
    ) -> Result<NatProbeOutcome, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(Cmd::ProbeNat {
                server,
                candidate,
                tx,
            })
            .map_err(|_| "network node stopped".to_string())?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(_)) => Err("network node stopped".into()),
            Err(_) => {
                let observed = self
                    .observed_addrs()
                    .await
                    .ok()
                    .and_then(|v| v.into_iter().next())
                    .map(|a| a.to_string());
                Ok(NatProbeOutcome {
                    nat_status: "unknown".into(),
                    inbound_reachable: false,
                    observed_addr: observed,
                    public_addr: None,
                    detail: Some("autonat probe timed out".into()),
                })
            }
        }
    }

    /// Open `protocol` to `target`: a peer id string (connected, or reachable at a learned address) or a multiaddr
    /// ending in `/p2p/<id>` (dialled first). Returns the stream and the peer.
    pub async fn open_stream(
        &self,
        target: &str,
        protocol: &'static str,
    ) -> Result<(Stream, PeerId), String> {
        let peer = if target.starts_with('/') {
            let addr = parse_addr(target)?;
            self.dial(addr).await?
        } else {
            let peer: PeerId = target
                .parse()
                .map_err(|e| format!("{target}: not a peer id: {e}"))?;
            self.connect(peer).await?;
            peer
        };
        let stream = self
            .control
            .clone()
            .open_stream(peer, StreamProtocol::new(protocol))
            .await
            .map_err(|e| format!("{peer}: {protocol}: {e}"))?;
        Ok((stream, peer))
    }

    /// Subscribe to a pubsub topic. Messages on it arrive on every [`NetNode::messages`] receiver.
    pub async fn subscribe(&self, topic: &str) -> Result<(), String> {
        self.ask(|tx| Cmd::Subscribe(topic.to_string(), tx)).await?
    }

    pub async fn unsubscribe(&self, topic: &str) -> Result<(), String> {
        self.ask(|tx| Cmd::Unsubscribe(topic.to_string(), tx)).await
    }

    /// Sign and publish `data` on `topic` to every connected peer subscribed to it. An error when no such peer is
    /// connected, as there is no one to send it to.
    pub async fn publish(&self, topic: &str, data: Vec<u8>) -> Result<(), String> {
        self.ask(|tx| Cmd::Publish(topic.to_string(), data, tx))
            .await?
    }

    /// The connected peers subscribed to `topic`.
    pub async fn topic_peers(&self, topic: &str) -> Result<Vec<PeerId>, String> {
        self.ask(|tx| Cmd::TopicPeers(topic.to_string(), tx)).await
    }

    /// Snapshot of `PubsubHub` queues and `BoundedGossipsub` per-peer queues & counters for `debug.mem`.
    pub async fn mem_stats(&self) -> Result<Value, String> {
        let gossipsub = self.ask(Cmd::MemStats).await?;
        Ok(json!({
            "pubsub_hub": self.inbox.mem_stats(),
            "gossipsub": gossipsub,
        }))
    }

    /// A receiver of every pubsub message from now on, on every subscribed topic. Each message is popped from a
    /// bounded drop-on-consume queue (256 messages / 16 MiB cap); falling behind returns `RecvError::Lagged`.
    pub fn messages(&self) -> PubsubReceiver {
        self.inbox.subscribe(None)
    }

    /// A receiver filtered to `topics` only, so unrelated high-volume topics are never queued for this consumer.
    pub fn messages_for(&self, topics: &[&str]) -> PubsubReceiver {
        let set: HashSet<String> = topics.iter().map(|t| (*t).to_string()).collect();
        self.inbox.subscribe(Some(set))
    }

    /// Stop the node: close every connection and end its thread. Returns once the node is gone (at most a few
    /// seconds), so a peer's next stream to it fails.
    pub fn shutdown(&self) {
        let _ = self.cmd.send(Cmd::Shutdown);
        let (lock, cv) = &*self.stopped;
        let g = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = cv.wait_timeout_while(g, Duration::from_secs(5), |stopped| !*stopped);
    }
}

async fn run(
    key: Keypair,
    opts: NodeOptions,
    rt: tokio::runtime::Handle,
    stopped: Stopped,
    ready: std::sync::mpsc::Sender<Result<NetNode, String>>,
) {
    let fail = |e: String| {
        let _ = ready.send(Err(e));
    };
    let ws_key = key.clone();
    let wire_tx = PeerWireCounters::default();
    let tcp_wire_tx = wire_tx.clone();
    let swarm = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            move |k: &Keypair| {
                Ok::<_, noise::Error>(MeteredNoise::new(noise::Config::new(k)?, tcp_wire_tx))
            },
            yamux_config,
        );
    let swarm = match swarm {
        Ok(s) => s,
        Err(e) => return fail(e.to_string()),
    };
    // WebSockets over DNS-resolving TCP: the DNS name stays in the address the WebSocket transport sees, so it is
    // the TLS server name of a `/wss` or `/tls/ws` dial.
    let ws = match ws_transport(&ws_key, wire_tx.clone()) {
        Ok(t) => t,
        Err(e) => return fail(format!("websocket transport: {e}")),
    };
    let swarm = match swarm.with_other_transport(move |_| ws) {
        Ok(s) => s,
        Err(e) => return fail(format!("websocket transport: {e}")),
    };
    let relay_wire_tx = wire_tx.clone();
    let swarm = match swarm.with_relay_client(
        move |k: &Keypair| {
            Ok::<_, noise::Error>(MeteredNoise::new(noise::Config::new(k)?, relay_wire_tx))
        },
        yamux_config,
    ) {
        Ok(s) => s,
        Err(e) => return fail(e.to_string()),
    };
    let agent = opts.agent.clone();
    let relay_server = opts.relay_server;
    let relay_limit = opts.relay_data_limit;
    let use_mdns = opts.mdns;
    let use_dcutr = opts.dcutr;
    let autonat_only_global = opts.autonat_only_global_ips;
    let autonat_boot_delay = opts.autonat_boot_delay;
    let pubsub_wire_tx = wire_tx.clone();
    let swarm = swarm.with_behaviour(|k, relay_client| {
        // Floodsub peers (the JS node) take every message on a topic they subscribe to, and every message is signed
        // by its publisher: the JS floodsub drops an unsigned one. Message ids are publisher + seqno, as floodsub's.
        // `validate_messages()` lets us explicitly block gossip forwarding of point-to-point sync topics
        // (`sync:list`, `sync:cube`) while forwarding mesh topics normally.
        let max_tx = max_pubsub_bytes();
        let cfg = gossipsub::ConfigBuilder::default()
            .support_floodsub()
            .flood_publish(true)
            .validation_mode(gossipsub::ValidationMode::Strict)
            .validate_messages()
            .max_transmit_size(max_tx)
            .history_length(3)
            .history_gossip(2)
            .duplicate_cache_time(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        let pubsub = BoundedGossipsub::new(
            gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Signed(k.clone()), cfg)?,
            pubsub_wire_tx,
            max_tx,
        );
        let an_cfg = autonat::Config {
            boot_delay: autonat_boot_delay,
            retry_interval: Duration::from_secs(5),
            throttle_server_period: Duration::from_secs(2),
            confidence_max: 1,
            only_global_ips: autonat_only_global,
            ..autonat::Config::default()
        };
        Ok(Behaviour {
            identify: identify::Behaviour::new(
                identify::Config::new("ipfs/0.1.0".into(), k.public()).with_agent_version(agent),
            ),
            ping: ping::Behaviour::default(),
            stream: crate::stream::Behaviour::new(),
            pubsub,
            relay: Toggle::from(relay_server.then(|| {
                GuardEither::new(relay::Behaviour::new(
                    k.public().to_peer_id(),
                    relay_config(relay_limit),
                ))
            })),
            relay_client: GuardEither::new(relay_client),
            dcutr: Toggle::from(
                use_dcutr.then(|| GuardEither::new(dcutr::Behaviour::new(k.public().to_peer_id()))),
            ),
            kad: {
                let id = k.public().to_peer_id();
                let cfg = kad::Config::new(StreamProtocol::new(XMBL_KAD_PROTOCOL));
                let mut kad =
                    kad::Behaviour::with_config(id, kad::store::MemoryStore::new(id), cfg);
                // Server mode always (the JS `clientMode: false`): a client answers no query, and a mesh of clients
                // finds nobody.
                kad.set_mode(Some(kad::Mode::Server));
                kad
            },
            mdns: Toggle::from(if use_mdns {
                // A query every 10 s, as the JS @libp2p/mdns, not libp2p's 5 minutes.
                let cfg = mdns::Config {
                    query_interval: Duration::from_secs(10),
                    ..mdns::Config::default()
                };
                Some(mdns::tokio::Behaviour::new(cfg, k.public().to_peer_id())?)
            } else {
                None
            }),
            autonat: autonat::Behaviour::new(k.public().to_peer_id(), an_cfg),
        })
    });
    let mut swarm = match swarm {
        Ok(s) => s
            .with_swarm_config(|c| c.with_idle_connection_timeout(opts.idle_timeout))
            .build(),
        Err(e) => return fail(e.to_string()),
    };
    let mut pending_listen = std::collections::HashSet::new();
    for addr in &opts.listen {
        match swarm.listen_on(addr.clone()) {
            Ok(id) => {
                pending_listen.insert(id);
            }
            Err(e) => return fail(format!("listen {addr}: {e}")),
        }
    }
    // Bind every listener before handing out the node, so `addrs()` is complete from the first call.
    while !pending_listen.is_empty() {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } => {
                pending_listen.remove(&listener_id);
                // A relay states its addresses in every reservation it grants, and a client refuses a reservation
                // with none: the relay's own listen addresses are those.
                if relay_server {
                    swarm.add_external_address(address);
                }
            }
            SwarmEvent::ListenerError { error, .. } => return fail(format!("listen: {error}")),
            SwarmEvent::ListenerClosed { reason: Err(e), .. } => {
                return fail(format!("listen: {e}"))
            }
            _ => {}
        }
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let inbox = PubsubHub::default();
    let node = NetNode {
        peer_id: *swarm.local_peer_id(),
        cmd: tx,
        control: swarm.behaviour().stream.new_control(),
        rt,
        inbox: inbox.clone(),
        stopped,
    };
    if ready.send(Ok(node)).is_err() {
        return;
    }

    let mut book: HashMap<PeerId, BTreeSet<Multiaddr>> = HashMap::new();
    // Latest non-circuit listen addresses reported by `Identify::Received` per peer.
    let mut identify_addrs: HashMap<PeerId, BTreeSet<Multiaddr>> = HashMap::new();
    // Remote addresses of currently open outbound connections per peer.
    let mut active_dialed: HashMap<PeerId, HashMap<ConnectionId, Multiaddr>> = HashMap::new();
    // Addresses last added to kad for each peer on `Identify::Received`, so stale ones are removed on restart.
    let mut kad_addrs: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    let rebuild_book =
        |peer: PeerId,
         book: &mut HashMap<PeerId, BTreeSet<Multiaddr>>,
         identify_addrs: &HashMap<PeerId, BTreeSet<Multiaddr>>,
         active_dialed: &HashMap<PeerId, HashMap<ConnectionId, Multiaddr>>| {
            let mut set: BTreeSet<Multiaddr> =
                identify_addrs.get(&peer).cloned().unwrap_or_default();
            if let Some(dialed) = active_dialed.get(&peer) {
                set.extend(dialed.values().cloned());
            }
            if set.is_empty() {
                book.remove(&peer);
            } else {
                book.insert(peer, set);
            }
        };
    let mut dials: HashMap<ConnectionId, oneshot::Sender<Result<PeerId, String>>> = HashMap::new();
    let mut connects: BTreeMap<PeerId, Vec<oneshot::Sender<Result<(), String>>>> = BTreeMap::new();
    // The one relay this node reserves on (JS `discoverRelays: 1`) and the listener that holds the reservation.
    let mut reserved: Option<(PeerId, ListenerId)> = None;
    // DHT lookups for a peer `connect` was asked for with no address known.
    let mut lookups: HashMap<kad::QueryId, PeerId> = HashMap::new();
    // Targets asked for while the routing table was still empty (a peer is connected but its identify, which feeds
    // the table, has not landed): the lookup starts on the first routing update, or fails at the deadline.
    let mut awaiting: HashMap<PeerId, std::time::Instant> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    // Peers redialled once from a fresh port after a failed dial (see OutgoingConnectionError).
    let mut retried: HashSet<PeerId> = HashSet::new();
    // Observed addresses reported by peers via identify.
    let mut observed_by_peer: HashMap<PeerId, Multiaddr> = HashMap::new();
    // Peers discovered on the LAN via mDNS (excluding self).
    let mut mdns_found: BTreeSet<PeerId> = BTreeSet::new();
    // Pending `probe_nat` callers awaiting the next AutoNAT verdict.
    let mut nat_waiters: Vec<oneshot::Sender<NatProbeOutcome>> = Vec::new();
    let me = *swarm.local_peer_id();
    let only = opts.dial_discovered_only.clone();
    // Dial a peer discovery found, once: not this node, not a peer already connected or being dialled.
    // Do not merge third-party DHT/mDNS addresses into `book` for an already-connected peer whose live identify we hold.
    let discovered = |swarm: &mut libp2p::Swarm<Behaviour>,
                      book: &mut HashMap<PeerId, BTreeSet<Multiaddr>>,
                      peer: PeerId,
                      addrs: Vec<Multiaddr>| {
        if peer == me
            || addrs.is_empty()
            || only.as_ref().is_some_and(|o| !o.contains(&peer))
            || swarm.is_connected(&peer)
        {
            return;
        }
        let set = book.entry(peer).or_default();
        let addrs: Vec<Multiaddr> = addrs
            .into_iter()
            .map(|a| {
                if peer_of(&a).is_some() {
                    a
                } else {
                    a.with(Protocol::P2p(peer))
                }
            })
            .collect();
        set.extend(addrs.iter().cloned());
        let _ = swarm.dial(
            DialOpts::peer_id(peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(addrs)
                .allocate_new_port()
                .build(),
        );
    };
    loop {
        tokio::select! {
            _ = tick.tick(), if !awaiting.is_empty() => {
                let now = std::time::Instant::now();
                let gone: Vec<PeerId> = awaiting.iter().filter(|(_, d)| **d <= now).map(|(p, _)| *p).collect();
                for target in gone {
                    awaiting.remove(&target);
                    if swarm.is_connected(&target) {
                        for tx in connects.remove(&target).unwrap_or_default() { let _ = tx.send(Ok(())); }
                    } else {
                        for tx in connects.remove(&target).unwrap_or_default() {
                            let _ = tx.send(Err(format!("{target}: not connected, no address known, and no DHT peer to ask")));
                        }
                    }
                }
            }
            cmd = rx.recv() => match cmd {
                None | Some(Cmd::Shutdown) => {
                    inbox.close();
                    break;
                }
                Some(Cmd::Dial(addr, tx)) => {
                    if let Some(p) = peer_of(&addr) {
                        if swarm.is_connected(&p) {
                            let _ = tx.send(Ok(p));
                            continue;
                        }
                    }
                    // A new local port per dial: reusing the listen port (libp2p's default) gives every redial to one address
                    // the same 4-tuple, which macOS refuses with EADDRINUSE while the last connection is in TIME_WAIT, and
                    // libp2p-tcp only falls back to a new port on EADDRNOTAVAIL. Nothing here hole-punches, so reuse buys nothing.
                    let opts = DialOpts::unknown_peer_id().address(addr.clone()).allocate_new_port().build();
                    let id = opts.connection_id();
                    match swarm.dial(opts) {
                        Ok(()) => { dials.insert(id, tx); }
                        Err(e) => { let _ = tx.send(Err(format!("dial {addr}: {e}"))); }
                    }
                }
                Some(Cmd::Connect(peer, tx)) => {
                    if swarm.is_connected(&peer) {
                        let _ = tx.send(Ok(()));
                        continue;
                    }
                    let addrs: Vec<Multiaddr> = book.get(&peer).map(|s| s.iter().cloned().collect()).unwrap_or_default();
                    let first = !connects.contains_key(&peer);
                    connects.entry(peer).or_default().push(tx);
                    if addrs.is_empty() {
                        // No address: ask the DHT (the JS peer routing). The answer dials it, or fails the connect.
                        if first {
                            let empty = swarm.behaviour_mut().kad.kbuckets().all(|b| b.num_entries() == 0);
                            if empty && swarm.connected_peers().next().is_some() {
                                awaiting.insert(peer, std::time::Instant::now() + Duration::from_secs(10));
                            } else {
                                lookups.insert(swarm.behaviour_mut().kad.get_closest_peers(peer), peer);
                            }
                        }
                    } else if first {
                        if let Err(e) = swarm.dial(DialOpts::peer_id(peer).addresses(addrs).allocate_new_port().build()) {
                            for tx in connects.remove(&peer).unwrap_or_default() {
                                let _ = tx.send(Err(format!("dial {peer}: {e}")));
                            }
                        }
                    }
                }
                Some(Cmd::Addrs(tx)) => { let _ = tx.send(swarm.listeners().cloned().collect()); }
                Some(Cmd::KnownAddrs(peer, tx)) => {
                    let _ = tx.send(book.get(&peer).map(|s| s.iter().cloned().collect()).unwrap_or_default());
                }
                Some(Cmd::LiveAddrs(peer, tx)) => {
                    let addrs = if swarm.is_connected(&peer) {
                        book.get(&peer).map(|s| s.iter().cloned().collect()).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let _ = tx.send(addrs);
                }
                Some(Cmd::Peers(tx)) => { let _ = tx.send(swarm.connected_peers().cloned().collect()); }
                Some(Cmd::ObservedAddrs(tx)) => {
                    let addrs: Vec<Multiaddr> = observed_by_peer.values().cloned().collect();
                    let _ = tx.send(addrs);
                }
                Some(Cmd::MdnsPeers(tx)) => {
                    let _ = tx.send(mdns_found.iter().copied().collect());
                }
                Some(Cmd::ProbeNat { server, candidate, tx }) => {
                    if let autonat::NatStatus::Public(addr) = swarm.behaviour().autonat.nat_status() {
                        let observed = observed_by_peer.values().next().map(|a| a.to_string());
                        let _ = tx.send(NatProbeOutcome {
                            nat_status: "public".into(),
                            inbound_reachable: true,
                            observed_addr: observed,
                            public_addr: Some(addr.to_string()),
                            detail: None,
                        });
                        continue;
                    }
                    let server_addr = book.get(&server).and_then(|s| s.iter().next().cloned());
                    swarm.behaviour_mut().autonat.add_server(server, server_addr);
                    let probe_target = candidate.or_else(|| {
                        let obs = observed_by_peer
                            .get(&server)
                            .or_else(|| observed_by_peer.values().next())?
                            .clone();
                        // Combine the observed IP with our actual direct TCP listen port (skipping
                        // /p2p-circuit listeners whose Tcp(port) belongs to the relay, not us).
                        let listen_tcp = swarm.listeners().find_map(|a| {
                            if a.iter().any(|p| p == Protocol::P2pCircuit) {
                                return None;
                            }
                            a.iter().find_map(|p| match p {
                                Protocol::Tcp(port) if port > 0 => Some(port),
                                _ => None,
                            })
                        });
                        if let Some(port) = listen_tcp {
                            let mut rewritten = Multiaddr::empty();
                            let mut has_ip = false;
                            for proto in obs.iter() {
                                match proto {
                                    Protocol::Ip4(_) | Protocol::Ip6(_) => {
                                        has_ip = true;
                                        rewritten.push(proto);
                                    }
                                    Protocol::Tcp(_) => {
                                        rewritten.push(Protocol::Tcp(port));
                                    }
                                    _ => {}
                                }
                            }
                            if has_ip {
                                return Some(rewritten);
                            }
                        }
                        Some(obs)
                    });
                    if let Some(addr) = probe_target {
                        swarm.behaviour_mut().autonat.probe_address(addr);
                    }
                    nat_waiters.push(tx);
                }
                Some(Cmd::Subscribe(topic, tx)) => {
                    let r = swarm.behaviour_mut().pubsub.subscribe(&gossipsub::IdentTopic::new(topic.clone()));
                    let _ = tx.send(r.map(|_| ()).map_err(|e| format!("subscribe {topic}: {e}")));
                }
                Some(Cmd::Unsubscribe(topic, tx)) => {
                    let _ = swarm.behaviour_mut().pubsub.unsubscribe(&gossipsub::IdentTopic::new(topic));
                    let _ = tx.send(());
                }
                Some(Cmd::Publish(topic, data, tx)) => {
                    let r = swarm.behaviour_mut().pubsub.publish(gossipsub::IdentTopic::new(topic.clone()), data);
                    let _ = tx.send(r.map(|_| ()).map_err(|e| format!("publish {topic}: {e}")));
                }
                Some(Cmd::TopicPeers(topic, tx)) => {
                    let hash = gossipsub::IdentTopic::new(topic).hash();
                    let _ = tx.send(swarm.behaviour().pubsub.all_peers()
                        .filter(|(_, ts)| ts.contains(&&hash)).map(|(p, _)| *p).collect());
                }
                Some(Cmd::MemStats(tx)) => {
                    let _ = tx.send(swarm.behaviour_mut().pubsub.mem_stats());
                }
            },
            ev = swarm.select_next_some() => match ev {
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, num_established, .. } => {
                    if num_established.get() == 1 {
                        // Fresh connection after being disconnected (or first connect): drop any addresses remembered
                        // from an earlier run before a restart on a new port.
                        book.remove(&peer_id);
                        identify_addrs.remove(&peer_id);
                        active_dialed.remove(&peer_id);
                    }
                    if endpoint.is_dialer() {
                        let a = endpoint.get_remote_address().clone();
                        let a = if peer_of(&a).is_some() { a } else { a.with(Protocol::P2p(peer_id)) };
                        active_dialed.entry(peer_id).or_default().insert(connection_id, a.clone());
                        book.entry(peer_id).or_default().insert(a);
                    }
                    if let Some(tx) = dials.remove(&connection_id) { let _ = tx.send(Ok(peer_id)); }
                    awaiting.remove(&peer_id);
                    retried.remove(&peer_id);
                    for tx in connects.remove(&peer_id).unwrap_or_default() { let _ = tx.send(Ok(())); }
                }
                SwarmEvent::OutgoingConnectionError { connection_id, peer_id, error } => {
                    let msg = error.to_string();
                    let user = dials.remove(&connection_id);
                    if let Some(tx) = user { let _ = tx.send(Err(format!("dial: {msg}"))); }
                    // Two nodes that learn of each other at once (a DHT query each way) dial from their listen ports, and
                    // the identical 4-tuples collide into one TCP simultaneous open that neither handshake survives. Redial
                    // such a peer once from a fresh port; nothing else would retry it before the next bootstrap.
                    if let (Some(p), libp2p::swarm::DialError::Transport(tried)) = (peer_id, &error) {
                        if !swarm.is_connected(&p) && retried.insert(p) {
                            let addrs: Vec<Multiaddr> = tried.iter().map(|(a, _)| a.clone()).collect();
                            discovered(&mut swarm, &mut book, p, addrs);
                        }
                    }
                    if let Some(p) = peer_id {
                        if !swarm.is_connected(&p) {
                            for tx in connects.remove(&p).unwrap_or_default() { let _ = tx.send(Err(format!("dial {p}: {msg}"))); }
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Pubsub(gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                })) => {
                    let topic = message.topic.into_string();
                    let data_len = message.data.len();
                    let acceptance = if is_no_forward_topic(&topic) {
                        gossipsub::MessageAcceptance::Ignore
                    } else {
                        gossipsub::MessageAcceptance::Accept
                    };
                    swarm.behaviour_mut().pubsub.report_validation(
                        &message_id,
                        &propagation_source,
                        acceptance,
                        &topic,
                        data_len,
                    );
                    inbox.send(PubsubMessage {
                        topic,
                        from: message.source,
                        via: propagation_source,
                        data: message.data,
                    });
                }
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                    observed_by_peer.insert(peer_id, info.observed_addr.clone());
                    let hop = info.protocols.iter().any(|p| p.as_ref() == relay::HOP_PROTOCOL_NAME.as_ref());
                    if info.protocols.iter().any(|p| p.as_ref() == XMBL_KAD_PROTOCOL) {
                        // Every address the peer states, circuit and private ones included (the JS passthroughMapper).
                        // Drop addresses from an earlier run so kad does not hand back stale ports after a restart.
                        let fresh_kad: Vec<Multiaddr> = info.listen_addrs.iter().take(16).cloned().collect();
                        if let Some(prev) = kad_addrs.get(&peer_id) {
                            for old in prev {
                                if !fresh_kad.contains(old) {
                                    swarm.behaviour_mut().kad.remove_address(&peer_id, old);
                                }
                            }
                        }
                        for a in &fresh_kad {
                            swarm.behaviour_mut().kad.add_address(&peer_id, a.clone());
                        }
                        kad_addrs.insert(peer_id, fresh_kad);
                    }
                    let mut live: BTreeSet<Multiaddr> = BTreeSet::new();
                    for a in info.listen_addrs.into_iter().take(16) {
                        if a.iter().any(|p| p == Protocol::P2pCircuit) {
                            continue;
                        }
                        live.insert(if peer_of(&a).is_some() { a } else { a.with(Protocol::P2p(peer_id)) });
                    }
                    identify_addrs.insert(peer_id, live);
                    rebuild_book(peer_id, &mut book, &identify_addrs, &active_dialed);
                    if hop && reserved.is_none() {
                        // Reserve through the address this node reached the relay on, else one the relay listed.
                        let via = book.get(&peer_id).and_then(|set| {
                            set.iter()
                                .find(|a| peer_of(a) == Some(peer_id) && !a.iter().any(|p| p == Protocol::P2pCircuit))
                                .cloned()
                        });
                        if let Some(a) = via {
                            if let Ok(id) = swarm.listen_on(a.with(Protocol::P2pCircuit)) {
                                reserved = Some((peer_id, id));
                            }
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::RoutingUpdated { peer, addresses, .. })) => {
                    discovered(&mut swarm, &mut book, peer, addresses.into_vec());
                    for (target, _) in awaiting.drain() {
                        lookups.insert(swarm.behaviour_mut().kad.get_closest_peers(target), target);
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                    id, result: kad::QueryResult::GetClosestPeers(r), step, ..
                })) => {
                    let peers = match r {
                        Ok(ok) => ok.peers,
                        Err(kad::GetClosestPeersError::Timeout { peers, .. }) => peers,
                    };
                    let target = lookups.get(&id).copied();
                    for p in peers {
                        discovered(&mut swarm, &mut book, p.peer_id, p.addrs);
                    }
                    if let (Some(target), true) = (target, step.last) {
                        lookups.remove(&id);
                        let addrs: Vec<Multiaddr> = book.get(&target).map(|s| s.iter().cloned().collect()).unwrap_or_default();
                        if swarm.is_connected(&target) {
                            for tx in connects.remove(&target).unwrap_or_default() { let _ = tx.send(Ok(())); }
                        } else if addrs.is_empty() {
                            for tx in connects.remove(&target).unwrap_or_default() {
                                let _ = tx.send(Err(format!("{target}: not connected, no address known, and the DHT does not know it")));
                            }
                        } else if let Err(e) = swarm.dial(DialOpts::peer_id(target).addresses(addrs).allocate_new_port().build()) {
                            for tx in connects.remove(&target).unwrap_or_default() { let _ = tx.send(Err(format!("dial {target}: {e}"))); }
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                    let mut by: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
                    for (p, a) in list {
                        if p != me {
                            mdns_found.insert(p);
                        }
                        by.entry(p).or_default().push(a);
                    }
                    for (p, addrs) in by { discovered(&mut swarm, &mut book, p, addrs); }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Autonat(an_ev)) => {
                    let observed = observed_by_peer.values().next().map(|a| a.to_string());
                    let outcome = match an_ev {
                        autonat::Event::OutboundProbe(autonat::OutboundProbeEvent::Response { address, .. }) => {
                            Some(NatProbeOutcome {
                                nat_status: "public".into(),
                                inbound_reachable: true,
                                observed_addr: observed,
                                public_addr: Some(address.to_string()),
                                detail: None,
                            })
                        }
                        autonat::Event::StatusChanged { new: autonat::NatStatus::Public(address), .. } => {
                            Some(NatProbeOutcome {
                                nat_status: "public".into(),
                                inbound_reachable: true,
                                observed_addr: observed,
                                public_addr: Some(address.to_string()),
                                detail: None,
                            })
                        }
                        autonat::Event::StatusChanged { new: autonat::NatStatus::Private, .. } => {
                            Some(NatProbeOutcome {
                                nat_status: "private".into(),
                                inbound_reachable: false,
                                observed_addr: observed,
                                public_addr: None,
                                detail: Some("autonat reported private NAT".into()),
                            })
                        }
                        autonat::Event::OutboundProbe(autonat::OutboundProbeEvent::Error {
                            peer: Some(_),
                            error,
                            ..
                        }) => {
                            let is_dial_err = matches!(
                                error,
                                autonat::OutboundProbeError::Response(autonat::ResponseError::DialError)
                            );
                            Some(NatProbeOutcome {
                                nat_status: if is_dial_err { "private" } else { "unknown" }.into(),
                                inbound_reachable: false,
                                observed_addr: observed,
                                public_addr: None,
                                detail: Some(format!("{error:?}")),
                            })
                        }
                        _ => None,
                    };
                    if let Some(o) = outcome {
                        for tx in nat_waiters.drain(..) {
                            let _ = tx.send(o.clone());
                        }
                    }
                }
                SwarmEvent::ListenerClosed { listener_id, .. } | SwarmEvent::ListenerError { listener_id, .. }
                    if reserved.map(|(_, l)| l) == Some(listener_id) =>
                {
                    // The reservation is gone: the next relay identify reports is reserved on.
                    reserved = None;
                }
                SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, .. } => {
                    if let Some(dialed) = active_dialed.get_mut(&peer_id) {
                        dialed.remove(&connection_id);
                        if dialed.is_empty() {
                            active_dialed.remove(&peer_id);
                        }
                    }
                    if num_established > 0 {
                        // Drop the closed outbound address if another live connection to the peer remains.
                        rebuild_book(peer_id, &mut book, &identify_addrs, &active_dialed);
                    } else if reserved.map(|(r, _)| r) == Some(peer_id) {
                        if let Some((_, l)) = reserved.take() {
                            swarm.remove_listener(l);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_js_http_path_form() {
        let id = PeerId::random();
        let a = parse_addr(&format!(
            "/dns4/relay.example.org/tcp/443/tls/ws/http-path/xmbl-p2p/p2p/{id}"
        ))
        .unwrap();
        let p: Vec<Protocol> = a.iter().collect();
        assert_eq!(
            p,
            vec![
                Protocol::Dns4("relay.example.org".into()),
                Protocol::Tcp(443),
                Protocol::Tls,
                Protocol::Ws("/xmbl-p2p".into()),
                Protocol::P2p(id),
            ]
        );
        let a = parse_addr("/ip4/1.2.3.4/tcp/80/wss/http-path/%2Fa%2Fb").unwrap();
        assert_eq!(a.iter().last(), Some(Protocol::Wss("/a/b".into())));
        assert!(parse_addr("/ip4/1.2.3.4/tcp/80/http-path/x").is_err());
        assert!(parse_addr("/ip4/1.2.3.4/tcp/80/ws/http-path/%zz").is_err());
        assert_eq!(
            parse_addr("/ip4/1.2.3.4/tcp/80/ws").unwrap(),
            "/ip4/1.2.3.4/tcp/80/ws".parse::<Multiaddr>().unwrap()
        );
    }

    #[test]
    fn reads_pem_certificates() {
        let pem = "junk\n-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\naGk=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certs(pem), vec![vec![0, 1, 2, 3], b"hi".to_vec()]);
    }

    #[test]
    fn pubsub_hub_frees_consumed_payloads_and_caps_lagged_bytes() {
        let hub = PubsubHub::default();
        let mut rx_sync = hub.subscribe(Some(HashSet::from(["sync:cube".to_string()])));
        let mut rx_other = hub.subscribe(Some(HashSet::from(["consensus:raw_tx".to_string()])));
        let peer = PeerId::random();

        // Topic filtering: sync:cube does not queue on consensus subscriber.
        hub.send(PubsubMessage {
            topic: "sync:cube".into(),
            from: Some(peer),
            via: peer,
            data: vec![7u8; 256 * 1024],
        });
        assert!(matches!(
            rx_other.try_recv(),
            Err(broadcast_err::TryRecvError::Empty)
        ));

        // Drop-on-consume: once popped and dropped, Arc strong count reaches 0 (Weak dead).
        let msg = rx_sync.try_recv().unwrap();
        let weak = Arc::downgrade(&msg);
        assert_eq!(msg.data.len(), 256 * 1024);
        drop(msg);
        assert!(
            weak.upgrade().is_none(),
            "consumed pubsub message must be freed immediately"
        );

        // Byte cap: flooding 40 MiB into a lagging subscriber caps queued bytes at <= 16 MiB and reports Lagged.
        for _ in 0..40 {
            hub.send(PubsubMessage {
                topic: "sync:cube".into(),
                from: Some(peer),
                via: peer,
                data: vec![1u8; 1024 * 1024],
            });
        }
        let queued_bytes = rx_sync.state.q.lock().unwrap().bytes;
        assert!(
            queued_bytes <= PUBSUB_SUB_MAX_BYTES,
            "queued bytes {queued_bytes} exceeded cap {PUBSUB_SUB_MAX_BYTES}"
        );
        assert!(matches!(
            rx_sync.try_recv(),
            Err(broadcast_err::TryRecvError::Lagged(n)) if n >= 20
        ));
    }

    #[test]
    fn guard_either_drops_mismatched_notify_handler_without_panicking() {
        use futures::task::noop_waker_ref;
        use libp2p::core::upgrade::DeniedUpgrade;
        use libp2p::swarm::behaviour::{DialFailure, ListenFailure};
        use libp2p::swarm::handler::{ConnectionEvent, ConnectionHandlerEvent, SubstreamProtocol};
        use libp2p::swarm::DialError;
        use std::task::{Context, Poll};

        #[derive(Debug)]
        struct StubHandler;
        impl ConnectionHandler for StubHandler {
            type FromBehaviour = u32;
            type ToBehaviour = ();
            type InboundProtocol = DeniedUpgrade;
            type OutboundProtocol = DeniedUpgrade;
            type InboundOpenInfo = ();
            type OutboundOpenInfo = ();

            fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, ()> {
                SubstreamProtocol::new(DeniedUpgrade, ())
            }
            fn on_behaviour_event(&mut self, _event: u32) {}
            fn on_connection_event(
                &mut self,
                _event: ConnectionEvent<
                    Self::InboundProtocol,
                    Self::OutboundProtocol,
                    Self::InboundOpenInfo,
                    Self::OutboundOpenInfo,
                >,
            ) {
            }
            fn poll(
                &mut self,
                _cx: &mut Context<'_>,
            ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), ()>> {
                Poll::Pending
            }
        }

        struct BuggyRelayLike {
            queued: VecDeque<ToSwarm<(), Either<u32, u32>>>,
        }

        impl NetworkBehaviour for BuggyRelayLike {
            type ConnectionHandler = Either<StubHandler, StubHandler>;
            type ToSwarm = ();

            fn handle_established_inbound_connection(
                &mut self,
                _cid: ConnectionId,
                _peer: PeerId,
                _local: &Multiaddr,
                _remote: &Multiaddr,
            ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
                Ok(Either::Left(StubHandler))
            }

            fn handle_established_outbound_connection(
                &mut self,
                _cid: ConnectionId,
                _peer: PeerId,
                addr: &Multiaddr,
                _role: Endpoint,
                _port_use: PortUse,
            ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
                // Mirrors libp2p-relay 0.18.0: relayed outbound gets Either::Right, direct gets Either::Left.
                if addr.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
                    Ok(Either::Right(StubHandler))
                } else {
                    Ok(Either::Left(StubHandler))
                }
            }

            fn on_swarm_event(&mut self, _event: FromSwarm) {}
            fn on_connection_handler_event(
                &mut self,
                _peer: PeerId,
                _cid: ConnectionId,
                _event: THandlerOutEvent<Self>,
            ) {
            }
            fn poll(
                &mut self,
                _cx: &mut Context<'_>,
            ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
                match self.queued.pop_front() {
                    Some(ev) => Poll::Ready(ev),
                    None => Poll::Pending,
                }
            }
        }

        let peer = PeerId::random();
        let relayed_cid = ConnectionId::new_unchecked(1);
        let direct_cid = ConnectionId::new_unchecked(2);
        let denied_out_cid = ConnectionId::new_unchecked(3);
        let denied_in_cid = ConnectionId::new_unchecked(4);
        let relayed_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}/p2p-circuit")
            .parse()
            .unwrap();
        let direct_addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();

        let mut guarded = GuardEither::new(BuggyRelayLike {
            queued: VecDeque::from([
                // Mismatched: Either::Left sent to relayed_cid (whose handler is Either::Right) -> would panic at handler/either.rs:106.
                ToSwarm::NotifyHandler {
                    peer_id: peer,
                    handler: NotifyHandler::One(relayed_cid),
                    event: Either::Left(42),
                },
                // Matching: Either::Left sent to direct_cid (whose handler is Either::Left) -> must pass through.
                ToSwarm::NotifyHandler {
                    peer_id: peer,
                    handler: NotifyHandler::One(direct_cid),
                    event: Either::Left(7),
                },
                // NotifyHandler::Any has no specific ConnectionId -> must pass through unchanged.
                ToSwarm::NotifyHandler {
                    peer_id: peer,
                    handler: NotifyHandler::Any,
                    event: Either::Left(99),
                },
            ]),
        });

        let mut relayed_handler = guarded
            .handle_established_outbound_connection(
                relayed_cid,
                peer,
                &relayed_addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .unwrap();
        let mut direct_handler = guarded
            .handle_established_outbound_connection(
                direct_cid,
                peer,
                &direct_addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .unwrap();
        let _ = guarded
            .handle_established_outbound_connection(
                denied_out_cid,
                peer,
                &direct_addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .unwrap();
        let _ = guarded
            .handle_established_inbound_connection(denied_in_cid, peer, &direct_addr, &direct_addr)
            .unwrap();

        let mut cx = Context::from_waker(noop_waker_ref());
        // Polling skips the mismatched event for relayed_cid and yields only the matching direct_cid event.
        match guarded.poll(&mut cx) {
            Poll::Ready(ToSwarm::NotifyHandler {
                handler: NotifyHandler::One(cid),
                event,
                ..
            }) => {
                assert_eq!(cid, direct_cid);
                assert_eq!(event, Either::Left(7));
                direct_handler.on_behaviour_event(event);
            }
            other => panic!("unexpected poll result: {other:?}"),
        }
        assert_eq!(guarded.dropped, 1);

        // NotifyHandler::Any passes through unchanged.
        match guarded.poll(&mut cx) {
            Poll::Ready(ToSwarm::NotifyHandler {
                handler: NotifyHandler::Any,
                event,
                ..
            }) => {
                assert_eq!(event, Either::Left(99));
            }
            other => panic!("expected NotifyHandler::Any passthrough, got {other:?}"),
        }
        assert_eq!(guarded.dropped, 1);
        assert!(matches!(guarded.poll(&mut cx), Poll::Pending));
        relayed_handler.on_behaviour_event(Either::Right(9));

        // DialFailure & ListenFailure drop entries for denied connections so is_left does not leak.
        assert!(guarded.is_left.contains_key(&denied_out_cid));
        assert!(guarded.is_left.contains_key(&denied_in_cid));
        let dial_err = DialError::Aborted;
        guarded.on_swarm_event(FromSwarm::DialFailure(DialFailure {
            peer_id: Some(peer),
            error: &dial_err,
            connection_id: denied_out_cid,
        }));
        let listen_err = libp2p::swarm::ListenError::Aborted;
        guarded.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
            local_addr: &direct_addr,
            send_back_addr: &direct_addr,
            error: &listen_err,
            connection_id: denied_in_cid,
            peer_id: Some(peer),
        }));
        assert!(!guarded.is_left.contains_key(&denied_out_cid));
        assert!(!guarded.is_left.contains_key(&denied_in_cid));

        // Cap enforcement: recording more than GUARD_EITHER_MAX_CONNS bounds is_left.
        for i in 100..(100 + GUARD_EITHER_MAX_CONNS + 32) {
            guarded.record(ConnectionId::new_unchecked(i), true);
        }
        assert!(guarded.is_left.len() <= GUARD_EITHER_MAX_CONNS);
    }

    #[test]
    fn peer_gossip_queue_caps_and_reconciles_on_wire_drain() {
        assert!(is_no_forward_topic("sync:list"));
        assert!(is_no_forward_topic("sync:cube"));
        assert!(!is_no_forward_topic("sync:digest"));
        assert!(!is_no_forward_topic("consensus:raw_tx"));
        assert!(is_priority_topic("consensus:raw_tx"));
        assert!(is_priority_topic("xmbl:head"));
        assert!(!is_priority_topic("sync:list"));
        assert!(!is_priority_topic("compute:job_request"));

        #[derive(Debug)]
        #[allow(dead_code)]
        enum FakeRpc {
            Publish(usize),
            Forward(usize),
            Subscribe(usize),
            Control(usize),
        }
        #[derive(Debug)]
        #[allow(dead_code)]
        enum FakeHandlerIn {
            Message(FakeRpc),
            JoinedMesh,
            LeftMesh,
        }
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::Message(FakeRpc::Publish(1))),
            GossipEventKind::Publish
        );
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::Message(FakeRpc::Forward(2))),
            GossipEventKind::Forward
        );
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::Message(FakeRpc::Subscribe(3))),
            GossipEventKind::Control
        );
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::Message(FakeRpc::Control(4))),
            GossipEventKind::Control
        );
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::JoinedMesh),
            GossipEventKind::Control
        );
        assert_eq!(
            classify_gossipsub_event(&FakeHandlerIn::LeftMesh),
            GossipEventKind::Control
        );

        let mut pq = PeerGossipQueue::new(1000);
        // Admit 3 bulk messages of 1000 bytes (cap: 4 msgs / 3500 bytes -> 4th bulk exceeds byte cap).
        assert!(pq.try_admit(1000, false, 4, 3500));
        assert!(pq.try_admit(1000, false, 4, 3500));
        assert!(pq.try_admit(1000, false, 4, 3500));
        assert!(!pq.try_admit(1000, false, 4, 3500));
        assert_eq!(pq.in_flight.len(), 3);
        assert_eq!(pq.in_flight_bytes, 3000);
        assert_eq!(pq.dropped_msgs, 1);
        assert_eq!(pq.dropped_bytes, 1000);

        // Priority consensus/head messages are exempt from the bulk queue drop even while full.
        assert!(pq.try_admit(256, true, 4, 3500));
        assert_eq!(pq.in_flight.len(), 4);
        assert_eq!(pq.in_flight_bytes, 3256);
        assert_eq!(pq.dropped_msgs, 1);

        // Wire drains 1500 bytes -> first message completes, second has 500 bytes remaining.
        pq.reconcile(2500);
        assert_eq!(pq.in_flight.len(), 3);
        assert_eq!(pq.in_flight_bytes, 1756);
        // Now another 1000-byte bulk message fits.
        assert!(pq.try_admit(1000, false, 4, 3500));
        assert_eq!(pq.in_flight.len(), 4);
        assert_eq!(pq.in_flight_bytes, 2756);

        // Wire drains past everything -> queue empties cleanly.
        pq.reconcile(10_000);
        assert!(pq.in_flight.is_empty());
        assert_eq!(pq.in_flight_bytes, 0);
    }

    #[test]
    fn no_forward_blocks_sync_list_and_cube_across_three_hop_mesh() {
        use futures::executor::block_on;
        let opts = || NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            ..NodeOptions::default()
        };
        let a = NetNode::start(Keypair::generate_ed25519(), opts()).unwrap();
        let b = NetNode::start(Keypair::generate_ed25519(), opts()).unwrap();
        let c = NetNode::start(Keypair::generate_ed25519(), opts()).unwrap();

        let b_addr = block_on(b.addrs()).unwrap()[0].clone();
        // Line topology: A <-> B <-> C (A and C are NOT directly connected).
        block_on(a.dial(b_addr.clone())).unwrap();
        block_on(c.dial(b_addr)).unwrap();

        for n in [&a, &b, &c] {
            for t in ["sync:digest", "sync:list", "sync:cube"] {
                block_on(n.subscribe(t)).unwrap();
            }
        }
        let mut rx_b = b.messages_for(&["sync:digest", "sync:list", "sync:cube"]);
        let mut rx_c = c.messages_for(&["sync:digest", "sync:list", "sync:cube"]);

        // Wait until B sees both A and C subscribed on all three topics.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let n = block_on(b.topic_peers("sync:list")).unwrap().len();
            let d = block_on(b.topic_peers("sync:digest")).unwrap().len();
            if n >= 2 && d >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Oversized publish (> MAX_PUBSUB_BYTES) is rejected by max_transmit_size.
        assert!(
            block_on(a.publish("sync:digest", vec![b'x'; MAX_PUBSUB_BYTES + 1024])).is_err(),
            "publish past MAX_PUBSUB_BYTES must be rejected"
        );

        block_on(a.publish("sync:list", br#"{"nodeId":"a","cubes":[]}"#.to_vec())).unwrap();
        block_on(a.publish(
            "sync:cube",
            br#"{"nodeId":"a","id":"c1","faces":[]}"#.to_vec(),
        ))
        .unwrap();
        block_on(a.publish(
            "sync:digest",
            br#"{"nodeId":"a","count":0,"digest":"d"}"#.to_vec(),
        ))
        .unwrap();

        // B must receive all three locally.
        let mut b_topics = HashSet::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while b_topics.len() < 3 && std::time::Instant::now() < deadline {
            match rx_b.try_recv() {
                Ok(m) => {
                    b_topics.insert(m.topic.clone());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        assert!(
            b_topics.contains("sync:list"),
            "B missed sync:list: {b_topics:?}"
        );
        assert!(
            b_topics.contains("sync:cube"),
            "B missed sync:cube: {b_topics:?}"
        );
        assert!(
            b_topics.contains("sync:digest"),
            "B missed sync:digest: {b_topics:?}"
        );

        // C must receive sync:digest (forwarded by B) and MUST NOT receive sync:list or sync:cube.
        let mut c_topics = HashSet::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            match rx_c.try_recv() {
                Ok(m) => {
                    c_topics.insert(m.topic.clone());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(30)),
            }
        }
        assert!(
            c_topics.contains("sync:digest"),
            "C must receive forwarded sync:digest: {c_topics:?}"
        );
        assert!(
            !c_topics.contains("sync:list"),
            "B must NEVER forward sync:list over gossip: {c_topics:?}"
        );
        assert!(
            !c_topics.contains("sync:cube"),
            "B must NEVER forward sync:cube over gossip: {c_topics:?}"
        );

        let b_mem = block_on(b.mem_stats()).unwrap();
        assert!(
            b_mem["gossipsub"]["blocked_forward_msgs"].as_u64().unwrap() >= 2,
            "expected blocked_forward_msgs >= 2: {b_mem}"
        );
        assert!(
            b_mem["gossipsub"]["forwarded_msgs"].as_u64().unwrap() >= 1,
            "expected forwarded_msgs >= 1: {b_mem}"
        );
        assert_eq!(
            b_mem["gossipsub"]["max_transmit_size"].as_u64(),
            Some(MAX_PUBSUB_BYTES as u64)
        );

        a.shutdown();
        b.shutdown();
        c.shutdown();
    }
}
