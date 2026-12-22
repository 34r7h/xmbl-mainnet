//! Raw protocol stream behaviour for [`crate::net::NetNode`].
//!
//! Replaces `libp2p-stream 0.2.0-alpha` while keeping the exact [`Control`] and [`IncomingStreams`] API so every
//! caller compiles unchanged. `libp2p-stream 0.2.0-alpha` backs each accepted protocol with a zero-buffer
//! `mpsc::channel(0)` and delivers inbound streams via `try_send`, silently dropping (yamux-resetting) any inbound
//! stream that arrives before the accept loop drains the previous one. Under concurrent callers (e.g. a node's
//! background repairer and a client reading from the same holder), dropped inbound streams reset healthy substreams
//! and trip the caller's peer breaker.
//!
//! Inbound queues here use an unbounded channel per accepted protocol so burst arrivals are never dropped; the queue
//! stays bounded in practice because every transport sets yamux `max_num_streams` ([`MAX_YAMUX_STREAMS`]), capping
//! total concurrent open substreams per connection. Outbound [`Control::open_stream`] retains backpressure via a
//! zero-buffer channel (`send().await`, never dropping).

use futures::{
    channel::{mpsc as futures_mpsc, oneshot},
    SinkExt as _, StreamExt as _,
};
use libp2p::core::{
    transport::PortUse, Endpoint, InboundUpgrade, Multiaddr, OutboundUpgrade, UpgradeInfo,
};
use libp2p::identity::PeerId;
use libp2p::swarm::{
    self,
    behaviour::ConnectionEstablished,
    dial_opts::{DialOpts, PeerCondition},
    handler::{ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound},
    ConnectionClosed, ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId,
    DialError, DialFailure, FromSwarm, NetworkBehaviour, Stream, StreamProtocol, SubstreamProtocol,
    THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use std::{
    collections::{hash_map::Entry, HashMap},
    convert::Infallible,
    fmt,
    future::{ready, Ready},
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
};
use tokio::sync::mpsc as tokio_mpsc;

/// Concurrent open substream cap enforced on every yamux transport (`TCP`, `WebSocket`, and circuit relay).
/// Inbound protocol queues are unbounded only because yamux enforces this cap per connection.
pub const MAX_YAMUX_STREAMS: usize = 512;

/// A protocol is already registered with [`Control::accept`].
#[derive(Debug)]
pub struct AlreadyRegistered;

impl fmt::Display for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The protocol is already registered")
    }
}

impl std::error::Error for AlreadyRegistered {}

/// Errors while opening a new outbound stream.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenStreamError {
    /// The remote peer does not support the requested protocol.
    UnsupportedProtocol(StreamProtocol),
    /// IO error during dial or protocol negotiation.
    Io(io::Error),
}

impl From<io::Error> for OpenStreamError {
    fn from(v: io::Error) -> Self {
        Self::Io(v)
    }
}

impl fmt::Display for OpenStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenStreamError::UnsupportedProtocol(p) => {
                write!(f, "failed to open stream: remote peer does not support {p}")
            }
            OpenStreamError::Io(e) => write!(f, "failed to open stream: io error: {e}"),
        }
    }
}

impl std::error::Error for OpenStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::UnsupportedProtocol(_) => None,
        }
    }
}

struct NewStream {
    protocol: StreamProtocol,
    sender: oneshot::Sender<Result<Stream, OpenStreamError>>,
}

struct Shared {
    /// Accepted inbound protocols -> unbounded sender to [`IncomingStreams`].
    /// Unbounded is safe because yamux enforces [`MAX_YAMUX_STREAMS`] concurrent substreams per connection.
    inbound: HashMap<StreamProtocol, tokio_mpsc::UnboundedSender<(PeerId, Stream)>>,
    connections: HashMap<ConnectionId, PeerId>,
    /// Bounded (`channel(0)`) outbound request channels per connection, preserving `open_stream` backpressure.
    senders: HashMap<ConnectionId, futures_mpsc::Sender<NewStream>>,
    pending_channels: HashMap<
        PeerId,
        (
            futures_mpsc::Sender<NewStream>,
            futures_mpsc::Receiver<NewStream>,
        ),
    >,
    dial_sender: tokio_mpsc::UnboundedSender<PeerId>,
    pick_rr: usize,
}

impl Shared {
    fn new(dial_sender: tokio_mpsc::UnboundedSender<PeerId>) -> Self {
        Self {
            inbound: HashMap::new(),
            connections: HashMap::new(),
            senders: HashMap::new(),
            pending_channels: HashMap::new(),
            dial_sender,
            pick_rr: 0,
        }
    }

    fn lock(shared: &Arc<Mutex<Shared>>) -> MutexGuard<'_, Shared> {
        shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn accept(&mut self, protocol: StreamProtocol) -> Result<IncomingStreams, AlreadyRegistered> {
        if self.inbound.contains_key(&protocol) {
            return Err(AlreadyRegistered);
        }
        // Unbounded per-protocol queue; yamux's MAX_YAMUX_STREAMS bounds in-flight substreams per connection.
        let (sender, receiver) = tokio_mpsc::unbounded_channel();
        self.inbound.insert(protocol, sender);
        Ok(IncomingStreams { receiver })
    }

    fn supported_inbound_protocols(&mut self) -> Vec<StreamProtocol> {
        self.inbound.retain(|_, sender| !sender.is_closed());
        self.inbound.keys().cloned().collect()
    }

    fn on_inbound_stream(&mut self, remote: PeerId, stream: Stream, protocol: StreamProtocol) {
        if let Entry::Occupied(entry) = self.inbound.entry(protocol) {
            if entry.get().send((remote, stream)).is_err() {
                entry.remove();
            }
        }
    }

    fn on_connection_established(&mut self, conn: ConnectionId, peer: PeerId) {
        self.connections.insert(conn, peer);
    }

    fn on_connection_closed(&mut self, conn: ConnectionId) {
        self.connections.remove(&conn);
        self.senders.remove(&conn);
    }

    fn on_dial_failure(&mut self, peer: PeerId, reason: String) {
        let Some((_, mut receiver)) = self.pending_channels.remove(&peer) else {
            return;
        };
        while let Ok(new_stream) = receiver.try_recv() {
            let _ = new_stream
                .sender
                .send(Err(OpenStreamError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    reason.clone(),
                ))));
        }
    }

    fn sender(&mut self, peer: PeerId) -> futures_mpsc::Sender<NewStream> {
        let conns: Vec<ConnectionId> = self
            .connections
            .iter()
            .filter_map(|(c, p)| (*p == peer).then_some(*c))
            .collect();
        if !conns.is_empty() {
            let idx = self.pick_rr % conns.len();
            self.pick_rr = self.pick_rr.wrapping_add(1);
            if let Some(sender) = self.senders.get(&conns[idx]) {
                return sender.clone();
            }
        }
        let (sender, _) = self
            .pending_channels
            .entry(peer)
            .or_insert_with(|| futures_mpsc::channel(0));
        let _ = self.dial_sender.send(peer);
        sender.clone()
    }

    fn receiver(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
    ) -> futures_mpsc::Receiver<NewStream> {
        if let Some((sender, receiver)) = self.pending_channels.remove(&peer) {
            self.senders.insert(connection, sender);
            return receiver;
        }
        let (sender, receiver) = futures_mpsc::channel(0);
        self.senders.insert(connection, sender);
        receiver
    }
}

/// Network behaviour for opening and accepting raw protocol streams.
pub struct Behaviour {
    shared: Arc<Mutex<Shared>>,
    dial_receiver: tokio_mpsc::UnboundedReceiver<PeerId>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self::new()
    }
}

impl Behaviour {
    pub fn new() -> Self {
        let (dial_sender, dial_receiver) = tokio_mpsc::unbounded_channel();
        Self {
            shared: Arc::new(Mutex::new(Shared::new(dial_sender))),
            dial_receiver,
        }
    }

    /// Obtain a new [`Control`] handle for opening streams and registering inbound protocols.
    pub fn new_control(&self) -> Control {
        Control {
            shared: self.shared.clone(),
        }
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = ();

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let receiver = Shared::lock(&self.shared).receiver(peer, connection_id);
        Ok(Handler::new(peer, self.shared.clone(), receiver))
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let receiver = Shared::lock(&self.shared).receiver(peer, connection_id);
        Ok(Handler::new(peer, self.shared.clone(), receiver))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            }) => Shared::lock(&self.shared).on_connection_established(connection_id, peer_id),
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                Shared::lock(&self.shared).on_connection_closed(connection_id)
            }
            FromSwarm::DialFailure(DialFailure {
                peer_id: Some(peer_id),
                error:
                    error @ (DialError::Transport(_)
                    | DialError::Denied { .. }
                    | DialError::NoAddresses
                    | DialError::WrongPeerId { .. }),
                ..
            }) => Shared::lock(&self.shared).on_dial_failure(peer_id, error.to_string()),
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Poll::Ready(Some(peer)) = self.dial_receiver.poll_recv(cx) {
            return Poll::Ready(ToSwarm::Dial {
                opts: DialOpts::peer_id(peer)
                    .condition(PeerCondition::DisconnectedAndNotDialing)
                    .build(),
            });
        }
        Poll::Pending
    }
}

/// Control handle for opening outbound streams and accepting inbound protocols.
#[derive(Clone)]
pub struct Control {
    shared: Arc<Mutex<Shared>>,
}

impl Control {
    /// Open a new outbound stream for `protocol` to `peer`, preserving backpressure (`send().await`, never dropping).
    pub async fn open_stream(
        &mut self,
        peer: PeerId,
        protocol: StreamProtocol,
    ) -> Result<Stream, OpenStreamError> {
        let mut new_stream_sender = Shared::lock(&self.shared).sender(peer);
        let (sender, receiver) = oneshot::channel();
        new_stream_sender
            .send(NewStream { protocol, sender })
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))?;
        let stream = receiver
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))??;
        Ok(stream)
    }

    /// Register `protocol` to accept inbound streams. Drop the returned [`IncomingStreams`] to stop accepting.
    pub fn accept(
        &mut self,
        protocol: StreamProtocol,
    ) -> Result<IncomingStreams, AlreadyRegistered> {
        Shared::lock(&self.shared).accept(protocol)
    }
}

/// Stream of accepted inbound `(PeerId, Stream)` pairs for a registered protocol.
#[must_use = "Streams do nothing unless polled."]
pub struct IncomingStreams {
    receiver: tokio_mpsc::UnboundedReceiver<(PeerId, Stream)>,
}

impl futures::Stream for IncomingStreams {
    type Item = (PeerId, Stream);

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_recv(cx)
    }
}

/// Per-connection handler negotiating inbound and outbound raw protocol streams.
pub struct Handler {
    remote: PeerId,
    shared: Arc<Mutex<Shared>>,
    receiver: futures_mpsc::Receiver<NewStream>,
    pending_upgrade: Option<(
        StreamProtocol,
        oneshot::Sender<Result<Stream, OpenStreamError>>,
    )>,
}

impl Handler {
    fn new(
        remote: PeerId,
        shared: Arc<Mutex<Shared>>,
        receiver: futures_mpsc::Receiver<NewStream>,
    ) -> Self {
        Self {
            remote,
            shared,
            receiver,
            pending_upgrade: None,
        }
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Infallible;
    type InboundProtocol = Upgrade;
    type OutboundProtocol = Upgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        SubstreamProtocol::new(
            Upgrade {
                supported_protocols: Shared::lock(&self.shared).supported_inbound_protocols(),
            },
            (),
        )
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<
        ConnectionHandlerEvent<Self::OutboundProtocol, Self::OutboundOpenInfo, Self::ToBehaviour>,
    > {
        if self.pending_upgrade.is_some() {
            return Poll::Pending;
        }
        if let Poll::Ready(Some(new_stream)) = self.receiver.poll_next_unpin(cx) {
            self.pending_upgrade = Some((new_stream.protocol.clone(), new_stream.sender));
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(
                    Upgrade {
                        supported_protocols: vec![new_stream.protocol],
                    },
                    (),
                ),
            });
        }
        Poll::Pending
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        match event {}
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound {
                protocol: (stream, protocol),
                info: (),
            }) => {
                Shared::lock(&self.shared).on_inbound_stream(self.remote, stream, protocol);
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol: (stream, actual_protocol),
                info: (),
            }) => {
                let Some((expected_protocol, sender)) = self.pending_upgrade.take() else {
                    debug_assert!(
                        false,
                        "negotiated an outbound stream without a back channel"
                    );
                    return;
                };
                debug_assert_eq!(expected_protocol, actual_protocol);
                let _ = sender.send(Ok(stream));
            }
            ConnectionEvent::DialUpgradeError(DialUpgradeError { error, info: () }) => {
                let Some((p, sender)) = self.pending_upgrade.take() else {
                    debug_assert!(false, "received DialUpgradeError without a back channel");
                    return;
                };
                let error = match error {
                    swarm::StreamUpgradeError::Timeout => {
                        OpenStreamError::Io(io::Error::from(io::ErrorKind::TimedOut))
                    }
                    swarm::StreamUpgradeError::Apply(v) => match v {},
                    swarm::StreamUpgradeError::NegotiationFailed => {
                        OpenStreamError::UnsupportedProtocol(p)
                    }
                    swarm::StreamUpgradeError::Io(io_err) => OpenStreamError::Io(io_err),
                };
                let _ = sender.send(Err(error));
            }
            _ => {}
        }
    }
}

/// Pass-through protocol upgrade selecting one of `supported_protocols`.
pub struct Upgrade {
    supported_protocols: Vec<StreamProtocol>,
}

impl UpgradeInfo for Upgrade {
    type Info = StreamProtocol;
    type InfoIter = std::vec::IntoIter<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.supported_protocols.clone().into_iter()
    }
}

impl InboundUpgrade<Stream> for Upgrade {
    type Output = (Stream, StreamProtocol);
    type Error = Infallible;
    type Future = Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: Stream, info: Self::Info) -> Self::Future {
        ready(Ok((socket, info)))
    }
}

impl OutboundUpgrade<Stream> for Upgrade {
    type Output = (Stream, StreamProtocol);
    type Error = Infallible;
    type Future = Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: Stream, info: Self::Info) -> Self::Future {
        ready(Ok((socket, info)))
    }
}
