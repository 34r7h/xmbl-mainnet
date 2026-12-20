import { createLibp2p } from 'libp2p';
import { tcp } from '@libp2p/tcp';
import { webSockets } from '@libp2p/websockets';
import { WebSockets as WsMatcher, WebSocketsSecure as WssMatcher } from '@multiformats/multiaddr-matcher';
import { kadDHT, passthroughMapper } from '@libp2p/kad-dht';
import { floodsub } from '@libp2p/floodsub';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { mdns } from '@libp2p/mdns';
import { identify } from '@libp2p/identify';
import { ping } from '@libp2p/ping';
import { circuitRelayTransport, circuitRelayServer } from '@libp2p/circuit-relay-v2';
import { dcutr } from '@libp2p/dcutr';
import { multiaddr } from '@multiformats/multiaddr';
import { FaultTolerance } from '@libp2p/interface';
import { EventEmitter } from 'events';
import { PeerDiscovery } from './discovery.js';
import { PubSubManager } from './pubsub.js';
import { ConnectionManager } from './connection.js';
import { isPublicMultiaddr } from './addr.js';
import { PeerCache } from './peer-cache.js';
import { plugRandomWalkLeak } from './random-walk-leak.js';
import { peerIdFromString } from '@libp2p/peer-id';
import { isRelayed } from './streams.js';

// The mesh's OWN Kademlia namespace — see the dht service in start(). Exported so a test can hold it.
export const XMBL_KAD_PROTOCOL = '/xmbl/kad/1.0.0';

// @libp2p/websockets' built-in dial/listen filter uses `exactMatch`, which REJECTS any wss multiaddr carrying an
// `/http-path/...` component ("no valid addresses for peer"). That blocks the ONLY way a NAT'd/firewalled node can
// reach a peer when just 443 is open: dialing `/dns4/host/tcp/443/tls/ws/http-path/<nginx-loc>/p2p/<id>` so an nginx
// wss→ws reverse proxy on the shared 443 routes it to the node's ws listener (raw p2p ports are firewalled).
// `WebSocketsSecure.matches` (non-exact) DOES accept the http-path form, and multiaddrToUri already renders it to the
// correct `wss://host/<loc>` URL — so we only need to widen the filter. This wrapper reuses the stock transport and
// relaxes just dialFilter/listenFilter to also admit http-path ws/wss addrs. Scoped to ws addrs (tcp still routes via
// the tcp transport). This is what lets geo-distributed coordinators join the sealing mesh over the one open port.
function wssHttpPathWebSockets(init) {
  const factory = webSockets(init);
  return (components) => {
    const t = factory(components);
    const widen = (mas) => mas.filter(ma =>
      WsMatcher.exactMatch(ma) || WssMatcher.exactMatch(ma) || WssMatcher.matches(ma) || WsMatcher.matches(ma));
    t.dialFilter = widen;
    t.listenFilter = widen;
    return t;
  };
}

export { isPublicMultiaddr } from './addr.js';

// mDNS ON OR OFF. mDNS is LAN multicast, and every node on the segment answers it, so a node a test starts on a
// machine that also runs a live node finds that live node and joins its mesh: the test's peers, gossip and seals
// reach the live chain. `mdns: false` (or true) in the options decides for one node. With no option,
// XMBL_MDNS=0 turns it off for every node in the process; scripts/run-node-tests.mjs sets it for every suite.
// Any other value, or none, keeps it on, as before.
export function mdnsEnabled(options = {}, env = process.env) {
  if (options.mdns !== undefined) return options.mdns !== false;
  return env.XMBL_MDNS !== '0';
}

/**
 * The libp2p dial budgets a node runs with: { dialTimeout, addressDialTimeout } in ms, from the options
 * dialTimeoutMs / addressDialTimeoutMs, else XMBL_DIAL_TIMEOUT_MS / XMBL_ADDRESS_DIAL_TIMEOUT_MS, else null (library
 * defaults). addressDialTimeout never exceeds dialTimeout.
 */
export function dialTimeouts(options = {}, env = process.env) {
  const num = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Math.floor(Number(v)) : undefined);
  const dial = num(options.dialTimeoutMs) ?? num(env.XMBL_DIAL_TIMEOUT_MS);
  let addr = num(options.addressDialTimeoutMs) ?? num(env.XMBL_ADDRESS_DIAL_TIMEOUT_MS);
  if (dial === undefined && addr === undefined) return null;
  if (dial !== undefined && addr !== undefined && addr > dial) addr = dial;
  return { ...(dial !== undefined ? { dialTimeout: dial } : {}), ...(addr !== undefined ? { addressDialTimeout: addr } : {}) };
}

export class XNNode extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = {
      port: options.port || 3000,
      addresses: options.addresses || [],
      ...options
    };
    this.node = null;
    this.started = false;
    this.relayServer = false;
    this.discovery = null;
    this.pubsub = null;
    this.connectionManager = new ConnectionManager(options.connectionManager || {});
  }

  async start() {
    if (this.started) return;

    // ANNOUNCE, NOT JUST LISTEN. A node behind NAT — every cloud box, every laptop — binds 0.0.0.0 and
    // libp2p then advertises the interface addresses it finds: 127.0.0.1 and a private 10./172./192.168.
    // range. Those are the addresses that reach its peerstore and its presence gossip, so every peer in
    // the mesh learns an address it can never dial. Measured on prod 2026-08-21: 0 of 3 live nodes
    // published a single dialable multiaddr, while the ONE peer that connected did so from a bootstrap
    // entry someone had hand-written. Discovery cannot propagate what a node will not say about itself.
    // announce_addrs is that missing sentence — the multiaddr the operator knows is reachable (for this
    // deployment, /dns4/<host>/tcp/443/tls/ws/http-path/xmbl-p2p, since raw p2p ports are firewalled).
    const announce = Array.isArray(this.options.announce) ? this.options.announce.filter(Boolean) : [];
    // CIRCUIT RELAY — the fix for a mesh whose validators sit on separate private networks. Presence gossip
    // reached them (they knew OF each other) but the validation-report gossip did not (no node could DIAL a
    // peer behind another NAT), so every tx stalled at 1/3 and NOTHING SEALED. With relay-v2 every node
    // reserves a slot on the public relay and advertises /…/p2p/<relay>/p2p-circuit/p2p/<self>, which any peer
    // can dial; dcutr then tries to upgrade each relayed link to a direct one (hole punch). The public box
    // runs the relay SERVER (XMBL_RELAY_SERVER=1); everyone runs the client transport + dcutr and listens on
    // /p2p-circuit. This is what carries the validation reports across boxes so quorum forms and cubes seal.
    const listen = this.options.addresses.length > 0
      ? this.options.addresses.slice()
      : [`/ip4/0.0.0.0/tcp/${this.options.port}`];
    if (!listen.includes('/p2p-circuit')) listen.push('/p2p-circuit');   // accept relayed inbound

    // ⛔ ELECT ONLY ON THIS NODE'S OWN ADDRESSES. Measured in prod 2026-09-15: a NAT'd laptop read a relay's
    // public ip out of its own reservation address and elected ITSELF relay server ("[xn] circuit-relay SERVER
    // enabled (self-elected: public address /ip4/173.255.233.69/.../p2p-circuit)" on a box behind 192.168.1.77).
    // A relay address describes the RELAY, never the reserving node, so it can never be evidence about this box.
    const ownAddrs = [...announce, ...listen];
    const publicAddrs = ownAddrs.filter(isPublicMultiaddr);

    const services = {
      identify: identify(),
      // kad-dht declares @libp2p/ping as a required capability — it pings a bucket's least-recently-seen
      // peer before evicting it, so without this libp2p refuses to construct the node at all.
      ping: ping(),
      pubsub: floodsub(),
      dcutr: dcutr(),
      // ⛔ WAN PEER DISCOVERY. `peerDiscovery: [mdns()]` below is LAN multicast and cannot cross the
      // internet, so until 0.1.17 the ONLY way a box outside the local segment was ever found was the
      // one hardcoded address in bootstrap_peers — kadDHT was imported at the top of this file and called zero
      // times. MEASURED 2026-09-20: the box at that one address was re-provisioned onto an ephemeral port
      // under a fresh peer id, every box in the fleet dialled a port nothing listened on, and nothing
      // went red anywhere — the boxes stayed up, kept beaconing and served `current` while the mesh was
      // partitioned. A star topology cannot report its own partition. With a DHT a peer is found by
      // ASKING peers — measured in wan-discovery.test.mjs, where a node resolves another it was never
      // given. How much that decentralises depends on how many boxes reach DHT server mode (below),
      // which is a count nobody has taken on prod yet.
      //
      // A DISTINCT PROTOCOL, not the default. `/ipfs/kad/1.0.0` is the public IPFS DHT: joining it fills
      // the routing table with strangers and puts xmbl lookups in a keyspace shared with everyone.
      //
      // passthroughMapper, not the default address filter. This is a trusted first-party mesh whose
      // NAT'd members are reachable ONLY at a `/p2p-circuit` address through the elected relay, and on
      // sandboxes at private ones; dropping those is dropping most of the fleet.
      //
      // clientMode false — a client answers no queries, so a mesh of clients is as unfindable as no DHT
      // at all. libp2p promotes a node to DHT server once it establishes a publicly dialable address,
      // which is the same evidence the relay self-election above runs on.
      dht: kadDHT({
        protocol: XMBL_KAD_PROTOCOL,
        clientMode: false,
        peerInfoMapper: passthroughMapper,
      }),
    };
    // SELF-ELECTING RELAY SERVER (see isPublicMultiaddr in addr.js). '1' forces on, '0' forces off, and a box
    // that can already be dialed elects itself — so the mesh has a relay the moment one public node exists,
    // instead of the moment somebody remembers to touch a marker file.
    // `relayServer: true` (the node config's roles.relay, via the module manager) forces it on like '1'.
    const forced = process.env.XMBL_RELAY_SERVER === '1' || (process.env.XMBL_RELAY_SERVER !== '0' && this.options.relayServer === true);
    const relayServer = forced
      || (process.env.XMBL_RELAY_SERVER !== '0' && publicAddrs.length > 0);
    this.relayServer = relayServer;   // read by core/modules.js moduleStatus: what ran, not what was asked
    if (relayServer) {
      // The public, dialable box hops traffic for the NAT'd ones. Generous reservation limits — this is a
      // trusted first-party mesh, not an open relay, and starving reservations is what leaves a node undialable.
      // RELAYED BULK DATA. circuit-relay-v2 caps every relayed connection at 128 KiB unless the server says
      // otherwise, which makes a relayed direct stream useless for replication. XMBL_RELAY_DATA_LIMIT (bytes)
      // raises it on a relay that chooses to carry bulk; unset keeps the library default.
      const relayDataLimit = /^\d+$/.test(process.env.XMBL_RELAY_DATA_LIMIT || '') ? BigInt(process.env.XMBL_RELAY_DATA_LIMIT) : undefined;
      services.relay = circuitRelayServer({ reservations: { maxReservations: Infinity, defaultDurationLimit: 10 * 60 * 1000, ...(relayDataLimit ? { defaultDataLimit: relayDataLimit } : {}) } });
      console.log(`[xn] circuit-relay SERVER enabled (${process.env.XMBL_RELAY_SERVER === '1' ? 'forced by XMBL_RELAY_SERVER=1' : forced ? 'roles.relay' : `self-elected: public address ${publicAddrs[0]}`})`);
    }
    this.mdns = mdnsEnabled(this.options);
    if (!this.mdns) console.log(`[xn] mDNS off (${this.options.mdns === false ? 'mdns: false' : 'XMBL_MDNS=0'}): no LAN discovery`);
    const libp2pOptions = {
      addresses: {
        listen,
        ...(announce.length ? { announce } : {}),
      },
      transports: [tcp(), wssHttpPathWebSockets(), circuitRelayTransport({ discoverRelays: 1 })],
      // ⛔ A RESERVATION THAT FAILS MUST NOT KILL THE NODE. libp2p's default FATAL_ALL treats ANY listen
      // address it cannot bind as fatal, and a `/p2p-circuit` listen address succeeds only if a REMOTE box
      // runs a relay server. Measured in prod 2026-09-15: every node died at boot
      // with "Some configured addresses failed to be listened on" and crash-looped through its restart
      // budget — the nodes went from 3 nodes up to 0. NO_FATAL keeps the addresses this node CAN bind and
      // logs the rest, which is the only correct behaviour for an address that is a request to a peer.
      transportManager: { faultTolerance: FaultTolerance.NO_FATAL },
      connectionEncrypters: [noise()],
      streamMuxers: [yamux()],
      // mdns() stays: LAN discovery is not the bug, being LAN-ONLY was. The WAN half is services.dht,
      // which libp2p registers as a discovery source through the peer-discovery symbol it exposes.
      // `mdns: false` exists for tests that must prove a peer was reached over the WAN paths and not the LAN, and
      // XMBL_MDNS=0 for every node a test suite starts (mdnsEnabled above).
      peerDiscovery: this.mdns ? [mdns()] : [],
      services,
    };
    // DIAL BUDGETS. libp2p gives a whole dial 10 s and each address 6 s, which a lossy or long link (a relayed hop,
    // a box on a congested uplink) misses while the peer is perfectly reachable. dialTimeoutMs/addressDialTimeoutMs
    // (or XMBL_DIAL_TIMEOUT_MS / XMBL_ADDRESS_DIAL_TIMEOUT_MS) set them; unset keeps the library defaults.
    const dialBudget = dialTimeouts(this.options);
    if (dialBudget) libp2pOptions.connectionManager = { ...(libp2pOptions.connectionManager || {}), ...dialBudget };
    // A5f: use the persisted node key when provided so peer_id is STABLE across
    // restarts; absent → libp2p mints a fresh key (unchanged default behavior, so
    // existing XNNode callers that pass no privateKey are unaffected).
    if (this.options.privateKey) libp2pOptions.privateKey = this.options.privateKey;
    // start: false, then start() below — so the random-walk leak fix (random-walk-leak.js) is in place BEFORE the
    // circuit-relay transport begins its relay discovery walk. createLibp2p() otherwise starts the node itself,
    // and a walk already running keeps the leaking generator for its whole life.
    this.node = await createLibp2p({ ...libp2pOptions, start: false });
    if (!plugRandomWalkLeak(this.node)) console.warn('[xn] random-walk fix NOT applied: libp2p RandomWalk changed shape — the relay discovery walk runs unpaced and its heap growth unguarded');
    // `peerCache` is a file path (the daemon passes <data_dir>/known-peers.json). Absent → no memory, exactly the
    // pre-0.1.21 behaviour, so existing XNNode callers are unaffected.
    this.peerCache = this.options.peerCache
      ? new PeerCache(this.options.peerCache, { allowPrivate: !!this.options.peerCacheAllowPrivate })
      : null;

    // Initialize managers
    this.discovery = new PeerDiscovery(this);
    this.pubsub = new PubSubManager(this);

    // Event handlers
    // AUTO-DIAL ON DISCOVERY. peerDiscovery (mdns, and kad-dht when enabled) only EMITS peer:discovery — it
    // never dials, so a discovered peer stayed unconnected forever and the mesh only formed via an explicit
    // `connect` op. That is not "discoverable AND connected". Dial every freshly discovered peer once, guarded:
    // skip self, skip peers we already hold a connection to, and de-dupe in-flight dials so a discovery storm
    // cannot open N² dials. A dial failure is normal (peer went away) and must never throw out of the handler.
    //
    // DIAL THE PEER, NOT JUST ITS ADDRESS. mdns hands over addresses without `/p2p/<id>`, and an address with no id
    // is a dial libp2p cannot match to a dial of the same peer already in flight (circuit-relay discovery dials every
    // discovered peer by id). MEASURED 2026-10-09 (relay-election.test.mjs): both dials to one address completed,
    // libp2p aborted the second as "Duplicate multiaddr connection", and that was the connection the far side had
    // just picked for its relay reservation and its DHT ping — the reservation failed with "The connection muxer
    // is \"closed\"", the peer never entered the routing table, and neither was retried.
    this._autoDialing = new Set();
    this.node.addEventListener('peer:discovery', (evt) => {
      this.emit('peer:discovered', evt.detail);
      const id = evt.detail?.id;
      const idStr = id?.toString();
      if (!idStr || idStr === this.node.peerId.toString()) return;
      if (this._autoDialing.has(idStr)) return;
      if (this.connectionManager.getConnection(idStr)) return;
      this._autoDialing.add(idStr);
      const target = (evt.detail.multiaddrs && evt.detail.multiaddrs.length)
        ? evt.detail.multiaddrs.map((m) => (/\/p2p\/[^/]+$/.test(String(m)) ? m : m.encapsulate(`/p2p/${idStr}`)))
        : id;
      Promise.resolve(this.node.dial(target))
        .catch(() => { /* peer unreachable/gone — mdns will re-announce; nothing to do */ })
        .finally(() => this._autoDialing.delete(idStr));
    });

    this.node.addEventListener('peer:connect', (evt) => {
      const peerId = evt.detail.toString();
      this.connectionManager.addConnection(peerId, evt.detail);
      this.emit('peer:connected', evt.detail);
    });

    // REMEMBER WHO WE MET (peer-cache.js). Two sources of an address, both only for a peer we actually hold a
    // connection to: the address WE dialed and reached (proven dialable), and the listen addresses the peer
    // reports through identify (self-reported; public-only unless the cache allows private).
    if (this.peerCache) {
      this.node.addEventListener('connection:open', (evt) => {
        const c = evt.detail;
        if (c?.direction === 'outbound' && c.remotePeer) this.peerCache.record(c.remotePeer.toString(), [c.remoteAddr?.toString()]);
      });
      this.node.addEventListener('peer:identify', (evt) => {
        const d = evt.detail;
        if (d?.peerId) this.peerCache.record(d.peerId.toString(), (d.listenAddrs || []).map(String));
      });
    }

    this.node.addEventListener('peer:disconnect', (evt) => {
      const peerId = evt.detail.toString();
      this.connectionManager.removeConnection(peerId);
      this.emit('peer:disconnected', evt.detail);
    });

    await this.node.start();
    this.started = true;

    // One dialer for every peer this node knows — the ones it met before and the addresses it was given — and no
    // peer in particular (discovery.js join).
    await this.discovery.join({ given: this.options.bootstrap, book: this.peerCache });

    this.emit('started');
  }

  async stop() {
    if (!this.started) return;
    // The join loop outlives a single dial by design; it must not outlive the node.
    this.discovery?.stop?.();
    this.peerCache?.save();
    await this.node.stop();
    this.started = false;
    this.emit('stopped');
  }

  isStarted() {
    return this.started;
  }

  getPeerId() {
    return this.node?.peerId;
  }

  getAddresses() {
    return this.node?.getMultiaddrs() || [];
  }

  async connect(address) {
    if (!this.started) {
      throw new Error('Node must be started before connecting');
    }
    const addr = typeof address === 'string' ? multiaddr(address) : address;
    try {
      const connection = await this.node.dial(addr);
      // Wait a bit for connection to fully establish
      await new Promise(resolve => setTimeout(resolve, 100));
      const peerId = connection.remotePeer.toString();
      this.connectionManager.addConnection(peerId, connection);
      return connection;
    } catch (error) {
      // If connection fails, still try to track it via peer:connect event
      throw error;
    }
  }

  getConnectedPeers() {
    if (!this.node) return [];
    return Array.from(this.node.getPeers());
  }

  async subscribe(topic) {
    if (!this.started) {
      throw new Error('Node must be started before subscribing');
    }
    return await this.pubsub.subscribe(topic);
  }

  async unsubscribe(topic) {
    if (!this.started) return;
    return await this.pubsub.unsubscribe(topic);
  }

  async publish(topic, data) {
    if (!this.started) {
      throw new Error('Node must be started before publishing');
    }
    return await this.pubsub.publish(topic, data);
  }

  isSubscribed(topic) {
    return this.pubsub ? this.pubsub.isSubscribed(topic) : false;
  }

  // ── DIRECT STREAMS (see src/streams.js) ──────────────────────────────────────────────────────────────
  /**
   * Serve `protocol` (e.g. '/microbox/replicate/1.0.0'). `handler(stream, { peer, relayed, connection })` is
   * called for every inbound stream. `allowRelay` (default true) admits streams over a relayed link.
   */
  async handleStream(protocol, handler, { allowRelay = true, maxInboundStreams = 64 } = {}) {
    if (!this.started) throw new Error('Node must be started before handling streams');
    await this.node.handle(protocol, (stream, connection) => {
      const info = { peer: connection.remotePeer.toString(), relayed: isRelayed(connection), connection };
      Promise.resolve().then(() => handler(stream, info)).catch((err) => { try { stream.abort(err); } catch {} });
    }, { runOnLimitedConnection: allowRelay, maxInboundStreams });
  }

  async unhandleStream(protocol) {
    if (this.node) await this.node.unhandle(protocol);
  }

  /**
   * Open a stream to a named peer (peer id string, or a multiaddr ending in /p2p/<id>). Prefers a direct
   * connection; when only a relayed one exists and `allowRelay` is true it uses the relay (dcutr upgrades
   * relayed links to direct ones in the background, so a later stream may be direct). Returns
   * `{ stream, relayed, peer }`. `timeoutMs` bounds the dial and protocol negotiation (combined with `signal`).
   */
  async openStream(peer, protocol, { allowRelay = true, signal, timeoutMs } = {}) {
    if (!this.started) throw new Error('Node must be started before opening streams');
    let target = peer;
    if (typeof peer === 'string') target = peer.startsWith('/') ? multiaddr(peer) : peerIdFromString(peer);
    if (timeoutMs > 0) signal = signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
    const stream = await this.node.dialProtocol(target, protocol, { runOnLimitedConnection: allowRelay, signal });
    const peerStr = typeof peer === 'string' && !peer.startsWith('/') ? peer : String(target.getPeerId?.() ?? target);
    const conn = this.node.getConnections().find((c) => c.streams?.includes?.(stream))
      ?? this.node.getConnections(peerIdFromString(peerStr))[0];
    return { stream, relayed: isRelayed(conn), peer: peerStr };
  }

  /** Is our current link to `peer` direct (true), relayed only (false), or absent (null)? */
  linkKind(peer) {
    const conns = this.node ? this.node.getConnections(peerIdFromString(String(peer))) : [];
    if (!conns.length) return null;
    return conns.some((c) => !isRelayed(c)) ? 'direct' : 'relayed';
  }
}