// A JS consensus-gossip peer for the Rust daemon test (tests/daemon.rs): an XNNode and the real ConsensusGossip
// (packages/consensus/src/gossip.js), announcing presence and keeping a peer registry the way packages/core/index.js
// does, driven by one JSON command per stdin line, one JSON answer per stdout line. The first line out is
// { ready, peer, addrs, address }. Listens on 127.0.0.1 only, mDNS off, no WebTorrent swarm (it would reach the
// public DHT). Never started by anything but the test.
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

process.env.XMBL_MDNS = '0';
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { XNNode } = await import(join(root, 'packages/networking/index.js'));
const { ConsensusGossip, everyLivePeerHas } = await import(join(root, 'packages/consensus/src/gossip.js'));

// Every presence message as it arrived, by address, so the test can read fields JS core does not keep.
const rawPresence = new Map();
class Libp2pOnlyGossip extends ConsensusGossip {
  async _initSwarm() {}
  _handleMessage(message) {
    if (message && message.type === 'presence' && message.address) rawPresence.set(message.address, message);
    return super._handleMessage(message);
  }
}

const self = process.env.JS_ADDRESS || 'xmbjs0000000000000000000000000000000000000';
const roles = { validate: true, lead: true, storage: false, compute: false, relay: false };
// JS_LISTEN: comma-separated listen addresses (a /ws one for the WebSocket test); 127.0.0.1 TCP when unset.
const xn = new XNNode({ addresses: (process.env.JS_LISTEN || '/ip4/127.0.0.1/tcp/0').split(','), mdns: false });
await xn.start();
const gossip = new Libp2pOnlyGossip({ xn });
const peerRegistry = new Map();
gossip.on('presence:received', ({ address, publicKey, roles, caps, version, seen }) => {
  if (!address || address === self) return;
  peerRegistry.set(address, { publicKey, roles: roles || {}, caps: caps || [], version: version || null, seen: seen || null, lastSeen: Date.now() });
});
// Extra presence fields the test sets (a JS node states no peerId or multiaddrs; this one can, to lie with them).
let extra = {};
const announce = () => gossip.broadcastPresence({ address: self, publicKey: 'SlMtUEs=', roles, version: '0.1.31', ...extra }).catch(() => {});
xn.on('peer:connected', () => announce());
const timer = setInterval(announce, 4000);

const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
out({ ready: true, peer: xn.getPeerId().toString(), address: self, addrs: xn.getAddresses().map(String).filter((a) => !a.includes('p2p-circuit')) });

let impostor = null;
const heard = [];
const cmds = {
  // Announce someone else's address every second (a second node on the same keystore).
  impersonate: async ({ address, roles: r }) => {
    const send = () => gossip.broadcastPresence({ address, publicKey: 'SU1QT1NUT1I=', roles: r || { lead: true, validate: true }, version: '0.1.31' }).catch(() => {});
    clearInterval(impostor); impostor = setInterval(send, 1000); send(); return true;
  },
  // The validation-leader selection JS core runs over this registry (packages/core/index.js liveLeadsFrom).
  live_leads: async () => {
    const { liveLeadsFrom } = await import(join(root, 'packages/core/index.js'));
    return liveLeadsFrom(peerRegistry, self, null, 20000);
  },
  connect: async ({ addr }) => { await xn.connect(addr); return true; },
  registry: async () => Object.fromEntries(peerRegistry),
  raw_presence: async ({ address }) => rawPresence.get(address) || null,
  set_extra: async ({ fields }) => { extra = fields || {}; announce(); return true; },
  can_batch: async () => everyLivePeerHas(peerRegistry, self, 'batch', 20000),
  // Pubsub as the JS control socket's publish/subscribe use it (XNNode floodsub, JSON payloads); heard messages
  // queue until `heard` takes them.
  sub: async ({ topic }) => { await xn.subscribe(topic); xn.on(`message:${topic}`, (data) => heard.push({ topic, data })); return true; },
  pub: async ({ topic, data }) => { await xn.publish(topic, data); return true; },
  heard: async () => heard.splice(0),
  quit: async () => { setTimeout(async () => { clearInterval(timer); clearInterval(impostor); await xn.stop?.(); process.exit(0); }, 10); return true; },
};

for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch { out({ ok: false, error: 'bad json' }); continue; }
  try { out({ seq: req.seq, ok: true, result: (await cmds[req.cmd](req)) ?? null }); }
  catch (e) { out({ seq: req.seq, ok: false, error: String(e && e.message || e) }); }
}
process.exit(0);
