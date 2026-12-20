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

class Libp2pOnlyGossip extends ConsensusGossip { async _initSwarm() {} }

const self = process.env.JS_ADDRESS || 'xmbjs0000000000000000000000000000000000000';
const roles = { validate: true, lead: true, storage: false, compute: false, relay: false };
const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'], mdns: false });
await xn.start();
const gossip = new Libp2pOnlyGossip({ xn });
const peerRegistry = new Map();
gossip.on('presence:received', ({ address, publicKey, roles, caps, version, seen }) => {
  if (!address || address === self) return;
  peerRegistry.set(address, { publicKey, roles: roles || {}, caps: caps || [], version: version || null, seen: seen || null, lastSeen: Date.now() });
});
const announce = () => gossip.broadcastPresence({ address: self, publicKey: 'SlMtUEs=', roles, version: '0.1.31' }).catch(() => {});
xn.on('peer:connected', () => announce());
const timer = setInterval(announce, 4000);

const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
out({ ready: true, peer: xn.getPeerId().toString(), address: self, addrs: xn.getAddresses().map(String).filter((a) => !a.includes('p2p-circuit')) });

const cmds = {
  connect: async ({ addr }) => { await xn.connect(addr); return true; },
  registry: async () => Object.fromEntries(peerRegistry),
  can_batch: async () => everyLivePeerHas(peerRegistry, self, 'batch', 20000),
  quit: async () => { setTimeout(async () => { clearInterval(timer); await xn.stop?.(); process.exit(0); }, 10); return true; },
};

for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch { out({ ok: false, error: 'bad json' }); continue; }
  try { out({ seq: req.seq, ok: true, result: (await cmds[req.cmd](req)) ?? null }); }
  catch (e) { out({ seq: req.seq, ok: false, error: String(e && e.message || e) }); }
}
process.exit(0);
