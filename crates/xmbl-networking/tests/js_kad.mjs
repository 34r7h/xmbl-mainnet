// A JS XNNode for the Rust discovery test (tests/discovery.rs): the real node, kad-dht on /xmbl/kad/1.0.0, mDNS off,
// listening on 127.0.0.1 only. One JSON command per stdin line, one JSON answer per stdout line; the first line out
// is { ready, peer, addrs }. Never started by anything but the test.
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

process.env.XMBL_MDNS = '0';
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { XNNode } = await import(join(root, 'packages/networking/index.js'));
const { peerIdFromString } = await import('@libp2p/peer-id');

const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'], mdns: false });
await xn.start();
const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
out({ ready: true, peer: xn.getPeerId().toString(), addrs: xn.getAddresses().map(String).filter((a) => !a.includes('p2p-circuit')) });

const cmds = {
  connect: async ({ addr }) => { await xn.connect(addr); return true; },
  peers: async () => xn.node.getPeers().map(String),
  // Peer routing through the DHT alone: the addresses the DHT gives for a peer this node was never given.
  find: async ({ peer }) => (await xn.node.peerRouting.findPeer(peerIdFromString(peer), { signal: AbortSignal.timeout(10000) })).multiaddrs.map(String),
  quit: async () => { setTimeout(async () => { await xn.stop?.(); process.exit(0); }, 10); return true; },
};
for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch { out({ ok: false, error: 'bad json' }); continue; }
  try { out({ ok: true, result: (await cmds[req.cmd](req)) ?? null }); }
  catch (e) { out({ ok: false, error: String(e && e.message || e) }); }
}
process.exit(0);
