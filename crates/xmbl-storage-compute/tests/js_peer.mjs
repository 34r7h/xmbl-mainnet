// A JS xmbl peer for the Rust interop tests (tests/interop.rs): an XNNode with a StorageNode (in memory, or LevelDB at
// $JS_DB; accepts peer
// puts) and ComputeSlots (a fixed fake host), driven by one JSON command per stdin line, one JSON answer per stdout
// line. The first line out is { ready, peer, addrs }. Never started by anything but the test; it listens on 127.0.0.1
// only, with mDNS off.
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

process.env.XMBL_MDNS = '0';
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { XNNode } = await import(join(root, 'packages/networking/index.js'));
const { StorageNode } = await import(join(root, 'packages/storage-compute/src/storage-node.js'));
const { ComputeSlots } = await import(join(root, 'packages/storage-compute/src/compute-slots.js'));

const GB = 1024 ** 3;
const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'], mdns: false });
const storage = new StorageNode({ xn, ...(process.env.JS_DB ? { dbPath: process.env.JS_DB } : { volatile: true }), capacity: 512 * 1024 * 1024, acceptPeerPuts: true, failureDomain: process.env.JS_DOMAIN || null });
const slots = new ComputeSlots({ xn, slotMemMb: 1024, slotCpus: 1, reserveMemMb: 0, sweepMs: 0,
  host: { totalmem: () => 8 * GB, freemem: () => 8 * GB, cpus: () => 4 } });
await xn.start();
await storage.ready();
await storage.attachNetwork();
await slots.attachNetwork();

const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
out({ ready: true, peer: xn.getPeerId().toString(), addrs: xn.getAddresses().map(String).filter((a) => !a.includes('p2p-circuit')) });

const b64 = (b) => Buffer.from(b).toString('base64');
const cmds = {
  connect: async ({ addr }) => { await xn.connect(addr); return true; },
  count: async () => storage.shards.size,
  local: async () => [...storage.shards.keys()].sort(),
  store: async ({ index, data }) => storage.storeShard({ index, data: Buffer.from(data, 'base64') }),
  get_local: async ({ id }) => { const s = await storage.getShard(id); return { index: s.index, data: b64(s.data) }; },
  push: async ({ peer, index, data, ref, meta }) => (await storage.pushShard(peer, { ...(meta || {}), index, data: Buffer.from(data, 'base64') }, { ref })).shardId,
  fetch: async ({ peer, id }) => { const s = await storage.fetchShard(peer, id); return { index: s.index, data: b64(s.data) }; },
  unref: async ({ peer, id, ref }) => storage.unrefShard(peer, id, { ref }),
  list: async ({ peer, ref }) => storage.listPeerShards(peer, { ref }),
  stat: async ({ peer }) => storage.peerStat(peer),
  has: async ({ peer, id }) => storage.peerHasShard(peer, id),
  probe: async ({ peer, id, data }) => storage.probePeer(peer, id, Buffer.from(data, 'base64')),
  cap: async ({ peer }) => slots.peerCapacity(peer),
  lease: async ({ peer, slots: n, ttlMs }) => slots.leaseOn(peer, { slots: n, ttlMs }),
  renew: async ({ peer, lease, ttlMs }) => slots.renewOn(peer, lease, { ttlMs }),
  release: async ({ peer, lease }) => slots.releaseOn(peer, lease),
  find: async ({ peers, slots: n }) => slots.findCapacity(peers, { slots: n }),
  leases: async () => slots.leases(),
  quit: async () => { setTimeout(async () => { slots.close(); await xn.stop?.(); process.exit(0); }, 10); return true; },
};

for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  let req;
  try { req = JSON.parse(line); } catch (e) { out({ ok: false, error: 'bad json' }); continue; }
  try { out({ seq: req.seq, ok: true, result: (await cmds[req.cmd](req)) ?? null }); }
  catch (e) { out({ seq: req.seq, ok: false, error: String(e && e.message || e), code: e && e.code || null }); }
}
process.exit(0);
