// A NODE BOOTED FROM ITS CONFIG FILE, NOT FROM A HAND-BUILT CORE CONFIG. The node config (node-config.js) goes
// through toCoreConfig (core-config.js, the mapping bin/xmbl-node.js uses) into XMBLCore, as a deployed node does.
//   1. A config with roles {storage, compute} and none of the new keys boots as 0.1.31 did: no compute slots, any
//      peer may write (storage_writers [] means open), and a second peer's put lands on the holder.
//   2. storage_writers names the writers: a listed peer's put lands, an unlisted peer's put is refused.
//   3. compute_slots.slot_mem_mb > 0 serves /xmbl/compute/1.0.0: the control socket's compute_capacity and xsc report
//      the slots, a peer leases one over the mesh and the lease shows on the socket; compute_lessees fences lessees.
import net from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { XMBLCore } from './index.js';
import { normalizeConfig, validateConfig } from './node-config.js';
import { toCoreConfig } from './core-config.js';
import { createControlServer } from './control-socket.js';
import { ComputeSlots } from '@xmbl/storage-compute';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c, extra = '') => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n + (extra ? ' — ' + extra : '')); } };
const dir = mkdtempSync(join(tmpdir(), 'xmbl-sc-config-'));
const nodes = [];

function boot(name, partial) {
  const cfg = normalizeConfig({
    identity_path: join(dir, name, 'id.json'), data_dir: join(dir, name), listen_addrs: ['/ip4/127.0.0.1/tcp/0'],
    roles: { storage: true, compute: true }, ...partial,
  });
  const v = validateConfig(cfg);
  if (!v.valid) throw new Error(`${name}: ${v.errors.join('; ')}`);
  const core = new XMBLCore({ ...toCoreConfig(cfg, cfg.data_dir), network: { ...toCoreConfig(cfg, cfg.data_dir).network, mdns: false } });
  nodes.push(core);
  return core;
}
const pid = (c) => c.xn.getPeerId().toString();
const link = async (a, b) => { await a.xn.connect(b.xn.getAddresses().find((m) => !String(m).includes('p2p-circuit'))); };
const settle = (ms) => new Promise((r) => setTimeout(r, ms));

// ── 1. defaults ──
const holder = boot('holder', {});
const writerA = boot('writerA', {});
await holder.start(); await writerA.start();
ok('a storage+compute node with no compute_slots boots', holder.xsc._attached === true);
ok('...and has no compute slots', holder.computeSlots === null);
ok('storage_writers [] means any peer may write (writers null)', holder.xsc.writers === null);
await link(writerA, holder); await settle(800);
const before = holder.xsc.shards.size;
const put = await writerA.xsc.pushShard(pid(holder), { index: 1, data: randomBytes(4096) });
ok('a second peer\'s put lands on the holder: shard count +1', holder.xsc.shards.size === before + 1 && holder.xsc.shards.has(put.shardId),
   `${before} -> ${holder.xsc.shards.size}`);

// ── 2. storage_writers ──
const writerB = boot('writerB', {});
await writerB.start();
const fenced = boot('fenced', { storage_writers: [pid(writerA)] });
await fenced.start();
ok('storage_writers maps to the node\'s allowlist', fenced.xsc.writers instanceof Set && fenced.xsc.writers.has(pid(writerA)) && fenced.xsc.writers.size === 1);
await link(writerA, fenced); await link(writerB, fenced); await settle(800);
const f0 = fenced.xsc.shards.size;
await writerA.xsc.pushShard(pid(fenced), { index: 2, data: randomBytes(2048) });
let refused = null;
try { await writerB.xsc.pushShard(pid(fenced), { index: 3, data: randomBytes(2048) }); } catch (e) { refused = e; }
ok('the listed writer\'s put lands, the unlisted writer\'s is refused: count +1 only', fenced.xsc.shards.size === f0 + 1 && refused?.code === 'PEER_REFUSED',
   `${f0} -> ${fenced.xsc.shards.size}, ${refused?.code}`);

// ── 3. compute_slots ──
const slots = boot('slots', { compute_slots: { slot_mem_mb: 16, slot_cpus: 1, reserve_mem_mb: 0, max_slots: 2 }, compute_lessees: [pid(writerA)] });
await slots.start();
ok('compute_slots.slot_mem_mb > 0 builds the node\'s ComputeSlots', slots.computeSlots instanceof ComputeSlots);
const sockPath = join(dir, 'slots.sock');
const server = await createControlServer({ core: slots, config: { roles: { storage: true, compute: true } }, sockPath, statusSnapshot: () => ({}) });
const call = (req) => new Promise((res, rej) => {
  const s = net.connect(sockPath); let b = '';
  s.on('data', (d) => { b += d; const i = b.indexOf('\n'); if (i >= 0) { s.end(); res(JSON.parse(b.slice(0, i))); } });
  s.on('error', rej); s.on('connect', () => s.write(JSON.stringify(req) + '\n'));
});
const cap0 = await call({ op: 'compute_capacity' });
// freeSlots is also bounded by the host's free memory right now, which a test box under load does not control.
const freeBound = (c) => Math.min(c.totalSlots - c.leasedSlots, Math.floor((c.hostFreeMemMb - c.reserveMemMb) / c.slotMemMb));
ok('compute_capacity reports 2 total, 0 leased, 0 leases, free = min(unleased, host free memory / slot)',
   cap0.ok && cap0.totalSlots === 2 && cap0.leasedSlots === 0 && cap0.leases.length === 0 && cap0.freeSlots === Math.max(0, freeBound(cap0)), JSON.stringify(cap0));
await link(writerA, slots); await link(writerB, slots); await settle(800);
const client = new ComputeSlots({ xn: writerA.xn, slotMemMb: 16 });
const lease = await client.leaseOn(pid(slots), { slots: 1, ttlMs: 30000 });
const cap1 = await call({ op: 'compute_capacity' });
ok('a listed peer leases 1 slot over the mesh and the socket shows it: 1 leased, 1 lease held by that peer',
   cap1.leasedSlots === 1 && cap1.leases.length === 1 && cap1.leases[0].lessee === pid(writerA), JSON.stringify(cap1));
const xsc = await call({ op: 'xsc' });
ok('xsc reports the compute slots and the lease', xsc.ok && xsc.compute?.slots?.leases?.length === 1, JSON.stringify(xsc.compute));
let notLessee = null;
try { await new ComputeSlots({ xn: writerB.xn, slotMemMb: 16 }).leaseOn(pid(slots), { slots: 1 }); } catch (e) { notLessee = e; }
const cap2 = await call({ op: 'compute_capacity' });
ok('compute_lessees refuses an unlisted peer: still 1 lease', notLessee !== null && cap2.leases.length === 1, String(notLessee?.message));
await client.releaseOn(pid(slots), lease);
const cap3 = await call({ op: 'compute_capacity' });
ok('release over the mesh frees the slot: 0 leased, 0 leases', cap3.leasedSlots === 0 && cap3.leases.length === 0, JSON.stringify(cap3));
client.close?.();

await new Promise((r) => server.close ? server.close(r) : r());
for (const c of nodes) { try { await c.stop(); } catch {} }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
