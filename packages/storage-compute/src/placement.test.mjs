// PLACEMENT AND REPAIR, BY OUTCOME. Nine real libp2p nodes: one origin, eight storage peers in eight failure
// domains. An object is placed as k=4 + m=2 Reed-Solomon shards on six distinct peers in six distinct domains,
// read back byte-identical with two holders dead, repaired onto spare peers, then read back again after two
// MORE of the original holders die — four losses total, which only works if repair really re-placed the shards.
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { StorageNode } from './storage-node.js';
import { PlacementService } from './placement.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const dir = mkdtempSync(join(tmpdir(), 'xsc-place-'));

async function mkNode(name, opts = {}) {
  const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
  await xn.start();
  const st = new StorageNode({ xn, dbPath: join(dir, name), capacity: 64 * 1024 * 1024, ...opts });
  await st.ready(); await st.attachNetwork();
  return { name, xn, st, id: xn.getPeerId().toString() };
}
const origin = await mkNode('origin');
const peers = [];
for (let i = 0; i < 8; i++) peers.push(await mkNode(`p${i}`, { acceptPeerPuts: true, failureDomain: `rack-${i}` }));
for (const p of peers) await origin.xn.connect(p.xn.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
const byId = new Map(peers.map((p) => [p.id, p]));

let clock = 1_000_000;
const svc = new PlacementService({ storage: origin.st, k: 4, m: 2, repairAfterMs: 60_000, now: () => clock });
const data = randomBytes(5 * 1024 * 1024 + 123);
const rec = await svc.put('obj-1', data);
const holders = rec.shards.map((s) => s.peer);
ok('put: 6 shards on 6 distinct peers', new Set(holders).size === 6);
ok('put: 6 distinct failure domains', new Set(rec.shards.map((s) => s.domain)).size === 6);
ok('put: every holder really has its shard', (await Promise.all(rec.shards.map((s) => byId.get(s.peer).st.shards.has(s.shardId)))).every(Boolean));
ok('get: byte-identical with all holders up', sha(await svc.get(rec)) === sha(data));

// Kill two holders (one data, one parity).
const dead1 = [rec.shards[0].peer, rec.shards[5].peer];
for (const id of dead1) await byId.get(id).xn.stop();
ok('get: byte-identical with 2 of 6 holders dead', sha(await svc.get(rec)) === sha(data));

// Repair before T elapses moves nothing; after T it re-places exactly the two lost shards.
let { report } = await svc.repair(rec);
ok(`repair before T: ${report.missing} missing noticed, nothing moved`, report.missing === 2 && report.repaired.length === 0 && rec.epoch === 1);
clock += 61_000;
({ report } = await svc.repair(rec));
ok(`repair after T: 2 shards re-placed (${report.repaired.map((r) => r.i).join(',')})`, report.repaired.length === 2 && rec.epoch === 2);
ok('repair: new holders are fresh live peers, still 6 distinct', new Set(rec.shards.map((s) => s.peer)).size === 6 && rec.shards.every((s) => !dead1.includes(s.peer)));
ok('repair: still 6 distinct failure domains', new Set(rec.shards.map((s) => s.domain)).size === 6);

// Two MORE original holders die — four of the original six are now gone.
const dead2 = rec.shards.filter((s) => holders.includes(s.peer)).slice(0, 2).map((s) => s.peer);
for (const id of dead2) await byId.get(id).xn.stop();
ok('get: byte-identical after 4 of the original 6 holders died (repair made it survivable)', sha(await svc.get(rec)) === sha(data));

// Losing more than m of the CURRENT set is refused, never answered with wrong bytes.
let refused = false;
try {
  const r2 = JSON.parse(JSON.stringify(rec));
  for (const s of r2.shards.slice(0, 3)) s.peer = dead1[0];
  await svc.get(r2);
} catch (e) { refused = /unrecoverable/.test(e.message); }
ok('get: more than m losses throws "unrecoverable"', refused);

for (const n of [origin, ...peers]) { try { await n.xn.stop(); } catch {} try { await n.st.db?.close?.(); } catch {} }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
