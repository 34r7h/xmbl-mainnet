// WHAT A DISTRIBUTED-VM CONSUMER NEEDS FROM STORAGE, BY OUTCOME. Real libp2p nodes on loopback.
//   1. a peer that never answers rejects within the call deadline, and the next call to it fails fast;
//   2. a writer can drop what it stored: the holder's shard count goes back to 0 and its bytes are freed;
//      a shard held under two refs (two generations, or two writers) survives until the last ref goes;
//   3. a holder with a writer list refuses every other peer (put, unref, list) and stores nothing from it;
//   4. an incremental put of a lightly changed object uploads a small fraction of its chunks and reads back exact;
//   5. a preferred peer holds a shard of every chunk; a repeat placement re-uses cached peer stats;
//   6. dropping an old generation while keeping the live one frees only what the live one does not use.
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { Identity } from '@xmbl/identity';
import { StorageNode, SHARD_PROTOCOL } from './storage-node.js';
import { PlacementService } from './placement.js';
import { EncryptedChunkStore, identitySigner } from './chunk-store.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const dir = mkdtempSync(join(tmpdir(), 'xsc-upgrades-'));
const addr = (xn) => xn.getAddresses().find((m) => !String(m).includes('p2p-circuit'));

async function mkNode(name, opts = {}) {
  const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
  await xn.start();
  const st = new StorageNode({ xn, dbPath: join(dir, name), capacity: 256 * 1024 * 1024, ...opts });
  await st.ready(); await st.attachNetwork();
  return { xn, st, id: xn.getPeerId().toString() };
}
const nodes = [];
const A = await mkNode('a', { callTimeoutMs: 1500, downForMs: 60000 });
nodes.push(A);

// ── 1. DEADLINE + CIRCUIT BREAKER ──
const hungXn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
await hungXn.start();
const held = [];
await hungXn.handleStream(SHARD_PROTOCOL, (stream) => { held.push(stream); /* read nothing, answer nothing */ });
await A.xn.connect(addr(hungXn));
const hungId = hungXn.getPeerId().toString();
let t0 = performance.now();
let err1 = null;
try { await A.st.peerStat(hungId); } catch (e) { err1 = e; }
const waited = performance.now() - t0;
ok(`deadline: a hung peer rejects with SHARD_TIMEOUT in ${waited.toFixed(0)} ms (deadline 1500)`, err1?.code === 'SHARD_TIMEOUT' && waited < 2500);
t0 = performance.now();
let err2 = null;
try { await A.st.peerStat(hungId); } catch (e) { err2 = e; }
const fast = performance.now() - t0;
ok(`breaker: the next call to it fails fast with PEER_DOWN in ${fast.toFixed(1)} ms`, err2?.code === 'PEER_DOWN' && fast < 50);
ok('breaker: the down peer is listed', A.st.downPeers().some((d) => d.peer === hungId));
A.st.markPeerUp(hungId);
await hungXn.stop();
let err3 = null;
t0 = performance.now();
try { await A.st.peerStat(hungId); } catch (e) { err3 = e; }
ok(`breaker: a stopped peer fails within the deadline (${(performance.now() - t0).toFixed(0)} ms) and is marked down`, !!err3 && performance.now() - t0 < 2500 && !!A.st.peerDown(hungId));

// ── 2. UNREF / DELETE, BOUND TO THE WRITER ──
const B = await mkNode('b', { acceptPeerPuts: true });
const D = await mkNode('d');
nodes.push(B, D);
await A.xn.connect(addr(B.xn)); await D.xn.connect(addr(B.xn));
const shards = Array.from({ length: 20 }, (_, i) => ({ index: i, data: randomBytes(64 * 1024) }));
const ids = [];
for (const s of shards) ids.push((await A.st.pushShard(B.id, s, { ref: 'gen1' })).shardId);
ok(`put: B holds 20 shards, ${B.st.used} bytes`, B.st.shards.size === 20 && B.st.used === 20 * 64 * 1024);
await A.st.pushShard(B.id, shards[0], { ref: 'gen1' });
ok('put: the same shard twice is one shard, charged once', B.st.shards.size === 20 && B.st.used === 20 * 64 * 1024);
const listed = await A.st.listPeerShards(B.id, { ref: 'gen1', limit: 7 });
let all = [...listed.shards]; let cur = listed.next;
while (cur) { const pg = await A.st.listPeerShards(B.id, { ref: 'gen1', after: cur, limit: 7 }); all.push(...pg.shards); cur = pg.next; }
ok(`list: A sees its 20 shards on B over ${Math.ceil(20 / 7)} pages`, all.length === 20 && new Set(all.map((s) => s.shardId)).size === 20);
ok('list: D sees none of A\'s shards', (await D.st.listPeerShards(B.id).catch(() => ({ shards: ['err'] }))).shards.length === 0);
await A.st.pushShard(B.id, shards[1], { ref: 'gen2' });
const u1 = await A.st.unrefShard(B.id, ids[1], { ref: 'gen1' });
ok('refs: a shard under gen1+gen2 survives dropping gen1', u1.deleted === false && u1.refs === 1 && B.st.shards.has(ids[1]));
await D.st.pushShard(B.id, shards[2], { ref: 'd-own' });
const uD = await D.st.unrefShard(B.id, ids[3]);
ok('refs: D cannot drop a shard only A holds', uD.deleted === false && B.st.shards.has(ids[3]));
for (const id of ids) await A.st.unrefShard(B.id, id);
ok(`delete: after A drops every ref, B holds 1 shard (D's ref on one of them), used ${B.st.used}`, B.st.shards.size === 1 && B.st.shards.has(ids[2]) && B.st.used === 64 * 1024);
await D.st.unrefShard(B.id, ids[2], { ref: 'd-own' });
ok(`delete: B shard count 0, used 0 (count ${B.st.shards.size}, used ${B.st.used})`, B.st.shards.size === 0 && B.st.used === 0);
const restarted = new StorageNode({ dbPath: join(dir, 'b-restart'), capacity: 1 << 20 });
await restarted.ready();
await restarted.storeShard(shards[5], null, { writer: 'w1', ref: 'x' });
await restarted.storeShard(shards[5], null, { writer: 'w2', ref: 'y' });
await restarted.db.close();
const again = new StorageNode({ dbPath: join(dir, 'b-restart'), capacity: 1 << 20 });
await again.ready();
const sid5 = [...again.shards.keys()][0];
const r1 = await again.unrefLocal(sid5, { writer: 'w1' });
ok('refs: survive a restart (w2 still holds after w1 drops)', r1.deleted === false && r1.refs === 1 && again.used === 64 * 1024);
await again.unrefLocal(sid5, { writer: 'w2' });
ok('refs: last ref gone after restart → 0 shards, 0 used', again.shards.size === 0 && again.used === 0);
await again.db.close();

// ── 3. WRITER ALLOWLIST ──
B.st.setWriters([A.id]);
let refused = null;
try { await D.st.pushShard(B.id, shards[9], { ref: 'x' }); } catch (e) { refused = e; }
ok('writers: an unlisted peer\'s put is refused and nothing is stored', /not an allowed writer/.test(refused?.message) && B.st.shards.size === 0);
await A.st.pushShard(B.id, shards[9], { ref: 'x' });
let refusedU = null;
try { await D.st.unrefShard(B.id, ids[9]); } catch (e) { refusedU = e; }
ok('writers: an unlisted peer\'s unref is refused and the shard stays', /not an allowed writer/.test(refusedU?.message) && B.st.shards.size === 1);
let refusedL = null;
try { await D.st.listPeerShards(B.id); } catch (e) { refusedL = e; }
ok('writers: an unlisted peer cannot list', /not an allowed writer/.test(refusedL?.message));
ok('writers: a refusal does not mark the holder down', !D.st.peerDown(B.id));
await A.st.unrefShard(B.id, ids[9]);
B.st.setWriters(null);

// ── 4/5/6. INCREMENTAL GENERATIONS OVER PLACEMENT, PREFER, STAT CACHE, DROP ──
const holders = [];
for (let i = 0; i < 7; i++) holders.push(await mkNode(`h${i}`, { acceptPeerPuts: true, failureDomain: `host-${i}` }));
nodes.push(...holders);
const C = await mkNode('client');
nodes.push(C);
for (const h of holders) await C.xn.connect(addr(h.xn));
const hub = holders[6];
const placement = new PlacementService({ storage: C.st, k: 4, m: 2, prefer: [hub.id], statCacheMs: 60000 });
const owner = await Identity.create();
const store = new EncryptedChunkStore({ backend: placement.asBackend(), signer: identitySigner(owner), concurrency: 6 });
// Seeded, not random: a 4 KiB edit leaves 1 new FastCDC chunk on most inputs but up to 4 on about 1 in 200 (a cut
// inside the edit shifts the next ones until they resync), so random bytes made the bound below fail at random.
const seeded = (tag, n) => {
  const out = Buffer.alloc(n);
  for (let i = 0, off = 0; off < n; i++, off += 32) createHash('sha256').update(`${tag}|${i}`).digest().copy(out, off);
  return out;
};
const img = seeded('storage-upgrades-img', 6 * 1024 * 1024);
const statsBefore = holders.reduce((a, h) => a + (h.st.opsServed.stat || 0), 0);
const g1 = await store.putObject(img, { ref: 'box-1' });
const statCalls = holders.reduce((a, h) => a + (h.st.opsServed.stat || 0), 0) - statsBefore;
ok(`stat cache: ${g1.stats.uploaded} chunk placements asked ${statCalls} stats (≤ 1 per holder)`, statCalls <= holders.length);
const recs = Object.values(g1.placements);
ok(`prefer: the hub holds a shard of all ${recs.length} chunks`, recs.length === g1.stats.uploaded && recs.every((r) => r.shards.some((s) => s.peer === hub.id)));
const img2 = Buffer.from(img);
seeded('storage-upgrades-edit', 4096).copy(img2, 3 * 1024 * 1024);
const g2 = await store.putObject(img2, { base: g1, ref: 'box-1' });
ok(`incremental: ${g2.stats.uploaded} of ${g2.stats.chunks} chunks uploaded, ${g2.stats.reused} reused`, g2.stats.uploaded <= 3 && g2.stats.reused >= g2.stats.chunks - 3 && g2.stats.uploaded + g2.stats.reused === g2.stats.unique);
ok('incremental: the new generation reads back byte-identical', sha(await store.getObject(g2)) === sha(img2));
ok('incremental: the old generation still reads back byte-identical', sha(await store.getObject(g1)) === sha(img));
const count = () => holders.reduce((a, h) => a + h.st.shards.size, 0);
const g2Shards = Object.values(g2.placements).reduce((a, r) => a + r.shards.length, 0);
const before = count();
const d1 = await store.dropObject(g1, { keep: [g2] });
ok(`drop: dropping gen1 (keeping gen2) dropped ${d1.dropped} chunks; holders went ${before} → ${count()} shards = gen2's ${g2Shards}`, count() === g2Shards);
ok('drop: gen2 still reads back byte-identical', sha(await store.getObject(g2)) === sha(img2));
await store.dropObject(g2);
ok(`drop: after dropping gen2 the holders hold ${count()} shards, ${holders.reduce((a, h) => a + h.st.used, 0)} bytes`, count() === 0 && holders.every((h) => h.st.used === 0));

for (const n of nodes) { await n.xn.stop(); await n.st.db?.close?.(); }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
