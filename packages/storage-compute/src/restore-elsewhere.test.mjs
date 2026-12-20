// A BOX RESTORES ON ANOTHER MACHINE FROM WHAT WAS SAVED, NOT FROM THE WRITER'S MEMORY. The writer streams an object
// through 4 storage peers (k=2 m=1) and keeps only JSON.stringify(result) — manifest, signature, publicKey, objectKey
// (base64) and the per-chunk placement records. A second client that shares no object with the first (its own
// XNNode, StorageNode, PlacementService and EncryptedChunkStore) parses that JSON and:
//   1. reads the object back, sha256 identical;
//   2. with one holder stopped, repairs every chunk's record and, with a second holder stopped, still reads it;
//   3. uses the parsed result as {base} for the next generation and uploads only the changed chunks.
// The saved JSON's size per GiB is printed: it is what a restorer must keep for each generation.
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { Identity } from '@xmbl/identity';
import { StorageNode } from './storage-node.js';
import { PlacementService } from './placement.js';
import { EncryptedChunkStore, identitySigner } from './chunk-store.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c, x = '') => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n + (x ? ' — ' + x : '')); } };
const MB = 1024 * 1024;
const dir = mkdtempSync(join(tmpdir(), 'restore-elsewhere-'));
const mk = async (name, o = {}) => { const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] }); await xn.start();
  const st = new StorageNode({ xn, dbPath: join(dir, name), capacity: 2048 * MB, ...o }); await st.ready(); await st.attachNetwork();
  return { xn, st, id: xn.getPeerId().toString(), addr: xn.getAddresses().find((m) => !String(m).includes('p2p-circuit')) }; };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const readAll = async (store, obj) => { const h = createHash('sha256'); let n = 0; for await (const p of store.getStream(obj)) { h.update(p); n += p.length; } return { hex: h.digest('hex'), n }; };

const peers = []; for (let i = 0; i < 5; i++) peers.push(await mk('p' + i, { acceptPeerPuts: true, failureDomain: 'd' + i }));
const owner = await Identity.create();

// ── writer ──
const w = await mk('writer');
for (const p of peers) await w.xn.connect(p.addr);
await new Promise((r) => setTimeout(r, 500));
const wStore = new EncryptedChunkStore({ backend: new PlacementService({ storage: w.st, k: 2, m: 1 }).asBackend(), signer: identitySigner(owner) });
const data = randomBytes(24 * MB);
const put = await wStore.putStream((function* () { for (let o = 0; o < data.length; o += MB) yield data.subarray(o, o + MB); })());
const saved = JSON.stringify({ ...put, objectKey: put.objectKey.toString('base64') });
console.log(`     saved result: ${put.manifest.chunks.length} chunks, ${(saved.length / 1024).toFixed(0)} KiB JSON = ${(saved.length / MB * (1024 / 24)).toFixed(1)} MiB per GiB of object`);
await w.xn.stop();

// ── a different client, from the JSON alone ──
const r = await mk('restorer');
for (const p of peers) await r.xn.connect(p.addr);
await new Promise((res) => setTimeout(res, 500));
const rPlacement = new PlacementService({ storage: r.st, k: 2, m: 1, repairAfterMs: 0 });
const rStore = new EncryptedChunkStore({ backend: rPlacement.asBackend(), signer: identitySigner(owner) });
const obj = JSON.parse(saved);
ok('a fresh client shares no records with the writer', rPlacement.records.size === 0);
let got = await readAll(rStore, obj);
ok('1. the fresh client reads the object from the saved JSON, sha256 identical', got.hex === sha(data) && got.n === data.length);

// Stop the holder of the most shards, repair every record, stop another holder, read again.
const count = new Map(); for (const rec of Object.values(obj.placements)) for (const s of rec.shards) count.set(s.peer, (count.get(s.peer) || 0) + 1);
const byLoad = [...count.entries()].sort((a, b) => b[1] - a[1]).map(([p]) => p);
const stop = async (pid) => { const p = peers.find((x) => x.id === pid); await r.xn.hangUp?.(pid).catch?.(() => {}); await p.xn.stop(); };
await stop(byLoad[0]);
await new Promise((res) => setTimeout(res, 300));
let repaired = 0, failed = 0, unrecoverable = 0;
for (const rec of Object.values(obj.placements)) {
  try { const { report } = await rPlacement.repair(rec, { afterMs: 0 }); repaired += report.repaired.length; failed += report.failed.length; } catch { unrecoverable++; }
}
const stillOnDead = Object.values(obj.placements).reduce((n, rec) => n + rec.shards.filter((s) => s.peer === byLoad[0]).length, 0);
ok(`2a. repair from parsed records re-placed ${repaired} shards off the stopped holder; ${stillOnDead} left on it, ${failed} failed, ${unrecoverable} unrecoverable`,
   repaired === count.get(byLoad[0]) && stillOnDead === 0 && failed === 0 && unrecoverable === 0);
const second = byLoad.find((p) => p !== byLoad[0]);
await stop(second);
got = await readAll(rStore, obj);
ok('2b. with a second holder stopped after repair, the object still reads sha256 identical', got.hex === sha(data));

// Next generation from the parsed result.
const edited = Buffer.from(data); edited.fill(9, 10 * MB, 10 * MB + 200);
const gen2 = await rStore.putStream([edited], { base: obj });
ok(`3. the parsed result as base: ${gen2.stats.uploaded} of ${gen2.stats.chunks} chunks uploaded for a 200-byte edit`, gen2.stats.uploaded >= 1 && gen2.stats.uploaded <= 2);
got = await readAll(rStore, gen2);
ok('3b. the new generation reads back sha256 identical', got.hex === sha(edited));

for (const x of [r, ...peers]) { try { await x.xn.stop(); } catch {} }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
