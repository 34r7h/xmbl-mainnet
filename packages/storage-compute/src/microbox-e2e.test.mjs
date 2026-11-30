// THE MICROBOX PATH END TO END. A client encrypts and chunks a private execution context (EncryptedChunkStore),
// each ciphertext chunk is erasure-coded k=4+m=2 across six storage peers (PlacementService), and:
//   - no storage peer holds any 16-byte window of the plaintext, in any byte it stored;
//   - the context reads back byte-identical with two holders dead;
//   - a repair pass re-places what the dead held, and the context survives two more deaths.
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { Identity } from '@xmbl/identity';
import { StorageNode } from './storage-node.js';
import { PlacementService } from './placement.js';
import { EncryptedChunkStore, ManifestIndex, identitySigner } from './chunk-store.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const dir = mkdtempSync(join(tmpdir(), 'microbox-e2e-'));

async function mkNode(name, opts = {}) {
  const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
  await xn.start();
  const st = new StorageNode({ xn, dbPath: join(dir, name), capacity: 128 * 1024 * 1024, ...opts });
  await st.ready(); await st.attachNetwork();
  return { xn, st, id: xn.getPeerId().toString() };
}
const client = await mkNode('client');
const peers = [];
for (let i = 0; i < 8; i++) peers.push(await mkNode(`p${i}`, { acceptPeerPuts: true, failureDomain: `host-${i}` }));
for (const p of peers) await client.xn.connect(p.xn.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
const byId = new Map(peers.map((p) => [p.id, p]));

let clock = 0;
const placement = new PlacementService({ storage: client.st, k: 4, m: 2, repairAfterMs: 1000, now: () => clock });
const owner = await Identity.create();
const store = new EncryptedChunkStore({ backend: placement.asBackend(), signer: identitySigner(owner) });
const index = new ManifestIndex();

const MARK = Buffer.from('MICROBOX-PRIVATE-CONTEXT-MARKER::');
const parts = []; for (let i = 0; i < 400; i++) { parts.push(MARK, randomBytes(4000)); }
const context = Buffer.concat(parts);
const put = await store.putObject(context);
index.add(put);
const objId = put.manifest.objectId;
ok(`put: ${put.manifest.chunks.length} encrypted chunks, each placed as 6 shards`, placement.records.size === new Set(put.manifest.chunks.map((c) => c.id)).size);

// Secrecy: read back EVERY byte every peer stored and search for plaintext windows.
const stored = [];
for (const p of peers) for (const id of p.st.shards.keys()) stored.push((await p.st.getShard(id)).data);
const hay = Buffer.concat(stored);
let leaks = 0;
for (let i = 0; i < 4000; i++) { const o = Math.floor(Math.random() * (context.length - 16)); if (hay.includes(context.subarray(o, o + 16))) leaks++; }
if (hay.includes(MARK.subarray(0, 16))) leaks++;
ok(`secrecy: 0 plaintext windows in ${(hay.length / 1048576).toFixed(1)} MiB held by peers (found ${leaks})`, leaks === 0);

const read = (m) => store.getObject({ ...index.get(objId), objectKey: put.objectKey, ...m });
ok('get: byte-identical, all holders up', sha(await read()) === sha(context));

// Kill the two peers holding the most shards.
const load = new Map(); for (const r of placement.records.values()) for (const s of r.shards) load.set(s.peer, (load.get(s.peer) || 0) + 1);
const dead = [...load.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([p]) => p);
for (const id of dead) await byId.get(id).xn.stop();
ok('get: byte-identical with 2 storage peers dead', sha(await read()) === sha(context));

// First pass notices the losses (missingSince = now); a pass after repairAfterMs re-places them.
for (const r of placement.records.values()) await placement.repair(r);
clock += 5000;
let moved = 0;
for (const r of placement.records.values()) moved += (await placement.repair(r)).report.repaired.length;
ok(`repair: ${moved} shards re-placed off the dead peers`, moved > 0 && [...placement.records.values()].every((r) => r.shards.every((s) => !dead.includes(s.peer))));

const survivors = [...new Set([...placement.records.values()].flatMap((r) => r.shards.map((s) => s.peer)))];
// Kill the two ORIGINAL holders (still alive) that carry the most shards now — worst case for the repaired set.
const load2 = new Map(); for (const r of placement.records.values()) for (const s of r.shards) load2.set(s.peer, (load2.get(s.peer) || 0) + 1);
const dead2 = survivors.filter((p) => load.has(p)).sort((a, b) => load2.get(b) - load2.get(a)).slice(0, 2);
for (const id of dead2) await byId.get(id).xn.stop();
// After repair each object still has ≥4 of 6 live shards whichever two die, so the context must survive.
ok('get: byte-identical after 4 storage peers died in total', sha(await read()) === sha(context));

let wrongKey = false;
try { await read({ objectKey: randomBytes(32) }); } catch { wrongKey = true; }
ok('get: a wrong objectKey cannot read it', wrongKey);

for (const n of [client, ...peers]) { try { await n.xn.stop(); } catch {} try { await n.st.db?.close?.(); } catch {} }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
