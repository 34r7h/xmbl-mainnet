// STREAMING PUT AND GET, FOR OBJECTS THAT DO NOT FIT IN MEMORY. putObject took the whole plaintext as one Buffer and
// getObject returned one: a multi-GB snapshot sat in RAM at ~2× its size (measured: a 256 MB put peaked 498 MB over
// baseline). putStream/getStream cut, encrypt and move chunks as they flow, with a bounded window.
//   1. chunkCDCStream cuts exactly the chunks chunkCDC cuts, whatever the input piece sizes.
//   2. putStream and putObject agree: same chunk ids for the same key, and either reads back through the other.
//   3. a base taken from putObject makes putStream upload only the changed chunks.
//   4. memory: a 1 GiB object streamed from a generator through 3 storage peers grows the client's RSS by a bounded
//      amount (not ~the object), and getStream reads it back with matching sha256 and bounded RSS.
//   5. a corrupted chunk makes getStream throw; a put whose backend refuses stops and rejects.
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { Identity } from '@xmbl/identity';
import { StorageNode } from './storage-node.js';
import { PlacementService } from './placement.js';
import { EncryptedChunkStore, identitySigner, chunkCDC, chunkCDCStream } from './chunk-store.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c, x = '') => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n + (x ? ' — ' + x : '')); } };
const MB = 1024 * 1024;
const sha = () => createHash('sha256');
const collect = async (gen) => { const parts = []; for await (const p of gen) parts.push(p); return Buffer.concat(parts); };
const owner = await Identity.create();
const signer = identitySigner(owner);

// ── 1. chunker equivalence ──
{
  const data = randomBytes(3 * MB + 12345);
  const want = chunkCDC(data).map((c) => createHash('sha256').update(c).digest('hex'));
  for (const step of [1000, 65536, 300000, 1 << 20, data.length]) {
    const pieces = []; for (let o = 0; o < data.length; o += step) pieces.push(data.subarray(o, o + step));
    const got = []; for await (const c of chunkCDCStream(pieces)) got.push(createHash('sha256').update(c).digest('hex'));
    ok(`chunkCDCStream in ${step}-byte pieces cuts the same ${want.length} chunks as chunkCDC`, got.length === want.length && got.every((h, i) => h === want[i]), `${got.length} vs ${want.length}`);
  }
}

// ── 2 & 3 & 5 in memory ──
{
  const blobs = new Map();
  const backend = { put: async (id, b) => { blobs.set(id, Buffer.from(b)); }, get: async (id) => blobs.get(id) };
  const store = new EncryptedChunkStore({ backend, signer });
  const data = randomBytes(2 * MB);
  const a = await store.putObject(data);
  const pieces = []; for (let o = 0; o < data.length; o += 77777) pieces.push(data.subarray(o, o + 77777));
  const b = await store.putStream(pieces, { base: a });
  ok('putStream over the same bytes with putObject\'s key: same chunk ids, 0 uploaded', b.manifest.chunks.map((c) => c.id).join() === a.manifest.chunks.map((c) => c.id).join() && b.stats.uploaded === 0, JSON.stringify(b.stats));
  ok('getStream reads a putObject object byte-identical', Buffer.compare(await collect(store.getStream(a)), data) === 0);
  ok('getObject reads a putStream object byte-identical', Buffer.compare(await store.getObject(b), data) === 0);
  const edited = Buffer.from(data); edited.fill(7, MB, MB + 100);
  const c = await store.putStream((async function* () { yield edited.subarray(0, MB / 2); yield edited.subarray(MB / 2); })(), { base: a });
  ok(`a 100-byte edit re-uploads only the chunks it touched (${c.stats.uploaded} of ${c.stats.chunks})`, c.stats.uploaded >= 1 && c.stats.uploaded <= 2 && c.stats.reused === c.stats.chunks - c.stats.uploaded);
  const zeros = await store.putStream((function* () { for (let i = 0; i < 64; i++) yield Buffer.alloc(MB); })());
  ok(`64 MiB of zeros: ${zeros.stats.chunks} chunks, ${zeros.stats.uploaded} uploaded (repeats are uploaded once)`, zeros.stats.uploaded <= 2 && zeros.manifest.size === 64 * MB);
  ok('getStream of the zeros reads 64 MiB of zeros', (await collect(store.getStream(zeros))).equals(Buffer.alloc(64 * MB)));
  const victim = c.manifest.chunks[0].id; const good = blobs.get(victim); const bad = Buffer.from(good); bad[10] ^= 1; blobs.set(victim, bad);
  let thrown = null; try { await collect(store.getStream(c)); } catch (e) { thrown = e; }
  ok('a corrupted chunk makes getStream throw an integrity error', /integrity/.test(String(thrown?.message)), String(thrown?.message));
  blobs.set(victim, good);
  let reads = 0;
  const refusing = new EncryptedChunkStore({ backend: { put: async () => { throw new Error('refused'); }, get: async () => null }, signer, tries: 2, backoffMs: 1 });
  thrown = null;
  try { await refusing.putStream((function* () { for (let i = 0; i < 1000; i++) { reads++; yield randomBytes(MB); } })()); } catch (e) { thrown = e; }
  ok(`a refusing backend rejects the put and the read stops early (${reads} of 1000 MiB read)`, thrown?.message === 'refused' && reads < 50, `${thrown?.message}, ${reads}`);
}

// ── 4. 1 GiB through 3 storage peers ──
{
  const dir = mkdtempSync(join(tmpdir(), 'chunk-stream-'));
  const mk = async (name, o = {}) => { const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] }); await xn.start();
    const st = new StorageNode({ xn, dbPath: join(dir, name), capacity: 8 * 1024 * MB, ...o }); await st.ready(); await st.attachNetwork(); return { xn, st }; };
  const client = await mk('c');
  const peers = []; for (let i = 0; i < 3; i++) peers.push(await mk('p' + i, { acceptPeerPuts: true, failureDomain: 'd' + i }));
  for (const p of peers) await client.xn.connect(p.xn.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
  await new Promise((r) => setTimeout(r, 500));
  const placement = new PlacementService({ storage: client.st, k: 2, m: 1 });
  const store = new EncryptedChunkStore({ backend: placement.asBackend(), signer });
  const SIZE = 1024 * MB;
  const seed = randomBytes(MB);
  // Pseudo-random 1 GiB without holding it: each MiB is the seed xor'd with its index, so no two MiB repeat.
  const gen = function* () { for (let i = 0; i < SIZE / MB; i++) { const b = Buffer.from(seed); b.writeUInt32BE(i, 0); b.writeUInt32BE(i * 2654435761 >>> 0, MB / 2); yield b; } };
  const hIn = sha(); for (const b of gen()) hIn.update(b);
  const want = hIn.digest('hex');
  global.gc?.();
  const base = process.memoryUsage().rss;
  let peak = base; const tick = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 25);
  let t = Date.now();
  const put = await store.putStream(gen());
  const putSec = (Date.now() - t) / 1000, putPeak = peak - base;
  global.gc?.();
  const base2 = process.memoryUsage().rss; peak = base2;
  t = Date.now();
  const hOut = sha(); let n = 0;
  for await (const p of store.getStream(put)) { hOut.update(p); n += p.length; }
  const getSec = (Date.now() - t) / 1000, getPeak = peak - base2;
  clearInterval(tick);
  console.log(`     1 GiB, ${put.manifest.chunks.length} chunks: put ${putSec}s (${(1024 / putSec).toFixed(0)} MB/s), RSS +${Math.round(putPeak / MB)} MB; get ${getSec}s (${(1024 / getSec).toFixed(0)} MB/s), RSS +${Math.round(getPeak / MB)} MB — client and 3 peers in one process`);
  ok('1 GiB streamed in and out: sha256 matches', hOut.digest('hex') === want && n === SIZE);
  ok(`putStream of 1 GiB grew RSS by ${Math.round(putPeak / MB)} MB, under 400 MB`, putPeak < 400 * MB);
  ok(`getStream of 1 GiB grew RSS by ${Math.round(getPeak / MB)} MB, under 400 MB`, getPeak < 400 * MB);
  for (const x of [client, ...peers]) { try { await x.st.close?.(); await x.xn.stop(); } catch {} }
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
