// THE ENCRYPTED CHUNK STORE — every claim below is checked by BYTE COMPARISON, against the REAL MAYO signer
// from @xmbl/identity (no mock): round trips are byte-identical, an insertion moves at most two chunks, the
// backend never receives a 16-byte window of plaintext or the objectKey, tampering is caught, and the same
// plaintext under two objects shares no chunk id.
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Identity } from '@xmbl/identity';
import { chunkCDC, EncryptedChunkStore, ManifestIndex, StorageNodeBackend, identitySigner, canonicalJSON } from './chunk-store.js';
import { StorageNode } from './storage-node.js';

let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const rejects = async (p, re) => { try { await p; return false; } catch (e) { return re ? re.test(e.message) : true; } };
const hex = (b) => createHash('sha256').update(b).digest('hex');
// Deterministic pseudo-random bytes (AES-256-CTR keystream under sha256(seed)) so the CDC test is reproducible.
const seeded = (seed, n) => {
  const c = createCipheriv('aes-256-ctr', createHash('sha256').update(seed).digest(), Buffer.alloc(16));
  return Buffer.concat([c.update(Buffer.alloc(n)), c.final()]);
};

// A backend that RECORDS every byte it is given, and stores copies so tests can tamper with them.
class RecordingBackend {
  constructor() { this.map = new Map(); this.received = []; }
  async put(id, bytes) { const copy = Buffer.from(bytes); this.received.push(Buffer.from(bytes)); this.map.set(id, copy); }
  async get(id) { const v = this.map.get(id); if (!v) throw new Error('not found ' + id); return v; }
  haystack() { return Buffer.concat(this.received); }
}

const identity = await Identity.create();
const signer = identitySigner(identity);
const other = await Identity.create();

// ── 1. ROUND TRIP ──
{
  const backend = new RecordingBackend();
  const store = new EncryptedChunkStore({ backend, signer });
  for (const [label, n] of [['0 B', 0], ['1 B', 1], ['100 KB', 100 * 1024], ['5 MB', 5 * 1024 * 1024]]) {
    const pt = randomBytes(n);
    const put = await store.putObject(pt);
    const back = await store.getObject(put);
    ok(`round trip ${label}: byte-identical (${put.manifest.chunks.length} chunks)`,
      Buffer.isBuffer(back) && back.length === n && Buffer.compare(back, pt) === 0);
  }
  ok('0 B chunks to [] and 1 B to one chunk', chunkCDC(Buffer.alloc(0)).length === 0 && chunkCDC(Buffer.alloc(1)).length === 1);
  const big = seeded('sizes', 3 * 1024 * 1024);
  const cs = chunkCDC(big);
  ok('every chunk respects min/max and they concatenate to the input',
    cs.slice(0, -1).every((c) => c.length >= 16 * 1024 && c.length <= 256 * 1024)
      && Buffer.compare(Buffer.concat(cs), big) === 0);
  ok('chunking is deterministic', cs.map(hex).join() === chunkCDC(Buffer.from(big)).map(hex).join());
}

// ── 2. CDC STABILITY UNDER A 1-BYTE INSERTION ──
{
  const buf = seeded('xmbl-cdc-stability', 4 * 1024 * 1024);
  const mid = buf.length >> 1;
  const ins = Buffer.concat([buf.subarray(0, mid), Buffer.from([0x5a]), buf.subarray(mid)]);
  const a = chunkCDC(buf).map(hex), b = chunkCDC(ins).map(hex);
  const A = new Set(a);
  const changed = b.filter((x) => !A.has(x)).length;
  console.log(`     cdc: original ${a.length} chunks, after insert ${b.length} chunks, ${changed} new chunk ids not in original`);
  ok('a 1-byte insertion in the middle of 4 MB changes at most 2 chunk ids', changed <= 2);
}

// ── 3. PLAINTEXT SECRECY ──
{
  const backend = new RecordingBackend();
  const store = new EncryptedChunkStore({ backend, signer });
  const MARKER = Buffer.from('<<XMBL-MICROBOX-SECRET-MARKER-0xDEADBEEF>>');
  const pt = randomBytes(2 * 1024 * 1024);
  const markerOffsets = [];
  for (let off = 1000; off + MARKER.length <= pt.length; off += 4096) { MARKER.copy(pt, off); markerOffsets.push(off); }
  // A long run of repeated markers too, so whole chunks of identical plaintext exist.
  const run = Buffer.concat(Array(2000).fill(MARKER));
  run.copy(pt, 700 * 1024);
  for (let off = 700 * 1024; off + MARKER.length <= 700 * 1024 + run.length; off += MARKER.length) markerOffsets.push(off);

  const put = await store.putObject(pt);
  const hay = backend.haystack();
  const needles = new Map();
  for (let i = 0; i < 10000; i++) {
    const o = Math.floor(Math.random() * (pt.length - 16));
    needles.set(pt.subarray(o, o + 16).toString('hex'), o);
  }
  for (const o of markerOffsets) {
    for (const d of [0, 8, 20]) needles.set(pt.subarray(o + d, o + d + 16).toString('hex'), o + d);
  }
  let found = 0;
  for (const k of needles.keys()) if (hay.indexOf(Buffer.from(k, 'hex')) !== -1) found++;
  console.log(`     secrecy: ${needles.size} distinct 16-byte plaintext windows (${markerOffsets.length} marker occurrences) searched in ${hay.length} backend bytes, ${found} found`);
  ok('NO 16-byte plaintext window appears in any byte the backend received', found === 0);
  ok('the marker string itself never reaches the backend', hay.indexOf(MARKER) === -1);
  ok('the objectKey never reaches the backend', hay.indexOf(put.objectKey) === -1);
  ok('the backend received only ciphertext blobs whose sha256 is their id',
    [...backend.map].every(([id, b]) => hex(b) === id));

  const mj = JSON.stringify(put.manifest);
  const ptHashes = chunkCDC(pt).map(hex);
  ok('manifest JSON contains no per-chunk plaintext sha256', ptHashes.every((h) => !mj.includes(h)));
  ok('manifest JSON contains no whole-object plaintext sha256', !mj.includes(hex(pt)));
  ok('manifest JSON contains no objectKey (hex or base64)',
    !mj.includes(put.objectKey.toString('hex')) && !mj.includes(put.objectKey.toString('base64')));
  ok('2 MB secrecy object still round-trips', Buffer.compare(await store.getObject(put), pt) === 0);
}

// ── 3b. CONVERGENCE INSIDE ONE OBJECT (dedupe) ──
{
  const backend = new RecordingBackend();
  const store = new EncryptedChunkStore({ backend, signer });
  const block = seeded('repeated-block', 400 * 1024);
  const pt = Buffer.concat([block, block, block]);
  const put = await store.putObject(pt);
  const unique = new Set(put.manifest.chunks.map((c) => c.id)).size;
  console.log(`     dedupe: ${put.manifest.chunks.length} chunks, ${unique} unique, ${backend.received.length} puts`);
  ok('repeated identical chunks inside one object are stored once',
    unique < put.manifest.chunks.length && backend.received.length === unique && backend.map.size === unique);
  ok('deduped object round-trips', Buffer.compare(await store.getObject(put), pt) === 0);
}

// ── 4. TAMPERING ──
{
  const backend = new RecordingBackend();
  const store = new EncryptedChunkStore({ backend, signer });
  const pt = randomBytes(300 * 1024);
  const put = await store.putObject(pt);

  const victim = put.manifest.chunks[1].id;
  backend.map.get(victim)[100] ^= 0x01;
  ok('flipping one byte of a stored blob → /integrity/', await rejects(store.getObject(put), /integrity/));
  backend.map.get(victim)[100] ^= 0x01;
  ok('restored blob reads again', Buffer.compare(await store.getObject(put), pt) === 0);

  ok('altered manifest size → /signature/',
    await rejects(store.getObject({ ...put, manifest: { ...put.manifest, size: put.manifest.size + 1 } }), /signature/));
  ok('altered chunk id → /signature/', await rejects(store.getObject({ ...put,
    manifest: { ...put.manifest, chunks: put.manifest.chunks.map((c, i) => (i ? c : { ...c, id: '00'.repeat(32) })) } }), /signature/));
  ok("another identity's public key → /signature/",
    await rejects(store.getObject({ ...put, publicKey: other.publicKey }), /signature/));
  ok('wrong objectKey → decryption throws', await rejects(store.getObject({ ...put, objectKey: randomBytes(32) }), /decrypt/));
}

// ── 5. NO CROSS-KEY CONVERGENCE ──
{
  const backend = new RecordingBackend();
  const store = new EncryptedChunkStore({ backend, signer });
  const pt = seeded('same-plaintext', 600 * 1024);
  const a = await store.putObject(pt), b = await store.putObject(pt);
  const A = new Set(a.manifest.chunks.map((c) => c.id));
  const shared = b.manifest.chunks.filter((c) => A.has(c.id)).length;
  console.log(`     convergence: ${a.manifest.chunks.length} + ${b.manifest.chunks.length} chunks, ${shared} shared ids`);
  ok('two objects with identical plaintext share NO chunk id', shared === 0 && a.manifest.chunks.length > 1);
  ok('and the encrypted indexes differ', a.manifest.encryptedIndex !== b.manifest.encryptedIndex);
}

// ── MANIFEST INDEX ──
{
  const store = new EncryptedChunkStore({ backend: new RecordingBackend(), signer });
  const otherStore = new EncryptedChunkStore({ backend: new RecordingBackend(), signer: identitySigner(other) });
  const p1 = await store.putObject(randomBytes(1000));
  const p2 = await store.putObject(randomBytes(2000));
  const p3 = await otherStore.putObject(randomBytes(3000));
  const idx = new ManifestIndex();
  await idx.add(p1); await idx.add(p2); await idx.add(p3);
  ok('index get() returns the manifest by objectId', idx.get(p1.manifest.objectId)?.signature === p1.signature);
  ok('index list(owner) filters by owner', idx.list(identity.address).length === 2 && idx.list(other.address).length === 1);
  ok('index rejects a bad signature',
    await rejects(idx.add({ ...p1, manifest: { ...p1.manifest, objectId: 'ff'.repeat(16), size: 7 } }), /signature/));
  ok('re-adding the identical entry is a no-op', (await idx.add(p1)) && idx.size === 3);
  const rewritten = { ...p1.manifest, created: p1.manifest.created + 1 };
  const reSigned = await signer.sign(Buffer.from(canonicalJSON(rewritten)));
  ok('index is append-only (a VALIDLY signed different entry for a known objectId is refused)',
    await rejects(idx.add({ manifest: rewritten, signature: reSigned, publicKey: p1.publicKey }), /append-only/));
  const json = idx.serialize();
  ok('serialized index holds no objectKey', [p1, p2, p3].every((p) =>
    !json.includes(p.objectKey.toString('hex')) && !json.includes(p.objectKey.toString('base64'))));
  const re = await ManifestIndex.deserialize(json);
  ok('index round-trips through JSON', re.size === 3 && canonicalJSON(re.toJSON()) === canonicalJSON(idx.toJSON()));
  const forged = JSON.parse(json); forged.entries[0].manifest.size += 1;
  ok('deserialize re-verifies and rejects a forged entry', await rejects(ManifestIndex.deserialize(forged), /signature/));
}

// ── 6. STORAGE NODE BACKEND ──
{
  const dir = mkdtempSync(join(tmpdir(), 'xmbl-chunk-store-'));
  const node = new StorageNode({ volatile: true, dbPath: dir, capacity: 64 * 1024 * 1024 });
  try {
    await node.ready();
    const backend = new StorageNodeBackend(node);
    const store = new EncryptedChunkStore({ backend, signer });
    const pt = randomBytes(1024 * 1024 + 123);
    const put = await store.putObject(pt);
    ok(`StorageNodeBackend round trip against a real StorageNode (${put.manifest.chunks.length} chunks)`,
      Buffer.compare(await store.getObject(put), pt) === 0);
    const firstId = put.manifest.chunks[0].id;
    const blob = await backend.get(firstId);
    ok('shardId is sha256(index || data) with index = chunkId',
      backend.shardIds.get(firstId) === hex(Buffer.concat([Buffer.from(firstId), blob])));
    ok('the StorageNode holds only ciphertext (no plaintext window in its shards)', await (async () => {
      for (const sid of node.shards.keys()) {
        const { data } = await node.getShard(sid);
        for (let i = 0; i < 200; i++) {
          const o = Math.floor(Math.random() * (pt.length - 16));
          if (Buffer.from(data).indexOf(pt.subarray(o, o + 16)) !== -1) return false;
        }
      }
      return node.shards.size === new Set(put.manifest.chunks.map((c) => c.id)).size;
    })());
  } catch (e) {
    ok('StorageNodeBackend test threw: ' + e.message, false);
  } finally {
    try { if (node.db && typeof node.db.close === 'function') await node.db.close(); } catch {}
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
