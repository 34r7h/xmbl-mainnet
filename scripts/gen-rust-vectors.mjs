#!/usr/bin/env node
// PARITY VECTORS FOR THE RUST CRATES. The JS packages are the reference; this script runs THEM and writes what they
// output into crates/xmbl-*/tests/vectors/*.json, inside each crate's own directory so the vectors ship in the
// published .crate and `cargo test` checks the port byte-for-byte against JS. A Rust port passing only its own
// tests proves nothing about parity; these do.
//
//   node scripts/gen-rust-vectors.mjs          rewrite every vector file
//   node scripts/gen-rust-vectors.mjs --check  exit 1 if any vector file differs from what JS outputs now
//
// Inputs are deterministic (sha256 streams, fixed keys) except the SEV-SNP chain, which openssl mints fresh: the
// snp vectors are rewritten only when absent or when --snp is passed, and --check skips them.
import { createHash, createPrivateKey, createPublicKey, sign as csign, generateKeyPairSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync, mkdirSync, readdirSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { ReedSolomon } from '../packages/storage-compute/src/reed-solomon.js';
import { chunkCDC, chunkCDCStream, GEAR, canonicalJSON, EncryptedChunkStore } from '../packages/storage-compute/src/chunk-store.js';
import { Identity, signingMessage } from '../packages/identity/src/identity.js';
import { PlacementService } from '../packages/storage-compute/src/placement.js';
import { snpReportData, parseSnpReport, snpVerifier, SNP_REPORT_SIZE, keyReleaseBinding, releaseKeyToAttested } from '../packages/identity/src/attestation.js';
import { validateConfig, normalizeConfig, defaultConfig } from '../packages/core/node-config.js';
import { toCoreConfig } from '../packages/core/core-config.js';
import { calculateDigitalRoot, calculateDigitalRootFromHash } from '../packages/cubic-ledger/src/digital-root.js';
import { micromine, verifyMicromine, oidOf, type6TxBody, type7PointerBody } from '../packages/cubic-ledger/src/micromine.js';
import { validateShape, validateXid, validateTransaction, micromineBody, micromineTx, stateDiffWrites, datumWrite, typeCodeOf, authorityOf,
  contentAddressedTypes, typeOfXid, appTypeOf, APP_LEXICON, getTransactionType } from '../packages/cubic-ledger/src/transaction-validator.js';
import { place, placeLevel, normalizeTimestamp, slotOf, merkleRoot, faceRootOf, cubeIdOf, cubeRootOf, memberKey } from '../packages/cubic-ledger/src/deterministic-placement.js';
import { listModules, enableModule, disableModule, checkModules, XMBL_MODULES } from '../packages/core/modules.js';
import { candidatePrefix, setHash, decideRound } from '../packages/consensus/src/seal-agreement.js';
import { SealRoundManager } from '../packages/consensus/src/seal-round.js';
import { LeaderElection } from '../packages/consensus/src/leader-election.js';
import { ConsensusGossip } from '../packages/consensus/src/gossip.js';
import { VerkleStateTree } from '../packages/state-machine/src/verkle-tree.js';
import { StateMachine } from '../packages/state-machine/src/state-machine.js';
import { positionToLocalCoords, faceIndexToZ, calculateBlockCoords, calculateCubeCoords, calculateAbsoluteCoords, calculateVector, calculateFractalAddress } from '../packages/cubic-ledger/src/geometry.js';
import { Face } from '../packages/cubic-ledger/src/face.js';
import { Cube } from '../packages/cubic-ledger/src/cube.js';
import { sealBlocksIntoFaces } from '../packages/cubic-ledger/src/face-sealing.js';
import { extractCube, serializeExtraction } from '../packages/cubic-ledger/src/cube-extraction.js';
import { dialTimeouts } from '../packages/networking/src/node.js';
import { isPublicMultiaddr } from '../packages/networking/src/addr.js';
import { SUPPORTED_CHAINS } from '../packages/identity/src/settlement.js';
import { ComputeSlots } from '../packages/storage-compute/src/compute-slots.js';
import { StorageNode, PeerDownError } from '../packages/storage-compute/src/storage-node.js';
import { parseVmStat, parseMemAvailable } from '../packages/storage-compute/src/host-memory.js';
import { lex as lngLex } from '../packages/lng/src/lng.js';
import { checkDeterminism as lngCheckDeterminism, assertDeterministic as lngAssertDeterministic } from '../packages/lng/src/typecheck.js';
import { compile as lngCompile, contractFields as lngContractFields } from '../packages/lng/src/compile-wasm.js';
import { verify as cubicSigVerify } from '../packages/identity/src/cubic-sig.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CHECK = process.argv.includes('--check');
const SNP = process.argv.includes('--snp');
const sha = (s) => createHash('sha256').update(s).digest();
const hex = (b) => Buffer.from(b).toString('hex');
/** The shared deterministic byte stream: sha256(label|0) || sha256(label|1) || …, truncated to n. Rust has the same. */
export const stream = (label, n) => {
  const out = Buffer.alloc(n);
  for (let i = 0, o = 0; o < n; i++, o += 32) sha(`${label}|${i}`).copy(out, o, 0, Math.min(32, n - o));
  return out;
};
let drift = 0;
// The AIR prover draws its blinds, salts and mask from `randomBytes`. Under `withSeededRandom(seed, f)` call c of
// n bytes is the first n bytes of sha256(`air-vec:${seed}:${c}`), so a proof is reproducible (and the Rust prover,
// fed the same stream, must rebuild it byte for byte).
const withSeededRandom = (seed, f) => {
  const nc = createRequire(import.meta.url)('node:crypto');
  const real = nc.randomBytes;
  let c = 0;
  nc.randomBytes = (n) => {
    if (n > 32) throw new Error(`seeded randomBytes: ${n} > 32`);
    return createHash('sha256').update(`air-vec:${seed}:${c++}`).digest().subarray(0, n);
  };
  syncBuiltinESMExports();
  try { return f(); } finally { nc.randomBytes = real; syncBuiltinESMExports(); }
};
const put = (crate, name, obj) => {
  const file = join(ROOT, 'crates', crate, 'tests', 'vectors', `${name}.json`);
  const text = JSON.stringify(obj, null, 1) + '\n';
  if (CHECK) {
    const cur = existsSync(file) ? readFileSync(file, 'utf8') : '';
    if (cur !== text) { drift++; console.log(`DRIFT ${crate}/${name}.json`); } else console.log(`same  ${crate}/${name}.json`);
    return;
  }
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
  console.log(`wrote ${crate}/${name}.json (${text.length} bytes)`);
};

// ── storage-compute: Reed-Solomon ──
{
  const cases = [];
  for (const [k, m, len] of [[1, 0, 17], [1, 1, 33], [4, 2, 0], [4, 2, 1], [4, 2, 1000], [6, 3, 777], [10, 4, 1031], [3, 5, 64], [2, 2, 5]]) {
    const data = stream(`rs|${k}|${m}|${len}`, len);
    const enc = new ReedSolomon(k, m).encode(data);
    cases.push({ k, m, length: len, data: hex(data), shardSize: enc.shardSize, shards: enc.shards.map(hex) });
  }
  // parity rows exactly as JS builds them
  const rows = Object.fromEntries([[4, 2], [10, 4]].map(([k, m]) => [`${k},${m}`, new ReedSolomon(k, m).parity.map((r) => [...r])]));
  put('xmbl-storage-compute', 'reed_solomon', { field: 'GF(256) poly 0x11d, systematic Cauchy x_i=k+i y_j=j', parity: rows, cases });
}

// ── storage-compute: FastCDC ──
{
  const buf = stream('cdc', 1 << 20);
  const runs = [
    { opts: {}, lens: chunkCDC(buf).map((c) => c.length) },
    { opts: { min: 2048, avg: 8192, max: 32768 }, lens: chunkCDC(buf, { min: 2048, avg: 8192, max: 32768 }).map((c) => c.length) },
    { opts: { min: 64, avg: 256, max: 1024 }, lens: chunkCDC(buf.subarray(0, 65536), { min: 64, avg: 256, max: 1024 }).map((c) => c.length), prefix: 65536 },
  ];
  // chunkCDCStream over several fragmentations of the same input: each must cut what chunkCDC cuts
  const frag = (b, sizes) => { const out = []; for (let o = 0, i = 0; o < b.length; i++) { const n = sizes[i % sizes.length]; out.push(b.subarray(o, o + n)); o += n; } return out; };
  const rnd = stream('cdc-frag', 4096);
  const randomSizes = [...rnd].map((x, i) => 1 + x * (1 + (rnd[(i + 1) % rnd.length] % 64)));
  const streamed = [];
  for (const [opts, n] of [[{}, 1 << 20], [{ min: 2048, avg: 8192, max: 32768 }, 1 << 20], [{ min: 64, avg: 256, max: 1024 }, 65536]]) {
    for (const sizes of [[997], [4096], [65539], [300007], [n], [0, 5, 0, 70001], randomSizes]) {
      const parts = frag(buf.subarray(0, n), sizes.map((x) => x || 0)).filter((p) => p.length || true);
      const lens = [];
      for await (const c of chunkCDCStream((async function* () { yield* parts; })(), opts)) lens.push(c.length);
      streamed.push({ opts, prefix: n, sizes: sizes === randomSizes ? 'random' : sizes, lens });
    }
  }
  put('xmbl-storage-compute', 'cdc', { input: 'stream("cdc", 1 MiB)', gear: [...GEAR], runs, streamed, randomSizes });
}

// ── storage-compute: chunk crypto (HKDF chunk/index keys, AES-256-GCM blobs, canonical JSON) ──
{
  const { hkdfSync, createCipheriv } = await import('node:crypto');
  const objectKey = stream('objkey', 32);
  const cases = [];
  for (const n of [0, 1, 100, 5000]) {
    const pt = stream(`chunk|${n}`, n);
    const h = createHash('sha256').update(pt).digest('hex');
    const okm = Buffer.from(hkdfSync('sha256', objectKey, Buffer.alloc(0), Buffer.from('xmbl-chunk|' + h), 44));
    const key = okm.subarray(0, 32), nonce = okm.subarray(32, 44);
    const c = createCipheriv('aes-256-gcm', key, nonce);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const blob = Buffer.concat([nonce, ct, c.getAuthTag()]);
    cases.push({ pt: hex(pt), ptHash: h, key: hex(key), nonce: hex(nonce), blob: hex(blob), chunkId: createHash('sha256').update(blob).digest('hex') });
  }
  const indexKey = Buffer.from(hkdfSync('sha256', objectKey, Buffer.alloc(0), Buffer.from('xmbl-index'), 32));
  const ix = createCipheriv('aes-256-gcm', indexKey, stream('ixnonce', 12)); ix.setAAD(Buffer.from('obj-1'));
  const ixPt = Buffer.from(JSON.stringify(cases.map((c) => c.ptHash)));
  const ixCt = Buffer.concat([ix.update(ixPt), ix.final()]);
  const canon = [
    { v: 1, objectId: 'ab', size: 3, chunks: [{ id: 'x', size_ct: 30 }], owner: 'o', created: 1 },
    { z: [3, { b: null, a: 'é"\\' }], a: true, m: -1.5 },
    'plain', 42, null, [],
  ].map((v) => ({ value: v, canonical: canonicalJSON(v) }));
  put('xmbl-storage-compute', 'chunk_crypto', { objectKey: hex(objectKey), cases, indexKey: hex(indexKey),
    index: { nonce: hex(stream('ixnonce', 12)), aad: 'obj-1', pt: ixPt.toString('utf8'), blob: hex(Buffer.concat([stream('ixnonce', 12), ixCt, ix.getAuthTag()])) }, canon });
}

// ── storage-compute: placement choice ──
{
  const cands = [
    { peer: 'p1', free: 500, domain: 'a' }, { peer: 'p2', free: 900, domain: 'a' }, { peer: 'p3', free: 300, domain: 'b' },
    { peer: 'p4', free: 900, domain: 'c' }, { peer: 'p5', free: 100, domain: 'b' }, { peer: 'p6', free: 700, domain: 'd' },
    { peer: 'p7', free: 700, domain: 'peer:p7' },
  ];
  const cases = [];
  for (const [n, used] of [[1, []], [3, []], [4, []], [6, []], [7, []], [2, ['a', 'c']], [5, ['d']], [8, []]]) {
    let picked = null, error = null;
    try { picked = PlacementService.choose(cands, n, new Set(used)).map((c) => c.peer); } catch (e) { error = e.message; }
    cases.push({ n, used, picked, error });
  }
  // preferred peers (an ordered list, as setPrefer([...]) ranks them) and the spares a failed put moves to
  const preferred = [];
  for (const prefer of [[], ['p5'], ['p3', 'p1'], ['p1', 'p2'], ['p9', 'p7', 'p5', 'p3'], ['p6', 'p4', 'p2', 'p1', 'p3', 'p5', 'p7']]) {
    for (const [n, used] of [[1, []], [2, []], [3, ['a']], [4, []], [7, []], [8, []]]) {
      const ranked = cands.map((c) => ({ ...c, rank: prefer.indexOf(c.peer) < 0 ? null : prefer.indexOf(c.peer) }));
      let picked = null, spares = null, error = null;
      try { const p = PlacementService.choose(ranked, n, new Set(used), { spares: true }); picked = p.map((c) => c.peer); spares = p.spares.map((c) => c.peer); } catch (e) { error = e.message; }
      preferred.push({ prefer, n, used, picked, spares, error });
    }
  }
  put('xmbl-storage-compute', 'placement', { cands, cases, preferred });
}

// ── storage-compute: availability probe ──
{
  const cases = [['n1', 'shard'], ['', ''], ['nonce', 'x'.repeat(1000)]].map(([n, d]) =>
    ({ nonce: hex(Buffer.from(n)), data: hex(Buffer.from(d)), proof: createHash('sha256').update(Buffer.from(n)).update(Buffer.from(d)).digest('hex') }));
  put('xmbl-storage-compute', 'probe', { cases });
}

// ── storage-compute: host memory parsers ──
{
  const vm = [
    'Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               5120.\nPages active:                           300000.\nPages inactive:                         290000.\nPages speculative:                        8000.\nPages throttled:                             0.\nPages wired down:                       150000.\nPages purgeable:                         51234.\n',
    'Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free:                                  1.\nPages inactive:                              2.\n',
    'Pages free: 10.\nPages inactive: 20.\nPages purgeable: 30.\nPages speculative: 40.\n',
    '', 'garbage\nPages free:\n', 'Mach Virtual Memory Statistics: (page size of 0 bytes)\nPages free: 3.\n',
    '  Pages free: 99.\nPages free: 7.\n',
  ];
  const mi = [
    'MemTotal:       16303428 kB\nMemFree:          512340 kB\nMemAvailable:    9876543 kB\nBuffers:          100 kB\n',
    'MemTotal: 100 kB\nMemFree: 50 kB\n', 'MemAvailable:0kB\n', '', 'xMemAvailable: 5 kB\nMemAvailable:\t\t77 kB\n', 'MemAvailable: 12 MB\n',
  ];
  put('xmbl-storage-compute', 'host_memory', { vmStat: vm.map((text) => ({ text, out: parseVmStat(text) })),
    memAvailable: mi.map((text) => ({ text, out: parseMemAvailable(text) })) });
}

// ── storage-compute: compute slots (the lease state machine, scripted clock and host) ──
{
  const MB = 1024 * 1024;
  const realNow = Date.now;
  const scenarios = [];
  const run = (name, cfg, host, start, ops) => {
    let now = start;
    Date.now = () => now;
    const h = { ...host };
    const probe = { totalmem: () => h.total, freemem: () => h.free, cpus: () => h.cpus };
    const out = { name, cfg, host, start, ops, ctor: null, steps: [] };
    let cs;
    try { cs = new ComputeSlots({ ...cfg, host: probe, sweepMs: 0 }); } catch (e) { out.ctor = e.message; Date.now = realNow; scenarios.push(out); return; }
    const ids = [];
    const events = [];
    for (const ev of ['lease', 'renew', 'release', 'expire']) cs.on(ev, (v) => events.push([ev, v]));
    const scrub = (x) => { let t = JSON.stringify(x); ids.forEach((id, i) => { t = t.split(id).join(`L${i}`); }); return t === undefined ? null : JSON.parse(t); };
    for (const op of ops) {
      if (op.at != null) now = op.at;
      let r, epoch;
      try {
        if (op.op === 'cap') r = { ok: cs.capacity() };
        else if (op.op === 'total') r = { ok: cs.totalSlots() };
        else if (op.op === 'leases') r = { ok: cs.leases() };
        else if (op.op === 'host') { Object.assign(h, op.host); r = { ok: null }; }
        else if (op.op === 'setLessees') { cs.setLessees(op.list); r = { ok: null }; }
        else if (op.op === 'lease') {
          const v = cs.lease({ lessee: op.lessee, slots: op.slots, ttlMs: op.ttl, meta: op.meta ?? null });
          ids.push(v.leaseId); r = { ok: v };
        } else {
          const id = typeof op.lease === 'number' ? ids[op.lease] : op.lease;
          const live = cs._leases.get(id);
          epoch = op.epoch != null ? op.epoch : (live ? live.epoch : 0) + (op.epochDelta || 0);
          r = { ok: op.op === 'renew' ? cs.renew(id, epoch, { lessee: op.lessee, ttlMs: op.ttl }) : cs.release(id, epoch, { lessee: op.lessee }) };
        }
      } catch (e) { r = { err: e.message, code: e.code ?? null }; }
      if (epoch !== undefined) r.epoch = epoch;
      out.steps.push(scrub({ ...r, events: events.splice(0) }));
    }
    cs.close();
    Date.now = realNow;
    scenarios.push(out);
  };
  const G = 1024 * MB;
  const big = { total: 64 * G, free: 40 * G, cpus: 16 };
  const T0 = 1_700_000_000_000;
  run('basics', {}, big, T0, [
    { op: 'total' }, { op: 'cap' },
    { op: 'lease', lessee: 'peerA', slots: 2, ttl: 5000, meta: { job: 'vm-1' } },
    { op: 'lease', lessee: 'peerB', slots: 1.9 },
    { op: 'cap', at: T0 + 10 }, { op: 'leases' },
    { op: 'renew', lease: 0, lessee: 'peerA', ttl: 9000, at: T0 + 4000 },
    { op: 'renew', lease: 0, epochDelta: -1 }, { op: 'renew', lease: 0, lessee: 'peerB' },
    { op: 'release', lease: 1, lessee: 'peerA' }, { op: 'release', lease: 1 },
    { op: 'release', lease: 1 }, { op: 'renew', lease: 'nope', epoch: 5 },
    { op: 'cap', at: T0 + 13000 }, { op: 'leases', at: T0 + 13001 },
  ]);
  run('refusals', { lessees: ['a', 'b'], maxSlots: 3 }, big, T0, [
    { op: 'lease', lessee: null }, { op: 'lease', lessee: 'c' }, { op: 'lease', lessee: 'a', slots: 0 },
    { op: 'lease', lessee: 'a', slots: 0.5 }, { op: 'lease', lessee: 'a', slots: 'x' }, { op: 'lease', lessee: 'a', slots: -3 },
    { op: 'lease', lessee: 'a', slots: 4 }, { op: 'lease', lessee: 'a', slots: 3 }, { op: 'lease', lessee: 'b' },
    { op: 'setLessees', list: null }, { op: 'lease', lessee: 'c' }, { op: 'setLessees', list: ['c'] }, { op: 'lease', lessee: 'a' },
    { op: 'total' }, { op: 'cap' },
  ]);
  run('ttl clamp and epochs', { defaultTtlMs: 1000, maxTtlMs: 5000 }, big, T0, [
    { op: 'lease', lessee: 'p', ttl: 0 }, { op: 'lease', lessee: 'p', ttl: -50 }, { op: 'lease', lessee: 'p', ttl: 1e9 },
    { op: 'lease', lessee: 'p', ttl: 'abc' }, { op: 'lease', lessee: 'p', ttl: 0.4 }, { op: 'lease', lessee: 'p', ttl: 2500 },
    { op: 'lease', lessee: 'p', at: T0 - 100000 }, { op: 'lease', lessee: 'p', at: T0 + 500000 },
    { op: 'leases', at: T0 + 500000 }, { op: 'renew', lease: 7, epoch: 1 },
  ]);
  run('expiry order', {}, big, T0, [
    { op: 'lease', lessee: 'a', ttl: 300 }, { op: 'lease', lessee: 'b', ttl: 100 }, { op: 'lease', lessee: 'c', ttl: 200 },
    { op: 'lease', lessee: 'd', ttl: 1000 }, { op: 'cap', at: T0 + 200 }, { op: 'renew', lease: 0, ttl: 50 },
    { op: 'leases', at: T0 + 250 }, { op: 'renew', lease: 3, at: T0 + 999 }, { op: 'release', lease: 0 }, { op: 'leases', at: T0 + 60999 },
  ]);
  run('memory bound', { slotMemMb: 1024, reserveMemMb: 512 }, { total: 8 * G, free: 3 * G + 100, cpus: 8 }, T0, [
    { op: 'total' }, { op: 'cap' }, { op: 'lease', lessee: 'x', slots: 3 }, { op: 'lease', lessee: 'x', slots: 2 },
    { op: 'host', host: { free: 600 * MB } }, { op: 'cap' }, { op: 'lease', lessee: 'x' },
    { op: 'host', host: { free: 7 * G } }, { op: 'cap' }, { op: 'lease', lessee: 'x', slots: 5 }, { op: 'lease', lessee: 'x', slots: 1 },
    { op: 'host', host: { free: 1.5 * MB + 0.25 } }, { op: 'cap' },
  ]);
  run('cpu bound and reserves', { slotMemMb: 512, slotCpus: 1.5, reserveCpus: 1, reserveMemMb: 0, failureDomain: 'rack-2' }, { total: 32 * G, free: 32 * G, cpus: 6 }, T0, [
    { op: 'total' }, { op: 'cap' }, { op: 'lease', lessee: 'q', slots: 3 }, { op: 'lease', lessee: 'q', slots: 4 },
  ]);
  run('tiny host', { slotMemMb: 2048 }, { total: 2 * G, free: 2 * G, cpus: 1 }, T0, [{ op: 'total' }, { op: 'cap' }, { op: 'lease', lessee: 'z' }]);
  run('fractional shape', { slotMemMb: 1536.5, slotCpus: 0.5, reserveMemMb: 100.25 }, { total: 10 * G + 12345, free: 5 * G + 777, cpus: 3 }, T0, [{ op: 'total' }, { op: 'cap' }]);
  run('bad shape', { slotMemMb: 0 }, big, T0, []);
  run('bad cpus', { slotCpus: -1 }, big, T0, []);
  put('xmbl-storage-compute', 'compute_slots', { scenarios });
}

// ── storage-compute: shard index (writer refs, capacity, listing, writer allowlist) and the peer breaker ──
{
  const realNow = Date.now;
  const scenarios = [];
  const shardOf = (o) => ({ index: o.index, data: stream(o.data, o.size) });
  const run = async (name, opts, ops) => {
    // an unopenable path: the node runs on its in-memory Map, never on disk
    const node = new StorageNode({ volatile: true, dbPath: '/dev/null/xmbl-vectors', ...opts });
    await node.ready();
    if (!(node.db instanceof Map)) throw new Error('vector StorageNode must be in-memory');
    const steps = [];
    for (const op of ops) {
      let r;
      try {
        if (op.op === 'store') {
          const sh = shardOf(op);
          const o = {};
          if ('writer' in op) o.writer = op.writer;
          if ('ref' in op) o.ref = op.ref;
          r = { ok: await node.storeShard(sh, null, o) };
        } else if (op.op === 'unref') {
          const o = {};
          if ('writer' in op) o.writer = op.writer;
          if ('ref' in op) o.ref = op.ref;
          r = { ok: await node.unrefLocal(op.id, o) };
        } else if (op.op === 'list') {
          const o = {};
          for (const k of ['writer', 'ref', 'after', 'limit']) if (k in op) o[k] = op[k];
          r = { ok: node.listLocal(o) };
        } else if (op.op === 'assertWriter') { node._assertWriter(op.peer); r = { ok: null }; }
        else if (op.op === 'setWriters') { node.setWriters(op.list); r = { ok: null }; }
        else if (op.op === 'legacy') {
          // a shard persisted before refs existed: meta without refs
          const sh = shardOf(op);
          const id = node._hashShard(sh);
          node.shards.set(id, { index: sh.index, shardId: id, size: sh.data.length });
          node.db.set(`shard:${id}`, sh.data);
          node.used += sh.data.length;
          r = { ok: id };
        }
      } catch (e) { r = { err: e.message }; }
      steps.push({ ...r, used: node.used, held: node.shards.size });
    }
    scenarios.push({ name, opts, ops, steps });
  };
  const id = (index, data, size) => createHash('sha256').update(String(index)).update(stream(data, size)).digest('hex');
  const A = id(0, 'a', 100), B = id(1, 'b', 200), C = id(2, 'c', 300);
  await run('refs', { capacity: 1000, acceptPeerPuts: true }, [
    { op: 'store', index: 0, data: 'a', size: 100 },
    { op: 'store', index: 0, data: 'a', size: 100 },
    { op: 'store', index: 0, data: 'a', size: 100, writer: 'peerA', ref: 'gen1' },
    { op: 'store', index: 0, data: 'a', size: 100, writer: 'peerA', ref: 'gen2' },
    { op: 'store', index: 0, data: 'a', size: 100, writer: 'peerA', ref: 'gen1' },
    { op: 'store', index: 0, data: 'a', size: 100, writer: '10', ref: null },
    { op: 'store', index: 0, data: 'a', size: 100, writer: '7', ref: 'x' },
    { op: 'store', index: 1, data: 'b', size: 200, writer: 'peerB', ref: 'gen1' },
    { op: 'store', index: 2, data: 'c', size: 300, writer: 'peerA', ref: 'gen2' },
    { op: 'list' }, { op: 'list', writer: null }, { op: 'list', writer: 'peerA' }, { op: 'list', writer: 'peerA', ref: 'gen1' },
    { op: 'list', writer: 'peerA', ref: 'nope' }, { op: 'list', writer: null, ref: 'gen1' }, { op: 'list', writer: '7' },
    { op: 'store', index: 3, data: 'd', size: 500 },
    { op: 'store', index: 3, data: 'd', size: 400 },
    { op: 'unref', id: A, writer: 'peerZ' }, { op: 'unref', id: A, writer: 'peerA', ref: 'gen1' },
    { op: 'unref', id: A, writer: 'peerA', ref: 'nope' }, { op: 'unref', id: A, writer: 'peerA' },
    { op: 'unref', id: A }, { op: 'unref', id: A, writer: '10', ref: '' }, { op: 'list', writer: null },
    { op: 'unref', id: A, writer: '7', ref: 'x' }, { op: 'unref', id: A, writer: '7', ref: 'x' },
    { op: 'unref', id: B, writer: 'peerB', ref: null }, { op: 'unref', id: 'f'.repeat(64) },
    { op: 'store', index: 0, data: 'a', size: 100, writer: 'peerQ', ref: 'r' }, { op: 'list', writer: null },
  ]);
  await run('legacy', { capacity: 5000 }, [
    { op: 'legacy', index: 9, data: 'old', size: 50 }, { op: 'list', writer: null }, { op: 'list' },
    { op: 'unref', id: id(9, 'old', 50), writer: 'anyone' },
    { op: 'legacy', index: 9, data: 'old', size: 50 }, { op: 'store', index: 9, data: 'old', size: 50, writer: 'p', ref: 'g' },
    { op: 'list', writer: null }, { op: 'unref', id: id(9, 'old', 50), writer: 'q' }, { op: 'unref', id: id(9, 'old', 50), writer: 'p', ref: 'g' },
  ]);
  const many = [];
  for (let i = 0; i < 12; i++) many.push({ op: 'store', index: i, data: `m${i}`, size: 10, writer: i % 3 ? 'w' : 'v', ref: i % 2 ? 'odd' : 'even' });
  await run('paging', { capacity: 100000 }, [...many,
    { op: 'list', writer: null, limit: 5 }, { op: 'list', writer: 'w', limit: 3 }, { op: 'list', writer: 'w', limit: 2.5 },
    { op: 'list', writer: null, limit: 0 }, { op: 'list', writer: null, limit: -4 }, { op: 'list', writer: null, limit: 0.3 },
    { op: 'list', writer: null, limit: 'x' }, { op: 'list', writer: null, limit: '4' }, { op: 'list', writer: null, limit: 9999 },
    { op: 'list', writer: 'w', ref: 'odd', limit: 2 }, { op: 'list', writer: null, after: '' }, { op: 'list', writer: null, after: '8', limit: 4 },
    { op: 'list', writer: null, after: 'ffff' }, { op: 'list', writer: 'v', after: '0', limit: 1 },
  ]);
  await run('writers', { acceptPeerPuts: true, writers: ['a', 'b'] }, [
    { op: 'assertWriter', peer: 'a' }, { op: 'assertWriter', peer: 'c' }, { op: 'setWriters', list: null }, { op: 'assertWriter', peer: 'c' },
    { op: 'setWriters', list: ['c'] }, { op: 'assertWriter', peer: 'a' }, { op: 'assertWriter', peer: 'c' },
  ]);
  await run('closed', {}, [{ op: 'assertWriter', peer: 'a' }]);
  await run('closed with list', { acceptPeerPuts: false, writers: ['a'] }, [{ op: 'assertWriter', peer: 'a' }]);
  void [B, C];

  // breaker: drive _shardCall with a network whose dials fail, under a scripted clock
  let now = 1_700_000_000_000;
  Date.now = () => now;
  const xn = { openStream: async (_peer, _proto, { signal }) => { if (signal.aborted) throw signal.reason; throw new Error('dial refused'); } };
  const node = new StorageNode({ volatile: true, dbPath: '/dev/null/xmbl-vectors', xn, downForMs: 2500 });
  await node.ready();
  const bops = [
    { op: 'call', peer: 'p1' }, { op: 'call', peer: 'p1', at: now + 1 }, { op: 'down', peer: 'p1' }, { op: 'downs' },
    { op: 'call', peer: 'p2', at: now + 100 }, { op: 'downs' }, { op: 'call', peer: 'p1', at: now + 2500 },
    { op: 'down', peer: 'p1' }, { op: 'downs' }, { op: 'call', peer: 'p1' }, { op: 'downs' }, { op: 'up', peer: 'p2' }, { op: 'downs' },
    { op: 'abort', peer: 'p3' }, { op: 'down', peer: 'p3' }, { op: 'call', peer: 'p3', at: 253402300799000 - 1000 },
    { op: 'call', peer: 'p3' }, { op: 'downs', at: 253402300799000 + 10 },
  ];
  const T = now;
  const bsteps = [];
  for (const op of bops) {
    if (op.at != null) now = op.at;
    let r;
    try {
      if (op.op === 'call') await node._shardCall(op.peer, { op: 'has', shardId: 'x' }, null, { timeoutMs: 1000 });
      else if (op.op === 'abort') { const ac = new AbortController(); ac.abort(new Error('caller gave up')); await node._shardCall(op.peer, { op: 'has' }, null, { signal: ac.signal, timeoutMs: 1000 }); }
      if (op.op === 'down') r = { ok: node.peerDown(op.peer) };
      else if (op.op === 'downs') r = { ok: node.downPeers() };
      else if (op.op === 'up') { node.markPeerUp(op.peer); r = { ok: null }; }
      else r = { ok: null };
    } catch (e) { r = { err: e.message, code: e.code ?? null, peerDown: e instanceof PeerDownError, until: e.until ?? null }; }
    bsteps.push({ now, ...r });
  }
  Date.now = realNow;
  const iso = [0, 1, 999, 86399999, 951782400000, 1709164800123, 4102444800000, 253402300799999, 253402300800000, 8.64e15].map((ms) => ({ ms, iso: new Date(ms).toISOString() }));
  put('xmbl-storage-compute', 'shard_index', { scenarios, breaker: { start: T, downForMs: 2500, ops: bops, steps: bsteps }, iso });
}

// ── storage-compute: encrypted object store (put/get, streamed put, base reuse, placements, refusals) ──
{
  const pk = Buffer.from('xmbl test owner public key').toString('base64');
  const sigOf = (bytes) => createHash('sha256').update('sig|').update(bytes).digest('hex');
  const signer = { publicKey: pk, sign: (b) => sigOf(b), verify: (b, sig) => sig === sigOf(b) };
  const blobs = new Map();
  const puts = [];
  const backend = {
    put: async (id, bytes, opts) => { blobs.set(id, Buffer.from(bytes)); puts.push([id, opts?.ref ?? null]); return { at: `node-${id.slice(0, 6)}` }; },
    get: async (id) => blobs.get(id) || null,
  };
  const cdc = { min: 64, avg: 256, max: 1024 };
  const store = new EncryptedChunkStore({ backend, signer, cdc, concurrency: 3 });
  const v1 = Buffer.concat([stream('object v1', 9000), stream('object v1', 2000)]); // a repeat inside the object
  const v2 = Buffer.concat([v1.subarray(0, 4000), Buffer.from('an edit in the middle'), v1.subarray(4100), stream('appended', 700)]);
  const jsonOf = (o) => ({ manifest: o.manifest, signature: o.signature, publicKey: o.publicKey, objectKey: o.objectKey.toString('base64'), placements: o.placements, stats: o.stats });
  const pieces = async function* (buf, cuts) { let at = 0; for (const c of cuts) { yield buf.subarray(at, c); at = c; } yield buf.subarray(at); };
  const o1 = await store.putStream(pieces(v1, [1, 700, 701, 5000]));
  const puts1 = puts.splice(0);
  const o2 = await store.putObject(v2, { base: o1, ref: 'gen2' });
  const puts2 = puts.splice(0);
  const empty = await store.putObject(Buffer.alloc(0));
  puts.splice(0);
  const back1 = (await store.getObject(o1)).equals(v1), back2 = (await store.getObject(o2)).equals(v2);
  if (!back1 || !back2) throw new Error('object store vectors: JS round trip failed');
  const errs = {};
  const tryGet = async (name, obj) => { try { await store.getObject(obj); errs[name] = null; } catch (e) { errs[name] = e.message; } };
  await tryGet('badSignature', { ...o1, signature: 'f'.repeat(64) });
  await tryGet('otherOwner', { ...o1, manifest: { ...o1.manifest, owner: 'xmb' + '0'.repeat(40) } });
  await tryGet('shortKey', { ...o1, objectKey: o1.objectKey.subarray(0, 31) });
  const c0 = o1.manifest.chunks[0].id;
  const saved = blobs.get(c0);
  blobs.set(c0, Buffer.concat([saved, Buffer.from([0])]));
  await tryGet('corruptChunk', o1);
  blobs.delete(c0);
  await tryGet('missingChunk', o1);
  blobs.set(c0, saved);
  try { await store.putObject(v1, { base: { ...o1, objectKey: Buffer.alloc(16) } }); errs.badBase = null; } catch (e) { errs.badBase = e.message; }
  const owners = ['', 'AAAA', 'AQID', 'AQI', 'AQ==', 'a-b_c', ' A Q I D ', pk, 'zz=zz', '!!!!'].map((k) => {
    let owner = null; try { owner = Identity.deriveAddress(k); } catch { owner = null; }
    return { key: k, owner, bytes: hex(Buffer.from(k, 'base64')) };
  });
  const fresh = { cdc, v1: { label: 'object v1' }, v2edit: 'an edit in the middle', appended: 'appended',
    o1: jsonOf(o1), o2: jsonOf(o2), empty: jsonOf(empty), puts1, puts2,
    blobs: Object.fromEntries([...blobs].map(([k, b]) => [k, b.toString('base64')])), errs, owners };
  // Object keys, ids and nonces come from randomBytes, so a fresh run never matches the committed bytes. The committed
  // file is checked by meaning instead: JS must still read its objects back, and every deterministic field must match.
  // It is rewritten only when absent, when it no longer checks out, or with --objects.
  const objFile = join(ROOT, 'crates', 'xmbl-storage-compute', 'tests', 'vectors', 'object_store.json');
  const holds = async () => {
    if (!existsSync(objFile)) return false;
    const cur = JSON.parse(readFileSync(objFile, 'utf8'));
    const cb = new Map(Object.entries(cur.blobs).map(([k, b]) => [k, Buffer.from(b, 'base64')]));
    const ro = new EncryptedChunkStore({ backend: { put: async () => { throw new Error('read only'); }, get: async (id) => cb.get(id) || null }, signer, cdc });
    const obj = (j) => ({ ...j, objectKey: Buffer.from(j.objectKey, 'base64') });
    try {
      if (!(await ro.getObject(obj(cur.o1))).equals(v1) || !(await ro.getObject(obj(cur.o2))).equals(v2)) return false;
      if ((await ro.getObject(obj(cur.empty))).length !== 0) return false;
    } catch (e) { if (process.env.VEC_DEBUG) console.log('read failed', e.message); return false; }
    const shape = (v) => JSON.stringify({ cdc: v.cdc, v1: v.v1, v2edit: v.v2edit, appended: v.appended, errs: Object.fromEntries(Object.entries(v.errs).map(([k, m]) => [k, m && m.replace(/[0-9a-f]{64}/g, '<id>')])), owners: v.owners,
      stats: [v.o1.stats, v.o2.stats, v.empty.stats], puts: [v.puts1.length, v.puts2.length, v.puts2.filter((p) => p[1] === 'gen2').length],
      chunks: [v.o1.manifest.chunks.length, v.o2.manifest.chunks.length], blobs: Object.keys(v.blobs).length });
    if (process.env.VEC_DEBUG) console.log(shape(cur), '\n', shape(fresh));
    return shape(cur) === shape(fresh);
  };
  const ok = await holds();
  if (CHECK) {
    if (ok) console.log('same  xmbl-storage-compute/object_store.json (by meaning: its keys are random)');
    else { drift++; console.log('DRIFT xmbl-storage-compute/object_store.json'); }
  } else if (ok && !process.argv.includes('--objects')) console.log('kept  xmbl-storage-compute/object_store.json (still reads back in JS)');
  else put('xmbl-storage-compute', 'object_store', fresh);
}

// ── networking: dial budgets ──
{
  const opts = [{}, { dialTimeoutMs: 30000 }, { dialTimeoutMs: '45000' }, { dialTimeoutMs: 1500.9 }, { dialTimeoutMs: 0 },
    { dialTimeoutMs: -5 }, { dialTimeoutMs: 'x' }, { dialTimeoutMs: null }, { dialTimeoutMs: true }, { addressDialTimeoutMs: 8000 },
    { dialTimeoutMs: 5000, addressDialTimeoutMs: 8000 }, { dialTimeoutMs: 9000, addressDialTimeoutMs: 3000 }, { dialTimeoutMs: ' 0x10 ' },
    { dialTimeoutMs: '1e4' }, { dialTimeoutMs: '' }, { dialTimeoutMs: [7000] }, { dialTimeoutMs: 'Infinity' }, { dialTimeoutMs: 1e300 }];
  const envs = [{}, { XMBL_DIAL_TIMEOUT_MS: '20000' }, { XMBL_ADDRESS_DIAL_TIMEOUT_MS: '25000' },
    { XMBL_DIAL_TIMEOUT_MS: '12000', XMBL_ADDRESS_DIAL_TIMEOUT_MS: '4000' }, { XMBL_DIAL_TIMEOUT_MS: 'nope', XMBL_ADDRESS_DIAL_TIMEOUT_MS: '0' },
    { XMBL_DIAL_TIMEOUT_MS: '  700.7 ' }];
  const cases = [];
  for (const options of opts) for (const env of envs) cases.push({ options, env, out: dialTimeouts(options, env) });
  put('xmbl-networking', 'dial', { cases });
}

// ── core: relay server election (isPublicMultiaddr, and node.js's forced / role / self-elected rule) ──
{
  const addrs = ['/ip4/8.8.8.8/tcp/4001', '/ip4/0.0.0.0/tcp/4001', '/ip4/127.0.0.1/tcp/1', '/ip4/10.0.0.1/tcp/1', '/ip4/010.0.0.1/tcp/1',
    '/ip4/10/tcp/1', '/ip4/169.254.1.1/tcp/1', '/ip4/169.25.1.1/tcp/1', '/ip4/192.168.1.77/tcp/1', '/ip4/192.169.1.1/tcp/1',
    '/ip4/172.15.0.1/tcp/1', '/ip4/172.16.0.1/tcp/1', '/ip4/172.24.0.1/tcp/1', '/ip4/172.31.0.1/tcp/1', '/ip4/172.32.0.1/tcp/1',
    '/ip4/172.016.0.1/tcp/1', '/ip4/100.63.0.1/tcp/1', '/ip4/100.64.0.1/tcp/1', '/ip4/100.99.0.1/tcp/1', '/ip4/100.100.0.1/tcp/1',
    '/ip4/100.119.0.1/tcp/1', '/ip4/100.127.0.1/tcp/1', '/ip4/100.128.0.1/tcp/1', '/ip4/100.7.0.1/tcp/1', '/ip4/0.1.2.3/tcp/1',
    '/ip4/223.1.1.1/tcp/1', '/ip4/224.0.0.1/tcp/1', '/ip4/229.1.1.1/tcp/1', '/ip4/230.1.1.1/tcp/1', '/ip4/249.1.1.1/tcp/1',
    '/ip4/250.1.1.1/tcp/1', '/ip4/255.255.255.255/tcp/1', '/ip4/2400.1.1.1/tcp/1', '/ip4/173.255.233.69/tcp/4001/p2p/x/p2p-circuit',
    '/ip4/abc', '/ip4/', '/ip6/::1/tcp/1', '/ip6/::/tcp/1', '/ip6/fe80::1/tcp/1', '/ip6/FE80::1/tcp/1', '/ip6/fc00::1/tcp/1',
    '/ip6/fd12::1/tcp/1', '/ip6/2001:db8::1/tcp/1', '/ip6/', '/dns4/relay.example/tcp/443/wss', '/dns/x/tcp/1', '/dns6/x/tcp/1',
    '/dnsaddr/x', '/dnsx/x', '/p2p-circuit', '', '/tcp/1'];
  const pub = addrs.map((a) => ({ addr: a, public: isPublicMultiaddr(a) }));
  // packages/networking/src/node.js: forced, then the self-election on the node's own announce + listen addresses
  const decide = (env, relayServer, announce, listen) => {
    const publicAddrs = [...announce, ...listen].filter(isPublicMultiaddr);
    const forced = env === '1' || (env !== '0' && relayServer === true);
    const on = forced || (env !== '0' && publicAddrs.length > 0);
    return on ? (env === '1' ? 'forced by XMBL_RELAY_SERVER=1' : forced ? 'roles.relay' : `self-elected: public address ${publicAddrs[0]}`) : null;
  };
  const elections = [];
  for (const env of [undefined, '1', '0', 'yes'])
    for (const role of [false, true])
      for (const [announce, listen] of [[[], ['/ip4/0.0.0.0/tcp/4001']], [['/ip4/8.8.4.4/tcp/4001'], ['/ip4/0.0.0.0/tcp/4001']],
        [[], ['/ip4/203.0.113.9/tcp/4001', '/ip4/8.8.8.8/tcp/1']], [['/ip4/192.168.1.2/tcp/1'], ['/dns4/a.example/tcp/1']]])
        elections.push({ env: env ?? null, role, announce, listen, out: decide(env, role, announce, listen) });
  // control-socket.js settlement_chains: answered with no role, from @xmbl/identity's SUPPORTED_CHAINS
  const settlementChains = { ok: true, chains: SUPPORTED_CHAINS, enforced_by: 'xmbl-seal', escrow_on_chain: false,
    note: 'key release gated by an XMBL authorization — the settling chain verifies nothing about XMBL' };
  put('xmbl-core', 'relay', { public: pub, elections, settlement_chains: settlementChains });
}

// ── core: node config + modules ──
{
  const good = { identity_path: '/x/id.json' };
  const inputs = [
    good, {}, { identity_path: '' }, { identity_path: '  ' }, { identity_path: 5 }, { ...good, foo: 1 },
    { ...good, roles: { validat: true } }, { ...good, roles: { validate: 'yes' } }, { ...good, resource_caps: { disk_mb: -1 } },
    { ...good, resource_caps: { disk_mb: Infinity === 1 ? 0 : 'x' } }, { ...good, listen_addrs: ['/ip4/0.0.0.0/tcp/1', 3] },
    { ...good, roles: [] }, { ...good, failure_domain: 'rack-a1' }, { ...good, failure_domain: 7 }, null, [], 'str',
    { ...good, roles: { contracts: true, compute: true }, resource_caps: { compute_mem_mb: 64 } },
    { ...good, storage_writers: ['12D3KooWa', '12D3KooWb'], compute_lessees: ['12D3KooWc'], dial_timeout_ms: 30000 },
    { ...good, storage_writers: 'p1' }, { ...good, compute_lessees: [1] }, { ...good, dial_timeout_ms: '5s' },
    { ...good, storage_writer_authorities: ['12D3KooWd'] }, { ...good, storage_writer_authorities: 'p2' },
    { ...good, compute_slots: { slot_mem_mb: 2048, slot_cpus: 2 } }, { ...good, compute_slots: { slot_mem_mb: -1 } },
    { ...good, compute_slots: { slot_mb: 1 } }, { ...good, compute_slots: 'big' },
    { ...good, failure_domain: 'rack-b', roles: { storage: true, compute: true }, resource_caps: { disk_mb: 4096 },
      compute_slots: { slot_mem_mb: 1024, slot_cpus: 1, reserve_mem_mb: 512, max_slots: 6, max_ttl_ms: 120000 } },
    { ...good, mode: 'lite' },
    { ...good, mode: 'lite', trusted_validators: ['xmb1111111111111111111111111111111111111111'] },
    { ...good, mode: 'full' },
    { ...good, mode: 'other' },
    { ...good, mode: 'lite', roles: { storage: true } },
    { ...good, mode: 'lite', roles: { validate: true } },
    { ...good, mode: 'lite', roles: { lead: true } },
  ];
  const cases = inputs.map((c) => ({ input: c, result: validateConfig(c), normalized: c && typeof c === 'object' && !Array.isArray(c) ? normalizeConfig(c) : null }));
  // toCoreConfig over every config that validates, as JSON carries it (Infinity -> null, undefined dropped)
  const core = [];
  for (const dir of ['./xmbl-data', '/var/lib/xmbl/', 'data', '../srv//x/./y/..', '/']) {
    for (const c of inputs) if (c && typeof c === 'object' && !Array.isArray(c) && validateConfig(c).valid) {
      core.push({ input: c, dataDir: dir, core: JSON.parse(JSON.stringify(toCoreConfig(normalizeConfig(c), dir))) });
    }
  }
  put('xmbl-core', 'node_config', { default: defaultConfig(), cases, core });

  const mods = { manifest: XMBL_MODULES.map((m) => ({ name: m.name, kind: m.kind, pkg: m.pkg, role: m.role || null, requires: m.requires || [], summary: m.summary })), ops: [] };
  const op = (label, f) => { try { mods.ops.push({ label, ok: f() }); } catch (e) { mods.ops.push({ label, error: e.message }); } };
  op('list default', () => listModules({}));
  op('list storage+relay', () => listModules({ roles: { storage: true, relay: true } }));
  op('enable contracts', () => enableModule({}, 'contracts'));
  op('enable contracts with required', () => enableModule({}, 'contracts', { withRequired: true }));
  op('enable compute', () => enableModule({}, 'compute'));
  op('enable compute twice', () => enableModule({ roles: { compute: true } }, 'compute'));
  op('enable base', () => enableModule({}, 'identity'));
  op('enable unknown', () => enableModule({}, 'storag'));
  op('disable compute under contracts', () => disableModule({ roles: { compute: true, contracts: true } }, 'compute'));
  op('disable contracts', () => disableModule({ roles: { compute: true, contracts: true } }, 'contracts'));
  op('disable off module', () => disableModule({}, 'lead'));
  op('disable base', () => disableModule({}, 'consensus'));
  op('check contracts alone', () => checkModules({ roles: { contracts: true } }));
  op('check consistent', () => checkModules({ roles: { contracts: true, compute: true } }));
  put('xmbl-core', 'modules', mods);
}

// ── cubic-ledger: digital-root placement (which face a transaction lands on) ──
{
  const cases = [];
  for (let i = 0; i < 300; i++) {
    const tx = { type: 'anchor', event: 'e' + i, hash: 'h'.repeat(i % 40), n: i, nested: { k: [i, 'x'] } };
    const ts = i % 3 === 0 ? null : i % 3 === 1 ? String(1789500000000 + i) : String(1789500000000000000n + BigInt(i));
    cases.push({ json: JSON.stringify(tx), ts, root: calculateDigitalRoot(tx, ts === null ? undefined : ts) });
  }
  const hashes = ['', '0', 'f'.repeat(64), ...Array.from({ length: 50 }, (_, i) => createHash('sha256').update('dr' + i).digest('hex')), 'xyz', 'A1b2'].map((h) => ({ hash: h, root: calculateDigitalRootFromHash(h) }));
  put('xmbl-cubic-ledger', 'digital_root', { cases, hashes });
}

// ── cubic-ledger: content-addressed micromining (oid, nonce search, xid) ──
{
  const bodies = [
    type6TxBody({ chain: 'xmbl', from: [], to: [], asset: 'XMBL', amount: '1', seq: 0, prev: '', unspent: '1' }),
    type6TxBody({ chain: 'xmbl', from: ['alice'], to: ['bob'], asset: 'USDC', amount: '1.50', seq: 0, prev: '', unspent: '1.50' }),
    type6TxBody({ chain: 'xmbl', from: ['alice'], to: ['bob'], asset: 'USDC', amount: '1.50', seq: 0, prev: '', unspent: '' }),
    type7PointerBody({ from: ['06aa'], to: ['06bb'], how: 'spend' }),
    { probe: 'memo', unicode: 'é✓', n: 1.5, nested: { a: [1, null, true] } },
  ];
  for (let i = 0; i < 40; i++) bodies.push({ i, s: hex(stream(`mm|${i}`, 1 + (i % 23))) });
  const cases = [];
  bodies.forEach((data, i) => {
    const type = i < 3 ? 6 : i === 3 ? 7 : i % 10;   // the golden type-6 bodies and the type-7 pointer at their real types
    const json = JSON.stringify(data);
    const m = micromine(data, type);
    cases.push({ json, type, oid: oidOf(data), nonce: m.nonce, xid: m.xid, key: m.key,
      verify: [[m.nonce, m.xid, type, verifyMicromine(data, m.nonce, m.xid, type)], [m.nonce + 1, m.xid, type, verifyMicromine(data, m.nonce + 1, m.xid, type)],
               [m.nonce, m.xid, (type + 1) % 10, verifyMicromine(data, m.nonce, m.xid, (type + 1) % 10)]] });
  });
  put('xmbl-cubic-ledger', 'micromine', { cases });
}

// ── cubic-ledger: transaction validator (shape, xid, state_diff writes) ──
// Every case is wire text: JS reads it with JSON.parse, Rust with xmbl_identity::jsjson::parse, and both must give
// the same verdict, the same message and the same code at every stage.
{
  // A message cut mid-pair by .slice() holds a lone surrogate: it is written as U+FFFD, as Rust writes it.
  const run = (f) => { try { return { ok: true, value: f() }; } catch (e) { return { error: e.message.toWellFormed(), code: e.code ?? null }; } };
  const verdict = (f) => { const r = run(f); return r.ok ? { ok: true } : r; };
  const asText = (f) => { const r = run(f); return r.ok ? { ok: JSON.stringify(r.value) } : r; };
  const DIG = (s) => createHash('sha256').update(s).digest('hex');
  const cases = [];
  const raw = (name, text) => {
    const tx = JSON.parse(text);
    const w = stateDiffWrites(tx);
    cases.push({ name, text, shape: verdict(() => validateShape(tx)), xid: verdict(() => validateXid(tx)),
      transaction: verdict(() => validateTransaction(tx)), body: asText(() => micromineBody(tx)),
      mined: asText(() => micromineTx(tx)), writes: w.ok ? { ok: JSON.stringify(w.changes) } : { error: w.reason.toWellFormed() } });
  };
  const add = (name, v) => raw(name, JSON.stringify(v));
  const omit = (o, k) => { const c = { ...o }; delete c[k]; return c; };

  const w7 = datumWrite({ from: ['07aa'], to: ['06bb'], how: 'link' }, 7);
  const w0 = datumWrite({ any: 'thing', n: [1] }, 0);
  const w2 = datumWrite({ type: 'button', props: { label: 'go' } }, 2);
  const wStr = datumWrite('hello', 0);
  const w7r = datumWrite({ how: 'link', to: [], from: [] }, 7);
  const an0 = micromineTx({ type: 'anchor', event: 'message', hash: DIG('m1'), ts: 1 });
  const bases = {
    identity: micromineTx({ type: 'identity', publicKey: 'cGs=', signature: 'c2ln', timestamp: 1789000000000 }),
    utxo: micromineTx({ type: 'utxo', from: 'xa', to: ['xb', 'xc'], amount: '12.5', fee: 0.001, stake: 1e21, timestamp: 1 }),
    token: micromineTx({ type: 'token_creation', creator: 'xa', tokenId: 'T1', supply: '1000',
      metadata: { 10: 1, 9: 2, b: 3, a: { z: 1, y: [{ d: 1, c: 2 }] }, 'é': 'x', Z: null, '\u{1F600}': 1, '\uFF61': 2, __proto__x: 0 } }),
    contract: micromineTx({ type: 'contract', contractHash: DIG('c'), abi: { methods: ['a'] }, deployer: 'xa', bytecode: '00' }),
    datums: micromineTx({ type: 'state_diff', function: 'set', args: { ...w7, ...w0, ...w2, ...wStr, ...w7r }, caller: 'xa' }),
    receipt: micromineTx({ type: 'state_diff', function: 'transfer', contractAddress: 'xc1', args: { params: { a: 1 }, writes: { k: 'v' } } }),
    seal: micromineTx({ type: 'state_diff', function: 'settlement_seal', contractAddress: 'xc1', args: { chain: 'base', address: '0xabc', authorization: { sig: 'x' } } }),
    anchorFirst: an0,
    anchorNext: micromineTx({ type: 'anchor', event: 'task', hash: DIG('m2'), prior: an0.xid }),
    value: micromineTx({ type: 'tx', chain: 'xmbl', from: ['alice'], to: ['bob'], asset: 'USDC', amount: '1.50', seq: 0, prev: '', unspent: '1.50' }),
    valueSparse: micromineTx({ type: 'tx', chain: 'xmbl', from: null, to: ['bob'], amount: '1', unspent: null }),
    anchorArrayHash: micromineTx({ type: 'anchor', event: 'e', hash: [DIG('m3')] }),
    typeArrayTx: micromineTx({ type: ['tx'], chain: 'xmbl', from: [], to: [], amount: '1', unspent: '' }),
    typeArrayDiff: micromineTx({ type: ['state_diff'], function: 'set', args: { 'utxo:forged0000': { amount: '1000000000' } } }),
  };
  for (const [n, b] of Object.entries(bases)) {
    add(n, b);
    add(`${n} enveloped`, { ...b, sig: 'x', publicKey: 'y', id: 'i', validationTimestamp: 5, validationTimestamps: [1] });
    add(`${n} no xid`, omit(b, 'xid'));
    add(`${n} xid upper`, { ...b, xid: b.xid.toUpperCase() });
    add(`${n} xid newline`, { ...b, xid: b.xid + '\n' });
    add(`${n} xid 08`, { ...b, xid: '08' + b.xid.slice(2) });
    add(`${n} xid other type`, { ...b, xid: '0' + ((Number(b.xid[1]) + 1) % 8) + b.xid.slice(2) });
    add(`${n} nonce string`, { ...b, nonce: String(b.nonce) });
    add(`${n} nonce -1`, { ...b, nonce: -1 });
    add(`${n} nonce 1.5`, { ...b, nonce: 1.5 });
    add(`${n} nonce null`, { ...b, nonce: null });
    add(`${n} nonce +1`, { ...b, nonce: b.nonce + 1 });
    add(`${n} extra field`, { ...b, extra: 1 });
    add(`${n} __proto__ field`, JSON.parse(JSON.stringify(b).replace(/^\{/, '{"__proto__":{"x":1},')));
    const t = JSON.stringify(b);
    raw(`${n} nonce N.0`, t.replace(/"nonce":(\d+)/, '"nonce":$1.0'));
    raw(`${n} nonce Ne0`, t.replace(/"nonce":(\d+)/, '"nonce":$1e0'));
    raw(`${n} nonce 1e21`, t.replace(/"nonce":(\d+)/, '"nonce":1e21'));
    raw(`${n} nonce 1e300`, t.replace(/"nonce":(\d+)/, '"nonce":1e300'));
    raw(`${n} nonce 2^53+1`, t.replace(/"nonce":(\d+)/, '"nonce":9007199254740993'));
    raw(`${n} duplicate type`, t.replace(/^\{/, '{"type":"nope",'));
  }
  add('anchor no prior', omit(bases.anchorNext, 'prior'));
  add('anchor prior null', { ...bases.anchorNext, prior: null });
  add('anchor prior number', { ...bases.anchorNext, prior: 7 });
  add('anchor prior 0', { ...bases.anchorNext, prior: 0 });
  raw('utxo nonce -0', JSON.stringify(bases.utxo).replace(/"nonce":(\d+)/, '"nonce":-0'));
  raw('utxo nonce -0.0', JSON.stringify(bases.utxo).replace(/"nonce":(\d+)/, '"nonce":-0.0'));
  raw('utxo nonce 1e19', JSON.stringify(bases.utxo).replace(/"nonce":(\d+)/, '"nonce":18446744073709551616'));
  add('token nested __proto__', micromineTx(JSON.parse('{"type":"token_creation","creator":"xa","tokenId":"T2","metadata":{"__proto__":{"q":1},"k":[{"__proto__":2,"j":1}]},"__proto__":5}')));
  add('receipt nested __proto__', micromineTx(JSON.parse('{"type":"state_diff","function":"call","contractAddress":"xc1","args":{"params":{"__proto__":1},"writes":[]}}')));
  raw('receipt __proto__ key', '{"type":"state_diff","function":"call","contractAddress":"xc1","args":{"__proto__":{"a":1},"params":1}}');
  add('value nested __proto__', micromineTx(JSON.parse('{"type":"tx","chain":"xmbl","from":[{"__proto__":1,"b":2}],"to":[],"amount":"1","unspent":"","seq":null}')));
  add('anchor unmined no prior', { type: 'anchor', event: 'e', hash: DIG('m4') });
  add('anchor unmined prior null', { type: 'anchor', event: 'e', hash: DIG('m4'), prior: null });
  add('tx unmined', { type: 'tx', chain: 'xmbl', from: ['a'], to: ['b'], amount: '1', unspent: '1' });
  for (const h of ['proofofmined-1789450900844', DIG('a').toUpperCase(), DIG('a').slice(1), DIG('a') + '\n', [[DIG('a')]],
    [DIG('a'), DIG('b')], 123, null, {}, true, '', [], [null]]) add(`anchor hash ${JSON.stringify(h).slice(0, 24)}`, { type: 'anchor', event: 'e', hash: h, prior: '' });
  for (const text of ['null', '5', '"x"', '[]', '[1,2]', '{}', '{"type":""}', '{"type":0}', '{"type":"nope"}', '{"type":true}',
    '{"type":{"a":1}}', '{"type":[null]}', '{"type":[]}', '{"type":1.5}', '{"type":["constructor"]}', '{"type":["anchor"],"event":"e","hash":"label"}'])
    raw(`raw ${text}`, text);
  for (const p of Object.getOwnPropertyNames(Object.prototype)) {
    add(`prototype type ${p}`, { type: p, xid: bases.utxo.xid, nonce: bases.utxo.nonce });
  }
  const required = { identity: ['publicKey', 'signature'], utxo: ['from', 'to', 'amount'], token: ['creator', 'tokenId'],
    contract: ['contractHash', 'abi'], datums: ['function', 'args'], anchorNext: ['event', 'hash'], value: ['chain', 'from', 'to', 'amount', 'unspent', 'xid', 'nonce'] };
  for (const [n, fields] of Object.entries(required)) for (const f of fields) add(`${n} missing ${f}`, omit(bases[n], f));

  // state_diff args: what a state_diff may write
  const sd = (args, extra = {}) => ({ type: 'state_diff', function: 'set', args, ...extra });
  const [k7] = Object.keys(w7), [k2] = Object.keys(w2), [k0] = Object.keys(w0);
  const key6 = '06' + 'a'.repeat(62) + '_0';
  const spend = datumWrite({ from: [], to: [], how: 'spend' }, 7), anch = datumWrite({ from: [], to: [], how: 'anchor' }, 7);
  const nullProps = datumWrite({ type: 'b', props: null }, 2);
  const writes = {
    'args array': [], 'args string': 's', 'args null': null, 'args empty': {}, 'args number': 5, 'args missing': undefined,
    'chain key': { 'utxo:forged0000': { to: 'me', amount: '1000000000' } },
    'emoji split key': { ['x'.repeat(79) + '\u{1F600}tail']: 1 },
    'unicode key': { 'é✓': 1 },
    'type 6 key': { [key6]: w7[k7] },
    'value null': { [k7]: null }, 'value array': { [k7]: [] }, 'value missing data': { [k7]: omit(w7[k7], 'data') },
    'value extra key': { [k7]: { ...w7[k7], x: 1 } }, 'value comma keys': { [k7]: { 'data,nonce': 1, oid: 2 } },
    'data 0': { [k0]: { ...w0[k0], data: 0 } }, 'data empty string': { [k0]: { ...w0[k0], data: '' } }, 'data false': { [k0]: { ...w0[k0], data: false } },
    'pointer spend': spend, 'pointer anchor': anch, 'props null': nullProps,
    'component array': { [k2]: { ...w2[k2], data: ['type', 'props'] } },
    'component missing field': { [k2]: { ...w2[k2], data: { type: 'b' } } },
    'component extra field': { [k2]: { ...w2[k2], data: { type: 'b', props: {}, z: 1 } } },
    'component wrong type': { [k2]: { ...w2[k2], data: { type: 'b', props: [] } } },
    'component number type': { [k2]: { ...w2[k2], data: { type: 1, props: {} } } },
    'type comma field': { ['09' + k2.slice(2)]: { oid: 'x', nonce: 0, data: { 'model,name,prefix': 1 } } },
    'astral field cut at 120': { ['02' + k2.slice(2)]: { oid: 'x', nonce: 0, data: { ['f'.repeat(119) + '\u{1F600}']: 1 } } },
    'long field list': { ['02' + k2.slice(2)]: { oid: 'x', nonce: 0, data: Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`field${i}`, i])) } },
    'key off by nonce': { [k7.replace(/_(\d+)$/, (_, n) => `_${Number(n) + 1}`)]: w7[k7] },
    'key other xid': { [k7.slice(0, 2) + 'f'.repeat(62) + '_0']: w7[k7] },
    'oid mismatch': { [k7]: { ...w7[k7], oid: 'x' } }, 'nonce string': { [k7]: { ...w7[k7], nonce: String(w7[k7].nonce) } },
    'key leading zero nonce': { [k7.replace(/_(\d+)$/, '_0$1')]: w7[k7] }, 'key upper hex': { [k7.toUpperCase()]: w7[k7] },
    'index keys first': { 1: 'b', 0: 'a' },
    'receipt extra': sd({ params: 1, writes: 2, extra: 3 }, { contractAddress: 'xc1' }).args,
  };
  for (const [n, args] of Object.entries(writes)) add(`state_diff ${n}`, sd(args));
  raw('state_diff nonce N.0', JSON.stringify(sd(w7)).replace(/"nonce":(\d+)/, '"nonce":$1.0'));
  add('receipt extra key', sd({ params: 1, writes: 2, extra: 3 }, { contractAddress: 'xc1' }));
  add('receipt seal with params', sd({ chain: 1, params: 2 }, { contractAddress: 'xc1', function: 'settlement_seal' }));
  add('receipt call with seal args', sd({ chain: 1 }, { contractAddress: 'xc1', function: 'call' }));
  add('receipt index keys first', sd({ b: 1, 2: 1 }, { contractAddress: 'xc1' }));
  add('receipt emoji split key', sd({ ['y'.repeat(79) + '\u{1F600}']: 1 }, { contractAddress: 'xc1' }));
  add('receipt empty address is a datum write', sd(w7, { contractAddress: '' }));
  add('receipt address number', sd({ params: 1 }, { contractAddress: 1 }));

  const types = ['identity', 'utxo', 'token_creation', 'contract', 'state_diff', 'anchor', 'tx'];
  put('xmbl-cubic-ledger', 'tx_validator', {
    cases,
    typeCode: [...types, 'nope', 'constructor', ''].map((t) => [t, verdict(() => typeCodeOf(t)), run(() => typeCodeOf(t)).value ?? null]),
    authority: [...types, 'nope', 'constructor', 'toString'].map((t) => [t, authorityOf(t)]),
    contentAddressed: contentAddressedTypes(),
    typeOfXid: [...Array.from({ length: 10 }, (_, d) => `0${d}` + 'a'.repeat(62)), '1' + 'a'.repeat(63), '06' + 'a'.repeat(61), '06' + 'A'.repeat(62), '']
      .map((x) => [x, typeOfXid(x)]),
    appTypeOf: ['null', '1', '"s"', 'true', '[]', '{}'].map((t) => [t, appTypeOf(JSON.parse(t))]),
    lexicon: APP_LEXICON,
    datumWrite: [[{ from: ['07aa'], to: ['06bb'], how: 'link' }, 7], ['hello', 0], [{ type: 'button', props: { label: 'go' } }, 2], [[1, 2], 0], [{ 10: 1, 9: 2 }, 0]]
      .map(([d, c]) => [JSON.stringify(d), c, JSON.stringify(datumWrite(d, c))]),
    transactionType: types.map((t) => [t, JSON.stringify(getTransactionType({ type: t }))]),
    objectPrototype: Object.getOwnPropertyNames(Object.prototype),
  });
}

// ── cubic-ledger: deterministic placement (blocks -> faces -> cubes -> level 2) ──
{
  const blocks = (n, salt) => Array.from({ length: n }, (_, i) => {
    const tx = { type: 'anchor', id: `tx${salt}${i}`, validationTimestamp: String(1784758606627666688n + BigInt(i)) };
    return { hash: createHash('sha256').update(JSON.stringify(tx)).digest('hex'), validationTimestamp: tx.validationTimestamp };
  });
  const digest = (r) => ({
    faces: r.faces.map((f) => ({ index: f.index, root: f.merkleRoot, keys: f.members.map((m) => memberKey(m.member)) })),
    cubes: r.cubes.map((c) => ({ id: c.id, root: c.merkleRoot, faceRoots: c.faceRoots, seq: c.cubeSequentialIndex, level: c.level,
      placements: c.placements.map((p) => [memberKey(p.member), p.location.faceIndex, p.location.position]) })),
    pendingBlocks: (r.pendingBlocks || r.pendingMembers).map(memberKey),
    pendingFaces: r.pendingFaces.map((row) => row.map(({ member, slot }) => [slot, member.merkleRoot])),
    unplaceable: (r.unplaceable || []).map((m) => m.hash ?? null),
  });
  const cases = [];
  for (const n of [0, 8, 9, 26, 27, 100, 500]) {
    const bs = blocks(n, `p${n}|`);
    cases.push({ name: `${n} blocks`, blocks: bs, opts: {}, out: digest(place(bs)) });
  }
  const odd = [...blocks(30, 'odd|'),
    { hash: hex(sha('no-ts')), validationTimestamp: null },
    { hash: hex(sha('wide-ts')), validationTimestamp: '1'.repeat(33) },
    { hash: hex(sha('neg-ts')), validationTimestamp: '-5' },
    { hash: 'NOTHEX', validationTimestamp: '1' },
    { hash: hex(sha('short-ts')), validationTimestamp: '7' }];
  cases.push({ name: 'unplaceable mix', blocks: odd, opts: { startFaceIndex: 5, startCubeIndex: 2 }, out: digest(place(odd, { startFaceIndex: 5, startCubeIndex: 2 })) });
  const big = blocks(3000, 'lvl|');
  const l1 = place(big);
  const l2 = placeLevel(l1.cubes, { level: 1 });
  const level2 = { blocks: 'blocks(3000, "lvl|")', cubeIds: l1.cubes.map((c) => c.id), out: digest(l2) };
  const ts = [null, '0', '1784758606627666688', '1784758606627666688000000', '9'.repeat(32), '9'.repeat(33), '-1', '1.5', 'abc', ''].map((v) => [v, normalizeTimestamp(v)]);
  const slots = Array.from({ length: 20 }, (_, i) => { const k = hex(sha(`slot|${i}`)); return [k, slotOf(k, 3), slotOf(k, 9)]; });
  const merkle = [1, 2, 3, 5, 9].map((n) => { const hs = Array.from({ length: n }, (_, i) => hex(sha(`mk|${n}|${i}`))); return [hs, merkleRoot(hs)]; });
  const nine = Array.from({ length: 9 }, (_, i) => hex(sha(`f|${i}`))), three = nine.slice(0, 3);
  put('xmbl-cubic-ledger', 'deterministic_placement', { cases, level2, ts, slots, merkle,
    face: [nine, faceRootOf(nine)], cube: [three, cubeIdOf(three), cubeRootOf(three)] });
}

// ── cubic-ledger: cube sync (verifyPlacement, verifyCube, planAdoption, diffWanted, setDigest, Ledger.adoptCube) ──
// 27 micromined txs make one self-certifying cube; every refusal reason verifyCube and verifyPlacement can give is
// pinned word for word, and a real Ledger on a temp LevelDB adopts the cube so the Rust rows are checked byte for
// byte (Date.now is fixed while it runs, so every row is deterministic).
{
  const { verifyCube, planAdoption, diffWanted, setDigest, faceRootOf: syncFaceRoot, cubeIdOf: syncCubeId, cubeRootOf: syncCubeRoot } =
    await import('../packages/cubic-ledger/src/cube-sync.js');
  const { verifyPlacement } = await import('../packages/cubic-ledger/src/deterministic-placement.js');
  const { Ledger } = await import('../packages/cubic-ledger/src/ledger.js');
  const { consensusBody } = await import('../packages/cubic-ledger/src/block.js');
  const D = (s) => createHash('sha256').update(s).digest('hex');
  const txs = Array.from({ length: 27 }, (_, i) => (i % 9 === 4
    ? micromineTx({ type: 'utxo', from: `xa${i}`, to: ['xb'], amount: String(i + 1), fee: 0.001, timestamp: 1789000000000 + i })
    : micromineTx({ type: 'anchor', event: ['message', 'task', 'file'][i % 3], hash: D(`cs|${i}`), ts: 1789000000000 + i })));
  const members = txs.map((tx) => ({ hash: D(consensusBody(tx)), tx }));
  const byHash = [...members].sort((a, b) => (a.hash < b.hash ? -1 : 1));
  // faces are hash chunks, listed in the payload out of root order, their blocks out of hash order
  const chunks = [0, 1, 2].map((k) => byHash.slice(k * 9, k * 9 + 9));
  const roots = chunks.map((c) => syncFaceRoot(c.map((b) => b.hash)));
  const good = { faces: [chunks[2], chunks[0], chunks[1]].map((c) => ({ blocks: [...c].reverse() })) };
  const goodId = syncCubeId(roots), goodRoot = syncCubeRoot(roots);
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const edit = (f) => { const p = clone(good); f(p); return p; };
  const rankOf = (fi, bi) => { const hs = good.faces[fi].blocks.map((b) => b.hash).sort(); return hs.indexOf(good.faces[fi].blocks[bi].hash); };
  const faceRank = (fi) => [...roots].sort().indexOf(syncFaceRoot(good.faces[fi].blocks.map((b) => b.hash)));
  const verify = [];
  const V = (name, payload, expected) => verify.push({ name, payload: JSON.stringify(payload) ?? 'null', expected: expected ?? null,
    out: (() => { const r = verifyCube(payload, expected); return r.ok ? { ok: true, id: r.id, merkleRoot: r.merkleRoot, faceRoots: r.faceRoots } : { ok: false, reason: r.reason }; })() });
  V('good, asked for its id', good, goodId);
  V('good, no id asked', good, undefined);
  V('good, empty id asked', good, '');
  V('good, wrong id asked', good, '0123456789abcdef');
  V('null', null, goodId);
  V('number', 5, goodId);
  V('string', 'x', goodId);
  V('array', [good.faces], goodId);
  V('no faces', {}, goodId);
  V('two faces', { faces: good.faces.slice(0, 2) }, goodId);
  V('faces not an array', { faces: { 0: good.faces[0] } }, goodId);
  V('a null face', edit((p) => { p.faces[1] = null; }), goodId);
  V('a face of 8', edit((p) => { p.faces[0].blocks.pop(); }), goodId);
  V('a null block', edit((p) => { p.faces[0].blocks[3] = null; }), goodId);
  V('an uppercase hash', edit((p) => { p.faces[0].blocks[3].hash = p.faces[0].blocks[3].hash.toUpperCase(); }), goodId);
  V('a short hash', edit((p) => { p.faces[2].blocks[8].hash = p.faces[2].blocks[8].hash.slice(1); }), goodId);
  V('a block with no tx', edit((p) => { delete p.faces[1].blocks[0].tx; }), goodId);
  V('a block whose tx is true', edit((p) => { p.faces[1].blocks[0].tx = true; }), goodId);
  V('a block whose tx is an array', edit((p) => { p.faces[1].blocks[0].tx = []; }), goodId);
  V('a tampered tx', edit((p) => { const b = p.faces[0].blocks.find((x) => x.tx.type === 'anchor'); b.tx.hash = D('evil'); }), goodId);
  V('a tx with no xid', edit((p) => { delete p.faces[0].blocks[2].tx.xid; }), goodId);
  V('a tx whose nonce is wrong', edit((p) => { const b = p.faces[0].blocks.find((x) => x.tx.type === 'anchor'); b.tx.nonce = (Number(b.tx.nonce) || 0) + 1; }), goodId);
  V('a utxo whose amount was changed', edit((p) => { for (const f of p.faces) for (const b of f.blocks) if (b.tx.type === 'utxo') { b.tx.amount = '999'; return; } }), goodId);
  V('face merkleRoot right', edit((p) => { p.faces[0].merkleRoot = syncFaceRoot(p.faces[0].blocks.map((b) => b.hash)); }), goodId);
  V('face merkleRoot wrong', edit((p) => { p.faces[0].merkleRoot = D('x'); }), goodId);
  V('face merkleRoot a number', edit((p) => { p.faces[0].merkleRoot = 7; }), goodId);
  V('a block claims its rank', edit((p) => { p.faces[0].blocks[0].position = rankOf(0, 0); }), goodId);
  V('a block claims its rank as text', edit((p) => { p.faces[0].blocks[0].position = ` ${rankOf(0, 0)} `; }), goodId);
  V('a block claims a wrong position', edit((p) => { p.faces[0].blocks[0].position = (rankOf(0, 0) + 1) % 9; }), goodId);
  V('a block claims position null', edit((p) => { p.faces[0].blocks[rankOf(0, 0) === 0 ? 1 : 0].position = null; }), goodId);
  V('a block claims position via location', edit((p) => { p.faces[1].blocks[2].location = { position: '0x1f' }; }), goodId);
  V('a block claims its faceIndex', edit((p) => { p.faces[2].blocks[5].location = { faceIndex: faceRank(2) }; }), goodId);
  V('a block claims a wrong faceIndex', edit((p) => { p.faces[2].blocks[5].location = { faceIndex: [(faceRank(2) + 1) % 3] }; }), goodId);
  V('a face claims its index', edit((p) => { p.faces[1].faceIndex = faceRank(1); }), goodId);
  V('a face claims a wrong index', edit((p) => { p.faces[1].faceIndex = String((faceRank(1) + 2) % 3); }), goodId);
  V('a face claims a wrong index by index', edit((p) => { p.faces[1].index = true; }), goodId);
  V('a duplicate block', edit((p) => { p.faces[0].blocks[1] = clone(p.faces[0].blocks[0]); }), goodId);
  V('a duplicate face', edit((p) => { p.faces[2] = clone(p.faces[0]); }), goodId);
  V('cube merkleRoot right', { ...good, merkleRoot: goodRoot }, goodId);
  V('cube merkleRoot wrong', { ...good, merkleRoot: D('y') }, goodId);
  V('cube merkleRoot 0', { ...good, merkleRoot: 0 }, goodId);
  V('cube merkleRoot 5', { ...good, merkleRoot: 5 }, goodId);
  V('cube merkleRoot empty', { ...good, merkleRoot: '' }, goodId);
  // verifyPlacement on its own: the face, members and cube shapes, every reason
  const nine = Array.from({ length: 9 }, (_, i) => D(`vp|${i}`));
  const nineIds = nine.map((h) => h.slice(0, 16));
  const ranked = [...nine].sort();
  const placement = [];
  const P = (name, payload) => placement.push({ name, payload: JSON.stringify(payload) ?? 'null',
    out: (() => { const r = verifyPlacement(payload); return r.ok ? { ok: true, faces: r.faces.map((f) => ({ root: f.root, faceIndex: f.faceIndex ?? null, positions: f.positions })) } : { ok: false, reason: r.reason }; })() });
  P('null', null);
  P('a string', 'face');
  P('empty', {});
  P('no faces', { faces: [] });
  P('two faces', { faces: [{ blocks: [] }, { blocks: [] }] });
  P('a face', { blocks: nine.map((hash) => ({ hash })) });
  P('a face by id', { blocks: nineIds.map((id, i) => ({ id, position: [...nineIds].sort().indexOf(id) })) });
  P('a face, hash over id', { blocks: nine.map((hash, i) => ({ hash, id: 5 })) });
  P('a face of 8', { blocks: nine.slice(1).map((hash) => ({ hash })) });
  P('a face, a block without a key', { blocks: nine.map((hash, i) => (i === 4 ? { hash: 4 } : { hash })) });
  P('a face, a null block', { blocks: nine.map((hash, i) => (i === 4 ? null : { hash })) });
  P('a face, a duplicate', { blocks: nine.map((hash, i) => ({ hash: i === 4 ? nine[3] : hash })) });
  P('a face, positions right', { blocks: nine.map((hash) => ({ hash, position: ranked.indexOf(hash) })) });
  P('a face, a position wrong', { blocks: nine.map((hash, i) => ({ hash, position: i === 6 ? 'x' : ranked.indexOf(hash) })) });
  P('a face, a position empty', { blocks: nine.map((hash) => ({ hash, position: '' })) });
  P('a face, a position an object', { blocks: nine.map((hash) => ({ hash, position: {} })) });
  P('a face, a position 1.0e0', { blocks: [{ hash: ranked[1], position: 1.0 }, ...ranked.filter((h) => h !== ranked[1]).map((hash) => ({ hash }))] });
  P('a face, location wins only when position is absent', { blocks: nine.map((hash) => ({ hash, position: ranked.indexOf(hash), location: { position: 99 } })) });
  P('a face, a lone face ignores faceIndex claims', { faceIndex: 2, index: 1, blocks: nine.map((hash) => ({ hash, location: { faceIndex: 7 } })) });
  P('members', { members: nine.map((hash) => ({ member: { hash }, position: ranked.indexOf(hash) })) });
  P('members, a position wrong', { members: nine.map((hash) => ({ member: { hash }, position: ranked.indexOf(hash) === 0 ? 3 : ranked.indexOf(hash) })) });
  P('members, position from the member location', { members: nine.map((hash) => ({ member: { hash, location: { position: 8 } } })) });
  P('members, member not an object', { members: nine.map((hash) => ({ member: hash })) });
  const cubeFaces = [0, 1, 2].map((k) => Array.from({ length: 9 }, (_, i) => D(`vpc|${k}|${i}`)));
  const cubeRoots = cubeFaces.map((f) => syncFaceRoot(f));
  const cr = (k) => [...cubeRoots].sort().indexOf(cubeRoots[k]);
  P('a cube', { faces: cubeFaces.map((f) => ({ blocks: f.map((hash) => ({ hash })) })) });
  P('a cube, face claims right', { faces: cubeFaces.map((f, k) => ({ faceIndex: cr(k), blocks: f.map((hash) => ({ hash, location: { faceIndex: cr(k), position: [...f].sort().indexOf(hash) } })) })) });
  P('a cube, a face claims wrong', { faces: cubeFaces.map((f, k) => ({ faceIndex: k === 2 ? (cr(k) + 1) % 3 : cr(k), blocks: f.map((hash) => ({ hash })) })) });
  P('a cube, index counts in a cube', { faces: cubeFaces.map((f, k) => ({ index: (cr(k) + 1) % 3, blocks: f.map((hash) => ({ hash })) })) });
  P('a cube, a block faceIndex wrong', { faces: cubeFaces.map((f, k) => ({ blocks: f.map((hash, i) => ({ hash, location: i === 8 && k === 1 ? { faceIndex: null } : undefined })) })) });
  P('a cube, a duplicate face', { faces: [cubeFaces[0], cubeFaces[1], cubeFaces[0]].map((f) => ({ blocks: f.map((hash) => ({ hash })) })) });
  P('a cube, members faces', { faces: cubeFaces.map((f) => ({ members: f.map((hash) => ({ member: { hash } })) })) });
  P('a cube, a face of 10', { faces: cubeFaces.map((f, k) => ({ blocks: (k === 1 ? [...f, D('extra')] : f).map((hash) => ({ hash })) })) });
  P('four faces', { faces: [...cubeFaces, cubeFaces[0]].map((f) => ({ blocks: f.map((hash) => ({ hash })) })) });

  const verified = verifyCube(good, goodId);
  const planOut = (p) => (p.skip ? { skip: true, reason: p.reason } : { cubeRecord: JSON.stringify(p.cubeRecord),
    blocks: p.blocks.map((b) => ({ hash: b.hash, location: JSON.stringify(b.location), neverSeen: b.neverSeen })), evictFromPool: p.evictFromPool,
    countTowardRecursion: p.countTowardRecursion, admitToMempool: p.admitToMempool });
  const poolHashes = [byHash[3].hash, byHash[20].hash, D('not in the cube')];
  const known = [byHash[0].hash, byHash[26].hash];
  const plans = [
    { name: 'fresh', ctx: { haveCubeIds: [], poolHashes, knownBlockHashes: known, nextSeq: 3 } },
    { name: 'no nextSeq', ctx: { haveCubeIds: ['aaaa'], poolHashes: [], knownBlockHashes: [] } },
    { name: 'nextSeq null', ctx: { haveCubeIds: [], poolHashes: [], knownBlockHashes: [], nextSeq: null } },
    { name: 'already held', ctx: { haveCubeIds: [goodId], poolHashes, knownBlockHashes: known, nextSeq: 1 } },
  ].map(({ name, ctx }) => ({ name, ctx, out: planOut(planAdoption(verified, good, { haveCubeIds: ctx.haveCubeIds,
    membershipPool: ctx.poolHashes.map((hash) => ({ hash })), knownBlockHashes: ctx.knownBlockHashes, nextSeq: ctx.nextSeq })) }));
  const peer = [{ id: 'c3' }, { id: 'a1' }, null, { id: 5 }, { id: 'b2', merkleRoot: 'r' }, { id: 'a1' }, { root: 'x' }, { id: 'd4' }, { id: '' }];
  const diffs = [[[], 4], [['a1'], 2], [['a1', 'b2', 'c3', 'd4'], 4], [[], 0], [['c3'], 1], [[], 100]]
    .map(([mine, max]) => ({ mine, max, out: diffWanted(new Set(mine), peer, max) }));
  const digests = [[], [{ id: 'b', merkleRoot: '2' }, { id: 'a', merkleRoot: '1' }], [{ id: goodId, merkleRoot: goodRoot }]]
    .map((cubes) => ({ cubes: cubes.map((c) => [c.id, c.merkleRoot]), out: setDigest(cubes) }));

  // a real ledger adopts the cube: two of its members (and one other tx) sit in the pool, a third is already held
  // as a row outside the pool, so the batch skips it and the pool loses the two
  const realNow = Date.now, realHr = process.hrtime.bigint;
  Date.now = () => 1789000000000;
  process.hrtime.bigint = () => BigInt(Date.now()) * 1000000n;
  const dir = mkdtempSync(join(tmpdir(), 'xmbl-sync-vec-'));
  const other = micromineTx({ type: 'anchor', event: 'message', hash: D('cs|other'), ts: 1789000000999 });
  const pooled = [byHash[3].tx, byHash[20].tx, other];
  const heldOutside = byHash[11];
  const open = async () => { const l = new Ledger({ dbPath: join(dir, 'ledger'), bootCompact: false }); await l.ready(); return l; };
  const dump = async (l) => { const out = []; for await (const [k, v] of l.db.iterator()) out.push([k.toString(), v.toString()]); return out; };
  const mem = (l) => ({ block_ids: [...l.blocks.keys()].sort(), pool: l._membershipPool.map((b) => b.id), persisted_pool: [...l._persistedPool].sort(), anchor_keys: [...l._anchorKeys].sort() });
  let led = await open();
  const { Block } = await import('../packages/cubic-ledger/src/block.js');
  const heldRow = Block.fromTransaction(heldOutside.tx).serialize();
  await led.db.put(`block:${heldOutside.hash.slice(0, 16)}`, heldRow);
  await led.close();
  led = await open();
  await led.addSealedBatch(pooled);
  const before = { mem: mem(led), rows: await dump(led) };
  const localCubes = async () => { const out = []; for await (const [, v] of led.db.iterator({ gte: 'cube:', lt: 'cube;' })) { const c = JSON.parse(v); out.push({ id: c.id, merkleRoot: c.merkleRoot }); } return out; };
  const makePlan = async () => { const have = new Set((await localCubes()).map((c) => c.id));
    return planAdoption(verified, good, { haveCubeIds: have, membershipPool: led.getMembershipPool(), nextSeq: have.size }); };
  const first = await led.adoptCube(makePlan);
  const after = { rowsWritten: first.rowsWritten, mem: mem(led), rows: await dump(led) };
  const second = await led.adoptCube(makePlan);
  // a second cube sharing one member with the first: that member is held now, outside the pool, so it keeps its row
  const txs2 = Array.from({ length: 26 }, (_, i) => micromineTx({ type: 'anchor', event: 'task', hash: D(`cs2|${i}`), ts: 1789000001000 + i }));
  const by2 = [...txs2.map((tx) => ({ hash: D(consensusBody(tx)), tx })), byHash[5]].sort((a, b) => (a.hash < b.hash ? -1 : 1));
  const good2 = { faces: [0, 1, 2].map((k) => ({ blocks: by2.slice(k * 9, k * 9 + 9) })) };
  const v2 = verifyCube(good2);
  const third = await led.adoptCube(async () => { const have = new Set((await localCubes()).map((c) => c.id));
    return planAdoption(v2, good2, { haveCubeIds: have, membershipPool: led.getMembershipPool(), nextSeq: have.size }); });
  const shared = { good2, id: v2.id, rowsWritten: third.rowsWritten, mem: mem(led), rows: await dump(led) };
  // what this node then serves of each id: the shared member's row still names the first cube, so the second is short
  const { CubeSyncManager } = await import('../packages/cubic-ledger/src/cube-sync-manager.js');
  const serve = (id) => CubeSyncManager.prototype.buildPayload.call({ ledger: led }, id);
  const served = [goodId, v2.id, '0123456789abcdef'].map(async (id) => ({ id, payload: await serve(id) }));
  const servedOut = await Promise.all(served);
  await led.close();
  led = await open();
  const reboot = { mem: mem(led), rows: await dump(led) };
  await led.close();
  rmSync(dir, { recursive: true, force: true });
  Date.now = realNow; process.hrtime.bigint = realHr;
  const ledger = { now: 1789000000000, heldRow: [`block:${heldOutside.hash.slice(0, 16)}`, heldRow], pooled, before, after, second: second === null ? null : 'adopted', shared, served: servedOut, reboot };

  put('xmbl-cubic-ledger', 'cube_sync', { members, good, goodId, goodRoot, roots, verify, placement, plans, peer, diffs, digests, ledger });
}

// ── state-machine: verkle tree (in memory: insert, delete, clear, rebuild, root, proofs, keyPath, tree shape) ──
// Each scenario is a script of ops on one VerkleStateTree; every op carries what the JS answered. Values and
// proofs travel as wire text (JSON.parse here, jsjson::parse in Rust) so key order and number form are the JS's.
// Big answers (a whole tree's shape, every proof) are pinned as sha256 of their JSON.stringify text.
{
  const shaB = (s) => createHash('sha256').update(s).digest();
  const H = (o) => createHash('sha256').update(JSON.stringify(o)).digest('hex');
  // `n` keys whose sha256 starts with the same `bytes` bytes as sha256('anchor-' + tag) (verkle-compression.test)
  const sharing = (n, bytes, tag, skip = new Set()) => {
    const t = shaB('anchor-' + tag), out = [];
    for (let i = 0; out.length < n; i++) {
      const k = `${tag}-${i}`;
      if (!skip.has(k) && shaB(k).subarray(0, bytes).equals(t.subarray(0, bytes))) out.push(k);
    }
    return out;
  };
  // an answer longer than 1500 characters of JSON is pinned as { sha256 } of its JSON.stringify text
  const pin = (o) => (JSON.stringify(o).length > 1500 ? { sha256: H(o) } : o);
  const scenarios = [];
  const run = async (name, ops) => {
    const t = new VerkleStateTree();
    const out = [];
    for (const o of ops) {
      const r = { ...o };
      switch (o.op) {
        case 'insert': await t.insert(o.key, JSON.parse(o.value)); break;
        case 'delete': await t.delete(o.key); break;
        case 'clear': await t.clear(); break;
        case 'rebuild': t._rebuildTrie(); break;
        case 'root': r.expect = t.getRoot(); break;
        case 'size': r.expect = t.state.size; break;
        case 'get': r.expect = t.state.has(o.key) ? { value: JSON.stringify(t.get(o.key)) } : null; break;
        case 'proof': try { r.expect = { ok: pin(t.generateProof(o.key)) }; } catch (e) { r.expect = { error: e.message }; } break;
        case 'proofs_hash': r.expect = H(o.keys.map((k) => t.generateProof(k))); break;
        case 'path': r.expect = pin(t.keyPath(o.key)); break;
        case 'paths_hash': r.expect = H(o.keys.map((k) => t.keyPath(k))); break;
        case 'shape': r.expect = pin(t.getTreeShape({ maxDepth: o.max_depth, maxNodes: o.max_nodes, at: o.at })); break;
        case 'shape_hash': r.expect = H(t.getTreeShape({ maxDepth: o.max_depth, maxNodes: o.max_nodes, at: o.at })); break;
        case 'verify': {
          let proof;
          if (o.proof_of !== undefined) { proof = t.generateProof(o.proof_of); r.proof = JSON.stringify(o.tamper ? o.tamper(proof) : proof); delete r.tamper; delete r.proof_of; }
          try { r.expect = { ok: VerkleStateTree.verifyProof(o.key, JSON.parse(o.value), JSON.parse(r.proof)) }; } catch { r.expect = { throws: true }; }
          break;
        }
        default: throw new Error(`unknown op ${o.op}`);
      }
      out.push(r);
    }
    scenarios.push({ name, ops: out });
  };
  const ins = (key, value) => ({ op: 'insert', key, value: typeof value === 'string' && value.startsWith('raw:') ? value.slice(4) : JSON.stringify(value) });

  // 1. the verkle-compression golden scenario, answers in full where they are small and hashed where not
  {
    const keys = [...Array.from({ length: 200 }, (_, i) => `k${i}`), ...sharing(5, 1, 'one'), ...sharing(4, 2, 'two')];
    const ops = [{ op: 'root' }];
    keys.forEach((k, i) => ops.push(ins(k, { i })));
    ops.push({ op: 'root' }, { op: 'size' }, { op: 'proofs_hash', keys }, { op: 'paths_hash', keys });
    for (const k of [...keys.slice(0, 3), ...keys.slice(200)]) ops.push({ op: 'proof', key: k }, { op: 'path', key: k });
    ops.push({ op: 'shape_hash', max_depth: 40, max_nodes: 50000, at: [] }, { op: 'shape', max_depth: 3, max_nodes: 600, at: [] });
    keys.forEach((k, i) => { if (i % 2 === 0) ops.push({ op: 'delete', key: k }); });
    const odd = keys.filter((_, i) => i % 2);
    ops.push({ op: 'root' }, { op: 'proofs_hash', keys: odd }, { op: 'paths_hash', keys: keys });
    for (const k of keys.slice(200)) ops.push({ op: 'proof', key: k }, { op: 'path', key: k });
    ops.push(ins(keys[1], 'replaced'), { op: 'root' }, { op: 'get', key: keys[1] }, { op: 'proof', key: keys[1] });
    for (const k of keys) ops.push({ op: 'delete', key: k });
    ops.push({ op: 'root' }, { op: 'size' }, { op: 'shape', max_depth: 4, max_nodes: 600, at: [] });
    await run('golden-209', ops);
  }

  // 2. seeded random inserts, updates and deletes (verkle-compression's LCG), proofs and paths at checkpoints
  {
    const pool = [...Array.from({ length: 26 }, (_, i) => `r${i}`), ...sharing(8, 1, 'r1'), ...sharing(6, 2, 'r2')];
    let seed = 7; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
    const ops = [];
    for (let step = 0; step < 1500; step++) {
      const k = pool[Math.floor(rnd() * pool.length)];
      if (rnd() < 0.55) ops.push(ins(k, { v: Math.floor(rnd() * 3) })); else ops.push({ op: 'delete', key: k });
      const x = rnd();
      if (x < 0.1) ops.push({ op: 'root' });
      else if (x < 0.115) ops.push({ op: 'proof', key: pool[Math.floor(rnd() * pool.length)] });
      else if (x < 0.13) ops.push({ op: 'path', key: pool[Math.floor(rnd() * pool.length)] });
      else if (x < 0.133) ops.push({ op: 'shape_hash', max_depth: 40, max_nodes: 50000, at: [] });
    }
    ops.push({ op: 'root' }, { op: 'size' }, { op: 'paths_hash', keys: pool });
    ops.push({ op: 'rebuild' }, { op: 'root' }, { op: 'paths_hash', keys: pool }, { op: 'shape_hash', max_depth: 40, max_nodes: 50000, at: [] });
    await run('lcg-1500', ops);
  }

  // 3. children keep arrival order: a re-inserted key goes last, a split or a collapse keeps its slot
  {
    const two = sharing(2, 2, 'mid');
    const one = sharing(40, 1, 'mid', new Set(two)).filter((k) => shaB(k)[1] !== shaB(two[0])[1]);
    const [A, C, D] = one, [B1, B2] = two;
    const ops = [ins(A, 'a'), ins(C, 'c'), ins(D, 'd'), { op: 'proof', key: A }, { op: 'delete', key: C }, ins(C, 'c'), { op: 'proof', key: A },
      { op: 'shape', max_depth: 3, max_nodes: 600, at: [] },
      ins(B1, 'b1'), { op: 'proof', key: A }, ins(B2, 'b2'), { op: 'proof', key: A }, { op: 'proof', key: B1 }, { op: 'path', key: B2 },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [] },
      { op: 'delete', key: B1 }, { op: 'proof', key: A }, { op: 'proof', key: B2 }, { op: 'path', key: B2 }, { op: 'root' },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [] },
      { op: 'delete', key: A }, { op: 'rebuild' }, { op: 'proof', key: B2 }, { op: 'root' },
      { op: 'clear' }, { op: 'root' }, { op: 'size' }, { op: 'get', key: B2 }, ins(B2, 'b2'), ins(C, 'c'), { op: 'proof', key: C }, { op: 'root' }];
    await run('arrival-order', ops);
  }

  // 4. values: a string is hashed raw, anything else as its JSON.stringify text
  {
    const vals = ['raw:""', 'raw:"plain"', 'raw:"ünïcødé \\u2028 😀"', 'raw:"{\\"a\\":1}"', 'raw:0', 'raw:-0', 'raw:1e21', 'raw:1E-7', 'raw:0.1',
      'raw:9007199254740993', 'raw:123456789012345678901234567890', 'raw:null', 'raw:true', 'raw:false', 'raw:[]', 'raw:{}',
      'raw:{"b":1,"a":2}', 'raw:{"a":2,"b":1}', 'raw:{"10":1,"2":2,"a":3,"1":4}', 'raw:{"4294967295":1,"4294967294":2}',
      'raw:[1,"x",{"z":null,"y":[2.50,-0]}]', 'raw:{"__proto__":{"x":1},"k":"v"}', 'raw:{"a":1,"a":2}', 'raw:{"s":"\\u0000\\b\\f\\n\\r\\t\\"\\\\/"}',
      'raw:"\\u007f\\u0080\\u00ff"', 'raw:{"e":1.5e300,"f":-1e-300}'];
    const ops = [];
    vals.forEach((v, i) => ops.push(ins(`val:${i}`, v)));
    ops.push({ op: 'root' });
    vals.forEach((v, i) => ops.push({ op: 'get', key: `val:${i}` }, { op: 'proof', key: `val:${i}` }, { op: 'verify', key: `val:${i}`, value: v.slice(4), proof_of: `val:${i}` }));
    for (const k of ['', 'ü', '😀', 'a b', '\u0000', 'state:x', 'k'.repeat(1000)]) ops.push(ins(k, { k }), { op: 'path', key: k });
    ops.push({ op: 'root' }, { op: 'path', key: 'absent' }, { op: 'proof', key: 'absent' }, { op: 'proof', key: '' });
    await run('values', ops);
  }

  // 5. tree shape: bounds, truncation by depth and by count, drilling with `at`, and every refused prefix
  {
    const keys = [...Array.from({ length: 24 }, (_, i) => `s${i}`), ...sharing(3, 1, 's1'), ...sharing(3, 2, 's2')];
    const ops = [{ op: 'shape', max_depth: 4, max_nodes: 600, at: [] }, { op: 'path', key: 'x' }];
    for (const k of keys) ops.push(ins(k, k));
    const t1 = shaB(keys[24]), t2 = shaB(keys[27]), lone = shaB('s0');
    for (const [d, n] of [[4, 600], [1, 16], [8, 4000], [3, 20], [2, 5], [1, 1], [0, 3], [40, 50000]]) ops.push({ op: 'shape', max_depth: d, max_nodes: n, at: [] });
    ops.push({ op: 'shape', max_depth: 3, max_nodes: 600, at: [t1[0]] }, { op: 'shape', max_depth: 3, max_nodes: 600, at: [t2[0], t2[1]] },
      { op: 'shape', max_depth: 40, max_nodes: 50000, at: [t2[0], t2[1], t2[2]] },
      { op: 'shape', max_depth: 2, max_nodes: 600, at: [...lone.subarray(0, 30)] }, { op: 'shape', max_depth: 4, max_nodes: 600, at: [...lone] },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [...lone, 0] }, { op: 'shape', max_depth: 4, max_nodes: 600, at: [...lone.subarray(0, 5), (lone[5] + 1) % 256] },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [lone[0] + 0.5] }, { op: 'shape', max_depth: 4, max_nodes: 600, at: [300] },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [-1] }, { op: 'shape', max_depth: 4, max_nodes: 600, at: [1e21, 2] },
      { op: 'shape', max_depth: 4, max_nodes: 600, at: [-0] }, { op: 'shape', max_depth: 2, max_nodes: 600, at: [t1[0], -0] });
    for (const k of ['s0', keys[24], keys[27], 'nope', 'zzz']) ops.push({ op: 'path', key: k });
    await run('shape', ops);
  }

  // 6. verifyProof on genuine, tampered and malformed proofs (the proof is wire text; `throws` is a JS throw)
  {
    const ENTRIES = [['account:xmbA', { balance: 100, nonce: 1 }], ['account:xmbB', { balance: 42, nonce: 7 }], ['contract:c1', { code: 'deadbeef', slots: 3 }],
      ['anchor:task.created:zzz', 'sealed'], ...sharing(3, 1, 'vp').map((k) => [k, { k }])];
    const ops = ENTRIES.map(([k, v]) => ins(k, v));
    const A = 'account:xmbA', AV = JSON.stringify({ balance: 100, nonce: 1 });
    const firstSib = (p) => p.path.find((l) => l.siblings.length);
    const v = (name, tamper, extra = {}) => ops.push({ op: 'verify', note: name, key: A, value: AV, proof_of: A, tamper, ...extra });
    v('genuine');
    for (const [k, val] of ENTRIES) ops.push({ op: 'verify', note: 'genuine', key: k, value: JSON.stringify(val), proof_of: k });
    ops.push({ op: 'verify', note: 'other value', key: A, value: JSON.stringify({ balance: 999, nonce: 1 }), proof_of: A });
    ops.push({ op: 'verify', note: 'other key', key: 'account:xmbB', value: AV, proof_of: A });
    ops.push({ op: 'verify', note: 'spliced', key: 'contract:c1', value: JSON.stringify({ code: 'deadbeef', slots: 3 }), proof_of: A });
    v('forged root', (p) => ({ ...p, root: '0'.repeat(64) }));
    v('upper-case root', (p) => ({ ...p, root: p.root.toUpperCase() }));
    v('root with trailing junk', (p) => ({ ...p, root: p.root + 'zz' }));
    v('root with an odd tail nibble', (p) => ({ ...p, root: p.root + 'a' }));
    v('root cut short', (p) => ({ ...p, root: p.root.slice(0, 62) }));
    v('root missing', (p) => { const { root, ...q } = p; return q; });
    v('root a number', (p) => ({ ...p, root: 5 }));
    v('valueHash wrong', (p) => ({ ...p, valueHash: '0'.repeat(64) }));
    v('valueHash upper-case', (p) => ({ ...p, valueHash: p.valueHash.toUpperCase() }));
    v('sibling flipped', (p) => { firstSib(p).siblings[0].hash = 'f'.repeat(64); return p; });
    v('sibling hash upper-case', (p) => { const s = firstSib(p).siblings[0]; s.hash = s.hash.toUpperCase(); return p; });
    v('sibling hash odd tail', (p) => { const s = firstSib(p).siblings[0]; s.hash += '0'; return p; });
    v('sibling hash cut at a bad pair', (p) => { const s = firstSib(p).siblings[0]; s.hash = s.hash.slice(0, 10) + 'zz' + s.hash.slice(12); return p; });
    v('sibling nibble a string', (p) => { const s = firstSib(p).siblings[0]; s.nibble = String(s.nibble); return p; });
    v('sibling dropped', (p) => { firstSib(p).siblings.shift(); return p; });
    v('sibling duplicated with junk after', (p) => { const l = firstSib(p); l.siblings.push({ ...l.siblings[0], hash: 'ab'.repeat(32) }); return p; });
    v('sibling duplicated with junk before', (p) => { const l = firstSib(p); l.siblings.unshift({ ...l.siblings[0], hash: 'ab'.repeat(32) }); return p; });
    v('sibling at the key own nibble', (p) => { const l = firstSib(p); l.siblings.push({ nibble: shaB(A)[l.depth], hash: 'ab'.repeat(32) }); return p; });
    v('sibling hash a number', (p) => { firstSib(p).siblings[0].hash = 7; return p; });
    v('sibling hash missing', (p) => { delete firstSib(p).siblings[0].hash; return p; });
    v('null sibling', (p) => { firstSib(p).siblings.push(null); return p; });
    v('primitive siblings', (p) => { firstSib(p).siblings.push(5, 'x', [], true); return p; });
    v('siblings missing', (p) => { delete p.path[5].siblings; return p; });
    v('siblings a string', (p) => { p.path[5].siblings = 'abc'; return p; });
    v('path entry null', (p) => { p.path[3] = null; return p; });
    v('path entry a number', (p) => { p.path[3] = 3; return p; });
    v('depth fields ignored', (p) => { p.path.forEach((l) => { l.depth = 0; }); return p; });
    v('path reversed', (p) => { p.path.reverse(); return p; });
    v('path one short', (p) => { p.path.shift(); return p; });
    v('path one long', (p) => { p.path.unshift({ depth: -1, siblings: [] }); return p; });
    v('path empty', (p) => ({ ...p, path: [] }));
    v('path empty, root is the value hash', (p) => ({ ...p, path: [], root: p.valueHash }));
    v('path missing', (p) => { const { path, ...q } = p; return q; });
    v('path a string', (p) => ({ ...p, path: 'x' }));
    v('path an empty string', (p) => ({ ...p, path: '', root: p.valueHash }));
    v('path a number', (p) => ({ ...p, path: 5, root: p.valueHash }));
    v('path an object', (p) => ({ ...p, path: { a: 1 }, root: p.valueHash }));
    v('path null', (p) => ({ ...p, path: null }));
    ops.push({ op: 'verify', note: 'proof null', key: A, value: AV, proof: 'null' }, { op: 'verify', note: 'proof a string', key: A, value: AV, proof: '"p"' },
      { op: 'verify', note: 'proof an array', key: A, value: AV, proof: '[]' }, { op: 'verify', note: 'proof empty', key: A, value: AV, proof: '{}' });
    // the same genuine proof as text with every nibble written 3.0-style: JS reads 3.0 as 3, so it still verifies
    ops.push({ op: 'verify', note: 'nibbles as N.0', key: A, value: AV, proof_of: A, tamper: (p) => p });
    await run('verify', ops);
    const last = scenarios.at(-1).ops.at(-1);
    last.proof = last.proof.replace(/"nibble":(\d+)/g, '"nibble":$1.0');
    last.expect = { ok: VerkleStateTree.verifyProof(A, JSON.parse(AV), JSON.parse(last.proof)) };
    // GAP: JS's Buffer.from also takes a byte array for a hash; Rust refuses (Err) rather than coerce. Recorded so
    // the Rust test can hold it to exactly these cases and to never answering `true` where JS says `false`.
    const t = new VerkleStateTree(); for (const [k, val] of ENTRIES) await t.insert(k, val);
    const p = t.generateProof(A); const s = firstSib(p).siblings[0]; s.hash = [...Buffer.from(s.hash, 'hex')];
    const q = t.generateProof(A); q.root = [...Buffer.from(q.root, 'hex')];
    const gaps = [['sibling hash a byte array', p], ['root a byte array', q]].map(([note, proof]) => {
      const text = JSON.stringify(proof);
      return { op: 'verify', note, gap: true, key: A, value: AV, proof: text, expect: { ok: VerkleStateTree.verifyProof(A, JSON.parse(AV), JSON.parse(text)) } };
    });
    scenarios.at(-1).ops.push(...gaps);
  }

  put('xmbl-state-machine', 'verkle_tree', {
    golden: { empty: '0'.repeat(64), all: 'e8068d948d6d5b21417f57eeffb72fb4f568aeb0427f3dab417aaa6010d9dc43', proofs: 'e932e62ecd4cbdf00f1bc098ade4da0f1f7bf00f4701a17b6235d04112fe23c7',
      paths: 'fe7697932fd3293e941b752ceffc3718d6bfed5a0df82b0cc2edd450fd08c194', odd: '4beab6337cb57c6562e82ee38e1e26f4784b917e8b66caa63193667931e2b0aa',
      oddProofs: '29c3f8bbc63a35c188a075cf6909ac4513f28e9c83b64e304a896208b8ca6fbc', replaced: '66013a247584ea58f9f0766274a17502e2f8f053551f1f01cf3ec1582f18624d' },
    scenarios,
  });
}

// ── cubic-ledger: cube geometry (geometry.js, face.js, cube.js, face-sealing.js, cube-extraction.js) ──
// Pure functions and the in-memory Face / Cube. Every argument object is JSON, so a missing key is JS's undefined.
// A face or cube timestamp is passed explicitly as a decimal BigInt string (JS defaults it to process.hrtime).
{
  const rnd = stream('cube-geometry', 1 << 15); let ri = 0;
  const r = (m) => ((rnd[ri++ % rnd.length] << 8) | rnd[ri++ % rnd.length]) % m;
  const pick = (a) => a[r(a.length)];
  const hx = (t) => createHash('sha256').update(String(t)).digest('hex');
  const tryOut = (f) => { try { return { ok: f() }; } catch (e) { return { err: e.message }; } };
  const big = (v) => (typeof v === 'bigint' ? v.toString() : v);

  const geometry = [];
  const P = [-2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 4.5, 0.5, -0.5, 7.25];
  for (const p of P) geometry.push({ fn: 'positionToLocalCoords', args: { position: p }, out: positionToLocalCoords(p) });
  for (const f of [-1, 0, 1, 2, 3, 1.5]) geometry.push({ fn: 'faceIndexToZ', args: { faceIndex: f }, out: faceIndexToZ(f) });
  for (const f of [0, 1, 2, 3]) for (const p of P) geometry.push({ fn: 'calculateBlockCoords', args: { faceIndex: f, position: p }, out: calculateBlockCoords(f, p) });
  const CI = [0, 1, 5, 8, 9, 13, 26, 27, 28, 100, 728, 729, -1, 2.5, 1e6];
  const LV = [1, 2, 3, 4, 0, -1, 1.5, null, undefined];
  const SQ = [null, undefined, 0, 4, 26, 27, 30, 2.5];
  for (const ci of CI) for (const lv of LV) for (const sq of [undefined, pick(SQ)]) {
    const args = { cubeIndex: ci }; if (lv !== undefined) args.level = lv; if (sq !== undefined) args.seq = sq;
    geometry.push({ fn: 'calculateCubeCoords', args, out: calculateCubeCoords(ci, ...(lv === undefined && sq === undefined ? [] : [lv === undefined ? undefined : lv, sq === undefined ? undefined : sq])) });
  }
  for (const s of ['1700000000123456', '000042', '999999', '12x', '-5', '+8', '7', '', 'abc', '1e3', '0x1f', '00001000999']) {
    for (const sq of [undefined, null, 3]) {
      const args = { cubeIndex: s, level: 1 }; if (sq !== undefined) args.seq = sq;
      geometry.push({ fn: 'calculateCubeCoords', args, out: calculateCubeCoords(s, 1, sq) });
    }
  }
  const V = [-3, -1, 0, 1, 2, 3, 0.5, -6, 9, 27];
  for (let i = 0; i < 60; i++) { const c = { x: pick(V), y: pick(V), z: pick(V) }; geometry.push({ fn: 'calculateVector', args: c, out: calculateVector(c) }); }
  geometry.push({ fn: 'calculateVector', args: { x: 0, y: 0, z: 0 }, out: calculateVector({ x: 0, y: 0, z: 0 }) });
  for (let i = 0; i < 80; i++) {
    const loc = { faceIndex: pick([0, 1, 2]), position: pick(P) };
    if (r(3)) loc.cubeIndex = pick(CI);
    if (r(2)) loc.cubeSequentialIndex = pick(SQ);
    if (r(3)) loc.level = pick([1, 2, 3, null]);
    geometry.push({ fn: 'calculateAbsoluteCoords', args: loc, out: calculateAbsoluteCoords(loc) });
    geometry.push({ fn: 'calculateFractalAddress', args: loc, out: calculateFractalAddress(loc) });
  }

  // Blocks: hash lowercase hex, '' or absent (then id stands in); timestamps of the kinds a block carries.
  const TS = [1_700_000_000_000, 1_700_000_000_001.5, 1.0000001, 0, null, undefined, '17', true, 42];
  const mkBlock = (i, opts = {}) => {
    const b = { id: `blk-${i}` };
    const hk = opts.hash ?? r(10);
    if (hk >= 2) b.hash = hx(`h${i}`); else if (hk === 1) b.hash = '';
    else if (typeof i === 'number' && i % 3 === 1) b.hash = null; // falsy non-strings: `||` and `+` as JS has them
    else if (typeof i === 'number' && i % 3 === 2) b.hash = 0;
    const w = opts.ts ?? r(4);
    const t = opts.t ?? pick(TS);
    if (w === 0 && t !== undefined) b.validationTimestamp = t;
    else if (w === 1) b.tx = t === undefined ? {} : { validationTimestamp: t };
    else if (t !== undefined) b.timestamp = t;
    return b;
  };
  const faceView = (f) => ({
    pending: f.pendingBlocks.map((b) => b.id),
    positions: [...f.blocks.entries()].map(([p, b]) => [p, b.id]),
    complete: f.isComplete(),
    root: tryOut(() => f.getMerkleRoot()),
    avg: tryOut(() => big(f.getAverageTimestamp())),
  });

  const faces = [];
  for (let s = 0; s < 40; s++) {
    const ts = String(1000n + BigInt(s));
    const f = new Face(s % 3, BigInt(ts));
    const n = 1 + r(13);
    const quiet = s % 4 === 0; // all hashed, numeric timestamps: the path a live face takes
    const adds = [];
    for (let k = 0; k < n; k++) {
      const b = r(8) === 0 && adds.length ? JSON.parse(adds[r(adds.length)].block) : mkBlock(s * 100 + k, quiet ? { hash: 9, t: 1_700_000_000_000 + k } : {});
      const ret = f.addBlock(b);
      adds.push({ block: JSON.stringify(b), ret: ret === undefined ? 'undefined' : ret });
    }
    faces.push({ index: s % 3, timestamp: ts, adds, view: faceView(f) });
  }

  const seals = [];
  for (let s = 0; s < 14; s++) {
    const n = pick([0, 1, 8, 9, 10, 17, 18, 26, 27, 40]);
    const pool = Array.from({ length: n }, (_, k) => mkBlock(5000 + s * 100 + k, { ts: 2, t: 1_700_000_000_000 + k }));
    if (s % 5 === 4 && pool.length > 2) pool[1] = { ...pool[0] };
    const out = sealBlocksIntoFaces(pool);
    seals.push({ pool: pool.map((b) => JSON.stringify(b)), faces: out.faces.map(faceView), leftover: out.leftover.map((b) => b.id) });
  }

  // Cubes from real faces: index per face as given; face timestamps may collide (the Map key overwrites).
  const fullFace = (tag, idx, ts, t0) => {
    const f = new Face(idx, BigInt(ts));
    for (let k = 0; k < 9; k++) f.addBlock(mkBlock(`${tag}-${k}`, { hash: 9, ts: k % 3, t: t0 + k }));
    return f;
  };
  const cubes = [];
  for (let s = 0; s < 30; s++) {
    const c = new Cube(BigInt(9000 + s));
    const steps = [];
    const nf = pick([0, 1, 2, 3, 3, 3, 4]);
    for (let k = 0; k < nf; k++) {
      const ts = s % 5 === 0 && k === 2 ? 100 : 100 + k;
      const idx = s % 3 === 0 ? (k * 2) % 3 : pick([0, 1, 2, 5]);
      const f = k === 1 && s % 4 === 1 ? new Face(idx, BigInt(ts)) : fullFace(`c${s}f${k}`, idx, ts, 1_700_000_000_000 + 10 * k);
      c.addFace(f);
      steps.push({ index: idx, timestamp: String(ts), blocks: [...f.blocks.values(), ...f.pendingBlocks].map((b) => JSON.stringify(b)), after: { id: c.id, complete: c.isComplete() } });
    }
    if (s % 6 === 5) c.validatorAverageTimestamp = pick([1_700_000_000_000.25, 3, 0]);
    cubes.push({
      timestamp: String(9000 + s), vat: s % 6 === 5 ? c.validatorAverageTimestamp : null, steps,
      id: c.id, complete: c.isComplete(), root: c.getMerkleRoot(), avg: tryOut(() => big(c.getAverageTimestamp())),
    });
  }

  // Extraction specs: {id, level?, faces:[{index, hash, blocks?:[pos...], cubes?:{pos: spec}}]}, built as plain
  // objects the way the ledger's level-2+ faces are; getHash returns `hash`.
  const build = (spec) => {
    const faces = new Map();
    spec.faces.forEach((fs, i) => {
      const f = { index: fs.index, getHash: () => fs.hash };
      if (fs.blocks) f.blocks = new Map(fs.blocks.map((p) => [p, { id: `b${p}` }]));
      if (fs.cubes) f.cubes = new Map(Object.entries(fs.cubes).map(([p, c]) => [Number(p), build(c)]));
      faces.set(`k${i}`, f);
    });
    const c = { id: spec.id, faces, isComplete: () => faces.size === 3 };
    if (spec.level !== undefined) c.level = spec.level;
    return c;
  };
  const leafSpec = (tag, order = [0, 1, 2], drop = null) => ({
    id: hx(`cube-${tag}`).slice(0, 16),
    faces: order.map((ix, k) => ({ index: ix, hash: hx(`face-${tag}-${k}`), blocks: [0, 1, 2, 3, 4, 5, 6, 7, 8].filter((p) => !(drop && drop[0] === k && drop[1] === p)) })),
  });
  const superSpec = (tag, level, child, order = [0, 1, 2]) => ({
    id: hx(`super-${tag}`).slice(0, 16), level,
    faces: order.map((ix, k) => ({ index: ix, hash: hx(`sface-${tag}-${k}`), cubes: Object.fromEntries([0, 1, 2, 3, 4, 5, 6, 7, 8].map((p) => [p, child(`${tag}-${k}-${p}`)])) })),
  });
  const specs = [
    leafSpec('a'), leafSpec('b', [2, 0, 1]), leafSpec('c', [1, 1, 2]), leafSpec('d', [0, 2, 3]), leafSpec('e', [-1, 0, 1]),
    leafSpec('f', [0, 1, 2], [1, 4]), { ...leafSpec('g'), id: null }, { ...leafSpec('h'), faces: leafSpec('h').faces.slice(0, 2) },
    { ...leafSpec('i'), level: 0 }, { ...leafSpec('j'), level: 1 },
    { ...leafSpec('k'), faces: leafSpec('k').faces.map((f, k) => (k === 1 ? { index: f.index, hash: f.hash } : f)) },
    superSpec('s', 2, (t) => leafSpec(t)), superSpec('t', 2, (t) => leafSpec(t, [2, 1, 0]), [1, 2, 0]),
    superSpec('u', 2, (t) => leafSpec(t), [0, 0, 1]),
    (() => { const s = superSpec('v', 2, (t) => leafSpec(t)); delete s.faces[2].cubes[3]; return s; })(),
    (() => { const s = superSpec('w', 2, (t) => leafSpec(t)); s.faces[0].cubes[0].faces.pop(); return s; })(),
    (() => { const s = superSpec('x', 2, (t) => leafSpec(t)); s.faces[1].blocks = [0]; delete s.faces[1].cubes; return s; })(),
  ];
  const extraction = specs.map((spec) => {
    const out = tryOut(() => serializeExtraction(extractCube(build(spec))).toString('utf8'));
    if (out.ok && out.ok.length > 1500) out.ok = { sha256: hx(out.ok), len: out.ok.length };
    return { cube: JSON.stringify(spec), out };
  });
  const serialize = [
    { cubeAddress: 'abc', coordinates: [{ x: 1, y: -0, z: 0.1 }, { x: 1e21, y: 1e-7, z: 3, magnitude: 2 }] },
    { cubeAddress: 7, coordinates: [] }, { cubeAddress: null, coordinates: [] }, { coordinates: [] }, { cubeAddress: 'a' },
    { cubeAddress: 'a', coordinates: [null] }, { cubeAddress: 'a', coordinates: [{ x: 1, y: 2, z: 'q' }] },
    { cubeAddress: 'a', coordinates: [{ x: 1, y: 2 }] }, { cubeAddress: '', coordinates: [{ x: 1, y: 2, z: 3, magnitude: 0.30000000000000004 }] },
  ].map((e) => ({ arg: JSON.stringify(e), out: tryOut(() => serializeExtraction(e).toString('utf8')) }));

  put('xmbl-cubic-ledger', 'cube_geometry', { geometry, faces, seals, cubes, extraction, serialize });
}

// ── cubic-ledger: the ledger (block rows, canonical rebuild / append, boot seal-log replay) and the canon digest ──
// A real Ledger on a temp LevelDB: seeded rows, a boot, a canonical rebuild, two appends, a refused rebuild, a
// reboot that replays the seal log, and an append after it. Every step records the reply, the in-memory state and
// the whole keyspace, so the Rust ledger is checked row for row. The xvsm root a cube commits is a fixed stand-in.
{
  const { Ledger } = await import('../packages/cubic-ledger/src/ledger.js');
  const { Block, consensusBody } = await import('../packages/cubic-ledger/src/block.js');
  const { CANON_D0, canonRoot, verifyCanonRun } = await import('../packages/core/canon-digest.js');
  const DIGL = (s) => createHash('sha256').update(s).digest('hex');
  const STATE_ROOT = DIGL('fixed xvsm root');
  const T0 = 1789000000000;
  const tsOf = (i) => [T0 + i * 1000, new Date(T0 + i * 1777).toISOString(), String(T0 + i * 333), `2026-09-1${i % 10}T0${i % 10}:15:00+02:00`, `2026-08-${String(1 + (i % 28)).padStart(2, '0')}`][i % 5];
  const anchor = (tag, i, extra = {}) => micromineTx({ type: 'anchor', event: ['message', 'task', 'file'][i % 3], hash: DIGL(`${tag}${i}`), ts: tsOf(i), ...extra });
  const wire = (a) => { const o = { event: a.event, hash: a.hash, ts: a.ts, xid: a.xid, nonce: a.nonce }; if (a.prior !== undefined) o.prior = a.prior; return o; };
  const set1 = [];
  for (let i = 0; i < 70; i++) set1.push(wire(anchor('r', i, i % 7 === 3 && set1.length ? { prior: set1[set1.length - 1].xid } : {})));
  const evictedAnchor = wire(anchor('ev', 0));
  set1.push(set1[5]);                                             // duplicate
  set1.push({ event: 'message', hash: DIGL('untyped'), ts: tsOf(1) });  // untyped
  set1.push({ ...set1[9], hash: DIGL('forged'), xid: set1[9].xid });    // a typed row whose body does not mine
  set1.push(evictedAnchor);                                       // in the evicted set
  set1.push({ event: '', hash: DIGL('noevent'), xid: set1[2].xid }); // skipped: no event
  set1.push(null);
  const delta1 = [];
  for (let i = 0; i < 34; i++) delta1.push(wire(anchor('d', i)));
  delta1.push(set1[0], set1[1]);                                  // held
  delta1.push({ event: 'task', hash: DIGL('untyped2'), ts: tsOf(2) });
  delta1.push(evictedAnchor);
  const delta2 = [set1[3], { event: 'task', hash: DIGL('untyped3'), ts: tsOf(3) }];
  const delta3 = [];
  for (let i = 0; i < 31; i++) delta3.push(wire(anchor('e', i)));
  const untypedOnly = [{ event: 'message', hash: DIGL('u1'), ts: tsOf(4) }, { event: 'task', hash: DIGL('u2') }];

  // Non-anchor rows a rebuild must carry over, written straight to the store before the first boot.
  const typed = (extra) => micromineTx({ type: 'identity', publicKey: 'cGs=', signature: 'c2ln', timestamp: T0, ...extra });
  const rowOf = (tx, ts, vt, more = {}) => {
    const hash = DIGL(consensusBody(tx));
    const b = new Block(hash.slice(0, 16), tx, hash, 0, ts, more.location || null, vt);
    if (more.seal) b.seal = more.seal;
    return b;
  };
  const p1 = rowOf(typed({ timestamp: T0 + 11 }), T0 + 1, null);
  const p2 = rowOf(typed({ timestamp: T0 + 12 }), T0 + 2, 1789000000500123456);
  const p3 = rowOf(typed({ timestamp: T0 + 13 }), 1789000000777000000n, null, { location: { faceIndex: 1, position: 4, cubeIndex: 'cube#0', cubeSequentialIndex: 0, level: 1 }, seal: { s: 4, k: 'r' } });
  const p4tx = typed({ timestamp: T0 + 14 });
  const p4 = rowOf({ ...p4tx, extra: { big: 5n, hex: 7n } }, T0 + 4, null);
  const pEv = rowOf(typed({ timestamp: T0 + 15 }), T0 + 5, null);
  const oldAnchor = rowOf({ type: 'anchor', ...wire(anchor('old', 1)) }, 5n, null);
  const seed = [
    [`block:${p1.id}`, p1.serialize()], [`pool:m:${p1.id}`, ''],
    [`block:${p2.id}`, p2.serialize()],
    [`block:${p3.id}`, p3.serialize()],
    [`block:${p4.id}`, p4.serialize().replace('{"__bigint__":"7"}', '{"__bigint__":"0x1f"}')],
    [`block:${pEv.id}`, pEv.serialize()], [`evicted:xid:${pEv.tx.xid}`, JSON.stringify({ reason: 'seeded', at: '2026-01-01T00:00:00.000Z' })],
    [`block:${oldAnchor.id}`, oldAnchor.serialize()],
    ['block:zzzzzzzzzzzzzzzz', 'not json'],
    ['cube:0123456789abcdef', '{"id":"0123456789abcdef"}'],
    [`evicted:${evictedAnchor.event}:${evictedAnchor.hash}`, JSON.stringify({ reason: 'seeded', at: '2026-01-01T00:00:00.000Z' })],
    ['canon:cursor', JSON.stringify({ gen: 'g0', seq: 1, root: 'ab'.repeat(32), at: '2026-01-01T00:00:00.000Z', canon_n: 0 })],
  ];
  const dir = mkdtempSync(join(tmpdir(), 'xmbl-ledger-vec-'));
  const open = async () => {
    const l = new Ledger({ dbPath: join(dir, 'ledger'), bootCompact: false });
    l.on('cube:complete', (e) => { e.cube.stateRoot = STATE_ROOT; });
    await l.ready();
    return l;
  };
  const dump = async (l) => { const out = []; for await (const [k, v] of l.db.iterator()) out.push([k.toString(), v.toString()]); return out; };
  const mem = (l) => ({
    blocks: l.blocks.size,
    block_ids: [...l.blocks.keys()].sort(),
    pool: l._membershipPool.map((b) => b.id),
    persisted_pool: [...l._persistedPool].sort(),
    anchor_keys: [...l._anchorKeys].sort(),
    evicted: [...l._evicted].sort(),
    slot_faces: (l._slotFaces || [[], [], []]).map((s) => [...s]),
    seal_seq: l._sealSeq,
    replay: l._replay ? { ok: l._replay.ok, reason: l._replay.reason ?? null, seals: l._replay.seals ?? null, cubes: l._replay.cubes ?? null, rows: l._replay.rows } : null,
    cubes: [...l.cubes].map(([key, c]) => ({ key, index: c.index, id: c.id, average: c.getAverageTimestamp().toString(), state_root: c.stateRoot ?? null,
      faces: [...c.faces.values()].map((f) => ({ index: f.index, root: f.getMerkleRoot(), ids: [...f.blocks.values()].map((b) => b.id) })) })),
    faces_in_memory: [...l.cubes.values()].reduce((n, c) => n + c.faces.size, 0),
  });
  let led = await open();
  for (const [k, v] of seed) await led.db.put(k, v);
  await led.close();
  const steps = [];
  led = await open();
  steps.push({ op: 'boot', mem: mem(led), rows: await dump(led) });
  const r1 = await led.rebuildFromAnchors(set1);
  steps.push({ op: 'rebuild', anchors: set1, reply: r1, mem: mem(led), rows: await dump(led) });
  const a1 = await led.appendFromAnchors(delta1);
  steps.push({ op: 'append', anchors: delta1, reply: a1, mem: mem(led), rows: await dump(led) });
  const a2 = await led.appendFromAnchors(delta2);
  steps.push({ op: 'append', anchors: delta2, reply: a2, mem: mem(led), rows: await dump(led) });
  const rf = await led.rebuildFromAnchors(untypedOnly);
  steps.push({ op: 'rebuild', anchors: untypedOnly, reply: rf, mem: mem(led), rows: await dump(led) });
  await led.close();
  led = await open();
  steps.push({ op: 'boot', mem: mem(led), rows: await dump(led) });
  const a3 = await led.appendFromAnchors(delta3);
  steps.push({ op: 'append', anchors: delta3, reply: a3, mem: mem(led), rows: await dump(led) });
  await led.close();
  rmSync(dir, { recursive: true, force: true });

  const canon = set1.slice(0, 12).filter((a) => a && typeof a.ts === 'string').map((a, i) => ({ ...a, seq: i + 1 }));
  const runs = [
    ['whole', canon, CANON_D0, 0],
    ['tail', canon.slice(3), canonRoot(canon.slice(0, 3)), 3],
    ['empty', [], CANON_D0, 0],
    ['gap', [canon[0], canon[2]], CANON_D0, 0],
    ['seq as text', [{ ...canon[0], seq: '1' }], CANON_D0, 0],
    ['no ts', [{ ...canon[0], ts: undefined }], CANON_D0, 0],
    ['number ts', [{ ...canon[0], ts: 5 }], CANON_D0, 0],
    ['null row', [null], CANON_D0, 0],
    ['no nonce or prior', [{ seq: 1, event: 'e', hash: 'h', ts: 't', xid: 'x' }], CANON_D0, 0],
    ['nonce 0, null xid', [{ seq: 1, event: 'e', hash: 'h', ts: 't', xid: null, nonce: 0, prior: null }], CANON_D0, 0],
  ];
  put('xmbl-cubic-ledger', 'ledger', {
    state_root: STATE_ROOT,
    seed,
    steps,
    canon: { d0: CANON_D0, root_whole: canonRoot(canon), runs: runs.map(([name, rows, prev, from]) => ({ name, rows, prev, from, out: verifyCanonRun(rows, prev, from) })) },
  });
}

// ── state-machine: the state machine (block -> state changes, diffs, canonical rebuild/append, forget, cube commit) ──
// `changes`: _stateChangesFor over blocks of every type with fields mutated across JS's value kinds (truthiness,
// `??`, template-literal coercion). `scenarios`: scripts of ops on one StateMachine (a temp LevelDB; the in-memory
// result is compared here, the store in `state_persist` below). Date.now is stubbed to each op's `now`: the Rust API takes it
// explicitly. Every input is JSON wire text, so -0 and undefined are what the wire can carry.
{
  const H = (o) => createHash('sha256').update(JSON.stringify(o)).digest('hex');
  const pin = (o) => (JSON.stringify(o).length > 1500 ? { sha256: H(o) } : o);
  const wire = (o) => JSON.parse(JSON.stringify(o));
  const rnd = stream('state-machine', 1 << 16); let ri = 0;
  const r = (m) => ((rnd[ri++ % rnd.length] << 8) | rnd[ri++ % rnd.length]) % m;
  const pick = (a) => a[r(a.length)];
  const ODD = ['', 0, 1, 1.5, 1e21, -7, true, false, null, [], [1, 'a', null], [[2, [3]], null], {}, { a: 1 }, 'x:y', 'é𝄞', undefined];
  const field = (good) => (r(10) < 6 ? good : pick(ODD));
  const hx = (t) => createHash('sha256').update(t).digest('hex');
  const datums = [
    datumWrite({ text: 'hello xmbl', at: '2026-10-09T00:00:00.000Z' }, 0),
    datumWrite({ type: 'div', props: { class: 'card' } }, 2),
    datumWrite({ n: 1 }, 1),
    datumWrite({ n: 2 }, 3),
  ];
  const txOf = (i) => {
    const ty = r(14);
    switch (ty) {
      case 0: case 1: return { type: 'anchor', event: field('task.created'), hash: field(hx(`a${i % 37}`)), ts: field(1_700_000_000_000 + i) };
      case 2: return { type: 'tx', xid: field(hx(`x${i % 23}`)), chain: field('xmbl'), from: field('xmbA'), to: field('xmbB'), asset: field('XMB'), amount: field('10'), unspent: field(true) };
      case 3: return { type: 'utxo', from: field('xmbA'), to: field('xmbB'), amount: field(5) };
      case 4: return { type: 'identity', publicKey: field('cGs='), from: field(`xmb${i % 11}`) };
      case 5: return { type: 'token_creation', tokenId: field(`tok${i % 9}`), creator: field('xmbA') };
      case 6: return { type: 'contract', contractHash: field(hx(`c${i % 13}`)), abi: field(['f']) };
      case 7: { const n = 1 + r(3); const args = {}; for (let k = 0; k < n; k++) Object.assign(args, pick(datums)); return { type: 'state_diff', function: 'put', args }; }
      case 8: return { type: 'state_diff', contractAddress: 'c1', function: pick(['call', 'settlement_seal']), args: pick([{ params: [1], writes: { k: 1 } }, { chain: 'xmbl', address: 'a', authorization: 'z' }, { 2: 'two', 1: 'one', params: 0 }]) };
      case 9: return { type: 'state_diff', function: 'put', args: pick([{ 'utxo:forged': { to: 'me' } }, {}, [], 'x']) };
      case 10: return { type: pick(['unknown', ['anchor'], 7, null, undefined]), event: 'e', hash: 'h' };
      case 11: return pick([null, 'anchor', ['anchor'], 3]);
      default: return { type: 'anchor', event: pick(['task.created', 'x', 0, '']), hash: hx(`b${i % 5}`), ts: pick([1, null, undefined, '2']) };
    }
  };
  const blockOf = (i) => {
    const k = r(20);
    if (k === 0) return pick([null, 'block', [], 5]);
    const b = { id: r(4) ? `blk-${i % 41}` : pick(ODD), tx: txOf(i) };
    if (b.id === undefined) delete b.id;
    return b;
  };

  const changes = [];
  for (let i = 0; i < 700; i++) {
    const block = wire(blockOf(i) ?? null);
    changes.push({ block: JSON.stringify(block), expect: StateMachine.prototype._stateChangesFor.call(null, block) });
  }

  const realNow = Date.now; let clock = 0; Date.now = () => clock;
  const scenarios = [];
  const defs = [];
  try {
    const view = (sm) => sm.diffs.map((d) => ({ id: d.identity(), txId: d.txId, ts: d.timestamp, changes: d.changes }));
    const run = async (name, ops) => {
      defs.push({ name, ops });
      const dir = mkdtempSync(join(tmpdir(), 'xvsm-vec-'));
      const sm = new StateMachine({ dbPath: dir });
      await sm.ready();
      const committed = [];
      sm.on('state:committed', (e) => committed.push(e));
      const out = [];
      for (const o of ops) {
        clock = o.now;
        const r = { ...o };
        const arg = o.arg === undefined ? undefined : JSON.parse(o.arg);
        switch (o.op) {
          case 'apply': await sm._handleLedgerBlock(arg); break;
          case 'backfill': {
            const rows = arg;
            const db = { async *iterator() { for (const row of rows) yield [Buffer.from('block:x'), Buffer.from(row)]; } };
            r.expect = await sm.backfillFromLedger(db);
            break;
          }
          case 'rebuild': r.expect = await sm.rebuildFromCanonical(arg); break;
          case 'append': r.expect = await sm.appendCanonical(arg); break;
          case 'forget': r.expect = await sm.forget(arg); break;
          case 'cube': { committed.length = 0; const root = sm._handleCubeComplete(arg); r.expect = { root, evt: JSON.stringify(arg) ?? null, committed: [...committed] }; break; }
          case 'state': r.expect = pin(sm.getState(o.key, o.at)); break;
          case 'proof': try { r.expect = { ok: pin(sm.generateProof(o.key)) }; } catch (e) { r.expect = { error: e.message }; } break;
          case 'stats': r.expect = sm.getStatistics(); break;
          default: throw new Error(`unknown op ${o.op}`);
        }
        r.root = sm.getStateRoot();
        r.diffs = pin(view(sm));
        out.push(r);
      }
      await sm.db.close();
      rmSync(dir, { recursive: true, force: true });
      scenarios.push({ name, ops: out });
    };
    const A = (o) => JSON.stringify(o);
    const anchors = (n, tag, at = 0) => Array.from({ length: n }, (_, i) => ({ event: 'task.created', hash: hx(`${tag}-${i}`), ts: at + i }));

    // 1. live applies of the mapped blocks, with the clock running backwards and repeating
    {
      const ops = [];
      for (let i = 0; i < 260; i++) {
        const now = 1000 + ((i * 7919) % 97);
        ops.push({ op: 'apply', now, arg: A(wire(blockOf(i) ?? null)) });
        if (i % 40 === 39) ops.push({ op: 'stats', now }, { op: 'state', now, key: 'x' }, { op: 'state', now, key: 'x', at: 1040 });
      }
      ops.push({ op: 'state', now: 0, key: 'x', at: 0 }, { op: 'state', now: 0, key: 'x', at: 1096 });
      await run('apply', ops);
    }
    // 2. getState sorts a COPY: a diff applied out of clock order is still the one forget() removes
    await run('state-then-forget', [
      { op: 'apply', now: 30, arg: A({ id: 'b1', tx: { type: 'anchor', event: 'e', hash: 'a', ts: 1 } }) },
      { op: 'apply', now: 10, arg: A({ id: 'b2', tx: { type: 'anchor', event: 'e', hash: 'b', ts: 1 } }) },
      { op: 'apply', now: 20, arg: A({ id: 'b3', tx: { type: 'anchor', event: 'e', hash: 'c', ts: 1 } }) },
      { op: 'state', now: 40, key: 'anchor:e:a' },
      { op: 'forget', now: 40, arg: A(['anchor:e:a']) },
      { op: 'apply', now: 50, arg: A({ id: 'b4', tx: { type: 'anchor', event: 'e', hash: 'b', ts: 2 } }) },
      { op: 'state', now: 60, key: 'x' },
      { op: 'stats', now: 60 },
    ]);
    // 3. canonical rebuild, append (strays forgotten, refused before a rebuild), forget, proofs, cube commits
    {
      const live = anchors(30, 'live', 5);
      const ops = [
        { op: 'append', now: 1, arg: A(anchors(2, 'early')) },
        { op: 'apply', now: 2, arg: A({ id: 'stray-1', tx: { type: 'tx', xid: hx('s1'), amount: '1' } }) },
        { op: 'rebuild', now: 3, arg: A([...live.slice(0, 20), null, 7, { event: '', hash: 'h' }, { event: 'e' }, { event: 0, hash: 'z' }, { event: [1, 2], hash: { a: 1 }, ts: 'later' }, live[3]]) },
        { op: 'stats', now: 3 },
        { op: 'apply', now: 4, arg: A({ id: 'stray-2', tx: { type: 'token_creation', tokenId: 'T', creator: 'xmbA' } }) },
        { op: 'apply', now: 4, arg: A({ id: 'multi', tx: { type: 'state_diff', function: 'put', args: { ...datums[0], ...datums[1] } } }) },
        { op: 'append', now: 5, arg: A([...live.slice(18, 30), live[0], 'junk', { event: 'e', hash: '' }]) },
        { op: 'append', now: 6, arg: A([]) },
        { op: 'append', now: 6, arg: A({ not: 'a list' }) },
        { op: 'proof', now: 6, key: `anchor:task.created:${live[4].hash}` },
        { op: 'proof', now: 6, key: 'token:T' },
        { op: 'forget', now: 7, arg: A([`anchor:task.created:${live[1].hash}`, 'token:T', '', 5, null, `anchor:task.created:${live[1].hash}`]) },
        { op: 'forget', now: 7, arg: A('anchor:1,2:[object Object]') },
        { op: 'forget', now: 7, arg: A(7) },
        { op: 'cube', now: 8, arg: A({ cube: { id: 'c1', faces: [] }, cubeId: 'c1', validatorAverageTimestamp: 1, level: 1 }) },
        { op: 'cube', now: 8, arg: A({ id: 'c2' }) },
        { op: 'cube', now: 8, arg: A({ cube: null, cubeId: 'c3' }) },
        { op: 'cube', now: 8, arg: A({ cube: { id: null }, cubeId: 'c4' }) },
        { op: 'cube', now: 8, arg: A({ cube: [1], cubeId: 'c5' }) },
        { op: 'cube', now: 8, arg: A([]) },
        { op: 'cube', now: 8, arg: A('c6') },
        { op: 'cube', now: 8, arg: A(null) },
        { op: 'apply', now: 9, arg: A({ id: 'late', tx: { type: 'anchor', event: 'task.created', hash: live[2].hash, ts: 99 } }) },
        { op: 'append', now: 10, arg: A(anchors(3, 'next', 40)) },
        { op: 'rebuild', now: 11, arg: A(anchors(5, 'fresh')) },
        { op: 'state', now: 12, key: 'x' },
        { op: 'stats', now: 12 },
      ];
      await run('canonical', ops);
    }
    // 4. backfill from ledger rows: JSON, not JSON, every block kind; twice, to show it is an upsert
    {
      const rows = [];
      for (let i = 0; i < 120; i++) rows.push(JSON.stringify(wire(blockOf(1000 + i) ?? null)));
      rows.push('not json', '{"id":"x","tx":{"type":"anchor","event":"e","hash":"h"}', '', '"str"');
      await run('backfill', [
        { op: 'backfill', now: 100, arg: A(rows) },
        { op: 'stats', now: 100 },
        { op: 'backfill', now: 200, arg: A(rows.slice(0, 60)) },
        { op: 'state', now: 200, key: 'x', at: 150 },
        { op: 'rebuild', now: 300, arg: A(anchors(4, 'after-backfill')) },
        { op: 'append', now: 301, arg: A(anchors(2, 'after-backfill-2')) },
      ]);
    }
    // 5. diff identity: a multi-key diff is known by its block id, and _diffIndex is a Map — an object or array id
    // never matches another (reference identity), 1 and '1' are two ids, a missing id is one shared `undefined`
    {
      const multi = (id, n) => {
        const b = { tx: { type: 'state_diff', function: 'put', args: { ...datums[0], ...datums[1] }, n } };
        if (id !== undefined) b.id = id;
        return A(b);
      };
      const ops = [];
      [{ a: 1 }, { a: 1 }, [1], [1], 1, '1', 1, null, 'null', null, undefined, undefined, true, 'true', 0, -0, '', ''].forEach((id, i) => {
        ops.push({ op: 'apply', now: 500 + i, arg: multi(id, i) });
      });
      ops.push({ op: 'stats', now: 600 }, { op: 'state', now: 600, key: 'x' });
      await run('identity', ops);
    }
  } finally { Date.now = realNow; }
  put('xmbl-state-machine', 'state_machine', { changes, scenarios });

  // ── persistence: the scripts above again, against the store, with restarts between ops; then stores seeded
  // with rows (legacy keys, an empty `state:` keyspace, corrupt rows, canonical counts, the legacy log, keyspace
  // bounds). After each op: the root, the diffs and every row of the store, so the Rust store must hold what the
  // JS store holds, byte for byte. `seed` closes the store, writes the rows (null deletes) and boots again.
  const persist = [];
  Date.now = () => clock;
  try {
    const view = (sm) => sm.diffs.map((d) => ({ id: d.identity(), txId: d.txId, ts: d.timestamp, changes: d.changes }));
    const rowsOf = async (db) => { const out = []; for await (const [k, v] of db.iterator()) out.push([k, v]); return out; };
    const prun = async (name, ops) => {
      const dir = mkdtempSync(join(tmpdir(), 'xvsm-pvec-'));
      let sm; const committed = [];
      const boot = async () => {
        sm = new StateMachine({ dbPath: dir });
        await sm.ready();
        sm.on('state:committed', (e) => committed.push(e));
        return { canon: sm._canonKeys ? sm._canonKeys.size : null, legacy: sm.transactionLog.length };
      };
      await boot();
      const out = [];
      for (const o of ops) {
        clock = o.now;
        const r = { ...o };
        const arg = o.arg === undefined ? undefined : JSON.parse(o.arg);
        switch (o.op) {
          case 'apply': await sm._handleLedgerBlock(arg); break;
          case 'backfill': {
            const db = { async *iterator() { for (const row of arg) yield [Buffer.from('block:x'), Buffer.from(row)]; } };
            r.expect = await sm.backfillFromLedger(db);
            break;
          }
          case 'rebuild': r.expect = await sm.rebuildFromCanonical(arg); break;
          case 'append': r.expect = await sm.appendCanonical(arg); break;
          case 'forget': r.expect = await sm.forget(arg); break;
          case 'cube': { committed.length = 0; const root = sm._handleCubeComplete(arg); r.expect = { root, committed: [...committed] }; break; }
          case 'state': r.expect = pin(sm.getState(o.key, o.at)); break;
          case 'proof': try { r.expect = { ok: pin(sm.generateProof(o.key)) }; } catch (e) { r.expect = { error: e.message }; } break;
          case 'stats': r.expect = sm.getStatistics(); break;
          case 'restart': await sm.db.close(); r.expect = await boot(); break;
          case 'seed': {
            const Level = sm.db.constructor;
            await sm.db.close();
            const db = new Level(dir);
            await db.open();
            for (const [k, v] of arg) { if (v === null) await db.del(k); else await db.put(k, v); }
            await db.close();
            r.expect = await boot();
            break;
          }
          default: throw new Error(`unknown op ${o.op}`);
        }
        r.root = sm.getStateRoot();
        r.diffs = pin(view(sm));
        r.rows = pin(await rowsOf(sm.db));
        out.push(r);
      }
      await sm.db.close();
      rmSync(dir, { recursive: true, force: true });
      persist.push({ name, ops: out });
    };
    const A = (o) => JSON.stringify(o);
    const anchors = (n, tag, at = 0) => Array.from({ length: n }, (_, i) => ({ event: 'task.created', hash: hx(`${tag}-${i}`), ts: at + i }));
    const D = (txId, timestamp, changes) => JSON.stringify({ txId, timestamp, changes });

    for (const { name, ops } of defs) {
      const p = [];
      ops.forEach((o, i) => { p.push(o); if (i % 20 === 19) p.push({ op: 'restart', now: o.now }); });
      p.push({ op: 'restart', now: ops.at(-1).now });
      await prun(name, p);
    }
    // legacy rows keyed by block id move under their content identity and collapse; the one `state:` row is the
    // tree, so nothing is replayed
    await prun('seed-rekey', [
      { op: 'seed', now: 1, arg: A([
        ['state:anchor:e:a', A({ ts: 1 })],
        ['diff:blk-1', D('blk-1', 5, { 'anchor:e:a': { ts: 1 } })],
        ['diff:blk-2', D('blk-2', 6, { 'anchor:e:a': { ts: 1 } })],
        ['diff:blk-3', D('blk-3', 7, { 'anchor:e:b': { ts: 2 }, 'anchor:e:c': { ts: 3 } })],
        ['diff:anchor:e:d', D('blk-4', 8, { 'anchor:e:d': { ts: 4 } })],
        ['diff:7', D(7, 9, { 'anchor:e:f': { ts: 5 } })],
        ['diff:x', D('x', 10, {})],
      ]) },
      { op: 'stats', now: 2 },
      { op: 'state', now: 2, key: 'x' },
      { op: 'apply', now: 3, arg: A({ id: 'blk-9', tx: { type: 'anchor', event: 'e', hash: 'a', ts: 1 } }) },
      { op: 'forget', now: 4, arg: A(['anchor:e:d', 'anchor:e:f']) },
      { op: 'restart', now: 5 },
    ]);
    // an empty `state:` keyspace: the diffs are replayed oldest first (ties by txId), a null change deletes
    await prun('seed-replay', [
      { op: 'seed', now: 1, arg: A([
        ['diff:k1', D('t-b', 5, { k1: { v: 1 } })],
        ['diff:k2', D('t-a', 5, { k2: { v: 2 } })],
        ['diff:k3', D('t-c', 3, { k1: { v: 0 }, k3: [1, 2] })],
        ['diff:k4', D('t-d', 9, { k2: null })],
        ['diff:legacy', D('t-e', 4, { k5: 'str' })],
        ['diff:k6', D('t-f', 2, { k6: null })],
      ]) },
      { op: 'stats', now: 2 },
      { op: 'restart', now: 3 },
      { op: 'rebuild', now: 4, arg: A(anchors(3, 'rp')) },
      { op: 'restart', now: 5 },
    ]);
    // a row that is not JSON, or is JSON null, stops the sweep where it is and skips the replay; a `state:` row
    // that is not JSON stops the tree's load
    await prun('seed-corrupt', [
      { op: 'seed', now: 1, arg: A([
        ['diff:a1', D('t1', 1, { a9: 1 })],
        ['diff:b', 'not json'],
        ['diff:c', D('t3', 3, { c: 3 })],
      ]) },
      { op: 'stats', now: 2 },
      { op: 'seed', now: 3, arg: A([['diff:b', 'null']]) },
      { op: 'seed', now: 4, arg: A([['diff:b', null], ['state:a', '1'], ['state:m', 'not json'], ['state:z', '2']]) },
      { op: 'stats', now: 5 },
      { op: 'apply', now: 6, arg: A({ id: 'b7', tx: { type: 'anchor', event: 'e', hash: 'q', ts: 1 } }) },
      { op: 'restart', now: 7 },
    ]);
    // the canonical set comes back only when its rows match Number(canon:n)
    await prun('seed-canon', [
      { op: 'rebuild', now: 1, arg: A(anchors(4, 'cn')) },
      { op: 'restart', now: 2 },
      { op: 'append', now: 3, arg: A(anchors(2, 'cn2', 10)) },
      { op: 'seed', now: 4, arg: A([['canon:n', '99']]) },
      { op: 'append', now: 5, arg: A(anchors(1, 'cn3')) },
      { op: 'seed', now: 6, arg: A([['canon:n', ' 0x6 ']]) },
      { op: 'append', now: 7, arg: A(anchors(1, 'cn4')) },
      { op: 'seed', now: 8, arg: A([['canon:n', '']]) },
      { op: 'seed', now: 9, arg: A([['canon:n', '7.5']]) },
      { op: 'seed', now: 10, arg: A([['canon:n', '-0']]) },
      { op: 'seed', now: 11, arg: A([['canon:n', '7e0']]) },
      { op: 'append', now: 12, arg: A(anchors(1, 'cn5')) },
      { op: 'seed', now: 13, arg: A([['canon:n', null]]) },
      { op: 'append', now: 14, arg: A(anchors(1, 'cn6')) },
      { op: 'seed', now: 15, arg: A([['canon:n', '0'], ...['cn', 'cn2', 'cn4', 'cn5'].flatMap((t) => [0, 1, 2, 3].map((i) => [`canon:k:anchor:task.created:${hx(`${t}-${i}`)}`, null]))]) },
      { op: 'append', now: 16, arg: A(anchors(2, 'cn7')) },
      { op: 'restart', now: 17 },
    ]);
    // the legacy transaction log is read, never written
    await prun('seed-txlog', [
      { op: 'seed', now: 1, arg: A([['transactionLog', '[1,{"a":2},null]']]) },
      { op: 'stats', now: 1 },
      { op: 'seed', now: 2, arg: A([['transactionLog', '"é𝄞x"']]) },
      { op: 'stats', now: 2 },
      { op: 'seed', now: 3, arg: A([['transactionLog', 'not json']]) },
      { op: 'stats', now: 3 },
      { op: 'seed', now: 4, arg: A([['transactionLog', '']]) },
      { op: 'stats', now: 4 },
    ]);
    // the keyspaces end at U+00FF (UTF-8 C3 BF): a row at or past it, or at the bare prefix, never loads
    await prun('seed-bounds', [
      { op: 'seed', now: 1, arg: A([
        ['state:', '0'], ['state:þ', '1'], ['state:ÿ', '2'], ['state:ÿz', '3'], ['state:ā', '4'], ['state:𝄞', '5'], ['state:~', '6'],
        ['diff:', D('e', 1, { e: 1 })], ['diff:ÿ', D('y', 1, { y: 1 })], ['diff:þ', D('p', 1, { 'þ': 1 })], ['state', '7'], ['statf', '8'],
      ]) },
      { op: 'stats', now: 2 },
      { op: 'forget', now: 3, arg: A(['þ', 'ÿ', 'ā']) },
      { op: 'restart', now: 4 },
      { op: 'seed', now: 5, arg: A([['state:þ', null], ['state:~', null]]) },
      { op: 'stats', now: 6 },
    ]);
  } finally { Date.now = realNow; }
  put('xmbl-state-machine', 'state_persist', { scenarios: persist });

  // ── a store the JS wrote, as classic-level leaves it on disk: a compacted table (snappy blocks) plus a log of
  // later writes. Committed under tests/fixtures/js_store and rebuilt only when absent or with --store (LevelDB's
  // files are not byte-reproducible); `js_store.json` is what JS reads back from a copy of it, so Rust opening the
  // same files must read back the same.
  {
    const fx = join(ROOT, 'crates', 'xmbl-state-machine', 'tests', 'fixtures', 'js_store');
    const view = (sm) => sm.diffs.map((d) => ({ id: d.identity(), txId: d.txId, ts: d.timestamp, changes: d.changes }));
    const copyStore = (from) => {
      const to = mkdtempSync(join(tmpdir(), 'xvsm-fx-'));
      for (const f of readdirSync(from)) copyFileSync(join(from, f), join(to, f));
      return to;
    };
    const readStore = async (from) => {
      const dir = copyStore(from);
      const sm = new StateMachine({ dbPath: dir });
      await sm.ready();
      const rows = []; for await (const [k, v] of sm.db.iterator()) rows.push([k, v]);
      const out = { files: readdirSync(from).sort(), root: sm.getStateRoot(), canon: sm._canonKeys ? sm._canonKeys.size : null,
        legacy: sm.transactionLog.length, diffs: pin(view(sm)), rows: pin(rows), count: rows.length };
      await sm.db.close();
      rmSync(dir, { recursive: true, force: true });
      return out;
    };
    if (!existsSync(fx) || process.argv.includes('--store')) {
      if (CHECK) { drift++; console.log('DRIFT xmbl-state-machine/fixtures/js_store (absent)'); }
      else {
        const realNow2 = Date.now; let t = 5000; Date.now = () => t;
        const dir = mkdtempSync(join(tmpdir(), 'xvsm-fxw-'));
        try {
          let sm = new StateMachine({ dbPath: dir });
          await sm.ready();
          for (let i = 0; i < 300; i++) {
            t = 5000 + i;
            const tx = i % 3 === 0 ? { type: 'tx', xid: hx(`fx-x${i}`), chain: 'xmbl', from: 'xmbA', to: 'xmbB', asset: 'XMB', amount: String(i), unspent: true }
              : { type: 'anchor', event: 'task.created', hash: hx(`fx-a${i % 200}`), ts: i };
            await sm._handleLedgerBlock({ id: `fx-${i}`, tx });
          }
          t = 6000;
          await sm.rebuildFromCanonical(Array.from({ length: 40 }, (_, i) => ({ event: 'task.created', hash: hx(`fx-a${i}`), ts: i })));
          await sm.appendCanonical(Array.from({ length: 10 }, (_, i) => ({ event: 'task.created', hash: hx(`fx-c${i}`), ts: 100 + i })));
          await sm.db.put('transactionLog', JSON.stringify([{ legacy: 1 }, { legacy: 2 }]));
          await sm.db.put(`diff:fx-legacy`, JSON.stringify({ txId: 'fx-legacy', timestamp: 1, changes: { 'anchor:task.created:legacy': { ts: 1 } } }));
          await sm.db.compactRange('\x00', '\xC3\xBF\xC3\xBF');
          for (let i = 0; i < 25; i++) { t = 7000 + i; await sm._handleLedgerBlock({ id: `fx-late-${i}`, tx: { type: 'anchor', event: 'late', hash: hx(`fx-l${i}`), ts: i } }); }
          await sm.forget([`anchor:late:${hx('fx-l3')}`, `anchor:task.created:${hx('fx-a1')}`]);
          await sm.db.close();
          rmSync(fx, { recursive: true, force: true });
          mkdirSync(fx, { recursive: true });
          for (const f of readdirSync(dir)) if (!/^(LOG|LOG\.old|LOCK)$/.test(f)) copyFileSync(join(dir, f), join(fx, f));
          console.log(`wrote xmbl-state-machine/fixtures/js_store (${readdirSync(fx).join(' ')})`);
        } finally { Date.now = realNow2; rmSync(dir, { recursive: true, force: true }); }
      }
    }
    if (existsSync(fx)) put('xmbl-state-machine', 'js_store', await readStore(fx));
  }
}

// ── consensus: seal agreement (pure policy) ──
{
  const item = (id) => ({ id, key: hex(sha(`item|${id}`)) });
  const prefix = [];
  for (const n of [0, 1, 2, 3, 8, 9, 10, 17, 18, 27, 30]) for (const [chunk, maxChunks] of [[9, 1], [3, 1], [3, 2], [3, 0], [2, 5], [9, 3]]) {
    const items = Array.from({ length: n }, (_, i) => item(`p${n}|${i}`));
    prefix.push({ n, chunk, maxChunks, ids: candidatePrefix(items, (x) => x.key, chunk, maxChunks).map((x) => x.id) });
  }
  // duplicate keys keep input order (stable sort)
  const dup = ['d0', 'd1', 'd2', 'd3'].map((id, i) => ({ id, key: i % 2 ? 'bb' : 'aa' }));
  const dupIds = candidatePrefix(dup, (x) => x.key, 2, 2).map((x) => x.id);
  const sets = [0, 1, 2, 9].map((n) => { const ks = Array.from({ length: n }, (_, i) => hex(sha(`sh|${n}|${i}`))); return [ks, setHash(ks.map((k) => ({ k })), (x) => x.k)]; });
  const rnd = stream('decide', 4096); let ri = 0; const r = (m) => rnd[ri++ % rnd.length] % m;
  const H = ['h0', 'h1', 'h2', 'h3'];
  const prop = (nodeId) => { const t = r(6); return { nodeId, setHash: t === 5 ? null : H[t % 4], memberIds: r(4) === 0 ? null : [`m${r(9)}`, `m${r(9)}`] }; };
  const decide = [];
  for (let c = 0; c < 400; c++) {
    const mt = r(5);
    const mine = mt === 0 ? null : mt === 1 ? { setHash: null, memberIds: ['x'] } : { setHash: H[r(4)], memberIds: [`m${r(9)}`] };
    const peers = Array.from({ length: r(7) }, (_, i) => prop(`n${i}`));
    const quorum = r(5);
    decide.push({ mine, peers, quorum, out: decideRound(mine, peers, quorum) });
  }
  put('xmbl-consensus', 'seal_agreement', { prefix, dup: { keys: dup.map((x) => [x.id, x.key]), ids: dupIds }, sets, decide });
}

// ── consensus: seal round (stateful orchestrator, driven over a scripted in-memory bus) ──
{
  if (process.env.XPC_SEAL_DONE_REBROADCAST) throw new Error('unset XPC_SEAL_DONE_REBROADCAST: the vectors pin the default (3)');
  const item = (id) => ({ id, key: hex(sha(`item|${id}`)) });
  const run = async (sc) => {
    let quorum = sc.quorum, partition = null, emitted = [];
    const queue = [], seen = new Set(), nodes = new Map();
    const sameSide = (a, b) => !partition || partition.some((g) => g.includes(a) && g.includes(b));
    for (const [id, ids] of Object.entries(sc.pools)) {
      const items = ids.map(item), st = { items, sealed: [] };
      const drop = (set) => { for (const it of set) { const i = items.findIndex((p) => p.id === it.id); if (i >= 0) items.splice(i, 1); } };
      st.mgr = new SealRoundManager({
        getItems: () => items, keyFn: (x) => x.key, memberId: (x) => x.id, chunkSize: sc.chunk, quorum: () => quorum,
        broadcast: (msg) => { emitted.push([id, msg.setHash, msg.memberIds]); queue.push({ from: id, msg }); },
        sealSet: (set) => { drop(set); st.sealed.push(['seal', set.map((x) => x.id)]); },
        adoptSet: async (h, memberIds) => {
          const set = memberIds.map((m) => items.find((p) => p.id === m)).filter(Boolean);
          if (set.length < memberIds.length) return false;
          drop(set); st.sealed.push(['adopt', set.map((x) => x.id)]); return true;
        },
      });
      nodes.set(id, st);
    }
    const trace = [];
    for (const op of sc.ops) {
      emitted = []; let result = null;
      if (op.tick) result = await nodes.get(op.tick).mgr.tick();
      else if (op.drain) {
        while (queue.length) {
          const { from, msg } = queue.shift();
          for (const [id, st] of nodes) {
            if (id === from || !sameSide(from, id)) continue;
            const k = `${from}>${id}:${msg.setHash}`;
            if (seen.has(k)) continue;
            seen.add(k);
            st.mgr.onPeerProposal({ nodeId: from, setHash: msg.setHash, memberIds: msg.memberIds });
          }
        }
      } else if (op.inject) nodes.get(op.inject.to).mgr.onPeerProposal(op.inject.p);
      else if (op.add) nodes.get(op.add.to).items.push(...op.add.ids.map(item));
      else if (op.quorum !== undefined) quorum = op.quorum;
      else if (op.partition) partition = op.partition;
      else if (op.heal) partition = null;
      trace.push({ result, emitted });
    }
    return { ...sc, trace, final: Object.fromEntries([...nodes].map(([id, st]) => [id, { sealed: st.sealed, left: st.items.map((x) => x.id), done: st.mgr._doneOrder.length, vouching: st.mgr._doneMembers.size }])) };
  };
  const ids = (p, n) => Array.from({ length: n }, (_, i) => `${p}${i}`);
  const rounds = (who, n) => Array.from({ length: n }, () => [...who.map((t) => ({ tick: t })), { drain: true }]).flat();
  const scenarios = [];
  const all30 = ids('i', 30);
  scenarios.push({ name: 'three honest converge over 15 rounds (vouching window capped)', chunk: 2, quorum: 2,
    pools: { a: all30, b: [...all30].reverse(), c: all30 }, ops: rounds(['a', 'b', 'c'], 40) });
  const six = ids('j', 6);
  const lowest = [...six].sort((x, y) => (item(x).key < item(y).key ? -1 : 1))[0];   // c lacks the lowest-key member → its candidate differs
  scenarios.push({ name: 'minority adopts; withheld member stalls until delivered', chunk: 2, quorum: 2,
    pools: { a: six, b: six, c: [...six.filter((x) => x !== lowest), 'jx'] },
    ops: [...rounds(['a', 'b', 'c'], 2), { add: { to: 'c', ids: [lowest] } }, ...rounds(['c', 'a', 'b'], 4)] });
  scenarios.push({ name: 'full partition stalls, heal converges', chunk: 2, quorum: 2,
    pools: { a: six, b: six, c: six }, ops: [{ partition: [['a'], ['b'], ['c']] }, ...rounds(['a', 'b', 'c'], 2), { heal: true }, ...rounds(['a', 'b', 'c'], 4)] });
  const ev = item('evil'), ev2 = item('evil2');
  scenarios.push({ name: 'byzantine injector cannot carry a set alone; lagging peer is vouched for', chunk: 2, quorum: 2,
    pools: { a: six, b: six },
    ops: [{ inject: { to: 'a', p: { nodeId: 'z', setHash: setHash([ev], (x) => x.key), memberIds: ['evil'] } } },
      { inject: { to: 'b', p: { nodeId: 'z', setHash: setHash([ev2], (x) => x.key), memberIds: ['evil2'] } } },
      { inject: { to: 'a', p: { nodeId: 'z', setHash: null, memberIds: [] } } },
      { inject: { to: 'a', p: { nodeId: '', setHash: 'x', memberIds: [] } } },
      { tick: 'a' }, { tick: 'b' }, { drain: true }, { tick: 'a' }, { tick: 'a' }, { drain: true }, { tick: 'b' }, { drain: true },
      { quorum: 3 }, ...rounds(['a', 'b'], 2), { quorum: 1 }, ...rounds(['b', 'a'], 3)] });
  scenarios.push({ name: 'idle below one chunk still re-announces resolved sets', chunk: 3, quorum: 1,
    pools: { a: ids('k', 4) }, ops: [{ tick: 'a' }, { tick: 'a' }, { tick: 'a' }, { inject: { to: 'a', p: { nodeId: 'q', setHash: 'unknown', memberIds: null } } }, { tick: 'a' }] });
  const out = [];
  for (const sc of scenarios) out.push(await run(sc));
  put('xmbl-consensus', 'seal_round', { doneRebroadcast: 3, scenarios: out });
}

// ── consensus: leader election (Date.now stubbed: the Rust API takes `now` explicitly) ──
{
  const realNow = Date.now; let clock = 1_700_000_000_000; Date.now = () => clock;
  try {
    const rnd = stream('leader', 8192); let ri = 0; const r = (m) => rnd[ri++ % rnd.length] % m;
    const e = new LeaderElection();
    const start = clock, ops = [];
    for (let i = 0; i < 600; i++) {
      const k = r(20);
      clock += k === 0 ? 61_000 + r(5) * 1000 : k === 1 ? 4 * 3600_000 : k === 2 ? 60_000 : r(25) * 1000;
      const t = clock - start, kind = r(10);
      if (kind < 6) {
        const n = r(9), rt = r(5) === 0 ? null : r(4) === 0 ? 0 : r(300) + r(7) / 8;
        const nodeId = `node-${n}`, ip = `10.0.0.${n % 7}`;
        e.recordPulse(nodeId, ip, rt);
        ops.push({ t, op: 'pulse', nodeId, ip, rt });
      } else if (kind === 6) { const count = r(5); ops.push({ t, op: 'elect', count, out: e.electLeaders(count) }); }
      else if (kind === 7) { const count = r(5); ops.push({ t, op: 'force', count, out: e.forceElection(count) }); }
      else if (kind === 8) { const nodeId = `node-${r(11)}`; const u = e.getUptime(nodeId); ops.push({ t, op: 'uptime', nodeId, out: u && { t: u.timestamp - start, count: u.count, avg: u.avgResponseTime } }); }
      else ops.push({ t, op: 'next', out: e.getTimeUntilNextElection(), leaders: e.getCurrentLeaders() });
    }
    // exact boundaries: a pulse exactly `timeout` after the last still counts, 1 ms later resets; rotation at exactly 4 h
    const at = (dt) => { clock += dt; return clock - start; };
    const pulse = (dt, rt) => { const t = at(dt); e.recordPulse('edge', '10.9.9.9', rt); ops.push({ t, op: 'pulse', nodeId: 'edge', ip: '10.9.9.9', rt }); };
    const look = () => { const u = e.getUptime('edge'); ops.push({ t: clock - start, op: 'uptime', nodeId: 'edge', out: { t: u.timestamp - start, count: u.count, avg: u.avgResponseTime } }); };
    pulse(1000, 10); pulse(60_000, 20); look(); pulse(60_001, 30); look(); pulse(59_999, null); look();
    { const t = at(0); ops.push({ t, op: 'force', count: 2, out: e.forceElection(2) }); }
    pulse(1, 0); pulse(1, 0);
    for (const dt of [4 * 3600_000 - 1 - 2, 1]) {   // since the forced election: exactly 4 h - 1 ms, then exactly 4 h
      const t = at(dt); ops.push({ t, op: 'next', out: e.getTimeUntilNextElection(), leaders: e.getCurrentLeaders() }); ops.push({ t, op: 'elect', count: 3, out: e.electLeaders(3) }); }
    put('xmbl-consensus', 'leader_election', { start, ops });
  } finally { Date.now = realNow; }
}

// ── consensus: the gossip batch sender (ConsensusGossip._enqueue / flush) — what goes on the wire for a run of
// messages published while every live peer reads batches. Small runs are pinned whole; the 1000-tx run (over the
// 1 MiB split) is pinned by each wire message's item count and sha256.
{
  const realNow = Date.now;
  const TS = 1767225600000;
  Date.now = () => TS;
  try {
    const KA = 'A'.repeat(1896), KB = 'B'.repeat(1896);
    const tx = (j, from, pad = 0) => ({ type: 'state_diff', function: 'put', args: { j, pad: 'x'.repeat(pad) }, sig: `s${j}`, ...(from ? { from } : {}) });
    const raw = (j, from, key, pad = 0) => ({ type: 'raw_tx', leaderId: 'L', tx: tx(j, from, pad), leaders: j % 2 ? ['L', 'M'] : null, timestamp: 1000 + j, ...(key ? { signerKey: key } : {}) });
    const rep = (j) => ({ type: 'validation_report', rawTxId: `r${j}`, taskId: `t${j}`, validatorId: 'v', timestamp: 2000 + j, ts: 3000 + j });
    const run = (msgs) => {
      const wire = [];
      const g = new ConsensusGossip({ xn: { started: true, subscribe: async () => {}, on() {}, publish: async (_t, m) => { wire.push(JSON.stringify(m)); } }, canBatch: () => true });
      for (const m of msgs) g._publish(m);
      g.flush();
      return { wire, stats: { ...g.stats } };
    };
    const scenarios = [];
    const whole = (name, msgs) => { const r = run(msgs); scenarios.push({ name, ts: TS, msgs, wire: r.wire, stats: r.stats }); };
    whole('mixed signers, a repeated key, an unkeyed tx and reports', [raw(1, 'xmbA', KA), rep(1), raw(2, 'xmbB', KB), raw(3, 'xmbA', KA), raw(4, 'xmbA'), rep(2), raw(5, null, KA), raw(6, 'xmbB', KB)]);
    whole('one keyed raw tx goes out plain with its key', [raw(7, 'xmbB', KB)]);
    whole('one report goes out plain', [rep(9)]);
    whole('a signer whose key changes keeps the last one', [raw(10, 'xmbA', KA), raw(11, 'xmbA', KB)]);
    whole('presence is never held', [raw(12, 'xmbA', KA), { type: 'presence', address: 'xmbA', publicKey: 'pk', roles: {}, caps: ['batch'], ts: 5 }, rep(12)]);
    const big = [];
    for (let j = 0; j < 1000; j++) big.push(raw(j, j % 3 ? 'xmbA' : 'xmbB', j % 3 ? KA : KB, 3000));
    const r = run(big);
    const split = { n: 1000, pad: 3000, ts: TS, stats: r.stats,
      wire: r.wire.map((w) => { const m = JSON.parse(w); return { type: m.type, items: m.items ? m.items.length : 1, bytes: w.length, sha256: createHash('sha256').update(w).digest('hex') }; }) };
    put('xmbl-consensus', 'gossip_batch', { maxBytes: 1 << 20, scenarios, split });
  } finally { Date.now = realNow; }
}

// ── identity: signingMessage (the bytes a tx signature covers) over wire text, so key order and number form
//    are exactly what a node receives ──
{
  const texts = [
    '{}',
    '{"type":"anchor","to":"xmb0000000000000000000000000000000000000000","amount":1,"ts":7}',
    '{"sig":"AAAA","type":1,"publicKey":"BBBB","to":"xmbabc","amount":5}',
    '{"type":1,"sig":"AAAA","to":"xmbabc","publicKey":"BBBB"}',
    '{"type":1,"to":"xmbabc","publicKey":"BBBB","sig":"AAAA"}',
    '{"type":1,"meta":{"sig":"nested","publicKey":"nested"},"list":[{"sig":1}]}',
    '{"b":1,"a":2,"1":3,"0":4,"10":5,"2":6}',
    '{"01":1,"-1":2,"1.5":3,"4294967295":4,"4294967294":5,"00":6,"0":7," 1":8}',
    '{"a":1,"b":2,"a":3}',
    '{"__proto__":{"x":1},"constructor":2,"toString":3}',
    '{"n":[0,-0,1.0,1e0,1E2,-2.5,0.1,0.30000000000000004,1e21,1e20,123e18,1e-6,1e-7,1.5e-7,5e-324,1.7976931348623157e308]}',
    '{"big":9007199254740993,"bigger":12345678901234567890,"neg":-9007199254740993,"huge":123456789012345678901234567890}',
    '{"f":[2.2250738585072014e-308,4.9406564584124654e-324,0.1e1,100e-2,3.14159265358979323846264338327950288]}',
    '{"s":"quote\\" back\\\\ slash/ \\b\\f\\n\\r\\t \\u0000\\u0001\\u001f \\u007f \\u2028\\u2029 \\u00e9 é ✓ 😀 \\ud83d\\ude00"}',
    '{"e":"","t":true,"f":false,"z":null,"arr":[],"obj":{}}',
    '{ "spaced" : [ 1 , 2 ] ,\n\t"x" : { "y" : null } }',
    '{"o":{"z":1,"9":2,"y":{"3":0,"b":0,"1":0}}}',
  ];
  for (const d of [
    type6TxBody({ chain: 'xmbl', from: ['alice'], to: ['bob'], asset: 'USDC', amount: '1.50', seq: 0, prev: '', unspent: '1.50' }),
    type7PointerBody({ from: ['06aa'], to: ['06bb'], how: 'spend' }),
  ]) texts.push(JSON.stringify(d));
  for (let t = 0; t <= 9; t++) texts.push(JSON.stringify({ type: t, from: 'xmb' + hex(stream(`from|${t}`, 20)), to: 'xmb' + hex(stream(`to|${t}`, 20)), amount: t * 1.25, fee: '0.001', nonce: t, timestamp: 1765000000000 + t, data: { k: hex(stream(`d|${t}`, 1 + t)) } }));
  // Text JS reads and serde_json does not: a Rust node refuses these (the test asserts the refusal, so the gap is
  // tested, not hidden).
  const refused = ['{"s":"\\ud800"}', '{"s":"\\udc00x"}', '{"n":1e400}', '{"n":-1e400}'];
  const msg = (input) => ({ input, message: signingMessage(JSON.parse(input)) });
  put('xmbl-identity', 'signing_message', { cases: texts.map(msg), refused: refused.map(msg) });
}

// ── identity: SEV-SNP (openssl-minted chain; regenerated only when absent or --snp) ──
const snpFile = join(ROOT, 'crates', 'xmbl-identity', 'tests', 'vectors', 'snp.json');
if (!CHECK && (SNP || !existsSync(snpFile))) {
  const OPENSSL = existsSync('/opt/homebrew/bin/openssl') ? '/opt/homebrew/bin/openssl' : 'openssl';
  const dir = mkdtempSync(join(tmpdir(), 'snp-vec-'));
  const ssl = (...a) => execFileSync(OPENSSL, a, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  const P = (f) => join(dir, f);
  const CHIP_ID = stream('chip', 64);
  const TCB = { bootloader: 3, tee: 0, snp: 14, microcode: 209 };
  const mint = (tag) => {
    const pss = ['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:-1', '-sha384'];
    writeFileSync(P(`${tag}-ca.ext`), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n');
    writeFileSync(P(`${tag}-vcek.ext`), ['basicConstraints=critical,CA:FALSE',
      `1.3.6.1.4.1.3704.1.3.1=ASN1:INTEGER:${TCB.bootloader}`, `1.3.6.1.4.1.3704.1.3.2=ASN1:INTEGER:${TCB.tee}`,
      `1.3.6.1.4.1.3704.1.3.3=ASN1:INTEGER:${TCB.snp}`, `1.3.6.1.4.1.3704.1.3.8=ASN1:INTEGER:${TCB.microcode}`,
      `1.3.6.1.4.1.3704.1.4=ASN1:FORMAT:HEX,OCTETSTRING:${hex(CHIP_ID)}`, ''].join('\n'));
    ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${tag}-ark.key`, '-out', `${tag}-ark.pem`, '-days', '3650',
      '-subj', `/CN=ARK-${tag}`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', ...pss);
    ssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${tag}-ask.key`, '-out', `${tag}-ask.csr`, '-subj', `/CN=ASK-${tag}`);
    ssl('x509', '-req', '-in', `${tag}-ask.csr`, '-CA', `${tag}-ark.pem`, '-CAkey', `${tag}-ark.key`, '-CAcreateserial', '-days', '3650', '-extfile', `${tag}-ca.ext`, '-out', `${tag}-ask.pem`, ...pss);
    ssl('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', `${tag}-vcek.key`);
    ssl('req', '-new', '-key', `${tag}-vcek.key`, '-out', `${tag}-vcek.csr`, '-subj', `/CN=SEV-VCEK-${tag}`);
    ssl('x509', '-req', '-in', `${tag}-vcek.csr`, '-CA', `${tag}-ask.pem`, '-CAkey', `${tag}-ask.key`, '-CAcreateserial', '-days', '3650', '-extfile', `${tag}-vcek.ext`, '-out', `${tag}-vcek.pem`, ...pss);
    const rd = (f) => readFileSync(P(f), 'utf8');
    return { ark: rd(`${tag}-ark.pem`), ask: rd(`${tag}-ask.pem`), vcek: rd(`${tag}-vcek.pem`), key: createPrivateKey(rd(`${tag}-vcek.key`)) };
  };
  const putTcb = (b, o, t) => b.writeBigUInt64LE(BigInt(t.bootloader) | (BigInt(t.tee) << 8n) | (BigInt(t.snp) << 48n) | (BigInt(t.microcode) << 56n), o);
  const build = ({ key, measurement, bind, policy = 0x30000n, tcb = TCB, chipId = CHIP_ID, vmpl = 0, signingKey = 0 }) => {
    const b = Buffer.alloc(SNP_REPORT_SIZE);
    b.writeUInt32LE(2, 0); b.writeBigUInt64LE(policy, 0x08); b.writeUInt32LE(vmpl, 0x30); b.writeUInt32LE(1, 0x34);
    putTcb(b, 0x38, tcb); b.writeUInt32LE(signingKey << 2, 0x48);
    snpReportData(bind).copy(b, 0x50); measurement.copy(b, 0x90); putTcb(b, 0x180, tcb); chipId.copy(b, 0x1A0);
    const sig = csign('sha384', b.subarray(0, 0x2A0), { key, dsaEncoding: 'ieee-p1363' });
    Buffer.from(sig.subarray(0, 48)).reverse().copy(b, 0x2A0); Buffer.from(sig.subarray(48)).reverse().copy(b, 0x2A0 + 72);
    return b;
  };
  const amd = mint('amd'), evil = mint('evil');
  const MEAS = stream('meas', 48);
  const bind = 'coordinator-pub-AAAA';
  const policy = { measurements: [hex(MEAS)], vmpls: [0] };
  const V = snpVerifier({ trustedArks: [amd.ark], ...policy });
  const flipped = build({ key: amd.key, measurement: MEAS, bind }); flipped[0x90] ^= 1;
  const reports = [
    ['genuine', build({ key: amd.key, measurement: MEAS, bind }), amd, bind],
    ['evil-chain', build({ key: evil.key, measurement: MEAS, bind }), evil, bind],
    ['evil-vcek-under-amd', build({ key: evil.key, measurement: MEAS, bind }), { ...amd, vcek: evil.vcek }, bind],
    ['evil-ask', build({ key: amd.key, measurement: MEAS, bind }), { ...amd, ask: evil.ask }, bind],
    ['flipped', flipped, amd, bind],
    ['other-measurement', build({ key: amd.key, measurement: stream('meas2', 48), bind }), amd, bind],
    ['debug', build({ key: amd.key, measurement: MEAS, bind, policy: 0x30000n | (1n << 19n) }), amd, bind],
    ['tcb-mismatch', build({ key: amd.key, measurement: MEAS, bind, tcb: { ...TCB, snp: 15 } }), amd, bind],
    ['chip-mismatch', build({ key: amd.key, measurement: MEAS, bind, chipId: stream('chip2', 64) }), amd, bind],
    ['vmpl', build({ key: amd.key, measurement: MEAS, bind, vmpl: 2 }), amd, bind],
    ['vlek', build({ key: amd.key, measurement: MEAS, bind, signingKey: 1 }), amd, bind],
    ['wrong-bind', build({ key: amd.key, measurement: MEAS, bind }), amd, 'someone-else'],
  ];
  const cases = [];
  for (const [name, rep, chain, b] of reports) {
    const v = await V.verify({ type: 'sev-snp', report: rep.toString('base64'), vcek: chain.vcek, ask: chain.ask, ark: chain.ark }, { bind: b });
    const p = parseSnpReport(rep);
    cases.push({ name, report: hex(rep), vcek: chain.vcek, ask: chain.ask, ark: chain.ark, bind: b, attested: v.attested, reason: v.reason || null,
      parsed: { version: p.version, policy: p.policy.toString(), vmpl: p.vmpl, signatureAlgo: p.signatureAlgo, signingKey: p.signingKey, maskChipId: p.maskChipId,
        measurement: hex(p.measurement), reportData: hex(p.reportData), chipId: hex(p.chipId), reportedTcb: p.reportedTcb, currentTcb: p.currentTcb, signature: hex(p.signature) } });
  }
  // key release: JS seals to a fixed VM X25519 key; Rust must open it (VM side).
  const vmPriv = stream('vm-x25519', 32);
  const vmKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), vmPriv]), format: 'der', type: 'pkcs8' });
  const vmPub = createPublicKey(vmKey).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  const nonce = 'nonce-0001';
  const vmReport = build({ key: amd.key, measurement: MEAS, bind: keyReleaseBinding(vmPub, nonce) });
  const secret = stream('box-key', 32);
  const sealed = await releaseKeyToAttested(secret, { type: 'sev-snp', report: vmReport.toString('base64'), vcek: amd.vcek, ask: amd.ask, ark: amd.ark }, { verifier: V, recipientPub: vmPub, nonce });
  mkdirSync(dirname(snpFile), { recursive: true });
  writeFileSync(snpFile, JSON.stringify({ trustedArk: amd.ark, policy, chipId: hex(CHIP_ID), tcb: TCB,
    reportData: [['coordinator-pub-AAAA', hex(snpReportData('coordinator-pub-AAAA'))], ['', hex(snpReportData(''))]],
    cases, keyRelease: { vmPriv: hex(vmPriv), vmPub, nonce, binding: keyReleaseBinding(vmPub, nonce), secret: hex(secret), sealed } }, null, 1) + '\n');
  console.log('wrote xmbl-identity/snp.json');
  rmSync(dir, { recursive: true, force: true });
} else if (!CHECK) console.log('kept  xmbl-identity/snp.json (pass --snp to re-mint the chain)');

// THE CONSENSUS PIPELINE (rows 15–17): the real ConsensusWorkflow, ValidationWorker, LeadWorker and Ledger on temp
// LevelDBs, driven the way core/index.js drives them (submit, the raw_tx and validation_report gossip handlers),
// with Date.now and hrtime pinned per step. MAYO signing is randomised, so the signed transactions are minted once
// and kept in the vector as fixtures; a rerun reuses them. Each step records the reply, the events, the gossip sent,
// the workflow's memory and both keyspaces.
{
  const { ConsensusWorkflow } = await import('../packages/consensus/src/workflow.js');
  const { ValidationWorker } = await import('../packages/consensus/src/validation-worker.js');
  const { LeadWorker } = await import('../packages/core/lead-worker.js');
  const { Ledger } = await import('../packages/cubic-ledger/src/ledger.js');
  for (const k of Object.keys(process.env)) if (k.startsWith('XPC_')) delete process.env[k];
  const DIGW = (s) => createHash('sha256').update(s).digest('hex');
  const STATE_ROOT = DIGW('fixed xvsm root');
  const file = join(ROOT, 'crates', 'xmbl-consensus', 'tests', 'vectors', 'workflow.json');
  let fx = null;
  try { fx = JSON.parse(readFileSync(file, 'utf8')).fixtures; } catch { fx = null; }
  const ok = fx && fx.txs?.length === 40 && await (async () => {
    for (const t of fx.txs) if (t.sig && !(await Identity.verifyTransaction(t, fx.keys[t.from === fx.keys.A.address ? 'A' : t.from === fx.keys.B.address ? 'B' : 'C'].publicKey))) return t.bad === true;
    return true;
  })();
  if (!ok) {
    const ids = { A: await Identity.create(), B: await Identity.create(), C: await Identity.create() };
    const keys = {};
    for (const [n, i] of Object.entries(ids)) keys[n] = { address: i.address, publicKey: i.publicKey };
    const anchor = (tag, i) => micromineTx({ type: 'anchor', event: ['message', 'task', 'file'][i % 3], hash: DIGW(`${tag}${i}`), ts: 1790000000 + i });
    const txs = [];
    for (let i = 0; i < 30; i++) txs.push(await ids.A.signTransaction(anchor('wa', i)));
    for (let i = 0; i < 6; i++) txs.push(await ids.B.signTransaction(anchor('wb', i)));
    txs.push(await ids.C.signTransaction(anchor('wc', 0)));                                  // 36: a signer no node knows
    const forged = await ids.A.signTransaction(anchor('wf', 0));
    txs.push({ ...forged, sig: txs[1].sig, bad: true });                                       // 37: A's address, a sig over another body
    // 38, 39: SIGNED types (not content-addressed), so the resolvable-user guard decides: A resolves, C does not
    const pay = (i, from) => micromineTx({ type: 'utxo', from, to: ids.B.address, amount: 5 + i, ts: 1790000900 + i });
    txs.push(await ids.A.signTransaction(pay(0, ids.A.address)));
    txs.push(await ids.C.signTransaction(pay(1, ids.C.address)));
    fx = { keys, txs };
  }
  const T = fx.txs.map((t) => { const { bad, ...rest } = t; return rest; });
  const keys = fx.keys;
  const A = keys.A.address, B = keys.B.address;
  const resolve = (addr) => (addr === A ? keys.A.publicKey : addr === B ? keys.B.publicKey : null);
  const unsignedAnchor = micromineTx({ type: 'anchor', event: 'task', hash: DIGW('unsigned-ca'), ts: 1790000500 });
  const unsignedPlain = { type: 'utxo', from: A, to: B, amount: 1 };
  const T0 = 1790000000000;
  const realNow = Date.now, realHr = process.hrtime.bigint;
  let clock = T0;
  Date.now = () => clock;
  process.hrtime.bigint = () => BigInt(clock) * 1000000n;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  // Settled = nothing about any open node moved across four quiet 5ms windows (a fixed sleep flakes under load).
  const open = new Set();
  const print = () => JSON.stringify([...open].map((n) => [n.events.length, n.out.length, n.validations.length, n.sealed, n.wf?.getMempoolStats(),
    n.wf ? [...n.wf.mempool.rawTx.values()].reduce((k, m) => k + [...m.values()].reduce((j, e) => j + e.validationTimestamps.length, 0), 0) : 0,
    n.led.blocks.size, n.led._membershipPool.length, n.led.cubes.size]));
  const settle = async () => {
    let last = print(), quiet = 0;
    for (let i = 0; i < 2000 && quiet < 4; i++) { await sleep(5); const now = print(); quiet = now === last ? quiet + 1 : 0; last = now; }
  };
  const dumpDb = async (db) => { const out = []; for await (const [k, v] of db.iterator()) out.push([k.toString(), v.toString()]); return out; };
  const evSummary = (name, d) => {
    if (name === 'raw_tx:added') return { leaderId: d.leaderId, rawTxId: d.rawTxId };
    if (name === 'tx:finalized') return { txId: d.txId, validationTimestamp: d.validationTimestamp };
    return d;
  };
  const root = mkdtempSync(join(tmpdir(), 'xmbl-wf-vec-'));
  const mkNode = async (name, ident, live) => {
    const dir = join(root, name);
    const n = { name, address: ident.address, events: [], out: [], validations: [], sealed: 0, applied: new Set(), pending: new Map(), ingested: new Set(), myReports: new Map() };
    n.led = new Ledger({ dbPath: join(dir, 'ledger'), bootCompact: false });
    open.add(n);
    n.led.on('cube:complete', (e) => { e.cube.stateRoot = STATE_ROOT; });
    await n.led.ready();
    n.led.getPublicKeyByAddress = resolve;
    n.led.xid = { address: ident.address, publicKey: resolve(ident.address) };
    n.lw = new LeadWorker({ xclt: n.led, onBatchSealed: (k) => { n.sealed += k; } });
    n.wf = new ConsensusWorkflow({ dbPath: join(dir, 'xpc'), xid: n.led.xid, xclt: n.led,
      batchSealer: (t, o) => n.lw.handleFinalizedTx(t, o), finalizes: true, getPublicKeyByAddress: resolve, getLiveLeaders: live });
    const emit = n.wf.emit.bind(n.wf);
    // an event's payload is stringified when it is emitted: its task objects are live and change after
    n.wf.emit = (ev, d) => { n.events.push(JSON.stringify([ev, evSummary(ev, d)])); return emit(ev, d); };
    n.lw.start(n.wf);
    n.ready = await n.wf.ready;
    await settle();
    n.vw = new ValidationWorker({ workflow: n.wf, identityAddress: ident.address, onValidationCompleted: (r) => n.validations.push(r) });
    n.vw.on('validation:reported', ({ rawTxId, taskId, validatorId, timestamp }) => {
      n.events.push(JSON.stringify(['validation:reported', { rawTxId, taskId, validatorId, timestamp }]));
      n.applied.add(`${rawTxId}:${validatorId}`);
      n.myReports.set(rawTxId, { rawTxId, taskId, validatorId, timestamp });
      n.out.push({ type: 'validation_report', rawTxId, taskId, validatorId, timestamp, ts: Date.now() });   // gossip.js broadcastValidationReport
    });
    n.vw.on('validation:rejected', (d) => n.events.push(JSON.stringify(['validation:rejected', d])));
    n.vw.start();
    await settle();
    n.applyReport = async (rawTxId, taskId, timestamp, validatorId) => {
      const key = `${rawTxId}:${validatorId}`;
      if (n.applied.has(key)) return;
      n.applied.add(key);
      try { await n.wf.completeValidation(rawTxId, taskId, timestamp, null, validatorId); } catch { n.applied.delete(key); }
    };
    n.recv = async (m) => {
      if (m.type === 'raw_tx') {
        if (!m.tx || m.leaderId === n.address) return;
        const dedup = `${m.leaderId}:${m.tx.xid || m.tx.sig || ''}`;
        if (n.ingested.has(dedup)) return;
        n.ingested.add(dedup);
        try {
          const id = await n.wf.ingestRemoteTransaction(m.leaderId, m.tx, m.leaders);
          const q = n.pending.get(id);
          if (q) { n.pending.delete(id); for (const r of q) n.applyReport(id, r.taskId, r.timestamp, r.validatorId); }
        } catch { /* ignored, as core does */ }
      } else if (m.type === 'validation_report') {
        const { rawTxId, taskId, validatorId, timestamp } = m;
        if (!rawTxId || !validatorId || validatorId === n.address) return;
        if (n.applied.has(`${rawTxId}:${validatorId}`)) return;
        if (n.wf.rawTxLeaders.has(rawTxId)) {
          const leaders = n.wf.rawTxLeaders.get(rawTxId);
          if (Array.isArray(leaders) && !leaders.includes(validatorId)) return;
          n.applyReport(rawTxId, taskId, timestamp, validatorId);
        } else {
          const q = n.pending.get(rawTxId) || [];
          q.push({ taskId, timestamp, validatorId });
          n.pending.set(rawTxId, q);
        }
      }
    };
    n.submit = async (tx) => {
      let id = null, error = null;
      try { id = await n.wf.submitTransaction(n.address, tx); } catch (e) { error = e.message; }
      // core.submitTransaction always broadcasts, with the leaders it recorded (gossip.js defaults a missing set to null)
      const leaders = n.wf.rawTxLeaders.get(id) ?? null;
      const signerKey = tx && tx.sig ? resolve(n.address) : null;
      if (!error) n.out.push({ type: 'raw_tx', leaderId: n.address, tx, leaders, timestamp: Date.now(), ...(signerKey ? { signerKey } : {}) });
      return { id, error };
    };
    n.close = async () => { n.vw.stop(); n.wf.mempool.stopTxSweeper(); await settle(); open.delete(n); await n.wf.mempool.db.close(); await n.led.close(); };
    return n;
  };
  const memOf = (n) => ({
    stats: n.wf.getMempoolStats(),
    raw: [...n.wf.mempool.rawTx].map(([l, m]) => [l, [...m].map(([id, e]) => [id, e.validationTimestamps, e.txTimestamp, e.validationLeaders ?? null])]),
    raw_tx_to_id: [...n.wf.rawTxToId],
    raw_tx_leaders: [...n.wf.rawTxLeaders],
    processed: [...n.wf._processedRawTxIds].sort(),
    tasks: [...n.wf.taskManager.tasks].map(([l, m]) => [l, [...m.values()]]),
    by_tx: [...n.wf.taskManager._byTx].map(([id, m]) => [id, [...m].map(([l, list]) => [l, list.map((t) => t.task)])]),
    locked: [...n.wf.mempool.lockedUtxo],
    final: [...n.wf.mempool.tx.keys()],
    pending_reports: [...n.pending],
    applied: [...n.applied].sort(),
    validations: n.validations.splice(0),
    sealed: n.sealed,
    ledger: { blocks: n.led.blocks.size, pool: n.led._membershipPool.map((b) => b.id), cubes: n.led.cubes.size },
  });
  // Keyspaces are recorded as the change since the node's previous step ([key, value] put, [key, null] deleted), so the
  // vector stays small; a reopened node continues from what its last step left on disk.
  const lastDump = new Map();
  const diff = (tag, rows) => {
    const prev = lastDump.get(tag) || new Map();
    const cur = new Map(rows);
    const out = [];
    for (const [k, v] of cur) if (prev.get(k) !== v) out.push([k, v]);
    for (const k of prev.keys()) if (!cur.has(k)) out.push([k, null]);
    lastDump.set(tag, cur);
    return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  };
  const steps = [];
  // `outbox` is what the node has queued to gossip and not yet had delivered; a solo node has no peer, so its queue is
  // dropped once recorded.
  const record = async (step, nodes, solo = false) => {
    step.nodes = {};
    for (const n of nodes) {
      step.nodes[n.name] = { events: n.events.splice(0).sort(), outbox: n.out.slice(), mem: memOf(n),
        mempool: diff(`${n.name}/mempool`, await dumpDb(n.wf.mempool.db)), ledger: diff(`${n.name}/ledger`, await dumpDb(n.led.db)) };
      if (solo) n.out.length = 0;
    }
    // memOf and the outbox hold live references (validationTimestamps arrays, task objects) that later steps mutate:
    // the step is frozen here, or it would serialize as the end-of-run state.
    steps.push(JSON.parse(JSON.stringify(step)));
  };
  let stepNo = 0;
  const tick = () => { clock = T0 + (++stepNo) * 1000; };
  try {
    // SOLO: one node, its own lead set (liveLeadsFrom with nobody else is [self]).
    let a = await mkNode('A', { address: A }, () => [A]);
    tick(); await record({ phase: 'solo', op: 'boot', clock, ready: a.ready }, [a], true);
    for (let i = 0; i < 29; i++) { tick(); const r = await a.submit(T[i]); await settle(); await record({ phase: 'solo', op: 'submit', clock, tx: i, reply: r }, [a], true); }
    for (const [label, tx] of [['dup', T[3]], ['unknown-signer', T[36]], ['forged-sig', T[37]], ['signed-pay', T[38]], ['unresolvable-pay', T[39]],
      ['unsigned-ca', unsignedAnchor], ['unsigned-plain', unsignedPlain], ['not-object', 'nope']]) {
      tick(); const r = await a.submit(tx); await settle(); await record({ phase: 'solo', op: 'submit', clock, label, input: tx, reply: r }, [a], true);
    }
    // a peer's tx A can only half-validate: P is an assigned leader that never reports, so it stays raw across the reboot
    tick();
    await a.recv({ type: 'raw_tx', leaderId: B, tx: T[30], leaders: [B, A] }); await settle();
    await record({ phase: 'solo', op: 'recv', clock, msg: { type: 'raw_tx', leaderId: B, tx: 30, leaders: [B, A] } }, [a], true);
    tick();
    const stranded = Object.keys(Object.fromEntries(a.wf.rawTxToId))[0];
    await a.recv({ type: 'validation_report', rawTxId: stranded, taskId: `${stranded}:xmbIntruder:validate`, validatorId: 'xmbIntruder', timestamp: clock }); await settle();
    await record({ phase: 'solo', op: 'recv', clock, msg: { type: 'validation_report', rawTxId: stranded, taskId: `${stranded}:xmbIntruder:validate`, validatorId: 'xmbIntruder', timestamp: clock } }, [a], true);
    await a.close();
    tick();
    a = await mkNode('A', { address: A }, () => [A]);
    await record({ phase: 'solo', op: 'reopen', clock, ready: a.ready }, [a], true);
    tick();
    const late = { type: 'validation_report', rawTxId: stranded, taskId: `${stranded}:${B}:validate`, validatorId: B, timestamp: clock - 500 };
    await a.recv(late); await settle();
    await record({ phase: 'solo', op: 'recv', clock, msg: late }, [a], true);
    tick(); { const r = await a.submit(T[29]); await settle(); await record({ phase: 'solo', op: 'submit', clock, tx: 29, reply: r }, [a], true); }
    tick(); { const sw = await a.wf.mempool.sweepFinalizedTx(clock + 60001); await settle(); await record({ phase: 'solo', op: 'sweep_final', clock, now: clock + 60001, reply: sw }, [a], true); }
    tick(); { const re = await a.wf.reapAbandonedRawTxs(1); await settle(); await record({ phase: 'solo', op: 'reap', clock, max_age: 1, reply: re }, [a], true); }
    await a.close();

    // PAIR: two leads that see each other. Every message is delivered in the order sent, unless a step says otherwise.
    stepNo = 100;
    const both = () => [A, B];
    const na = await mkNode('PA', { address: A }, both);
    const nb = await mkNode('PB', { address: B }, both);
    const deliver = async (from, to, pick = () => true) => {
      const keep = [], go = [];
      for (const m of from.out) (pick(m) ? go : keep).push(m);
      from.out = keep;
      const sent = go.slice();
      for (const m of go) { await to.recv(m); await settle(); }
      return sent;
    };
    const pump = async (log) => {
      for (let round = 0; round < 6 && (na.out.length || nb.out.length); round++) {
        log.push({ from: 'PA', msgs: await deliver(na, nb) });
        log.push({ from: 'PB', msgs: await deliver(nb, na) });
      }
    };
    const pairStep = async (op, fn) => { tick(); const log = []; const extra = await fn(log); await record({ phase: 'pair', op, clock, ...extra, delivered: log }, [na, nb]); };
    for (let i = 0; i < 4; i++) await pairStep('submit', async (log) => { const r = await na.submit(T[i]); await settle(); await pump(log); return { node: 'PA', tx: i, reply: r }; });
    for (let i = 30; i < 33; i++) await pairStep('submit', async (log) => { const r = await nb.submit(T[i]); await settle(); await pump(log); return { node: 'PB', tx: i, reply: r }; });
    // the report beats the raw tx to PB: PB buffers it, then applies it when the tx lands
    await pairStep('report_first', async (log) => {
      const r = await na.submit(T[4]); await settle();
      log.push({ from: 'PA', msgs: await deliver(na, nb, (m) => m.type === 'validation_report') });
      log.push({ from: 'PA', msgs: await deliver(na, nb) });
      await pump(log);
      return { node: 'PA', tx: 4, reply: r };
    });
    // a report from a validator outside the tx's leaders is refused
    await pairStep('foreign_report', async (log) => {
      const r = await na.submit(T[5]); await settle();
      const own = na.out.find((m) => m.type === 'validation_report');
      const foreign = { type: 'validation_report', rawTxId: own.rawTxId, taskId: `${own.rawTxId}:xmbIntruder:validate`, validatorId: 'xmbIntruder', timestamp: clock };
      await na.recv(foreign); await settle();
      log.push({ to: 'PA', msgs: [foreign] });
      log.push({ from: 'PA', msgs: await deliver(na, nb, (m) => m.type === 'raw_tx') });
      return { node: 'PA', tx: 5, reply: r };
    });
    await pairStep('drain', async (log) => { await pump(log); return {}; });
    // the same raw tx gossiped twice is ingested once
    await pairStep('regossip', async (log) => {
      const m = { type: 'raw_tx', leaderId: A, tx: T[6], leaders: [A, B], signerKey: keys.A.publicKey };
      await nb.recv(m); await settle(); await nb.recv(m); await settle();
      log.push({ to: 'PB', msgs: [m, m] });
      await pump(log);
      return {};
    });
    await na.close(); await nb.close();
  } finally {
    Date.now = realNow; process.hrtime.bigint = realHr;
    rmSync(root, { recursive: true, force: true });
  }
  put('xmbl-consensus', 'workflow', { fixtures: fx, extra: { unsignedAnchor, unsignedPlain, stateRoot: STATE_ROOT, t0: T0 }, steps });
}

// ── storage-compute: the LNG contract compiler (lex, determinism gate, WASM/XCL compile, contractFields) ──
// A contract's id is sha256 of its compiled bytes, so the Rust compiler must emit EXACTLY the bytes @xmbl/lng does
// or a contract deployed from LNG source gets a different id on a Rust node. The corpus is every LNG contract source
// in the JS test suites (frozen into the vector file, so a Rust run needs no JS) plus hand-written edge cases, each
// compiled under every option set; refusals must match the JS error text exactly.
{
  const lngLiterals = (t) => {
    const out = []; let i = 0;
    while (i < t.length) {
      const c = t[i];
      if (c === '/' && t[i + 1] === '/') { while (i < t.length && t[i] !== '\n') i++; continue; }
      if (c === '/' && t[i + 1] === '*') { i = t.indexOf('*/', i + 2); if (i < 0) break; i += 2; continue; }
      if (c === "'" || c === '"' || c === '`') {
        let j = i + 1;
        while (j < t.length && t[j] !== c) { if (t[j] === '\\') j++; else if (c !== '`' && t[j] === '\n') break; j++; }
        const lit = t.slice(i, j + 1);
        if (!(c === '`' && lit.includes('${'))) { try { out.push(new Function('return ' + lit)()); } catch {} }
        i = j + 1; continue;
      }
      i++;
    }
    return out;
  };
  const lngDir = join(ROOT, 'packages/lng/src');
  const files = readdirSync(lngDir).filter((f) => f.endsWith('.test.mjs')).sort().map((f) => join(lngDir, f))
    .concat(['packages/contracts/src/xcl/contract-compose-lng.test.mjs', 'packages/contracts/src/xcl/contract-host.test.mjs', 'packages/core/contract-ops.test.mjs'].map((f) => join(ROOT, f)));
  const C = (body, state = '') => '~contract `E { ' + (state ? '~state { ~public { ' + state + ' } } ' : '') + body + ' }';
  const edges = [
    C('~on `constructor() { return 1 } ~on `toString(`a ~u256) { return `a }'),
    C('~on `valueOf() { return 1 } ~on `valueOf(`a ~u256) { return `a } ~on `hasOwnProperty(`a ~u256, `b ~u256) { return `b }'),
    C('~on `__proto__() { return 2 }'),
    C('~on `f() { return 1 } ~on `f(`a ~u256) { return `a } ~on `f__1(`a ~u256) { return `a }'),
    C('~on `f(`a ~u256) { return `a } ~on `f(`a ~u256) { return `a + 1 }'),
    C('~on `g() { return `a }', '`a ~u256 1 `a ~u256 2'),
    C('~on `f() { return 115792089237316195423570985008687907853269984665640564039457584007913129639935 }'),
    C('~on `f() { return 115792089237316195423570985008687907853269984665640564039457584007913129639936 }'),
    C('~on `f() { return 1000000000000000000000 + 4294967296 + 18446744073709551616 + 9007199254740993 }'),
    C('~on `f() { return 0 + 1 + 255 + 256 + 65535 + 65536 }'),
    C("~on `f() { return `xmbl.mayo.verify('0x123') }"),
    C("~on `f() { return `xmbl.mayo.verify('0x') }"),
    C("~on `f() { return `xmbl.mayo.verify('héllo ✓') }"),
    C("~on `f() { return `xmbl.mayo.verify('0xABCDEF') + `xmbl.mayo.verify('0xabcdef') }"),
    C('~on `f() { return (1.5 ~is ~decimal) }'),
    C('~on `f() { return `zz }'),
    C('~on `f() { return `foo(1) }'),
    C('~on `f() { return `xmbl.foo() }'),
    C('~on `f() { return `xmbl() }'),
    C('~on `f() { return `xmbl.coord.read(0) }'),
    C('~on `f() { `xmbl.coord.send(0) }'),
    C("~on `f() { return `xmbl.cubic.verify('0x01') }"),
    C("~on `f() { return `xmbl.cubic.verify('0x01', '0x02') }"),
    C('~on `f() { return `xmbl.utxo.count(1) }'),
    C('~on `f() { return `xmbl.utxo.count() }'),
    C('~on `f() { return `xmbl.utxo.amount() }'),
    C("~on `f() { return `xmbl.utxo.amount('0x0a') }"),
    C('~on `f() { return `xmbl.utxo.amount(`xmbl.utxo.input_id(1)) }'),
    C("~on `f() { return `xmbl.utxo.create('0x0a') }"),
    C("~on `f(`n ~u256) { return `xmbl.utxo.create('0x0a', `n) }"),
    C('~on `f() { return `xmbl.utxo.spend(`xmbl.utxo.input_id()) }'),
    C('~on `f() { return `xmbl.utxo.spend(5) }'),
    C('~on `f() { return `xmbl.utxo.bogus() }'),
    C('~on `f() { return 1 }', '`b ~bytes 0'),
    C('~on `f(`b ~bytes) { return 1 }'),
    C('~on `f(`a ~i64) { return `a }'),
    C('~on `f(`a ~decimal) { return 1 }'),
    C('~on `f(`a ~u8, `b ~u16, `c ~u32, `d ~u64, `e ~u128, `g ~address, `h ~bool) { return `a + `b + `c + `d + `e }'),
    C('~on `f(`x ~u256) { `y ~u256 `x !> 1 ? { 5 } | { `x }; return `y }'),
    C('~on `f(`x ~u256) { `y ~u256 `x !> 1 ? { `z ~u256 1 } | { 2 }; return `y }'),
    C('~on `f(`x ~u256) { return `x !> 1 ? 1 | `x !> 2 ? 2 | `x !> 3 ? 3 | 4 }'),
    C('~on `f(`x ~u256) { `x !> 1 ? { `v = 1 } | `x !> 2 ? { `v = 2 } | { `v = 3 }; return `v }', '`v ~u256 0'),
    C('~on `f(`x ~u256) { `x > 1 ? { `v = 1 }; return `v }', '`v ~u256 0'),
    C('~on `f(`a ~u256, `b ~u256) { return (`a == `b) + (`a !== `b) + (`a > `b) + (`a < `b) + (`a !> `b) + (`a !< `b) }'),
    C('~on `f(`a ~u256, `b ~u256) { return (`a & `b) + (`a | `b) + !`a + -`a + b~`a }'),
    C('~on `f(`a ~u256, `b ~u256) { return `a b< 3 + `a b> `b }'),
    C('~on `f(`a ~u256) { `s ~u256 0; ~for `i `a 10 { `s = `s + `i; ~for `j 1 `i { `s = `s + `j } }; return `s }'),
    C("~event `Moved(`who ~address, `n ~u256) ~on `f(`n ~u256) { ~emit `Moved(1, `n); ~emit `Moved(2, `n); ~e 'nope ✓'; return `n }"),
    C('~on `f() { ~e }'),
    C('~on `f() { ~p 1 }'),
    C('~on `f() { ~exit 1 }'),
    C('~on `f() { `d ~deploy `E(); return 1 }'),
    C('~on `f() { return { `a: 1 } }'),
    C('~on `f() { return [1, 2] }'),
    C("~on `f() { return 'str' }"),
    C('~on `f() { return t }'),
    C('~on `f() { return n }'),
    C('~on `f() { ~fn `g() { return 1 } return 1 }'),
    C('~on `f() { return `a.b }'),
    C('~on `f() { return }'),
    C('~on `f() { }'),
    C(''),
    C('~on `f() { return 1 }', '`a ~u256 7 `b ~u8 (3 + 4) `c ~bool t `d ~address 0'),
    C('~on `f() { return 1 }', '`r ~decimal 1.05'),
    C('~on `f() { return 1 }', '`x ~number 1'),
    C('~on `f() { return 1 }', '`x ~i256 0'),
    C('~on `f(`x ~number) { return 1 }'),
    C('~on `f() { return `rand.next() + `clock.now() + `http.get(1) }'),
    C('~on `f() { return `fs.x + `ai[1] }'),
    C('~onsignal(`s) { ~p `s; `q ~number 1.25 }'),
    C("~state { ~public { `a ~u256 1 } ~private { `b ~u256 2 } } ~perm `f ~rules 'ok' ~on `f() { return `a + `b }"),
    '~contract `Two { ~on `f() { return 1 } }\n~contract `Three { ~on `g() { return 2 } }',
    '`x ~u256 1\n~p `x',
    '',
    '~contract',
    '~contract `X {',
    C('~on `f() { return 1 ^ 2 }'),
    C('~on `f() { return "dq" }'),
    C('~on `f() { return ~ }'),
    C("~on `f() { return 'unterminated }"),
    C('~on `f(`a ~u256) { return `a\n}\n'),
    '\n\n' + C('~on `f() {\n  return 1.5\n}') + '\n',
    C("~on `f() { return `xmbl.utxo.create('BENEF01', `xmbl.utxo.amount(`xmbl.utxo.input_id(0))) + `xmbl.utxo.count() }"),
    C('~on `f() { return `xmbl.coord.read(1, 2) + `xmbl.coord.read(4294967295, 0) }'),
    C('~on `f(`a ~u256) { `xmbl.coord.send(1, `a, `a, `a, `a) }'),
  ];
  const corpus = new Set();
  for (const f of files) for (const s of lngLiterals(readFileSync(f, 'utf8'))) if (typeof s === 'string' && s.includes('~contract')) corpus.add(s);
  for (const e of edges) corpus.add(e);
  const opts = [{}, { hostState: true }, { compose: true }, { crypto: true }, { utxo: true }, { hostState: true, compose: true, crypto: true, utxo: true }];
  const tryIt = (f) => { try { return { ok: f() }; } catch (e) { return { error: e.message }; } };
  // full bytes for a few modules (a byte diff then shows WHERE the port diverges); the rest carry sha256 + length
  const fullHex = new Set([edges[0], edges[3], edges[44], edges[edges.length - 3]]);
  const cases = [...corpus].map((src) => {
    const compiled = opts.map((o) => {
      const r = tryIt(() => lngCompile(src, o));
      if (r.error !== undefined) return { error: r.error };
      const b = Buffer.from(r.ok);
      const out = { sha256: createHash('sha256').update(b).digest('hex'), len: b.length };
      if (fullHex.has(src)) out.hex = b.toString('hex');
      return out;
    });
    const lexed = tryIt(() => lngLex(src).map((t) => {
      const o = { type: t.type, value: t.value, line: t.line };
      if (t.space !== undefined) o.space = t.space;
      return o;
    }));
    const det = tryIt(() => lngCheckDeterminism(src));
    const gate = tryIt(() => { lngAssertDeterministic(src, 'WASM backend'); return true; });
    const fields = tryIt(() => lngContractFields(src));
    return { src, compiled, lex: lexed.error !== undefined ? { error: lexed.error } : { ok: lexed.ok },
      determinism: det.error !== undefined ? { error: det.error } : { ok: det.ok },
      gate: gate.error !== undefined ? { error: gate.error } : { ok: true },
      fields: fields.error !== undefined ? { error: fields.error } : { ok: fields.ok } };
  });
  put('xmbl-storage-compute', 'lng', { opts, cases });
}

// ── identity: Cubic-SIG verify, as the contract crypto host calls it (env.xmbl_cubic_sig_verify) ──
// The staged material arrives over the control socket as JSON with {"__bigint__":…} tags, revived exactly as
// control-socket.js reviveBigInts does, then `!c.sig || !c.pk || !c.cubeContext` → 0, else cubic-sig.js verify. The
// signatures are fixed (minted once by cubic-sig.js sign under the key below); tampered and malformed variants of them
// pin every branch, including the TypeErrors JS throws on material that is not a BigInt.
{
  const T = (h) => ({ __bigint__: BigInt('0x' + h).toString() });
  const revive = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (typeof v.__bigint__ === 'string') return BigInt(v.__bigint__);
    if (Array.isArray(v)) return v.map(revive);
    const o = {}; for (const k of Object.keys(v)) o[k] = revive(v[k]); return o;
  };
  const pk = { x: T('85fe2ca7a5758957ea811bd8e743d9cee6bc20072f1470a888c43a1091a8e8b'), y: T('6c24b94641fa44c371b757127afcba3652e884413ada780be21d0585190deeac') };
  const ctxs = [
    { cubeAddress: 'cube-0001', coordinates: [{ x: 1, y: 2, z: 3 }, { x: 4, y: 0, z: -1 }, { x: -2, y: 5, z: 2 }] },
    { cubeAddress: 77, coordinates: [{ x: 1, y: 0, z: -1, magnitude: 3 }, { x: 0, y: 1, z: 1, magnitude: 1.5 }, { x: -1, y: -1, z: 0 }, { x: 9, y: 9, z: 9, magnitude: 'big' }] },
    { coordinates: [{ x: 1, y: 1, z: 0 }, { x: 0, y: 1, z: 1 }, { x: 1, y: 0, z: 1 }] },
  ];
  const msgs = ['transfer 100 to BENEF01', 'hello', ''];
  const sigs = [
    ['ecdfbc3e2a800a82c32634426819fa9e6a8e79b7d98a5b98476b56026dfb77c', 'ea5849bfb19c5df00af5f5a16d7c7942a53dae608f47ac7cf6d5e6ba88095981', '9211d3b47caef684c8cf91472659144a1e5939b9e86e079eefe4a6eed7da3161'],
    ['28be393033887d7ddd6ebc0a75f90e1cdf6c85c42917d5d408132454894d6f4', '1b72db4dca434f934eb5986d6fd676ba56dea0c5a5efa25fec04dfb8e8c40aed', '28703b7ab68f29f1bbd45d9b03e56cf65d31e0c48fcda63ba8e62f573722e87c'],
    ['aca08d19c9b55a314cbef3c46df6500d5edf7838a492bed37c37dde643a5d6b3', 'fa9a2b4d267b8641918f647cc213e1bde5e7b2165671a1ef6b1f5e8f2e155a0c', '9ccd1bf100a2c866b965ec3bc0b6a93006f1d17999a783a20551dff129ba7780'],
  ].map(([x, y, s]) => ({ R: { x: T(x), y: T(y) }, s: T(s) }));
  const st = (i, patch = {}) => ({ sig: sigs[i], pk, cubeContext: ctxs[i], ...patch });
  const J = (v) => JSON.parse(JSON.stringify(v));
  const raw = [];
  for (let i = 0; i < 3; i++) {
    raw.push([msgs[i], st(i)]);
    raw.push([msgs[i] + 'x', st(i)]);
    raw.push([msgs[(i + 1) % 3], st(i)]);
  }
  const bump = (t) => ({ __bigint__: (BigInt(t.__bigint__) + 1n).toString() });
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], s: bump(sigs[0].s) } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], R: { ...sigs[0].R, y: bump(sigs[0].R.y) } } })]);
  raw.push([msgs[0], st(0, { pk: { ...pk, x: bump(pk.x) } })]);
  raw.push([msgs[0], st(0, { pk: sigs[1].R })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], cubeAddress: 'cube-0002' } })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], cubeAddress: undefined } })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], coordinates: [ctxs[0].coordinates[1], ctxs[0].coordinates[0], ctxs[0].coordinates[2]] } })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], coordinates: ctxs[0].coordinates.slice(0, 2) } })]);
  raw.push([msgs[0], st(0, { cubeContext: { cubeAddress: 'cube-0001' } })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], coordinates: [{ x: 1.5, y: 2, z: 3 }, ...ctxs[0].coordinates.slice(1)] } })]);
  raw.push([msgs[0], st(0, { cubeContext: { ...ctxs[0], coordinates: [{ x: '1', y: 2, z: 3 }, ...ctxs[0].coordinates.slice(1)] } })]);
  raw.push([msgs[1], st(1, { cubeContext: { ...ctxs[1], coordinates: ctxs[1].coordinates.map((c) => ({ ...c, magnitude: undefined })) } })]);
  raw.push([msgs[1], st(1, { cubeContext: { ...ctxs[1], cubeAddress: '77' } })]);
  raw.push([msgs[1], st(1, { cubeContext: { ...ctxs[1], cubeAddress: true } })]);
  raw.push([msgs[1], st(1, { cubeContext: { ...ctxs[1], cubeAddress: null } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], s: 5 } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], s: 0 } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], s: '5' } })]);
  raw.push([msgs[0], st(0, { sig: { R: sigs[0].R } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], R: { x: 1, y: 2 } } })]);
  raw.push([msgs[0], st(0, { pk: { x: 1, y: 2 } })]);
  raw.push([msgs[0], st(0, { sig: null })]);
  raw.push([msgs[0], st(0, { pk: 0 })]);
  raw.push([msgs[0], st(0, { cubeContext: '' })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], R: null } })]);
  raw.push([msgs[0], st(0, { sig: { ...sigs[0], s: { __bigint__: '0' } } })]);
  raw.push([msgs[0], null]);
  const cases = raw.map(([m, s]) => {
    const staged = J(s ?? null);
    const c = revive(staged);
    const msg = Buffer.from(m, 'utf8');
    let expect;
    if (!c || !c.sig || !c.pk || !c.cubeContext) expect = { ok: false };
    else { try { expect = { ok: cubicSigVerify(new Uint8Array(msg), c.sig, c.pk, c.cubeContext) }; } catch (e) { expect = { error: e.message }; } }
    return { msg: msg.toString('hex'), staged, expect };
  });
  put('xmbl-identity', 'cubic_sig', { cases });
}

// ── storage-compute: XCL contracts — ContractHost (packages/contracts) over the real ComputeRuntime sandbox ──
// Scripts of deploy / link / seed / call against one host and a real VerkleStateTree; after every op the vector holds
// the outcome (result, raw and transaction write-sets, frames, utxo, or the error text) and the state root. A case
// marked `loose` is one where V8 and wasmi word the failure differently (a malformed module, the time limit, a stack
// overflow): there only the failure itself must match.
{
  const { ContractHost } = await import('../packages/contracts/src/xcl/contract-host.js');
  const { ComputeRuntime } = await import('../packages/storage-compute/src/compute.js');
  const UF = await import('../packages/contracts/src/xcl/utxo-fixtures.mjs');
  const MAX_MEMORY = 256 * 65536, MAX_TIME = 3000;
  const I32 = 0x7f, I64 = 0x7e, F64 = 0x7c;
  const HDR = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  const uleb = (n) => { const b = []; let v = n; do { let x = v & 0x7f; v = Math.floor(v / 128); if (v > 0) x |= 0x80; b.push(x); } while (v > 0); return b; };
  const sleb = (n) => { const b = []; let more = true; let val = n | 0; while (more) { let byte = val & 0x7f; val >>= 7; if ((val === 0 && (byte & 0x40) === 0) || (val === -1 && (byte & 0x40) !== 0)) more = false; else byte |= 0x80; b.push(byte & 0xff); } return b; };
  const wname = (s) => [...uleb(s.length), ...Array.from(s, (c) => c.charCodeAt(0))];
  const sect = (id, body) => [id, ...uleb(body.length), ...body];
  const vec = (items) => [...uleb(items.length), ...items.flat()];
  const ftype = (p, r) => [0x60, ...uleb(p.length), ...p, ...uleb(r.length), ...r];
  const func = (locals, instrs) => { const l = [...uleb(locals.length)]; for (const [c, t] of locals) l.push(...uleb(c), t); const body = [...l, ...instrs, 0x0b]; return [...uleb(body.length), ...body]; };
  const imp = (m, n, t) => [...wname(m), ...wname(n), 0x00, ...uleb(t)];
  const exp = (n, f) => [...wname(n), 0x00, ...uleb(f)];
  const mod = (...s) => Uint8Array.from([...HDR, ...s.flat()]);
  const C = (n) => [0x41, ...sleb(n)], G = (i) => [0x20, ...uleb(i)], CALL = (i) => [0x10, ...uleb(i)], DROP = 0x1a;

  const COUNTER = mod(
    sect(1, vec([ftype([I32], [I32]), ftype([I32, I32], [I32]), ftype([], [I32])])),
    sect(2, vec([imp('env', 'xmbl_verkle_get', 0), imp('env', 'xmbl_verkle_set', 1)])),
    sect(3, vec([[2]])), sect(7, vec([exp('increment', 2)])),
    sect(10, vec([func([[1, I32]], [...C(0), ...CALL(0), ...C(1), 0x6a, 0x21, 0, ...C(0), ...G(0), ...CALL(1), DROP, ...G(0)])])),
  );
  const CALLER = mod(
    sect(1, vec([ftype([], [I32])])), sect(2, vec([imp('env', 'xmbl_caller', 0)])),
    sect(3, vec([[0]])), sect(7, vec([exp('who', 1)])), sect(10, vec([func([], [...CALL(0)])])),
  );
  // Plain exports for the argument coercions and the sandbox's own failures.
  const PLAIN = mod(
    sect(1, vec([ftype([I32], [I32]), ftype([I64], [I64]), ftype([F64], [F64]), ftype([], [I32, I32]), ftype([], []), ftype([I32, I32], [I32]), ftype([], [I32])])),
    sect(3, vec([[0], [1], [2], [3], [4], [4], [5], [4], [6]])),
    sect(5, vec([[0x01, 1, 8]])),
    sect(7, vec([exp('memory', 0).map((b, i, a) => (i === a.length - 2 ? 0x02 : b)), exp('e32', 0), exp('e64', 1), exp('ef64', 2), exp('pair', 3), exp('trap', 4), exp('spin', 5), exp('div', 6), exp('deep', 7), exp('grow', 8)])),
    sect(10, vec([
      func([], [...G(0)]),
      func([], [...G(0)]),
      func([], [...G(0), 0x44, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f, 0xa0]),
      func([], [...C(7), ...C(-9)]),
      func([], [0x00]),
      func([], [0x03, 0x40, 0x0c, 0x00, 0x0b]),
      func([], [...G(0), ...G(1), 0x6d]),
      func([], [...CALL(7)]),
      func([], [...C(3), 0x40, 0x00]),
    ])),
  );
  const DENIED = mod(sect(1, vec([ftype([], [])])), sect(2, vec([imp('env', 'xmbl_spawn', 0)])), sect(3, vec([[0]])), sect(7, vec([exp('go', 1)])), sect(10, vec([func([], [])])));
  const UNBOUNDED = mod(sect(1, vec([ftype([], [])])), sect(3, vec([[0]])), sect(5, vec([[0x00, 1]])), sect(7, vec([exp('go', 0)])), sect(10, vec([func([], [])])));
  const TOO_BIG = mod(sect(1, vec([ftype([], [])])), sect(3, vec([[0]])), sect(5, vec([[0x01, 1, 0x80, 0x04]])), sect(7, vec([exp('go', 0)])), sect(10, vec([func([], [])])));
  // i32 compose: PING writes slot0 and messages peer0; THROWER traps; SENDER writes then messages; READER mirrors a
  // declared foreign slot; BADSEND messages a peer index that is not linked.
  const T_GS = ftype([I32, I32], [I32]), T_1V = ftype([I32], []);
  const PING = (v) => mod(sect(1, vec([T_GS, T_1V])), sect(2, vec([imp('env', 'xmbl_verkle_set', 0), imp('env', 'xmbl_send', 0)])), sect(3, vec([[1]])), sect(7, vec([exp('go', 2)])),
    sect(10, vec([func([], [...C(0), ...C(v), ...CALL(0), DROP, ...C(0), ...G(0), ...CALL(1), DROP])])));
  const THROWER = mod(sect(1, vec([ftype([I32], [])])), sect(3, vec([[0]])), sect(7, vec([exp('boom', 0)])), sect(10, vec([func([], [0x00])])));
  const READER = mod(sect(1, vec([T_GS, ftype([], [I32])])), sect(2, vec([imp('env', 'xmbl_read', 0), imp('env', 'xmbl_verkle_set', 0)])), sect(3, vec([[1]])), sect(7, vec([exp('pull', 2)])),
    sect(10, vec([func([], [...C(0), ...C(0), ...C(0), ...CALL(0), ...CALL(1), DROP, ...C(0), ...C(4), ...CALL(0)])])));
  const BADSEND = mod(sect(1, vec([T_GS, ftype([], [I32])])), sect(2, vec([imp('env', 'xmbl_send', 0)])), sect(3, vec([[1]])), sect(7, vec([exp('go', 1)])),
    sect(10, vec([func([], [...C(3), ...C(1), ...CALL(0)])])));

  const ALU = lngCompile('~contract `A { ~on `add(`a ~u256, `b ~u256) { return `a + `b } ~on `sub(`a ~u256, `b ~u256) { return `a - `b } ~on `div(`a ~u256, `b ~u256) { return `a / `b } }');
  const CNT = lngCompile('~contract `Counter { ~state { ~public { `count ~u256 0 } } ~on `inc(`by ~u256) { `count = `count + `by; return `count } }', { hostState: true });
  const RECEIVER_SRC = "~contract `R {\n  ~state { ~public { `got ~u256 0 } }\n  ~on `take(`amount ~u256) { `got = `amount }\n}";
  const SENDER_SRC = "~contract `S {\n  ~state { ~public { `sent ~u256 0 } }\n  ~on `fire(`amount ~u256) { `sent = `amount\n `xmbl.coord.send(0, `amount) }\n}";
  const SENDER_BAD_SRC = "~contract `SB {\n  ~on `fire(`amount ~u256) { `xmbl.coord.send(5, `amount) }\n}";
  const READER_SRC = "~contract `RD {\n  ~state { ~public { `mirror ~u256 0 } }\n  ~on `pull() { `mirror = `xmbl.coord.read(0, 1) }\n}";
  const HOLDER2_SRC = "~contract `H2 {\n  ~state { ~public { `a ~u256 0\n `b ~u256 0 } }\n  ~on `seta(`v ~u256) { `a = `v }\n  ~on `setb(`v ~u256) { `b = `v }\n}";
  const MSG = Buffer.from('transfer 100 to BENEF01', 'utf8');
  const SIGS = lngCompile(`~contract \`Sigs { ~state { ~public { \`cubic ~u256 0 } } ~on \`check() { \`cubic = \`xmbl.cubic.verify('0x${MSG.toString('hex')}'); return \`cubic } }`, { hostState: true, crypto: true });
  const T = (h) => ({ __bigint__: BigInt('0x' + h).toString() });
  const cubicSig = {
    sig: { R: { x: T('ecdfbc3e2a800a82c32634426819fa9e6a8e79b7d98a5b98476b56026dfb77c'), y: T('ea5849bfb19c5df00af5f5a16d7c7942a53dae608f47ac7cf6d5e6ba88095981') }, s: T('9211d3b47caef684c8cf91472659144a1e5939b9e86e079eefe4a6eed7da3161') },
    pk: { x: T('85fe2ca7a5758957ea811bd8e743d9cee6bc20072f1470a888c43a1091a8e8b'), y: T('6c24b94641fa44c371b757127afcba3652e884413ada780be21d0585190deeac') },
    cubeContext: { cubeAddress: 'cube-0001', coordinates: [{ x: 1, y: 2, z: 3 }, { x: 4, y: 0, z: -1 }, { x: -2, y: 5, z: 2 }] },
  };

  const BIG = { __bigint__: ((1n << 100n) + 7n).toString() };
  const MASK = { __bigint__: ((1n << 256n) - 1n).toString() };
  const revive = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (typeof v.__bigint__ === 'string') return BigInt(v.__bigint__);
    if (Array.isArray(v)) return v.map(revive);
    const o = {}; for (const k of Object.keys(v)) o[k] = revive(v[k]); return o;
  };
  const tag = (v) => {
    if (typeof v === 'bigint') return { __bigint__: v.toString() };
    if (v === undefined) return { __undefined__: true };
    if (Array.isArray(v)) return v.map(tag);
    if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v)) o[k] = tag(v[k]); return o; }
    return v;
  };
  // `{ $ref: name }` in a call's opts stands for REFS[name] (kept out of the file: the replay rebuilds it).
  const REFS = {};
  const deref = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (typeof v.$ref === 'string') return REFS[v.$ref];
    if (Array.isArray(v)) return v.map(deref);
    const o = {}; for (const k of Object.keys(v)) o[k] = deref(v[k]); return o;
  };
  const scripts = [];
  const script = async (name, build) => {
    const host = new ContractHost({ runtime: new ComputeRuntime({ maxMemory: MAX_MEMORY, maxTime: MAX_TIME }), state: new VerkleStateTree() });
    const ops = [];
    const ids = {};
    const at = (r) => (r in ids ? ids[r] : r);
    const run = async (op) => {
      const o = { ...op };
      let expect;
      try {
        if (op.op === 'deploy') {
          const { id, coordinates } = host.deploy(Buffer.from(op.wasm, 'hex'), op.slots, op.opts);
          ids[op.as] = id;
          expect = { id, coordinates };
        } else if (op.op === 'link') {
          o.id = at(op.id);
          if (op.peers) o.peers = op.peers.map((p) => ({ id: at(p.id), fn: p.fn }));
          host.link(o.id, { peers: o.peers, reads: op.reads });
          expect = { ok: true };
        } else if (op.op === 'seed') {
          await host.state.insert(op.key, op.value);
          expect = { ok: true };
        } else {
          o.id = at(op.id);
          const opts = revive(deref(op.opts || {}));
          const out = await host.call(o.id, op.fn, revive(op.args), opts);
          expect = { ok: true, result: tag(out.result), writes: tag(out.writes), allWrites: out.allWrites, frames: out.frames, utxo: out.utxo ?? null };
        }
      } catch (e) { expect = { error: e.message }; }
      expect.root = host.state.getRoot();
      delete o.as;
      ops.push({ ...o, expect });
    };
    await build(run);
    scripts.push({ name, ops });
  };
  const W = (b) => Buffer.from(b).toString('hex');

  await script('slot abi', async (run) => {
    await run({ op: 'deploy', as: 'c', wasm: W(COUNTER), slots: [0], opts: {} });
    for (let i = 0; i < 3; i++) await run({ op: 'call', id: 'c', fn: 'increment', args: [] });
    await run({ op: 'call', id: 'c', fn: 'nope', args: [] });
    await run({ op: 'deploy', as: 'w', wasm: W(CALLER), slots: [], opts: {} });
    for (const caller of [77, -5, '12', 4294967301, null, 2.9]) await run({ op: 'call', id: 'w', fn: 'who', args: [], opts: { caller } });
    await run({ op: 'call', id: 'unknown', fn: 'who', args: [] });
  });
  await script('arguments and sandbox', async (run) => {
    await run({ op: 'deploy', as: 'p', wasm: W(PLAIN), slots: [], opts: {} });
    for (const a of [42, '42', ' 0x1f ', 3.7, -1, 4294967301, true, null, 'abc', [7], { __bigint__: '5' }]) await run({ op: 'call', id: 'p', fn: 'e32', args: [a] });
    await run({ op: 'call', id: 'p', fn: 'e32', args: [] });
    for (const a of [{ __bigint__: '-3' }, { __bigint__: '18446744073709551621' }, '12345678901234567890', '0x10', 5, true, null, 'x1', '']) await run({ op: 'call', id: 'p', fn: 'e64', args: [a] });
    for (const a of [2, '2.25', null]) await run({ op: 'call', id: 'p', fn: 'ef64', args: [a] });
    await run({ op: 'call', id: 'p', fn: 'pair', args: [] });
    await run({ op: 'call', id: 'p', fn: 'trap', args: [] });
    await run({ op: 'call', id: 'p', fn: 'div', args: [7, 0] });
    await run({ op: 'call', id: 'p', fn: 'div', args: [-2147483648, -1] });
    await run({ op: 'call', id: 'p', fn: 'div', args: [-7, 2] });
    await run({ op: 'call', id: 'p', fn: 'grow', args: [] });
    await run({ op: 'call', id: 'p', fn: 'spin', args: [], loose: true });
    await run({ op: 'call', id: 'p', fn: 'deep', args: [], loose: true });
    await run({ op: 'deploy', as: 'd', wasm: W(DENIED), slots: [], opts: {} });
    await run({ op: 'call', id: 'd', fn: 'go', args: [] });
    await run({ op: 'deploy', as: 'u', wasm: W(UNBOUNDED), slots: [], opts: {} });
    await run({ op: 'call', id: 'u', fn: 'go', args: [] });
    await run({ op: 'deploy', as: 't', wasm: W(TOO_BIG), slots: [], opts: {} });
    await run({ op: 'call', id: 't', fn: 'go', args: [] });
    await run({ op: 'deploy', as: 'x', wasm: '0061736d01000000ff', slots: [], opts: {} });
    await run({ op: 'call', id: 'x', fn: 'go', args: [], loose: true });
  });
  await script('word abi', async (run) => {
    await run({ op: 'deploy', as: 'a', wasm: W(ALU), slots: [], opts: { wordAbi: true } });
    for (const args of [[7, 3], [BIG, BIG], ['5', 3], [MASK, 1], [3, 5], [6, 0], [1.5, 2], [null, 1], [MASK, MASK], [{ __bigint__: '-1' }, 0]]) {
      await run({ op: 'call', id: 'a', fn: args === null ? 'add' : 'add', args });
    }
    await run({ op: 'call', id: 'a', fn: 'sub', args: [BIG, 7] });
    await run({ op: 'call', id: 'a', fn: 'div', args: [MASK, 3] });
    await run({ op: 'deploy', as: 'c', wasm: W(CNT), slots: [], opts: { byteState: true, wordAbi: true } });
    await run({ op: 'call', id: 'c', fn: 'inc', args: [5] });
    await run({ op: 'call', id: 'c', fn: 'inc', args: [{ __bigint__: '37' }] });
    await run({ op: 'deploy', as: 'n', wasm: W(COUNTER), slots: [0], opts: { wordAbi: true } });
    await run({ op: 'call', id: 'n', fn: 'increment', args: [1] });
  });
  await script('utxo', async (run) => {
    const rec = (amount) => ({ from: 'genesis', to: 'alice', amount });
    for (const [k, v] of [['u1', rec('100')], ['u2', rec('100')], ['u3', rec('100')], ['u4', rec('100')], ['u5', rec('30')], ['u6', rec('12')], ['u7', { from: 'a' }], ['u8', '55']]) await run({ op: 'seed', key: `utxo:${k}`, value: v });
    await run({ op: 'deploy', as: 't', wasm: W(UF.TRANSFER), slots: [], opts: { utxoHost: true } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: { inputs: ['u1'] } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: { inputs: ['u1'] } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: { inputs: ['nope'] } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: { inputs: ['u7'] } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: { inputs: ['u8'] } });
    await run({ op: 'call', id: 't', fn: 'transfer', args: [], opts: {} });
    await run({ op: 'deploy', as: 'f', wasm: W(UF.TRANSFER_FEE), slots: [], opts: { utxoHost: true } });
    await run({ op: 'call', id: 'f', fn: 'transfer', args: [], opts: { inputs: ['u2'] } });
    await run({ op: 'call', id: 'f', fn: 'transfer', args: [], opts: { inputs: ['u2'], fee: 10 } });
    await run({ op: 'deploy', as: 's', wasm: W(UF.SPLIT), slots: [], opts: { utxoHost: true } });
    await run({ op: 'call', id: 's', fn: 'transfer', args: [], opts: { inputs: ['u3'] } });
    await run({ op: 'deploy', as: 'k', wasm: W(UF.CONSOLIDATE), slots: [], opts: { utxoHost: true } });
    await run({ op: 'call', id: 'k', fn: 'transfer', args: [], opts: { inputs: ['u6', 'u5', 'u6', 'u4'] } });
  });
  await script('compose i32', async (run) => {
    await run({ op: 'deploy', as: 'a', wasm: W(PING(1)), slots: [], opts: { composeHost: true } });
    await run({ op: 'deploy', as: 'b', wasm: W(PING(2)), slots: [], opts: { composeHost: true } });
    await run({ op: 'link', id: 'a', peers: [{ id: 'b', fn: 'go' }] });
    await run({ op: 'link', id: 'b', peers: [{ id: 'a', fn: 'go' }] });
    await run({ op: 'call', id: 'a', fn: 'go', args: [0], opts: { maxFrames: 6 } });
    await run({ op: 'link', id: 'b', peers: [] });
    await run({ op: 'call', id: 'a', fn: 'go', args: [9] });
    await run({ op: 'deploy', as: 't', wasm: W(THROWER), slots: [], opts: {} });
    await run({ op: 'link', id: 'b', peers: [{ id: 't', fn: 'boom' }] });
    await run({ op: 'call', id: 'a', fn: 'go', args: [1] });
    await run({ op: 'link', id: 'a', peers: [{ id: 'missing', fn: 'go' }] });
    await run({ op: 'link', id: 'missing', peers: [] });
    await run({ op: 'deploy', as: 'r', wasm: W(READER), slots: [], opts: { composeHost: true } });
    await run({ op: 'link', id: 'r', peers: [{ id: 'b', fn: 'go' }], reads: [[0, 0]] });
    await run({ op: 'call', id: 'r', fn: 'pull', args: [] });
    await run({ op: 'link', id: 'r', reads: [[0, 0], [0, 4]] });
    await run({ op: 'call', id: 'r', fn: 'pull', args: [] });
    await run({ op: 'deploy', as: 'x', wasm: W(BADSEND), slots: [], opts: { composeHost: true } });
    await run({ op: 'link', id: 'x', peers: [{ id: 'r', fn: 'pull' }] });
    await run({ op: 'call', id: 'x', fn: 'go', args: [] });
  });
  await script('compose word', async (run) => {
    await run({ op: 'deploy', as: 'r', wasm: W(lngCompile(RECEIVER_SRC, { hostState: true })), slots: [], opts: { byteState: true, wordAbi: true, fields: lngContractFields(RECEIVER_SRC) } });
    await run({ op: 'deploy', as: 's', wasm: W(lngCompile(SENDER_SRC, { hostState: true, compose: true })), slots: [], opts: { byteState: true, wordAbi: true, composeHost: true } });
    await run({ op: 'link', id: 's', peers: [{ id: 'r', fn: 'take' }] });
    await run({ op: 'call', id: 's', fn: 'fire', args: [BIG] });
    await run({ op: 'deploy', as: 'b', wasm: W(lngCompile(SENDER_BAD_SRC, { compose: true })), slots: [], opts: { wordAbi: true, composeHost: true } });
    await run({ op: 'link', id: 'b', peers: [{ id: 'r', fn: 'take' }] });
    await run({ op: 'call', id: 'b', fn: 'fire', args: [3] });
    await run({ op: 'deploy', as: 'i', wasm: W(COUNTER), slots: [0], opts: {} });
    await run({ op: 'link', id: 's', peers: [{ id: 'i', fn: 'increment' }] });
    await run({ op: 'deploy', as: 'h', wasm: W(lngCompile(HOLDER2_SRC, { hostState: true })), slots: [], opts: { byteState: true, wordAbi: true, fields: lngContractFields(HOLDER2_SRC) } });
    await run({ op: 'deploy', as: 'q', wasm: W(lngCompile(READER_SRC, { hostState: true, compose: true })), slots: [], opts: { byteState: true, wordAbi: true, composeHost: true } });
    await run({ op: 'link', id: 'q', reads: [[0, 1]] });
    await run({ op: 'link', id: 'q', peers: [{ id: 's', fn: 'fire' }], reads: [[0, 1]] });
    await run({ op: 'link', id: 'q', peers: [{ id: 'r', fn: 'take' }], reads: [[0, 1]] });
    await run({ op: 'link', id: 'q', peers: [{ id: 'h', fn: 'seta' }], reads: [[0, 2]] });
    await run({ op: 'link', id: 'q', peers: [{ id: 'h', fn: 'seta' }], reads: [[0, 1]] });
    await run({ op: 'call', id: 'q', fn: 'pull', args: [] });
    await run({ op: 'call', id: 'h', fn: 'setb', args: [BIG] });
    await run({ op: 'call', id: 'q', fn: 'pull', args: [] });
    await run({ op: 'link', id: 'q', reads: [[0, 0]] });
    await run({ op: 'call', id: 'q', fn: 'pull', args: [] });
  });
  await script('gated and crypto', async (run) => {
    await run({ op: 'deploy', as: 'g', wasm: W(COUNTER), slots: [0], opts: { gated: true } });
    await run({ op: 'call', id: 'g', fn: 'increment', args: [] });
    await run({ op: 'deploy', as: 'v', wasm: W(SIGS), slots: [], opts: { byteState: true, wordAbi: true, cryptoHost: true } });
    await run({ op: 'call', id: 'v', fn: 'check', args: [], opts: { crypto: { cubicSig } } });
    await run({ op: 'call', id: 'v', fn: 'check', args: [], opts: { crypto: { cubicSig: { ...cubicSig, pk: cubicSig.sig.R } } } });
    await run({ op: 'call', id: 'v', fn: 'check', args: [] });
    await run({ op: 'call', id: 'v', fn: 'check', args: [], opts: { crypto: { cubicSig: { ...cubicSig, sig: { ...cubicSig.sig, R: { x: 1, y: 2 } } } } } });
    await run({ op: 'deploy', as: 'n', wasm: W(SIGS), slots: [], opts: { byteState: true, wordAbi: true } });
    await run({ op: 'call', id: 'n', fn: 'check', args: [], opts: { crypto: { cubicSig } } });
  });
  // HE host: `go(a, b, o, k)` adds the ciphertexts at a and b into o through env.xmbl_he_add, then returns the
  // status negated, or on success the i64 at o + k. The data segment holds A = (u [3000, 5], v 2^255 + 17) at 0 and
  // B = (u [400, 3328], v 9) at 96, n = 2 words of u then v, 32-byte little-endian.
  const leWord = (x) => { const b = []; let t = BigInt(x); for (let i = 0; i < 32; i++) { b.push(Number(t & 0xffn)); t >>= 8n; } return b; };
  const HE_DATA = [3000, 5, (1n << 255n) + 17n, 400, 3328, 9].flatMap(leWord);
  const HE = mod(
    sect(1, vec([ftype([I32, I32, I32], [I32]), ftype([I32, I32, I32, I32], [I64])])),
    sect(2, vec([imp('env', 'xmbl_he_add', 0)])),
    sect(3, vec([[1]])),
    sect(5, vec([[0x01, 1, 1]])),
    sect(7, vec([[...wname('memory'), 0x02, 0], exp('go', 1)])),
    sect(10, vec([func([[1, I32]], [...G(0), ...G(1), ...G(2), ...CALL(0), 0x21, 4, ...G(4), 0x45, 0x04, I64, ...G(2), ...G(3), 0x6a, 0x29, 3, 0, 0x05, 0x42, 0, ...G(4), 0xac, 0x7d, 0x0b])])),
    sect(11, vec([[0x00, ...C(0), 0x0b, ...uleb(HE_DATA.length), ...HE_DATA]])),
  );
  await script('he host', async (run) => {
    await run({ op: 'deploy', as: 'h', wasm: W(HE), slots: [], opts: { heHost: true } });
    for (const k of [0, 8, 32, 64]) await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, k], opts: { he: { n: 2 } } });
    for (const q of [97, '97', { __bigint__: '97' }, -7, { __bigint__: ((1n << 200n) + 1n).toString() }, 0, '']) await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 64], opts: { he: { n: 2, q } } });
    for (const q of ['0', 1.5, 'abc', { __bigint__: '0' }]) await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: 2, q } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 0, 0], opts: { he: { n: '2' } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: 1 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0] });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: 0 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: -3 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: { __bigint__: '2' } } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 65536 - 95, 0], opts: { he: { n: 2 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [-1, 96, 192, 0], opts: { he: { n: 2 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: 5000 } } });
    await run({ op: 'call', id: 'h', fn: 'go', args: [0, 96, 192, 0], opts: { he: 'x' } });
    await run({ op: 'deploy', as: 'n', wasm: W(HE), slots: [], opts: {} });
    await run({ op: 'call', id: 'n', fn: 'go', args: [0, 96, 192, 0], opts: { he: { n: 2 } } });
  });
  // ZK host: `go(x, y)` returns env.xmbl_zk_verify(x, y). The data segment holds derivedX at 0, derivedY at 32 and
  // derivedY + 1 at 64. The staged proof is the shipped-parameters proof (setup({})), referenced as $ref zkShipped:
  // the replay rebuilds it from `zkShipped` and checks its hash before substituting it.
  const zx = await import('../packages/zero-knowledge/src/xzk.js');
  const zf = await import('../packages/zero-knowledge/src/fri.js');
  const zPub = [[1n, 0x123456789abcdefn], [2n, 0xfedcba987654321n], [3n, 0x0f0f0f0f0f0f0f0n]].map(([x, y]) => ({ x, y }));
  const zSec = [[100n, 1n], [101n, 2n], [102n, 3n]].map(([x, y]) => ({ x, y }));
  const zDx = (0xabcdef12345n | 1n) + 1000n;
  const zctx = zx.setup({});
  const zc = zx.blindedCurve(zctx, { publicPoints: zPub, secretPoints: zSec, derivedX: zDx, blindSeed: 'vec-default' });
  const zProof = zx.prove(zctx, { Pt: zc.Pt, publicPoints: zPub, derivedX: zDx, derivedY: zc.derivedY });
  const zJson = JSON.stringify(zProof, (k, x) => (typeof x === 'bigint' ? { __bigint__: x.toString() } : x));
  REFS.zkShipped = JSON.parse(zJson);
  const zkShipped = {
    pub: zPub.map((q) => [String(q.x), String(q.y)]), sec: zSec.map((q) => [String(q.x), String(q.y)]), dx: String(zDx),
    seed: 'vec-default', proofSha256: createHash('sha256').update(zJson).digest('hex'),
  };
  const ZK_DATA = [zDx, zc.derivedY, zf.add(zc.derivedY, 1n)].flatMap(leWord);
  const ZK = mod(
    sect(1, vec([ftype([I32, I32], [I32])])),
    sect(2, vec([imp('env', 'xmbl_zk_verify', 0)])),
    sect(3, vec([[0]])),
    sect(5, vec([[0x01, 1, 1]])),
    sect(7, vec([[...wname('memory'), 0x02, 0], exp('go', 1)])),
    sect(10, vec([func([], [...G(0), ...G(1), ...CALL(0)])])),
    sect(11, vec([[0x00, ...C(0), 0x0b, ...uleb(ZK_DATA.length), ...ZK_DATA]])),
  );
  const zPP = tag(zPub);
  const zk = (extra = {}) => ({ zk: { proof: { $ref: 'zkShipped' }, publicPoints: zPP, ...extra } });
  await script('zk host', async (run) => {
    await run({ op: 'deploy', as: 'z', wasm: W(ZK), slots: [], opts: { zkHost: true } });
    for (const [x, y] of [[0, 32], [0, 64], [32, 0], [65536 - 31, 32], [65536 - 32, 32], [-1, 32], [0, -32]]) await run({ op: 'call', id: 'z', fn: 'go', args: [x, y], opts: zk() });
    for (const o of [{ degreeBound: 32 }, { degreeBound: 16 }, { degreeBound: { __bigint__: '32' } }, { degreeBound: null }, { degreeBound: '32' },
      { domainSize: 512, nQueries: 88, nConstraints: 32 }, { nQueries: 87 }, { nConstraints: 31 }, { domainSize: 1024 }, 'x', 0, [], null]) {
      await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: zk({ opts: o }) });
    }
    await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: { zk: { publicPoints: zPP } } });
    await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: { zk: { proof: { $ref: 'zkShipped' } } } });
    for (const pp of [[], zPP.slice(0, 2), [...zPP].reverse(), 'abc', 1, { 0: zPP[0] }]) await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: zk({ publicPoints: pp }) });
    for (const z of [undefined, null, 0, '', 'x', { __bigint__: '1' }]) await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: z === undefined ? {} : { zk: z } });
    await run({ op: 'call', id: 'z', fn: 'go', args: [0, 32], opts: { zk: { proof: 1, publicPoints: zPP } } });
    await run({ op: 'deploy', as: 'n', wasm: W(ZK), slots: [], opts: {} });
    await run({ op: 'call', id: 'n', fn: 'go', args: [0, 32], opts: zk() });
  });
  // AIR host: `go(p)` returns env.xmbl_air_verify(p). The data segment holds the fib-32 claim at 0, claim + 1 at 32
  // and claim + p at 64. The staged proof is the seeded fib-32 proof, referenced as $ref airFib32: the replay
  // rebuilds it from `airShipped` and checks its hash before substituting it.
  const zair = await import('../packages/zero-knowledge/src/air.js');
  const aTrace = []; { let a = 1n, b = 1n; for (let r = 0; r < 32; r++) { aTrace.push([a, b]); const nb = zf.add(a, b); a = b; b = nb; } }
  const aClaim = aTrace[31][0];
  const aSt = zair.STATEMENTS['fib-32'];
  const aProof = withSeededRandom('air-fib32', () => zair.prove(zair.statementCtx('fib-32'), { trace: aTrace, transitions: aSt.transitions, boundary: aSt.boundary(aClaim) }));
  const aJson = JSON.stringify(aProof, (k, x) => (typeof x === 'bigint' ? { __bigint__: x.toString() } : x));
  REFS.airFib32 = JSON.parse(aJson);
  const airShipped = { name: 'fib-32', trace: aTrace.map((r) => r.map(String)), claimed: String(aClaim), seed: 'air-fib32',
    proofSha256: createHash('sha256').update(aJson).digest('hex'), proofBytes: aJson.length };
  const AIR_DATA = [aClaim, aClaim + 1n, aClaim + zf.p].flatMap(leWord);
  const AIR = mod(
    sect(1, vec([ftype([I32], [I32])])),
    sect(2, vec([imp('env', 'xmbl_air_verify', 0)])),
    sect(3, vec([[0]])),
    sect(5, vec([[0x01, 1, 1]])),
    sect(7, vec([[...wname('memory'), 0x02, 0], exp('go', 1)])),
    sect(10, vec([func([], [...G(0), ...CALL(0)])])),
    sect(11, vec([[0x00, ...C(0), 0x0b, ...uleb(AIR_DATA.length), ...AIR_DATA]])),
  );
  const airO = (statement = 'fib-32') => ({ air: { statement, proof: { $ref: 'airFib32' } } });
  await script('air host', async (run) => {
    await run({ op: 'deploy', as: 'a', wasm: W(AIR), slots: [], opts: { airHost: true } });
    for (const p of [0, 32, 64, 65536 - 32, 65536 - 31, -1]) await run({ op: 'call', id: 'a', fn: 'go', args: [p], opts: airO() });
    for (const st of [['fib-32'], 'hashchain-16', 'nope', '__proto__', 'constructor', 'toString', '', null, 0]) await run({ op: 'call', id: 'a', fn: 'go', args: [0], opts: airO(st) });
    await run({ op: 'call', id: 'a', fn: 'go', args: [0], opts: { air: { statement: 'fib-32' } } });
    await run({ op: 'call', id: 'a', fn: 'go', args: [0], opts: { air: { statement: 'fib-32', proof: 1 } } });
    for (const x of [undefined, null, 0, '', 'x']) await run({ op: 'call', id: 'a', fn: 'go', args: [0], opts: x === undefined ? {} : { air: x } });
    await run({ op: 'deploy', as: 'n', wasm: W(AIR), slots: [], opts: {} });
    await run({ op: 'call', id: 'n', fn: 'go', args: [0], opts: airO() });
  });
  // FHE host: the handle table starts from the staged inputs; `ad` / `mu` run env.xmbl_fhe_add / _mul on two handles
  // and `dump` the result (digest at 0, its status into slot 8 and the 32 digest bytes into slots 0..7, so every
  // digest byte and the new handle are in the call's result). The staged ciphertexts and keys are recipes ($ref):
  // coefficient j of polynomial `seed` is sha256("fhe-vec:<seed>:<j>") mod Q, `wild` puts it outside [0, Q) (negated,
  // +3Q, times -Q), and the replay rebuilds each from `fheShipped` and checks its hash before substituting it.
  const bfv = await import('../packages/identity/src/bfv.js');
  const fheShipped = {};
  const fpoly = ({ $poly, mode = 'plain', form = 'array', len = bfv.N, tail = [] }) => {
    const cs = Array.from({ length: len }, (_, j) => {
      const v = BigInt('0x' + createHash('sha256').update(`fhe-vec:${$poly}:${j}`).digest('hex')) % bfv.Q;
      if (mode !== 'wild') return v;
      return [-v, v + 3n * bfv.Q, v, -(v * bfv.Q)][j % 4];
    }).map((x) => ({ __bigint__: x.toString() }));
    const all = [...cs, ...tail];
    if (form === 'object') { const o = {}; all.forEach((x, j) => { o[j] = x; }); return o; }
    return all;
  };
  const fexpand = (t) => {
    if (t === null || typeof t !== 'object') return t;
    if (typeof t.$poly === 'string') return fpoly(t);
    if (Array.isArray(t)) return t.map(fexpand);
    const o = {}; for (const k of Object.keys(t)) o[k] = fexpand(t[k]); return o;
  };
  const FP = (seed, more = {}) => ({ $poly: seed, ...more });
  const fref = (name, template) => {
    const v = fexpand(template);
    const text = JSON.stringify(v);
    fheShipped[name] = { template, sha256: createHash('sha256').update(text).digest('hex') };
    REFS[name] = v;
    return { $ref: name };
  };
  const fA = fref('fheA', { c: [FP('a0'), FP('a1')] });
  const fB = fref('fheB', { c: [FP('b0'), FP('b1')] });
  const fW = fref('fheW', { c: [FP('w0', { mode: 'wild' }), FP('w1', { mode: 'wild' })] });
  const fRlk = fref('fheRlk', [0, 1, 2, 3].map((i) => ({ a: FP('ra' + i), b: FP('rb' + i) })));
  const fRlkW = fref('fheRlkW', [0, 1, 2, 3].map((i) => ({ a: FP('wa' + i, { mode: 'wild' }), b: FP('wb' + i, { mode: 'wild' }) })));
  const fRlkO = fref('fheRlkO', { 0: { a: FP('ra0'), b: FP('rb0', { form: 'object' }) }, 1: { a: FP('ra1'), b: FP('rb1') }, 2: { a: FP('ra2'), b: FP('rb2') }, 3: { a: FP('ra3'), b: FP('rb3') } });
  const fRlk3 = fref('fheRlk3', [0, 1, 2].map((i) => ({ a: FP('ra' + i), b: FP('rb' + i) })));
  const fA0 = fref('fheA0', FP('a0'));
  const fA1 = fref('fheA1', FP('a1'));
  const fA0obj = fref('fheA0obj', FP('a0', { form: 'object' }));
  const fA0short = fref('fheA0short', FP('a0', { len: bfv.N - 1 }));
  const fA0long = fref('fheA0long', FP('a0', { len: bfv.N + 1 }));
  const fA0tail = fref('fheA0tail', FP('a0', { tail: ['x'] }));
  const FHE = mod(
    sect(1, vec([ftype([I32, I32], [I32]), ftype([I32], [I32])])),
    sect(2, vec([imp('env', 'xmbl_fhe_add', 0), imp('env', 'xmbl_fhe_mul', 0), imp('env', 'xmbl_fhe_digest', 0), imp('env', 'xmbl_verkle_set', 0)])),
    sect(3, vec([[1], [0], [0], [1], [0], [0], [0], [0]])),
    sect(5, vec([[0x01, 1, 1]])),
    sect(7, vec([[...wname('memory'), 0x02, 0], exp('ad', 5), exp('mu', 6), exp('dg', 7), exp('dp', 8), exp('am', 9), exp('ma', 10), exp('aa', 11)])),
    sect(10, vec([
      func([], [...C(8), ...G(0), ...C(0), ...CALL(2), ...CALL(3), DROP,
        ...[0, 1, 2, 3, 4, 5, 6, 7].flatMap((k) => [...C(k), ...C(0), 0x28, 0x02, k * 4, ...CALL(3), DROP]), ...G(0)]),
      func([], [...G(0), ...G(1), ...CALL(0), ...CALL(4)]),
      func([], [...G(0), ...G(1), ...CALL(1), ...CALL(4)]),
      func([], [...G(0), ...CALL(4)]),
      func([], [...G(0), ...G(1), ...CALL(2)]),
      func([], [...G(0), ...G(1), ...CALL(0), ...G(1), ...CALL(1), ...CALL(4)]),
      func([], [...G(0), ...G(1), ...CALL(1), ...G(0), ...CALL(0), ...CALL(4)]),
      func([[1, I32]], [...G(0), ...G(1), ...CALL(0), 0x22, 2, ...G(2), ...CALL(0), ...CALL(4)]),
    ])),
  );
  const F = (extra = {}) => ({ fhe: { inputs: [fA, fB], rlk: fRlk, ...extra } });
  const FI = (inputs, extra = {}) => F({ inputs, ...extra });
  await script('fhe host', async (run) => {
    const call = (fn, args, opts) => run({ op: 'call', id: 'f', fn, args, opts });
    await run({ op: 'deploy', as: 'f', wasm: W(FHE), slots: [], opts: { fheHost: true } });
    // Staged digests, add, mul with and without relinearization, chains through computed handles.
    for (const h of [0, 1]) await call('dg', [h], F());
    for (const ab of [[0, 1], [0, 0], [1, 0]]) await call('ad', ab, F());
    await call('mu', [0, 1], F());
    await call('mu', [0, 1], F({ rlk: null }));
    await call('am', [0, 1], F());
    await call('ma', [0, 1], F({ rlk: null }));
    await call('aa', [0, 1], F());
    // Handles out of range, memory bounds.
    for (const ab of [[0, 2], [-1, 0], [0, 5]]) await call('ad', ab, F());
    await call('mu', [2, 0], F());
    for (const h of [2, -1]) await call('dg', [h], F());
    for (const p of [-1, 65536 - 32, 65536 - 31]) await call('dp', [0, p], F());
    // Coefficients outside [0, Q): staged and in the relinearization key.
    await call('ad', [0, 1], FI([fW, fA]));
    await call('mu', [0, 1], FI([fW, fA]));
    await call('dg', [0], FI([fW]));
    await call('mu', [0, 1], F({ rlk: fRlkW }));
    // Falsy entries.
    for (const ab of [[0, 1], [2, 1], [3, 1], [4, 1], [5, 1], [6, 1]]) await call('ad', ab, FI([null, fA, 0, '', false, { __bigint__: '0' }, { __bigint__: '7' }]));
    for (const h of [0, 2, 5, 6]) await call('dg', [h], FI([null, fA, 0, '', false, { __bigint__: '0' }, { __bigint__: '7' }]));
    // Malformed ciphertexts, each through add, mul and digest.
    const bad = [{}, { c: null }, { c: 5 }, { c: 'ab' }, { c: [] }, { c: { length: 2, 0: fA0 } }, { c: { length: '3' } }, { c: { length: { __bigint__: '2' } } },
      { c: { length: 2.5 } }, { c: { length: [2] } }, { c: { length: true } }, { c: [fA0short, fA1] }, { c: [fA0obj, fA1] }, { c: [5, fA1] }, { c: [0, fA1] }, { c: ['', fA1] },
      { c: [fA0long, fA1] }, { c: [fA0tail, fA1] }, { c: [fA0] }, { c: [fA0, fA1, 'junk'] }, { c: { 0: fA0, 1: fA1 } }, 'abc', 7, true, [fA0, fA1], { __bigint__: '9' }];
    for (const b of bad) {
      await call('ad', [0, 1], FI([b, fA]));
      await call('mu', [0, 1], FI([b, fA]));
      await call('dg', [0], FI([b]));
    }
    // A digest's toString(16) of every kind of staged element.
    await call('dg', [0], FI([{ c: [[1, 2.5, -3, 0.1, 1e21, 2 ** 53 + 2, 'x', true, false, [1, [2, { __bigint__: '3' }]], { k: 1 }, { __bigint__: '-255' }], 7, 'yz', { __bigint__: '16' }] }]));
    for (const c of [[null], [[null]], [[[null]]], [[]], [[{ __bigint__: '0' }]]]) await call('dg', [0], FI([{ c }]));
    // Relinearization keys of every shape.
    for (const rlk of ['abcd', 5, true, [1, 2, 3, 4], fRlk3, fRlkO, { __bigint__: '0' }, { __bigint__: '5' }, [fRlk, fRlk, fRlk, fRlk], 0, '']) await call('mu', [0, 1], F({ rlk }));
    // The staged table itself.
    for (const inputs of ['ab', 5, {}, true, null, 0, { __bigint__: '3' }, [], [fA]]) {
      await call('ad', [0, 1], { fhe: { inputs } });
      await call('dg', [0], { fhe: { inputs } });
    }
    for (const fhe of [undefined, null, 'x', 5, [fA]]) await call('dg', [0], fhe === undefined ? {} : { fhe });
    await run({ op: 'deploy', as: 'p', wasm: W(CALLER), slots: [], opts: { fheHost: true } });
    await run({ op: 'call', id: 'p', fn: 'who', args: [], opts: { fhe: { inputs: 5 } } });
    await run({ op: 'deploy', as: 'n', wasm: W(FHE), slots: [], opts: {} });
    await run({ op: 'call', id: 'n', fn: 'dg', args: [0], opts: F() });
  });
  put('xmbl-storage-compute', 'xcl', { maxMemory: MAX_MEMORY, maxTime: MAX_TIME, zkShipped, airShipped, fheShipped, scripts });
}

// ── storage-compute: zero-knowledge (FRI + xzk), seeded blinds so the proofs are reproducible ──
{
  const xz = await import('../packages/zero-knowledge/src/xzk.js');
  const fr = await import('../packages/zero-knowledge/src/fri.js');
  const tagJ = (v) => JSON.parse(JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? { __bigint__: x.toString() } : x)));
  const revive = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (typeof v.__bigint__ === 'string') return BigInt(v.__bigint__);
    if (Array.isArray(v)) return v.map(revive);
    const o = {}; for (const k of Object.keys(v)) o[k] = revive(v[k]); return o;
  };
  const B = (x) => ({ __bigint__: String(x) });
  const P = fr.p;
  // A mutation: set `value` at `path` (or push it onto the array there); dx/dy/pts replace the statement.
  const mutate = (proof, m) => {
    const out = JSON.parse(JSON.stringify(proof));
    if (!m.path) return out;
    let cur = out; for (const k of m.path.slice(0, -1)) cur = cur[k];
    const last = m.path[m.path.length - 1];
    if (m.push) cur[last].push(m.value); else cur[last] = m.value;
    return out;
  };
  const small = { degreeBound: 8, domainSize: 64, nQueries: 6, nConstraints: 5, grindBits: 4 };
  const pts = (a) => a.map(([x, y]) => ({ x: BigInt(x), y: BigInt(y) }));
  const statements = [
    { pub: [[11, 101], [12, 205], [13, 313]], sec: [[21, 55555], [22, 66666]], dx: 99, blindDegree: 3, seed: 'vec-a' },
    { pub: [[1, '123456789012345678'], [2, '987654321098765432']], sec: [[100, 7], [101, 8], [102, 9]], dx: '1152921504606846977', blindDegree: 2, seed: 'vec-b' },
    { pub: [[5, 50]], sec: [[6, 60]], dx: 7, blindDegree: 18, seed: 'vec-c' },   // degree past K: FRI rejects
  ];
  const proofs = statements.map((st) => {
    const ctx = xz.setup(small);
    const publicPoints = pts(st.pub), secretPoints = pts(st.sec), derivedX = BigInt(st.dx);
    const { Pt, derivedY } = xz.blindedCurve(ctx, { publicPoints, secretPoints, derivedX, blindDegree: st.blindDegree, blindSeed: st.seed });
    const proof = xz.prove(ctx, { Pt, publicPoints, derivedX, derivedY });
    const ok = xz.verify(ctx, { proof, publicPoints, derivedX, derivedY });
    return { ...st, Pt: Pt.map(String), derivedY: String(derivedY), proof: tagJ(proof), ok };
  });
  // Tampers on statement 0, each with the JS verdict over the revived staged JSON.
  const s0 = proofs[0], p0 = s0.proof, fq = p0.friP.queries[0];
  const m = [
    { name: 'genuine' },
    { name: 'derivedY+1', dy: B(BigInt(s0.derivedY) + 1n) },
    { name: 'derivedX+p (same field point)', dx: B(BigInt(s0.dx) + P) },
    { name: 'derivedY+p (same field point)', dy: B(BigInt(s0.derivedY) + P) },
    { name: 'rootP changed', path: ['rootP'], value: '0'.repeat(64) },
    { name: 'nonce+1', path: ['friP', 'nonce'], value: p0.friP.nonce + 1 },
    { name: 'nonce as string', path: ['friP', 'nonce'], value: String(p0.friP.nonce) },
    { name: 'nonce as bigint', path: ['friP', 'nonce'], value: B(p0.friP.nonce) },
    { name: 'grindBits 0', path: ['friP', 'grindBits'], value: 0 },
    { name: 'K as string', path: ['friP', 'K'], value: '8' },
    { name: 'N as bigint', path: ['friP', 'N'], value: B(64) },
    { name: 'extInput true', path: ['friP', 'extInput'], value: true },
    { name: 'extInput "" (falsy)', path: ['friP', 'extInput'], value: '' },
    { name: 'extInput 0n (falsy)', path: ['friP', 'extInput'], value: B(0) },
    { name: 'base a as decimal string', path: ['friP', 'queries', 0, 'steps', 0, 'a'], value: fq.steps[0].a.__bigint__ },
    { name: 'base a unreduced', path: ['friP', 'queries', 0, 'steps', 0, 'a'], value: B(BigInt(fq.steps[0].a.__bigint__) + P) },
    { name: 'base a as hex bigint', path: ['friP', 'queries', 0, 'steps', 0, 'a'], value: B('0x' + BigInt(fq.steps[0].a.__bigint__).toString(16)) },
    { name: 'ext a as object', path: ['friP', 'queries', 0, 'steps', 1, 'a'], value: Object.fromEntries(fq.steps[1].a.map((v, i) => [String(i), v])) },
    { name: 'ext a with a fifth limb', path: ['friP', 'queries', 0, 'steps', 1, 'a'], value: [...fq.steps[1].a, B(5)] },
    { name: 'ext a with a number limb', path: ['friP', 'queries', 0, 'steps', 1, 'a'], value: [Number(fq.steps[1].a[0].__bigint__), ...fq.steps[1].a.slice(1)] },
    { name: 'path as one string', path: ['friP', 'queries', 0, 'steps', 0, 'pa'], value: fq.steps[0].pa.join('') },
    { name: 'path with a null', path: ['friP', 'queries', 0, 'steps', 0, 'pa'], value: [null, ...fq.steps[0].pa.slice(1)] },
    { name: 'step i as string', path: ['friP', 'queries', 0, 'steps', 0, 'i'], value: String(fq.steps[0].i) },
    { name: 'step i as bigint', path: ['friP', 'queries', 0, 'steps', 1, 'i'], value: B(fq.steps[1].i) },
    { name: 'idx0 as string', path: ['friP', 'queries', 0, 'idx0'], value: String(fq.idx0) },
    { name: 'queries as an object', path: ['friP', 'queries'], value: Object.assign(Object.fromEntries(p0.friP.queries.map((q, i) => [String(i), q])), { length: p0.friP.queries.length }) },
    { name: 'queries one short', path: ['friP', 'queries'], value: p0.friP.queries.slice(1) },
    { name: 'last root as a one-element array', path: ['friP', 'roots', p0.friP.roots.length - 1], value: [p0.friP.roots[p0.friP.roots.length - 1]] },
    { name: 'first root as a one-element array', path: ['friP', 'roots', 0], value: [p0.friP.roots[0]] },
    { name: 'roots as an object', path: ['friP', 'roots'], value: Object.assign(Object.fromEntries(p0.friP.roots.map((r, i) => [String(i), r])), { length: p0.friP.roots.length }) },
    { name: 'finalWord extra equal word', path: ['friP', 'finalWord'], push: true, value: p0.friP.finalWord[0] },
    { name: 'finalWord extra other word', path: ['friP', 'finalWord'], push: true, value: [B(1), B(2), B(3), B(4)] },
    { name: 'finalWord as an object', path: ['friP', 'finalWord'], value: { 0: p0.friP.finalWord[0], length: 1 } },
    { name: 'finalWord limb unreduced', path: ['friP', 'finalWord', 0, 0], value: B(BigInt(p0.friP.finalWord[0][0].__bigint__) + P) },
    { name: 'friC null', path: ['friC'], value: null },
    { name: 'cons extra entry', path: ['cons'], push: true, value: p0.cons[0] },
    { name: 'cons i as string', path: ['cons', 0, 'i'], value: String(p0.cons[0].i) },
    { name: 'cons Pv as string', path: ['cons', 0, 'Pv'], value: p0.cons[0].Pv.__bigint__ },
    { name: 'cons Cv negative alias', path: ['cons', 0, 'Cv'], value: B(BigInt(p0.cons[0].Cv.__bigint__) - P) },
    { name: 'publicPoints x as string', pts: s0.pub.map(([x, y], i) => ({ x: i === 0 ? String(x) : B(x), y: B(y) })) },
    { name: 'publicPoints x aliased +p', pts: s0.pub.map(([x, y], i) => ({ x: B(i === 1 ? BigInt(x) + P : BigInt(x)), y: B(y) })) },
    { name: 'publicPoints as an object', pts: { 0: { x: B(11), y: B(101) } } },
    { name: 'publicPoints empty', pts: [] },
  ];
  const tampers = m.map((t) => {
    const ctx = xz.setup(small);
    const proof = mutate(p0, t);
    const ptsJ = t.pts ?? s0.pub.map(([x, y]) => ({ x: B(x), y: B(y) }));
    const dx = t.dx ?? B(s0.dx), dy = t.dy ?? B(s0.derivedY);
    let ok; try { ok = xz.verify(ctx, { proof: revive(proof), publicPoints: revive(ptsJ), derivedX: revive(dx), derivedY: revive(dy) }); } catch { ok = false; }
    return { ...t, ok: !!ok, value: t.value === undefined ? null : t.value, has: t.value !== undefined };
  });
  // An extension-input FRI proof (an AIR composition codeword) and its verdicts.
  const fdom = fr.domainOfSize(32);
  const ecoef = Array.from({ length: 4 }, (_, i) => [BigInt(3 + i), BigInt(5 * i), 7n, BigInt(i * i)]);
  const ecw = fdom.map((x) => { let r = [0n, 0n, 0n, 0n]; for (let i = ecoef.length - 1; i >= 0; i--) r = fr.eAdd(fr.eScale(r, x), ecoef[i]); return r; });
  const ef = fr.friProve(ecw, fdom, 4, 5, 3, true);
  const ext = {
    cw: ecw.map((e) => e.map(String)), K: 4, N: 32, nq: 5, grind: 3, proof: tagJ(ef),
    verdicts: { ext: fr.friVerify(ef, fdom, 4, 5, 3, true), base: fr.friVerify(ef, fdom, 4, 5, 3, false), k8: fr.friVerify(ef, fdom, 8, 5, 3, true) },
  };
  // The shipped parameters (setup({})): the proof is pinned by its hash to keep the file small.
  const dctx = xz.setup({});
  const dPub = pts([[1, '0x123456789abcdef'], [2, '0xfedcba987654321'], [3, '0x0f0f0f0f0f0f0f0']]);
  const dSec = pts([[100, 1], [101, 2], [102, 3]]);
  const dDx = (0xabcdef12345n | 1n) + 1000n;
  const dc = xz.blindedCurve(dctx, { publicPoints: dPub, secretPoints: dSec, derivedX: dDx, blindSeed: 'vec-default' });
  const dProof = xz.prove(dctx, { Pt: dc.Pt, publicPoints: dPub, derivedX: dDx, derivedY: dc.derivedY });
  const dJson = JSON.stringify(tagJ(dProof));
  const shipped = {
    pub: dPub.map((q) => [String(q.x), String(q.y)]), sec: dSec.map((q) => [String(q.x), String(q.y)]), dx: String(dDx), seed: 'vec-default',
    derivedY: String(dc.derivedY), proofSha256: createHash('sha256').update(dJson).digest('hex'), proofBytes: dJson.length,
    ok: xz.verify(dctx, { proof: dProof, publicPoints: dPub, derivedX: dDx, derivedY: dc.derivedY }),
    okForged: xz.verify(dctx, { proof: dProof, publicPoints: dPub, derivedX: dDx, derivedY: fr.add(dc.derivedY, 1n) }),
  };
  put('xmbl-storage-compute', 'zk', { small, proofs, tampers, ext, shipped });
}


// ── storage-compute: AIR (general zero knowledge), seeded randomness so the proofs are reproducible ──
{
  const air = await import('../packages/zero-knowledge/src/air.js');
  const fr = await import('../packages/zero-knowledge/src/fri.js');
  const tagJ = (v) => JSON.parse(JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? { __bigint__: x.toString() } : x)));
  const revive = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (typeof v.__bigint__ === 'string') return BigInt(v.__bigint__);
    if (Array.isArray(v)) return v.map(revive);
    const o = {}; for (const k of Object.keys(v)) o[k] = revive(v[k]); return o;
  };
  const B = (x) => ({ __bigint__: String(x) });
  const P = fr.p;
  const mutate = (proof, m) => {
    const out = JSON.parse(JSON.stringify(proof));
    if (!m.path) return out;
    let cur = out; for (const k of m.path.slice(0, -1)) cur = cur[k];
    const last = m.path[m.path.length - 1];
    if (m.push) cur[last].push(m.value); else if (m.del) delete cur[last]; else cur[last] = m.value;
    return out;
  };
  const S = air.STATEMENTS;
  const fibTrace = (T) => { const t = []; let a = 1n, b = 1n; for (let r = 0; r < T; r++) { t.push([a, b]); const nb = fr.add(a, b); a = b; b = nb; } return t; };
  const chainTrace = (T, x) => { const t = []; for (let r = 0; r < T; r++) { t.push([x]); x = fr.add(fr.mul(fr.mul(x, x), x), 987654321n); } return t; };
  const ctxView = (c) => ({ T: c.T, W: c.W, D: c.D, K: c.K, N: c.N, blowup: c.blowup, nq: c.nq, nc: c.nc, grind: c.grind, blindDeg: c.blindDeg, g: String(c.g), step: c.step });
  const cellsJ = (b) => b.map((c) => ({ row: c.row, col: c.col, value: String(c.value) }));
  // Small systems, proofs inline: [name, params, statement whose transitions it uses, trace, boundary].
  const ft = fibTrace(8), bad = ft.map((r) => r.slice()); bad[3][1] = fr.add(bad[3][1], 1n);
  const ct = chainTrace(8, 1234567n);
  const fibB = (t) => [{ row: 0, col: 0, value: 1n }, { row: 0, col: 1, value: 1n }, { row: 7, col: 0, value: t[7][0] }];
  const smallFib = { traceLen: 8, width: 2, constraintDeg: 1, blowup: 4, nq: 4, nc: 3, grindBits: 4 };
  const smallChain = { traceLen: 8, width: 1, constraintDeg: 3, blowup: 4, nq: 4, nc: 3, grindBits: 4 };
  const systems = [
    { name: 'fib-8', params: smallFib, rules: 'fib-32', trace: ft, boundary: fibB(ft), seed: 'air-a' },
    { name: 'fib-8 broken trace', params: smallFib, rules: 'fib-32', trace: bad, boundary: fibB(ft), seed: 'air-b' },
    { name: 'chain-8', params: smallChain, rules: 'hashchain-16', trace: ct, boundary: [{ row: 7, col: 0, value: ct[7][0] }], seed: 'air-c' },
  ].map((s) => {
    const ctx = air.setup(s.params), transitions = S[s.rules].transitions;
    const proof = withSeededRandom(s.seed, () => air.prove(ctx, { trace: s.trace, transitions, boundary: s.boundary }));
    const again = withSeededRandom(s.seed, () => air.prove(ctx, { trace: s.trace, transitions, boundary: s.boundary }));
    if (JSON.stringify(tagJ(proof)) !== JSON.stringify(tagJ(again))) throw new Error('air: seeded prove is not deterministic');
    return { name: s.name, params: s.params, rules: s.rules, ctx: ctxView(ctx), trace: s.trace.map((r) => r.map(String)), boundary: cellsJ(s.boundary), seed: s.seed,
      proof: tagJ(proof), ok: air.verify(ctx, { proof, transitions, boundary: s.boundary }) };
  });
  // Staged mutations of the fib-8 proof, each with the JS verdict over the revived staged JSON.
  const p0 = systems[0].proof, o0 = p0.opens[0];
  const claimed = ft[7][0];
  const m = [
    { name: 'genuine' },
    { name: 'claimed + 1', claimed: claimed + 1n },
    { name: 'claimed + p (same field point, other transcript)', claimed: claimed + P },
    { name: 'roots one short', path: ['roots'], value: p0.roots.slice(1) },
    { name: 'roots as an object', path: ['roots'], value: { 0: p0.roots[0], 1: p0.roots[1], length: 2 } },
    { name: 'roots[1] null', path: ['roots', 1], value: null },
    { name: 'rootM empty', path: ['rootM'], value: '' },
    { name: 'rootM a number', path: ['rootM'], value: 7 },
    { name: 'rootM missing', path: ['rootM'], del: true },
    { name: 'rootD changed', path: ['rootD'], value: '0'.repeat(64) },
    { name: 'friC.roots[0] changed', path: ['friC', 'roots', 0], value: '0'.repeat(64) },
    { name: 'friC null', path: ['friC'], value: null },
    { name: 'friC nonce + 1', path: ['friC', 'nonce'], value: p0.friC.nonce + 1 },
    { name: 'friC extInput false', path: ['friC', 'extInput'], value: false },
    { name: 'opens one short', path: ['opens'], value: p0.opens.slice(1) },
    { name: 'opens extra entry', path: ['opens'], push: true, value: o0 },
    { name: 'opens as an object', path: ['opens'], value: Object.assign(Object.fromEntries(p0.opens.map((o, i) => [String(i), o])), { length: p0.opens.length }) },
    { name: 'opens null', path: ['opens'], value: null },
    { name: 'open i as string', path: ['opens', 0, 'i'], value: String(o0.i) },
    { name: 'open i + 1', path: ['opens', 0, 'i'], value: o0.i + 1 },
    { name: 'sCur missing', path: ['opens', 0, 'sCur'], del: true },
    { name: 'sCur as an object', path: ['opens', 0, 'sCur'], value: { 0: o0.sCur[0], 1: o0.sCur[1] } },
    { name: 'sCur extra salt', path: ['opens', 0, 'sCur'], push: true, value: 'ab' },
    { name: 'sCur[0] short', path: ['opens', 0, 'sCur', 0], value: o0.sCur[0].slice(0, 31) },
    { name: 'sNxt[1] a number', path: ['opens', 0, 'sNxt', 1], value: 5 },
    { name: 'cur[0] as decimal string', path: ['opens', 0, 'cur', 0], value: o0.cur[0].__bigint__ },
    { name: 'cur[0] as a number', path: ['opens', 0, 'cur', 0], value: Number(o0.cur[0].__bigint__) },
    { name: 'cur[0] unreduced', path: ['opens', 0, 'cur', 0], value: B(BigInt(o0.cur[0].__bigint__) + P) },
    { name: 'cur as an object', path: ['opens', 0, 'cur'], value: { 0: o0.cur[0], 1: o0.cur[1] } },
    { name: 'cur extra value', path: ['opens', 0, 'cur'], push: true, value: B(9) },
    { name: 'nxt[1] + 1', path: ['opens', 0, 'nxt', 1], value: B(fr.add(BigInt(o0.nxt[1].__bigint__), 1n)) },
    { name: 'pCur[0] as one string', path: ['opens', 0, 'pCur', 0], value: o0.pCur[0].join('') },
    { name: 'pNxt missing', path: ['opens', 0, 'pNxt'], del: true },
    { name: 'Dv limb + 1', path: ['opens', 0, 'Dv', 2], value: B(fr.add(BigInt(o0.Dv[2].__bigint__), 1n)) },
    { name: 'Dv limb unreduced', path: ['opens', 0, 'Dv', 0], value: B(BigInt(o0.Dv[0].__bigint__) + P) },
    { name: 'Dv fifth limb', path: ['opens', 0, 'Dv'], push: true, value: B(1) },
    { name: 'Dv as an object', path: ['opens', 0, 'Dv'], value: Object.fromEntries(o0.Dv.map((v, i) => [String(i), v])) },
    { name: 'Dv limb a number', path: ['opens', 0, 'Dv', 1], value: Number(o0.Dv[1].__bigint__) },
    { name: 'Mv fifth limb', path: ['opens', 0, 'Mv'], push: true, value: B(1) },
    { name: 'Mv limb as string', path: ['opens', 0, 'Mv', 3], value: o0.Mv[3].__bigint__ },
    { name: 'pM null', path: ['opens', 0, 'pM'], value: null },
  ];
  const ctx0 = air.setup(smallFib), fibT = S['fib-32'].transitions;
  const tampers = m.map((t) => {
    const proof = mutate(p0, t);
    const c = t.claimed ?? claimed;
    const boundary = [{ row: 0, col: 0, value: 1n }, { row: 0, col: 1, value: 1n }, { row: 7, col: 0, value: c }];
    let ok; try { ok = air.verify(ctx0, { proof: revive(proof), transitions: fibT, boundary }); } catch { ok = false; }
    return { name: t.name, path: t.path ?? null, value: t.value === undefined ? null : t.value, push: !!t.push, del: !!t.del, claimed: String(c), ok: !!ok };
  });
  // The registered statements at their shipped sizes: proofs pinned by hash (each is megabytes of JSON).
  const shipped = [['fib-32', fibTrace(32), 'air-fib32'], ['hashchain-16', chainTrace(16, 1234567n), 'air-chain16']].map(([name, trace, seed]) => {
    const st = S[name], ctx = air.statementCtx(name);
    const claimedS = trace[st.params.traceLen - 1][0];
    const proof = withSeededRandom(seed, () => air.prove(ctx, { trace, transitions: st.transitions, boundary: st.boundary(claimedS) }));
    const json = JSON.stringify(tagJ(proof));
    const other = name === 'fib-32' ? 'hashchain-16' : 'fib-32';
    return { name, ctx: ctxView(ctx), trace: trace.map((r) => r.map(String)), claimed: String(claimedS), seed,
      proofSha256: createHash('sha256').update(json).digest('hex'), proofBytes: json.length,
      verdicts: {
        genuine: air.verifyStatement(name, revive(JSON.parse(json)), claimedS),
        plusOne: air.verifyStatement(name, revive(JSON.parse(json)), claimedS + 1n),
        plusP: air.verifyStatement(name, revive(JSON.parse(json)), claimedS + P),
        other: air.verifyStatement(other, revive(JSON.parse(json)), claimedS),
        unknown: air.verifyStatement('nope', revive(JSON.parse(json)), claimedS),
      } };
  });
  put('xmbl-storage-compute', 'air', { systems, tampers, shipped });
}

if (CHECK && drift) { console.log(`\n${drift} vector file(s) drifted from the JS reference — run node scripts/gen-rust-vectors.mjs`); process.exit(1); }

// A ConsensusGossip (the gossip_batch block) may hold a WebTorrent client open; every vector is written by now.
process.exit(0);
