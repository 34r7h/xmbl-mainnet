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
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ReedSolomon } from '../packages/storage-compute/src/reed-solomon.js';
import { chunkCDC, GEAR, canonicalJSON } from '../packages/storage-compute/src/chunk-store.js';
import { PlacementService } from '../packages/storage-compute/src/placement.js';
import { snpReportData, parseSnpReport, snpVerifier, SNP_REPORT_SIZE, keyReleaseBinding, releaseKeyToAttested } from '../packages/identity/src/attestation.js';
import { validateConfig, normalizeConfig, defaultConfig } from '../packages/core/node-config.js';
import { calculateDigitalRoot, calculateDigitalRootFromHash } from '../packages/cubic-ledger/src/digital-root.js';
import { micromine, verifyMicromine, oidOf, type6TxBody, type7PointerBody } from '../packages/cubic-ledger/src/micromine.js';
import { place, placeLevel, normalizeTimestamp, slotOf, merkleRoot, faceRootOf, cubeIdOf, cubeRootOf, memberKey } from '../packages/cubic-ledger/src/deterministic-placement.js';
import { listModules, enableModule, disableModule, checkModules, XMBL_MODULES } from '../packages/core/modules.js';
import { candidatePrefix, setHash, decideRound } from '../packages/consensus/src/seal-agreement.js';
import { SealRoundManager } from '../packages/consensus/src/seal-round.js';
import { LeaderElection } from '../packages/consensus/src/leader-election.js';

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
  put('xmbl-storage-compute', 'cdc', { input: 'stream("cdc", 1 MiB)', gear: [...GEAR], runs });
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
  put('xmbl-storage-compute', 'placement', { cands, cases });
}

// ── storage-compute: availability probe ──
{
  const cases = [['n1', 'shard'], ['', ''], ['nonce', 'x'.repeat(1000)]].map(([n, d]) =>
    ({ nonce: hex(Buffer.from(n)), data: hex(Buffer.from(d)), proof: createHash('sha256').update(Buffer.from(n)).update(Buffer.from(d)).digest('hex') }));
  put('xmbl-storage-compute', 'probe', { cases });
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
  ];
  const cases = inputs.map((c) => ({ input: c, result: validateConfig(c), normalized: c && typeof c === 'object' && !Array.isArray(c) ? normalizeConfig(c) : null }));
  put('xmbl-core', 'node_config', { default: defaultConfig(), cases });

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

if (CHECK && drift) { console.log(`\n${drift} vector file(s) drifted from the JS reference — run node scripts/gen-rust-vectors.mjs`); process.exit(1); }
