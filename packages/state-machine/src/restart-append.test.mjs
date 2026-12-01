// RESTART-THEN-APPEND == NEVER-RESTARTED (v0.1.31 item 4). Two nodes, A and B, take identical inputs: value txs,
// a canonical rebuild, sealed batches, agreed faces and cubes (consensus-v2) or local seals (v1), a cube adopted
// from a third node, and two canonical appends. B is closed and reopened between the steps; A never is. After every
// step A and B must hold the same xclt root, cubes, face slots, anchor keys, pool, pending faces, block map, xvsm
// root and canon key set, and the same block:, cube: and pool: rows byte for byte. A reopen must change nothing and
// write nothing. MEASURED on 0.1.30 and 140ff53 before item 4: a reopened node loses its cubes, its rebuilt pool
// and its canon key set, so the first append after a restart diverges (report-0131b, item 4 probe).
//
// No XMBLCore and no XNNode here: the core starts libp2p with mDNS, which reaches a live node on the same machine.
import { test } from 'node:test';
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Level } from 'level';
import { StateMachine } from './state-machine.js';
import { Ledger, micromineTx, micromine, type6TxBody, CubeSyncManager, verifyCube } from '../../cubic-ledger/index.js';

const N = Number(process.env.RESTART_GATE_N) || 250;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const dg = (arr) => `${arr.length}:${sha(arr.join(',')).slice(0, 12)}`;
const settle = () => new Promise((r) => setTimeout(r, 50));
const byHash = (p, q) => (p.hash < q.hash ? -1 : p.hash > q.hash ? 1 : 0);
const tmp = (tag) => mkdtempSync(join(tmpdir(), `xmbl-restart-${tag}-`));

const anchorTx = (label, i) => micromineTx({ type: 'anchor', event: i % 3 ? 'task.created' : 'value.transfer', hash: sha(label), ts: new Date(Date.UTC(2026, 10, 10, 0, 0, i)).toISOString() });
const journalRows = (label, from, n) => Array.from({ length: n }, (_, j) => {
  const t = anchorTx(`${label}${from + j}`, from + j);
  return { seq: from + j + 1, event: t.event, hash: t.hash, ts: t.ts, xid: t.xid, nonce: t.nonce, prior: t.prior ?? '' };
});
const valueTx = (seed, i) => {
  const t = { chain: 'xmbl', from: ['xmbA'], to: ['xmbB'], asset: 'XMBL', amount: 1 + i + seed * 100, seq: i, prev: '', unspent: '' };
  const { xid, nonce } = micromine(type6TxBody(t), 6);
  return { type: 'tx', xid, nonce, ...t };
};

// every write a store takes, boot included: the wrapper goes on before ready()
function countOps(db) {
  const c = { n: 0 };
  for (const m of ['put', 'del', 'batch', 'clear']) {
    const f = db[m];
    if (typeof f !== 'function') continue;
    db[m] = function (...a) { c.n++; return f.apply(this, a); };
  }
  return c;
}

async function open(dir, v2) {
  const x = new Ledger({ dbPath: join(dir, 'xclt'), consensusV2: v2, bootCompact: false });
  const xo = countOps(x.db);
  const s = new StateMachine({ dbPath: join(dir, 'xvsm'), xclt: x });
  const so = countOps(s.db);
  await x.ready();
  await s.ready();
  await settle();
  return { x, s, ops: () => xo.n + so.n };
}
const close = async (n) => { await n.x.close(); await n.s.db.close(); };

async function rowsDigest(db, gte, lt) {
  const h = createHash('sha256');
  let n = 0;
  for await (const [k, v] of db.iterator({ gte, lt })) { h.update(`${k}\0${v}\n`); n++; }
  return `${n}:${h.digest('hex').slice(0, 12)}`;
}

async function view({ x, s }) {
  return {
    xclt_root: await x.getStateRoot(),
    cubes: dg([...x.cubes.entries()].map(([k, c]) => `${k}|${c.getMerkleRoot()}|${c.faces.size}`).sort()),
    slot_faces: (x._slotFaces || [[], [], []]).map((sl) => dg(sl)).join(" "),
    anchor_keys: dg([...x._anchorKeys].sort()),
    pool: dg(x._membershipPool.map((b) => b.id).sort()),
    pending_faces: dg(x._pendingCubeFaces.map((f) => f.getMerkleRoot())),
    blocks: dg([...x.blocks.keys()].sort()),
    xvsm_root: s.getStateRoot(),
    xvsm_keys: s.stateTree.state.size,
    canon_keys: s._canonKeys instanceof Set ? dg([...s._canonKeys].sort()) : null,
    block_rows: await rowsDigest(x.db, 'block:', 'block;'),
    cube_rows: await rowsDigest(x.db, 'cube:', 'cube;'),
    pool_rows: await rowsDigest(x.db, 'pool:', 'pool;'),
  };
}

async function scenario(v2, seed) {
  const miss = [];
  const dirs = [tmp('a'), tmp('b'), tmp('c')];
  let A = await open(dirs[0], v2);
  let B = await open(dirs[1], v2);
  const name = (n) => (n === A ? 'A' : 'B');
  let clock = 0n;
  const vt = () => ({ validationTimestamp: 1_800_000_000_000_000_000n + (++clock) * 1_000n });

  const check = async (step) => {
    const va = await view(A), vb = await view(B);
    for (const k of Object.keys(va)) if (va[k] !== vb[k]) miss.push(`${step}: ${k} A=${va[k]} B=${vb[k]}`);
  };
  const restartB = async (step) => {
    const pre = await view(B);
    await close(B);
    B = await open(dirs[1], v2);
    const bootOps = B.ops();
    const post = await view(B);
    for (const k of Object.keys(pre)) if (pre[k] !== post[k]) miss.push(`${step}, B reopened: ${k} before=${pre[k]} after=${post[k]}`);
    if (bootOps !== 0) miss.push(`${step}, B reopened: ${bootOps} store write(s) at boot`);
    await check(`${step}, B reopened`);
  };
  const sealedBatch = async (label, k) => {
    for (let i = 0; i < k; i++) {
      const tx = anchorTx(`${seed}-${label}${i}`, i);
      const o = vt();
      for (const n of [A, B]) {
        try { await n.x.addSealedBatch([tx], o); } catch (e) { miss.push(`${label}${i} on ${name(n)}: ${e.message}`); }
      }
    }
    await settle();
  };
  // the agreed set is A's lowest 9 by hash; each node seals its OWN pooled blocks with those ids, as the seal round does
  const agreedFace = async (step) => {
    const ids = new Set([...A.x._membershipPool].sort(byHash).slice(0, 9).map((b) => b.id));
    if (ids.size < 9) { miss.push(`${step}: A holds ${ids.size} pooled, fixture expects 9`); return; }
    for (const n of [A, B]) {
      const mine = n.x._membershipPool.filter((b) => ids.has(b.id));
      const f = await n.x.sealAgreedBlocks(mine);
      if (!f) miss.push(`${step}: ${name(n)} sealed no face (${mine.length}/9 of the agreed set pooled)`);
    }
    await settle();
  };
  const agreedCube = async (step) => {
    const roots = A.x._pendingCubeFaces.map((f) => f.getMerkleRoot()).sort().slice(0, 3);
    if (roots.length < 3) { miss.push(`${step}: A holds ${roots.length} pending faces, fixture expects 3`); return; }
    for (const n of [A, B]) {
      const mine = roots.map((r) => n.x._pendingCubeFaces.find((f) => f.getMerkleRoot() === r)).filter(Boolean);
      const c = await n.x.sealAgreedCube(mine);
      if (!c) miss.push(`${step}: ${name(n)} sealed no cube (${mine.length}/3 of the agreed faces pending)`);
    }
    await settle();
  };
  const append = async (step, delta) => {
    for (const n of [A, B]) {
      await n.x.appendFromAnchors(delta);
      const st = await n.s.appendCanonical(delta.filter((a) => !n.x.isEvictedRow(a)));
      if (!st || st.started === false) miss.push(`${step}: ${name(n)} appendCanonical refused: ${st && st.error}`);
    }
    await settle();
    await check(step);
  };

  try {
    // 1. a node's own value txs, pooled before the first rebuild (the rebuild rescues them)
    for (let i = 0; i < 7; i++) { const tx = valueTx(seed, i); const o = vt(); for (const n of [A, B]) await n.x.addTransaction(tx, o); }
    await settle();
    await check('value txs');
    // 2. full canonical rebuild of both stores
    const journal = journalRows(`${seed}-s`, 0, N);
    for (const n of [A, B]) {
      const r = await n.x.rebuildFromAnchors(journal);
      if (!r || r.refused) miss.push(`rebuild on ${name(n)} refused: ${r && r.reason}`);
      await n.s.rebuildFromCanonical(journal.filter((a) => !n.x.isEvictedRow(a)));
    }
    await settle();
    await check('rebuild');
    await restartB('rebuild');
    // 3. sealed batches, then seals: agreed faces and a cube (v2), local faces (v1)
    await sealedBatch('b', 12);
    if (v2) await agreedFace('agreed face 1');
    await check('first seal');
    await restartB('first seal');
    await sealedBatch('d', v2 ? 15 : 17);
    if (v2) { await agreedFace('agreed face 2'); await agreedFace('agreed face 3'); await agreedCube('agreed cube'); }
    await check('second seal');
    // 4. a cube adopted from node C, one of whose members A and B hold pooled
    const shared = anchorTx(`${seed}-shared`, 0);
    const so = vt();
    for (const n of [A, B]) await n.x.addSealedBatch([shared], so);
    const C = await open(dirs[2], true);
    for (let i = 0; i < 26; i++) await C.x.addSealedBatch([anchorTx(`${seed}-c${i}`, i)], vt());
    await C.x.addSealedBatch([shared], so);
    for (let f = 0; f < 3; f++) await C.x.sealAgreedBlocks([...C.x._membershipPool].sort(byHash).slice(0, 9));
    const cube = await C.x.sealAgreedCube([...C.x._pendingCubeFaces]);
    assert.ok(cube, 'fixture: node C sealed a cube');
    const payload = await new CubeSyncManager({ ledger: C.x }).buildPayload(cube.id);
    assert.ok(payload, 'fixture: node C serves its cube');
    await close(C);
    for (const n of [A, B]) {
      const v = verifyCube(JSON.parse(JSON.stringify(payload)), cube.id);
      assert.ok(v.ok, 'fixture: the payload verifies');
      const ok = await new CubeSyncManager({ ledger: n.x }).adopt(v, JSON.parse(JSON.stringify(payload)));
      if (!ok) miss.push(`adopt on ${name(n)} refused`);
    }
    await settle();
    await check('adopt');
    await restartB('adopt');
    // 5. canonical appends, with two idle reopens between them
    await append('append 1', journalRows(`${seed}-s`, N, 40));
    await restartB('idle 1');
    await restartB('idle 2');
    await append('append 2', journalRows(`${seed}-s`, N + 40, 30));
    return miss;
  } finally {
    for (const n of [A, B]) { try { await close(n); } catch { /* closed */ } }
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
}

for (const v2 of [true, false]) {
  for (const seed of [1, 2]) {
    test(`restart-then-append equals never-restarted (consensus ${v2 ? 'v2' : 'v1'}, seed ${seed}, N=${N})`, async () => {
      const miss = await scenario(v2, seed);
      assert.deepStrictEqual(miss, [], `${miss.length} mismatch(es):\n  ${miss.join('\n  ')}`);
    });
  }
}

test('fail closed: a damaged canon key set or seal log restores nothing, and boots like 0.1.30', async () => {
  const dir = tmp('fc');
  let n = await open(dir, true);
  try {
    const journal = journalRows('fc-s', 0, 60);
    await n.x.rebuildFromAnchors(journal);
    await n.s.rebuildFromCanonical(journal);
    await settle();
    const want = await view(n);
    await close(n);
    n = await open(dir, true);
    assert.deepStrictEqual(await view(n), want, 'an untouched reopen restores both stores');
    await close(n);

    const xvsmRaw = new Level(join(dir, 'xvsm'), { valueEncoding: 'utf8' });
    await xvsmRaw.open();
    let canonKey = null;
    for await (const k of xvsmRaw.keys({ gte: 'canon:k:', lt: 'canon:k;', limit: 1 })) canonKey = k;
    assert.ok(canonKey, 'the canon key set is persisted one row per key');
    await xvsmRaw.del(canonKey);
    await xvsmRaw.close();
    n = await open(dir, true);
    assert.ok(!(n.s._canonKeys instanceof Set), 'a canon key set short of its count is not loaded');
    const st = await n.s.appendCanonical(journalRows('fc-s', 60, 5));
    assert.strictEqual(st.started, false, 'and an append without it is refused');
    await close(n);

    const xcltRaw = new Level(join(dir, 'xclt'), { valueEncoding: 'utf8' });
    await xcltRaw.open();
    let stamped = null;
    for await (const [k, v] of xcltRaw.iterator({ gte: 'block:', lt: 'block;' })) { if (JSON.parse(v).seal) { stamped = k; break; } }
    assert.ok(stamped, 'sealed block rows carry a seal stamp');
    await xcltRaw.del(stamped);
    await xcltRaw.close();
    n = await open(dir, true);
    assert.strictEqual(n.x._replay && n.x._replay.ok, false, 'a seal log with a row missing is refused');
    assert.strictEqual(n.x.cubes.size, 0, 'and nothing of it is restored');
  } finally {
    try { await close(n); } catch { /* closed */ }
    rmSync(dir, { recursive: true, force: true });
  }
});
