// THE CANONICAL CURSOR SURVIVES A RESTART ONLY WITH THE STORES IT DESCRIBES (v0.1.31 item 4).
//
// Up to 0.1.30 the cursor was process-local, so the first set after every restart was a full rebuild_ledger: on
// the live store that rewrites every block row (~229k rows, ~60 s). 0.1.31 keeps it in one ledger row and takes it
// back at boot only when the ledger's seal log replayed and the state machine's canonical key set has the size the
// cursor was written over. Every claim below is read from the stores or the row after the call.
//
// No XMBLCore and no XNNode: the core starts libp2p with mDNS, which reaches a live node on the same machine. The
// core here is the two stores the canonical ops touch, behind the real control socket.
import { test } from 'node:test';
import assert from 'node:assert';
import net from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { Level } from 'level';
import { createControlServer, restoreCanonCursor } from './control-socket.js';
import { canonRoot } from './canon-digest.js';
import { Ledger, micromineTx, micromine, type6TxBody } from '@xmbl/cubic-ledger';
import { StateMachine } from '@xmbl/state-machine';

const sha = (s) => createHash('sha256').update(String(s)).digest('hex');
const settle = () => new Promise((r) => setTimeout(r, 50));
const N = 61;
const journal = Array.from({ length: N }, (_, i) => {
  const t = micromineTx({ type: 'anchor', event: i % 3 ? 'task.created' : 'value.transfer', hash: sha(`cursor-${i}`), ts: new Date(Date.UTC(2026, 10, 14, 0, 0, i)).toISOString() });
  return { seq: i + 1, event: t.event, hash: t.hash, ts: t.ts, xid: t.xid, nonce: t.nonce, prior: t.prior ?? '' };
});
const GEN = '1111222233334444';
const rootAt = (n) => canonRoot(journal.slice(0, n));
const rebuild = (n) => ({ op: 'rebuild_ledger', gen: GEN, root: rootAt(n), anchors: journal.slice(0, n) });
const delta = (since, to) => ({ op: 'append_canonical', gen: GEN, since, prev_root: rootAt(since), to_seq: to, to_root: rootAt(to), anchors: journal.slice(since, to) });
const valueTxs = Array.from({ length: 7 }, (_, i) => {
  const t = { chain: 'xmbl', from: ['xmbA'], to: ['xmbB'], asset: 'XMBL', amount: 1 + i, seq: i, prev: '', unspent: '' };
  const { xid, nonce } = micromine(type6TxBody(t), 6);
  return { type: 'tx', xid, nonce, ...t };
});

function countOps(db) {
  const c = { n: 0 };
  for (const m of ['put', 'del', 'batch', 'clear']) {
    const f = db[m];
    if (typeof f !== 'function') continue;
    db[m] = function (...a) { c.n++; return f.apply(this, a); };
  }
  return c;
}

const dirs = [];
async function boot(dir) {
  const xclt = new Ledger({ dbPath: join(dir, 'l'), consensusV2: false, bootCompact: false });
  const xo = countOps(xclt.db);
  const xvsm = new StateMachine({ dbPath: join(dir, 'v'), xclt });
  const so = countOps(xvsm.db);
  const core = { xclt, xvsm, canonCursor: null, leadBatchesSealed: 0 };
  const sockPath = join(dir, 'n.sock');
  const server = await createControlServer({ core, config: {}, sockPath, statusSnapshot: () => ({ pid: process.pid }) });
  await settle();
  const bootOps = xo.n + so.n;
  const call = (req) => new Promise((res, rej) => {
    const s = net.connect(sockPath); const parts = []; s.setEncoding('utf8');
    s.on('data', (d) => { parts.push(d); const b = parts.join(''); const i = b.indexOf('\n'); if (i >= 0) { s.end(); res(JSON.parse(b.slice(0, i))); } });
    s.on('error', rej); s.on('connect', () => s.write(JSON.stringify(req) + '\n'));
  });
  return { dir, core, server, call, bootOps };
}
async function shut(n) {
  await new Promise((r) => n.server.close(() => r()));
  await n.core.xclt.close();
  await n.core.xvsm.db.close();
}
async function fresh(tag) {
  const dir = mkdtempSync(join(tmpdir(), `xmbl-cursor-${tag}-`));
  dirs.push(dir);
  const n = await boot(dir);
  // a fixed consensus clock per tx, so two nodes' rows can be compared byte for byte
  for (const [i, tx] of valueTxs.entries()) await n.core.xclt.addTransaction(tx, { validationTimestamp: 1_800_000_000_000_000_000n + BigInt(i) * 1_000n });
  await settle();
  return n;
}
const storedRow = async (n) => n.core.xclt.readCanonCursor();
async function rows(db, gte, lt) {
  const h = createHash('sha256'); let k = 0;
  for await (const [a, b] of db.iterator({ gte, lt })) { h.update(`${a}\0${b}\n`); k++; }
  return `${k}:${h.digest('hex').slice(0, 12)}`;
}
const view = async (n) => ({
  xclt_root: await n.core.xclt.getStateRoot(),
  cubes: n.core.xclt.cubes.size,
  anchor_keys: sha([...n.core.xclt._anchorKeys].sort().join('\n')),
  xvsm_root: n.core.xvsm.getStateRoot(),
  canon_keys: n.core.xvsm._canonKeys instanceof Set ? n.core.xvsm._canonKeys.size : null,
  block_rows: await rows(n.core.xclt.db, 'block:', 'block;'),
  cube_rows: await rows(n.core.xclt.db, 'cube:', 'cube;'),
});
async function rawEdit(path, fn) {
  const db = new Level(path);
  await db.open();
  try { await fn(db); } finally { await db.close(); }
}

test('a restarted node takes the next delta as an append, and lands where a node that never restarted lands', async () => {
  const A = await fresh('a');   // restarted
  const B = await fresh('b');   // never restarted
  for (const n of [A, B]) {
    const r = await n.call(rebuild(40));
    assert.strictEqual(r.ok, true, `rebuild: ${r.error}`);
    assert.strictEqual(r.canon_cursor_stored, true, 'the rebuild stores its cursor');
    const a = await n.call(delta(40, 50));
    assert.strictEqual(a.ok, true, `append 40..50: ${a.error}`);
    assert.strictEqual(a.canon_cursor_stored, true, 'the append stores its cursor');
  }
  const preA = await view(A);
  assert.deepStrictEqual(preA, await view(B), 'two nodes fed the same inputs hold the same stores');
  const row = await storedRow(A);
  assert.deepStrictEqual({ gen: row.gen, seq: row.seq, root: row.root, canon_n: row.canon_n }, { gen: GEN, seq: 50, root: rootAt(50), canon_n: 50 }, 'the row names seq 50 over 50 canonical keys');

  await shut(A);
  const A2 = await boot(A.dir);
  assert.strictEqual(A2.core.xclt._replay?.ok, true, 'the seal log replayed');
  assert.deepStrictEqual(A2.core.canonCursor && { gen: A2.core.canonCursor.gen, seq: A2.core.canonCursor.seq, root: A2.core.canonCursor.root }, { gen: GEN, seq: 50, root: rootAt(50) }, 'the cursor is back after the restart');
  assert.strictEqual(A2.bootOps, 0, 'a boot that restores the cursor writes nothing');
  assert.deepStrictEqual(await view(A2), preA, 'the restart changed nothing');

  const a2 = await A2.call(delta(50, N));
  const b2 = await B.call(delta(50, N));
  assert.strictEqual(a2.ok, true, `the restarted node appends (reset=${a2.reset}, ${a2.reason || a2.error})`);
  assert.strictEqual(b2.ok, true, `the never-restarted node appends: ${b2.error}`);
  assert.strictEqual(a2.unchanged, undefined, 'a real append, not an unchanged answer');
  assert.deepStrictEqual(await view(A2), await view(B), 'and after it they hold the same stores');
  assert.strictEqual((await storedRow(A2)).seq, N, 'the row moved with the append');
  await shut(A2); await shut(B);
});

test('a write that fails leaves no row; apply_canonical leaves no row', async () => {
  const A = await fresh('c');
  assert.strictEqual((await A.call(rebuild(40))).ok, true);
  assert.ok(await storedRow(A), 'stored after the rebuild');
  const real = A.core.xclt.appendFromAnchors;
  A.core.xclt.appendFromAnchors = async () => { throw new Error('append failed (test)'); };
  const f = await A.call(delta(40, 50));
  A.core.xclt.appendFromAnchors = real;
  assert.notStrictEqual(f.ok, true, 'the failed append is not ok');
  assert.strictEqual(await storedRow(A), null, 'the row was deleted before the append wrote anything');

  assert.strictEqual((await A.call(rebuild(50))).ok, true);
  assert.strictEqual((await storedRow(A)).seq, 50);
  const ap = await A.call({ op: 'apply_canonical', anchors: journal.slice(0, 45) });
  assert.strictEqual(ap.ok, true, `apply_canonical: ${ap.error}`);
  assert.strictEqual(await storedRow(A), null, 'apply_canonical moved the tree without the ledger: no row');
  assert.strictEqual(A.core.canonCursor, null);
  await shut(A);
  const A2 = await boot(A.dir);
  assert.strictEqual(A2.core.canonCursor, null, 'and no cursor after a restart');
  const r = await A2.call(delta(50, 55));
  assert.strictEqual(r.reset, true, 'an append after it is refused with reset');
  await shut(A2);
});

test('fail closed: a damaged seal log or canon key set restores no cursor and deletes the row', async () => {
  // the state machine's key count no longer matches
  const A = await fresh('d');
  assert.strictEqual((await A.call(rebuild(40))).ok, true);
  await shut(A);
  await rawEdit(join(A.dir, 'v'), (db) => db.del('canon:n'));
  const A2 = await boot(A.dir);
  assert.strictEqual(A2.core.canonCursor, null, 'no cursor without the canonical key set');
  assert.strictEqual(await storedRow(A2), null, 'the row is deleted');
  assert.strictEqual((await A2.call(delta(40, 50))).reset, true, 'the next delta is refused with reset');
  await shut(A2);

  // one sealed row loses its stamp: the seal log does not replay
  const C = await fresh('e');
  assert.strictEqual((await C.call(rebuild(40))).ok, true);
  await shut(C);
  await rawEdit(join(C.dir, 'l'), async (db) => {
    for await (const [k, v] of db.iterator({ gte: 'block:', lt: 'block;' })) {
      const o = JSON.parse(v);
      if (!o.seal) continue;
      delete o.seal;
      await db.put(k, JSON.stringify(o));
      break;
    }
  });
  const C2 = await boot(C.dir);
  assert.strictEqual(C2.core.xclt._replay?.ok, false, 'the replay failed closed');
  assert.strictEqual(C2.core.canonCursor, null, 'no cursor without a replayed seal log');
  assert.strictEqual(await storedRow(C2), null, 'the row is deleted');
  const r = await C2.call(delta(40, 50));
  assert.strictEqual(r.reset, true, 'the next delta is refused with reset');
  const full = await C2.call(rebuild(50));
  assert.strictEqual(full.ok, true, 'the full set still rebuilds it');
  assert.strictEqual((await storedRow(C2)).seq, 50);
  await shut(C2);

  // a malformed row
  const D = await fresh('f');
  assert.strictEqual((await D.call(rebuild(40))).ok, true);
  await D.core.xclt.writeCanonCursor({ gen: GEN, seq: 'forty', root: rootAt(40), canon_n: 40 });
  const rc = await restoreCanonCursor({ ...D.core, canonCursor: null });
  assert.strictEqual(rc.restored, false);
  assert.strictEqual(await storedRow(D), null, 'a malformed row is deleted');
  await shut(D);
});

// withTimeout in the control socket leaves its timer pending for the op's full limit (180 s for a rebuild), which
// keeps this process alive after the last test; exit once the reporter has written.
test.after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
  setTimeout(() => process.exit(), 500);
});
