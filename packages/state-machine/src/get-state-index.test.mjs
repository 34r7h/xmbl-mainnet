// getState() MUST NOT REORDER THE DIFFS IT READS. StateAssembler.assemble sorted the array it was handed in place, and
// getState(key) hands it `this.diffs` itself, so one read re-sorted the applied diffs by timestamp while _diffIndex
// still held the old positions. MEASURED 2026-12-20: three anchors applied with clocks 30, 10, 20, one getState, then
// forget(['anchor:e:a']) removed anchor:e:b's diff and left anchor:e:a's behind. The Rust port caught it.
import assert from 'node:assert';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { StateMachine } from './state-machine.js';

let pass = 0, fail = 0;
const check = async (n, f) => { try { await f(); console.log(`  ok   ${n}`); pass++; } catch (e) { console.log(`  FAIL ${n}\n       ${e.message}`); fail++; } };
const dir = mkdtempSync(join(tmpdir(), 'xvsm-get-state-index-'));
const sm = new StateMachine({ dbPath: dir });
await sm.ready();
const realNow = Date.now;
try {
  for (const [hash, at] of [['a', 30], ['b', 10], ['c', 20]]) {
    Date.now = () => at;
    await sm._handleLedgerBlock({ id: `b-${hash}`, tx: { type: 'anchor', event: 'e', hash, ts: 1 } });
  }
} finally { Date.now = realNow; }
const ids = () => sm.diffs.map((d) => d.identity());

await check('getState assembles in timestamp order', async () => {
  assert.deepStrictEqual(Object.keys(sm.getState('x')), ['anchor:e:b', 'anchor:e:c', 'anchor:e:a']);
});
await check('and leaves the applied diffs where they were', async () => {
  assert.deepStrictEqual(ids(), ['anchor:e:a', 'anchor:e:b', 'anchor:e:c']);
  sm.diffs.forEach((d, i) => assert.strictEqual(sm._diffIndex.get(d.identity()), i));
});
await check('so forget removes the diff it names and no other', async () => {
  await sm.forget(['anchor:e:a']);
  assert.deepStrictEqual(ids(), ['anchor:e:b', 'anchor:e:c']);
});
await sm.db.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\ngetState index: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
