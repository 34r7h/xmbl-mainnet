// Plain-node test runner for the protocol packages. Their suites are self-contained
// scripts (`*.test.mjs`/`*.test.js`) that assert and exit non-zero on failure — not
// jest — so CI needs something that actually runs them and fails the build when one
// fails. This is that something; it is the hard gate, deliberately with NO
// continue-on-error around it.
//
//   node scripts/run-node-tests.mjs <dir> [<dir> ...]
//
// Finds every test file under each dir (skipping node_modules), runs each in its own
// `node` process with a timeout, and exits 1 if ANY file fails or times out.
import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { availableParallelism } from 'node:os';

// A GUARD AGAINST A HUNG SUITE, NOT A PERFORMANCE BUDGET. At 120s this was a coin flip: the FHEW
// suite legitimately takes ~119s on this machine (90s CPU, 18 checks over a bootstrapped FHE key),
// so it passed on a quiet box and TIMED OUT the moment anything else ran beside it — a red gate
// that means nothing about the code, on the run that decides whether a release publishes. A suite
// that is genuinely wedged blows any of these numbers; the limit only has to be far enough above
// the slowest honest suite that load cannot cross it.
const PER_FILE_TIMEOUT_MS = 600_000;

// A daemon a suite starts does not fetch the live canonical set from the broker: the self-feed is off in this
// gate unless a suite turns it on for its own nodes (canonical-self-feed.test.mjs points it at a local feed).
if (process.env.XMBL_SELF_FEED_MS === undefined) process.env.XMBL_SELF_FEED_MS = '0';

// A node a suite starts does not announce itself or listen on mDNS (@xmbl/networking mdnsEnabled): on a machine that
// runs a live node, LAN discovery joins the suite's nodes to the live mesh. A suite that needs a second node dials it.
if (process.env.XMBL_MDNS === undefined) process.env.XMBL_MDNS = '0';

function findTests(dir) {
  const out = [];
  let entries;
  try { entries = readdirSync(dir); } catch { return out; }
  for (const name of entries) {
    // `__tests__` is the JEST convention, and a jest suite cannot be run by plain `node` — it would fail on
    // the first `describe`. Those packages (cli, desktop-app) each carry a `jest-suite.test.mjs` wrapper that
    // runs the real jest process and exits with its status, so the suite IS in this gate; it just enters
    // through one door instead of eleven. Skipping the directory here is what stops the runner double-counting
    // those files as failures (B4).
    if (name === 'node_modules' || name === '.git' || name === 'target' || name === '__tests__') continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...findTests(p));
    else if (/\.test\.(mjs|js)$/.test(name)) out.push(p);
  }
  return out;
}

const dirs = process.argv.slice(2);
if (dirs.length === 0) {
  console.error('usage: run-node-tests.mjs <dir> [<dir> ...]');
  process.exit(2);
}

// Genuine coverage: a dir with 0 test files contributes 0/0 and would otherwise be
// invisible in a "N/N passed" line, overstating how much is actually covered. List those
// dirs loudly so the gap is legible. They do not fail the build — the missing suites are
// tracked as open gates in MAINNET-GATES.md, not regressions — but they must not hide.
const empty = dirs.filter((d) => findTests(d).length === 0);
if (empty.length) {
  console.log('⚠ NO TEST FILES (tracked as open gates in MAINNET-GATES.md):');
  for (const d of empty) console.log('    ' + d);
  console.log('');
}

let files = dirs.flatMap(findTests).sort();

// SHARDING. XMBL_TEST_SHARD=i/n runs only shard i of n, so CI spreads the files over n runners. Files are
// dealt longest-first to the least-loaded shard, weighted by scripts/test-timings.json (ms per file, measured);
// a file missing from it weighs 2 s. Every file lands in exactly one shard, whatever the weights say.
if (process.env.XMBL_TEST_SHARD) {
  const [i, n] = process.env.XMBL_TEST_SHARD.split('/').map(Number);
  if (!(n >= 1 && i >= 1 && i <= n)) { console.error(`bad XMBL_TEST_SHARD=${process.env.XMBL_TEST_SHARD} (want i/n)`); process.exit(2); }
  let w = {};
  try { w = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'test-timings.json'), 'utf8')); } catch {}
  const bins = Array.from({ length: n }, () => ({ load: 0, files: [] }));
  for (const f of [...files].sort((a, b) => (w[b] ?? 2000) - (w[a] ?? 2000) || (a < b ? -1 : 1))) {
    const bin = bins.reduce((m, b) => (b.load < m.load ? b : m));
    bin.files.push(f); bin.load += w[f] ?? 2000;
  }
  files = bins[i - 1].files.sort();
  console.log(`shard ${i}/${n}: ${files.length} files, ~${(bins[i - 1].load / 1000).toFixed(0)}s of measured suite time`);
}
if (files.length === 0) {
  console.log('no test files found — nothing to run');
  process.exit(0);
}

// Files run CONCURRENTLY, XMBL_TEST_JOBS at a time (default: one per CPU). Each file's output is buffered and
// printed whole when it finishes, so logs stay readable. The slowest files are listed at the end: that list is
// the performance budget, and a suite near the top of it is the one to make faster.
const JOBS = Math.max(1, Number(process.env.XMBL_TEST_JOBS) || availableParallelism());

function runFile(f) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const child = spawn(process.execPath, [f], { stdio: ['ignore', 'pipe', 'pipe'] });
    const chunks = [];
    child.stdout.on('data', (d) => chunks.push(d));
    child.stderr.on('data', (d) => chunks.push(d));
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, PER_FILE_TIMEOUT_MS);
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ f, code, signal, timedOut, ms: Date.now() - t0, out: Buffer.concat(chunks).toString() });
    });
  });
}

const t0 = Date.now();
const results = [];
let next = 0;
async function worker() {
  while (next < files.length) {
    const r = await runFile(files[next++]);
    results.push(r);
    process.stdout.write(r.out);
    const ok = r.code === 0 && !r.timedOut;
    console.log(`${ok ? '✓' : '✗'} ${r.f} (${(r.ms / 1000).toFixed(1)}s)${ok ? '' : ' — ' + (r.timedOut ? 'TIMEOUT' : r.signal ? 'signal ' + r.signal : 'exit ' + r.code)}`);
  }
}
await Promise.all(Array.from({ length: Math.min(JOBS, files.length) }, worker));

const failed = results.filter((r) => !(r.code === 0 && !r.timedOut));
console.log(`\nslowest files:`);
for (const r of [...results].sort((a, b) => b.ms - a.ms).slice(0, 10)) console.log(`  ${(r.ms / 1000).toFixed(1).padStart(6)}s  ${r.f}`);
for (const r of failed) console.error(`\n✗ ${r.f} — ${r.timedOut ? 'TIMEOUT' : r.signal ? 'signal ' + r.signal : 'exit ' + r.code}`);
console.log(`\nprotocol suites: ${files.length - failed.length}/${files.length} passed in ${((Date.now() - t0) / 1000).toFixed(1)}s (${JOBS} jobs)`);
process.exit(failed.length === 0 ? 0 : 1);
