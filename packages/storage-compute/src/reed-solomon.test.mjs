// REED-SOLOMON: ANY m OF k+m SHARDS MAY BE LOST.
//
// sharding.js's XOR parity recovers one loss per parity group. reed-solomon.js is MDS over GF(256):
// any k surviving shards rebuild the data. Every recovery claim below is checked by BYTE COMPARISON
// against the original bytes / originally encoded shards, never by "it returned something".
//
// Random erasure sets come from a seeded PRNG. The seed is printed; rerun with RS_SEED=<n> to reproduce.
import { ReedSolomon, rsEncode, rsDecode } from './reed-solomon.js';

let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const throws = (fn, re) => { try { fn(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const same = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

const SEED = process.env.RS_SEED ? Number(process.env.RS_SEED) >>> 0 : (Math.random() * 2 ** 32) >>> 0;
console.log(`seed ${SEED}`);
// mulberry32
let st = SEED;
const rand = () => {
  st = (st + 0x6d2b79f5) >>> 0;
  let t = st;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const randInt = (n) => Math.floor(rand() * n);
const randBytes = (len) => { const b = Buffer.alloc(len); for (let i = 0; i < len; i++) b[i] = randInt(256); return b; };
const pickErasures = (n, count) => {
  const idx = [...Array(n).keys()];
  for (let i = n - 1; i > 0; i--) { const j = randInt(i + 1); [idx[i], idx[j]] = [idx[j], idx[i]]; }
  return idx.slice(0, count);
};
const erase = (shards, set) => shards.map((s, i) => (set.includes(i) ? null : s));
function* combos(n, r, start = 0, acc = []) {
  if (acc.length === r) { yield acc.slice(); return; }
  for (let i = start; i < n; i++) { acc.push(i); yield* combos(n, r, i + 1, acc); acc.pop(); }
}

// ── 0. PARAMETERS AND SHAPE ──
{
  ok('k=0 is refused', throws(() => new ReedSolomon(0, 3)));
  ok('m<0 is refused', throws(() => new ReedSolomon(4, -1)));
  ok('k+m=256 is refused', throws(() => new ReedSolomon(200, 56)));
  ok('non-integer k is refused', throws(() => new ReedSolomon(2.5, 1)));
  ok('k+m=255 is accepted', !throws(() => new ReedSolomon(200, 55)));

  const data = randBytes(1001);
  const enc = new ReedSolomon(6, 3).encode(data);
  ok('encode returns k, m, length, shardSize', enc.k === 6 && enc.m === 3 && enc.length === 1001 && enc.shardSize === Math.ceil(1001 / 6));
  ok('encode returns k+m shards, all shardSize bytes', enc.shards.length === 9 && enc.shards.every((s) => Buffer.isBuffer(s) && s.length === enc.shardSize));
  const padded = Buffer.alloc(6 * enc.shardSize); data.copy(padded);
  ok('SYSTEMATIC: data shards concatenated are the zero-padded input, byte for byte',
     same(Buffer.concat(enc.shards.slice(0, 6)), padded));
  ok('a Uint8Array input encodes identically to a Buffer',
     new ReedSolomon(6, 3).encode(new Uint8Array(data)).shards.every((s, i) => same(s, enc.shards[i])));
  ok('rsEncode/rsDecode round-trip', same(rsDecode(rsEncode(data, 6, 3)), data));
  const e2 = rsEncode(data, 6, 3); e2.shards[0] = null; e2.shards[4] = null; e2.shards[7] = null;
  ok('rsDecode recovers from nulls in the encoded object', same(rsDecode(e2), data));
  ok('a wrong-length shard array is refused', throws(() => new ReedSolomon(6, 3).decode(enc.shards.slice(0, 8), 1001)));
  ok('mismatched shard sizes are refused', throws(() => new ReedSolomon(6, 3).decode(enc.shards.map((s, i) => (i === 2 ? s.subarray(1) : s)), 1001)));
}

// ── 1. k=6,m=3: 1000 RANDOM ERASURE SETS OF EVERY SIZE 0..3, VARIED LENGTHS ──
{
  const rs = new ReedSolomon(6, 3);
  const lengths = [0, 1, 2, 5, 6, 7, 11, 12, 13, 97, 1000, 1001, 4099, 102400, 102401, 102403];
  for (let i = 0; i < 8; i++) lengths.push(randInt(20000));
  const pool = lengths.map((len) => { const d = randBytes(len); return { d, enc: rs.encode(d) }; });
  for (let size = 0; size <= 3; size++) {
    let good = 0, bad = 0, firstBad = '';
    for (let t = 0; t < 1000; t++) {
      // Every pool entry (incl. 0, 1 and ~100 KB) is hit many times; ordering is randomized.
      const { d, enc } = pool[t < pool.length ? t : randInt(pool.length)];
      const set = pickErasures(9, size);
      let out;
      try { out = rs.decode(erase(enc.shards, set), enc.length); } catch (e) { out = e; }
      if (Buffer.isBuffer(out) && same(out, d)) good++;
      else { bad++; if (!firstBad) firstBad = ` (first failure: len=${d.length} erased=[${set}] ${out instanceof Error ? out.message : 'wrong bytes'})`; }
    }
    ok(`k=6,m=3: ${size} erasures × 1000 random sets → byte-identical every time (${good}/1000)${firstBad}`, bad === 0);
  }
  // Exhaustive: every erasure subset of size 0..3 of 9 shards (proves the MDS property for this config).
  const { d, enc } = pool[lengths.indexOf(1001)];
  let total = 0, good = 0;
  for (let size = 0; size <= 3; size++) for (const set of combos(9, size)) {
    total++;
    try { if (same(rs.decode(erase(enc.shards, set), enc.length), d)) good++; } catch {}
  }
  ok(`k=6,m=3: EXHAUSTIVE — all ${total} erasure subsets of size 0..3 decode byte-identically (${good}/${total})`, good === total);
}

// ── 2. LOSING m+1 SHARDS IS REFUSED ──
{
  const rs = new ReedSolomon(6, 3);
  const enc = rs.encode(randBytes(5000));
  let refused = 0;
  for (let t = 0; t < 200; t++) {
    const set = pickErasures(9, 4);
    if (throws(() => rs.decode(erase(enc.shards, set), enc.length), /unrecoverable/)) refused++;
  }
  ok(`losing m+1=4 shards throws /unrecoverable/ (200/200 random sets: ${refused})`, refused === 200);
  ok('losing all 9 shards throws /unrecoverable/', throws(() => rs.decode(new Array(9).fill(null), 5000), /unrecoverable/));
  ok('reconstruct() with m+1 lost throws /unrecoverable/', throws(() => rs.reconstruct(erase(enc.shards, [0, 3, 6, 8])), /unrecoverable/));
  ok('undefined counts as missing too', throws(() => rs.decode(enc.shards.map((s, i) => (i < 4 ? undefined : s)), 5000), /unrecoverable/));
}

// ── 3. reconstruct() REGENERATES THE EXACT MISSING DATA AND PARITY SHARDS ──
{
  const rs = new ReedSolomon(6, 3);
  for (const len of [0, 1, 1001, 102401]) {
    const enc = rs.encode(randBytes(len));
    let good = 0;
    const T = 300;
    for (let t = 0; t < T; t++) {
      const set = pickErasures(9, 1 + randInt(3));
      const input = erase(enc.shards, set);
      const out = rs.reconstruct(input);
      const allMatch = out.length === 9 && out.every((s, i) => Buffer.isBuffer(s) && same(s, enc.shards[i]));
      const untouched = set.every((i) => input[i] === null);
      if (allMatch && untouched) good++;
    }
    ok(`len=${len}: reconstruct() rebuilds every shard byte-identical to the original encoding, input array untouched (${good}/${T})`, good === T);
  }
  const enc = rs.encode(randBytes(3000));
  const out = rs.reconstruct(erase(enc.shards, [6, 7, 8]));
  ok('losing ALL parity: reconstruct rebuilds the 3 parity shards exactly', [6, 7, 8].every((i) => same(out[i], enc.shards[i])));
  const out2 = rs.reconstruct(erase(enc.shards, [0, 1, 2]));
  ok('losing 3 data shards: reconstruct rebuilds them exactly', [0, 1, 2].every((i) => same(out2[i], enc.shards[i])));
}

// ── 4. EDGE CONFIGS ──
function edge(k, m, len, trials) {
  const rs = new ReedSolomon(k, m);
  const d = randBytes(len);
  const enc = rs.encode(d);
  let dec = 0, rec = 0;
  for (let t = 0; t < trials; t++) {
    const size = t === 0 ? m : randInt(m + 1);
    const set = pickErasures(k + m, size);
    const input = erase(enc.shards, set);
    try { if (same(rs.decode(input, enc.length), d)) dec++; } catch {}
    try { if (rs.reconstruct(input).every((s, i) => same(s, enc.shards[i]))) rec++; } catch {}
  }
  ok(`k=${k},m=${m} len=${len}: decode byte-identical under random ≤m erasures (${dec}/${trials})`, dec === trials);
  ok(`k=${k},m=${m} len=${len}: reconstruct byte-identical under random ≤m erasures (${rec}/${trials})`, rec === trials);
  ok(`k=${k},m=${m}: losing m+1 throws /unrecoverable/`,
     throws(() => rs.decode(erase(enc.shards, pickErasures(k + m, m + 1)), enc.length), /unrecoverable/));
  return { rs, d, enc };
}
{
  const a = edge(1, 0, 777, 5);
  ok('k=1,m=0: the single shard IS the data', same(a.enc.shards[0], a.d));
  const b = edge(1, 4, 777, 50);
  ok('k=1,m=4: every surviving shard alone recovers the data',
     [0, 1, 2, 3, 4].every((keep) => same(b.rs.decode(b.enc.shards.map((s, i) => (i === keep ? s : null)), 777), b.d)));
  edge(10, 4, 12345, 200);
  edge(1, 4, 0, 10);
  edge(10, 4, 1, 50);
  const big = edge(200, 55, 20011, 20);
  const allParityButData = big.enc.shards.map((s, i) => (i < 55 ? null : s));
  ok('k=200,m=55: losing the first 55 DATA shards still decodes byte-identically',
     same(big.rs.decode(allParityButData, 20011), big.d));
  ok('k=200,m=55: losing all 55 parity decodes byte-identically',
     same(big.rs.decode(big.enc.shards.map((s, i) => (i >= 200 ? null : s)), 20011), big.d));
}

// ── 5. THROUGHPUT: 8 MiB, k=6,m=3, 3 erasures ──
{
  const rs = new ReedSolomon(6, 3);
  const d = randBytes(8 * 1024 * 1024);
  const t0 = process.hrtime.bigint();
  const enc = rs.encode(d);
  const t1 = process.hrtime.bigint();
  const out = rs.decode(erase(enc.shards, [0, 2, 7]), enc.length);
  const t2 = process.hrtime.bigint();
  const encMs = Number(t1 - t0) / 1e6, decMs = Number(t2 - t1) / 1e6, totMs = encMs + decMs;
  const mb = d.length / (1024 * 1024);
  console.log(`8 MiB k=6,m=3 3 erasures: encode ${encMs.toFixed(1)} ms (${(mb / (encMs / 1000)).toFixed(1)} MB/s), decode ${decMs.toFixed(1)} ms (${(mb / (decMs / 1000)).toFixed(1)} MB/s), total ${totMs.toFixed(1)} ms (${(mb / (totMs / 1000)).toFixed(1)} MB/s)`);
  ok('8 MiB decoded with 3 erasures is byte-identical', same(out, d));
  ok(`8 MiB encode+decode under 5 s (${totMs.toFixed(0)} ms)`, totMs < 5000);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
