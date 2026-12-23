// The JS half of tests/js_fhew.rs: one JSON request per stdin line, one JSON answer per stdout line, through the
// identity package's own fhew.js, its `randomBytes` drawn from the seeded stream the Rust side draws from.
import { register } from 'node:module';
import { createInterface } from 'node:readline';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

register('./seeded_hooks.mjs', import.meta.url);
const { seededStream } = await import('./seeded_crypto.mjs');
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const F = await import(join(root, 'packages/identity/src/fhew.js'));

// A digest of integer vectors: SHA-256 over each value as u32 little-endian, in order.
const digest = (vecs) => {
  const h = createHash('sha256');
  for (const v of vecs) { const b = Buffer.alloc(4 * v.length); v.forEach((x, i) => b.writeUInt32LE(x, i * 4)); h.update(b); }
  return h.digest('hex');
};
const L = (ct) => ({ a: Array.from(ct.a), b: ct.b });
const ul = (c) => ({ a: Int32Array.from(c.a), b: c.b });
const seeded = (seed, f) => { globalThis.__xmblEntropy = seededStream(seed); try { return f(); } finally { globalThis.__xmblEntropy = undefined; } };

const ops = {
  // keyGen, then bit encryptions and every gate, all from one seeded stream.
  run: (r) => seeded(r.seed, () => {
    const k = F.keyGen();
    const cts = r.bits.map((b) => F.encryptBit(k.sk, b));
    const [c0, c1, c2, c3, c4] = cts;
    const gates = {
      nand: F.nand(c0, c1, k.bsk, k.ksk), and: F.and(c1, c2, k.bsk, k.ksk), or: F.or(c0, c3, k.bsk, k.ksk),
      xor: F.xor(c2, c4, k.bsk, k.ksk), not: F.not(c1), refresh: F.refresh(c1, k.bsk, k.ksk),
    };
    const out = {};
    for (const [g, ct] of Object.entries(gates)) out[g] = { ...L(ct), bit: F.decryptBit(k.sk, ct), margin: F.noiseMargin(k.sk, ct) };
    return {
      sk: Array.from(k.sk), z: digest([k.z]),
      bsk: digest(k.bsk.flatMap((rows) => rows.flatMap(({ A, B }) => [A, B]))),
      ksk: digest(k.ksk.flatMap((row) => row.flatMap(({ a, b }) => [a, [b]]))),
      cts: cts.map((ct) => ({ ...L(ct), bit: F.decryptBit(k.sk, ct), margin: F.noiseMargin(k.sk, ct) })),
      gates: out,
    };
  }),
  encrypt: (r) => ({ cts: r.bits.map((b) => L(F.encryptBit(Int32Array.from(r.sk), b))) }),
  decrypt: (r) => {
    const sk = Int32Array.from(r.sk);
    return { bits: r.cts.map((c) => F.decryptBit(sk, ul(c))), margins: r.cts.map((c) => F.noiseMargin(sk, ul(c))) };
  },
  params: () => ({ params: F.params() }),
};

const rl = createInterface({ input: process.stdin });
console.log(JSON.stringify({ ready: true }));
for await (const line of rl) {
  const req = JSON.parse(line);
  try { console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) })); }
  catch (e) { console.log(JSON.stringify({ id: req.id, ok: false, error: e.message })); }
}
process.exit(0);
