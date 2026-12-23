// The JS half of tests/js_cubic_lwe.rs: one JSON request per stdin line, one JSON answer per stdout line, through
// the identity package's own cubic-lwe.js, its `randomBytes` drawn from the seeded stream the Rust side draws from.
// Residues travel as decimal strings.
import { register } from 'node:module';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

register('./seeded_hooks.mjs', import.meta.url);
const { seededStream } = await import('./seeded_crypto.mjs');
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const L = await import(join(root, 'packages/identity/src/cubic-lwe.js'));

const S = (v) => v.map(String);
const C = (c) => ({ u: S(c.u), v: String(c.v) });
const uc = (c) => ({ u: c.u.map(BigInt), v: BigInt(c.v) });
const D = (d) => ({ bit: d.bit, d: String(d.d), half: String(d.half), distToZero: String(d.distToZero), distToHalf: String(d.distToHalf) });
const seeded = (seed, f) => { globalThis.__xmblEntropy = seededStream(seed); try { return f(); } finally { globalThis.__xmblEntropy = undefined; } };
const skOf = (r) => ({ s: r.s.map(BigInt), n: r.s.length, q: BigInt(r.q) });

const ops = {
  run: (r) => seeded(r.seed, () => {
    const { sk, pk } = L.keyGen({ n: r.n, q: BigInt(r.q) });
    const cts = r.bits.map((b) => L.encryptBit(pk, b));
    const { ciphertext, sharedSecret } = L.encapsulate(pk, { secretBits: r.secretBits });
    return {
      s: S(sk.s), A: pk.A.map(S), b: S(pk.b), cts: cts.map(C), details: cts.map((c) => D(L.decryptBitDetail(sk, c))),
      bits: cts.map((c) => L.decryptBit(sk, c)), sum: C(L.addCiphertexts(cts[0], cts[1], BigInt(r.q))),
      kem: ciphertext.map(C), shared: sharedSecret.toString('hex'), decap: L.decapsulate(sk, ciphertext).toString('hex'),
      ternary: S(L.sampleTernary(9, BigInt(r.q))), uniform: S(L.sampleUniform(9, BigInt(r.q))),
    };
  }),
  decrypt: (r) => {
    const sk = skOf(r), cts = r.cts.map(uc);
    return { bits: cts.map((c) => L.decryptBit(sk, c)), details: cts.map((c) => D(L.decryptBitDetail(sk, c))), decap: L.decapsulate(sk, cts).toString('hex') };
  },
  encrypt: (r) => {
    const pk = { A: r.A.map((row) => row.map(BigInt)), b: r.b.map(BigInt), n: r.b.length, q: BigInt(r.q) };
    const { ciphertext, sharedSecret } = L.encapsulate(pk, { secretBits: r.secretBits });
    return { cts: r.bits.map((b) => C(L.encryptBit(pk, b))), kem: ciphertext.map(C), shared: sharedSecret.toString('hex') };
  },
  add: (r) => { try { return { sum: C(L.addCiphertexts(uc(r.a), uc(r.b), BigInt(r.q))) }; } catch (e) { return { error: e.message }; } },
};

const rl = createInterface({ input: process.stdin });
console.log(JSON.stringify({ ready: true }));
for await (const line of rl) {
  const req = JSON.parse(line);
  try { console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) })); }
  catch (e) { console.log(JSON.stringify({ id: req.id, ok: false, error: e.message })); }
}
process.exit(0);
