// The JS half of tests/js_bfv.rs: one JSON request per stdin line, one JSON answer per stdout line, through the
// identity package's own bfv.js, its `randomBytes` drawn from the seeded stream the Rust side draws from.
import { register } from 'node:module';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

register('./seeded_hooks.mjs', import.meta.url);
const { seededStream } = await import('./seeded_crypto.mjs');
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const B = await import(join(root, 'packages/identity/src/bfv.js'));

const P = (poly) => poly.map((x) => x.toString(16));
const U = (hex) => hex.map((x) => BigInt('0x' + x));
const C = (ct) => ct.c.map(P);
const ct = (c) => ({ c: c.map(U) });
const rlk = (r) => r.map(({ b, a }) => ({ b: U(b), a: U(a) }));
const seeded = (seed, f) => { globalThis.__xmblEntropy = seededStream(seed); try { return f(); } finally { globalThis.__xmblEntropy = undefined; } };

const ops = {
  keygen: (r) => seeded(r.seed, () => {
    const k = B.keyGen();
    return { sk: P(k.sk.s), pk: { b: P(k.pk.b), a: P(k.pk.a) }, rlk: k.rlk.map(({ b, a }) => ({ b: P(b), a: P(a) })) };
  }),
  encrypt: (r) => seeded(r.seed, () => {
    const pk = { b: U(r.pk.b), a: U(r.pk.a) };
    const vals = r.values.map((v) => BigInt(v));
    return { ct: C(r.batch ? B.encryptVec(pk, vals) : B.encryptInt(pk, vals[0])) };
  }),
  decrypt(r) {
    const sk = { s: U(r.sk) }, c = ct(r.ct);
    const values = r.batch ? B.decryptVec(sk, c) : [B.decryptInt(sk, c)];
    return { values: values.map(String), raw: P(B.decrypt(sk, c)), budget: B.noiseBudget(sk, c) };
  },
  ops(r) {
    const x = ct(r.x), y = ct(r.y), m = U(r.m);
    return {
      add: C(B.addCipher(x, y)), sub: C(B.subCipher(x, y)), addPlain: C(B.addPlain(x, m)), mulPlain: C(B.mulPlain(x, m)),
      mul: C(B.mulCipher(x, y, rlk(r.rlk))), mul3: C(B.mulCipher(x, y)),
      recompose: P(B.recompose(B.decompose(x.c[0]))), encodeBatch: P(B.encodeBatch(r.values.map((v) => BigInt(v)))),
      decodeBatch: B.decodeBatch(m).map(String), serialize: (({ parts, data }) => ({ parts, data: P(data) }))(B.serialize(x)),
    };
  },
};

const rl = createInterface({ input: process.stdin });
console.log(JSON.stringify({ ready: true }));
for await (const line of rl) {
  const req = JSON.parse(line);
  try { console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) })); }
  catch (e) { console.log(JSON.stringify({ id: req.id, ok: false, error: e.message })); }
}
process.exit(0);
