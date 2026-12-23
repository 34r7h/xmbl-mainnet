// The JS half of tests/js_cubic_sig.rs: one JSON request per stdin line, one JSON answer per stdout line, through
// the identity package's own cubic-sig.js, curve-source.js and signer.js, `randomBytes` drawn from the seeded
// stream the Rust side draws from. A BigInt travels as {"__bigint__": "<decimal>"} into JS and as hex out of it.
import { register } from 'node:module';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

register('./seeded_hooks.mjs', import.meta.url);
const { seededStream } = await import('./seeded_crypto.mjs');
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const S = await import(join(root, 'packages/identity/src/cubic-sig.js'));
const CS = await import(join(root, 'packages/identity/src/curve-source.js'));
const signer = await import(join(root, 'packages/identity/src/signer.js'));

const rv = (v) => {
  if (Array.isArray(v)) return v.map(rv);
  if (v && typeof v === 'object') {
    if (typeof v.__bigint__ === 'string') return BigInt(v.__bigint__);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, rv(x)]));
  }
  return v;
};
const H = (b) => b.toString(16);
const P = (p) => (p ? { x: H(p.x), y: H(p.y) } : null);
const big = (h) => (h.startsWith('-') ? -BigInt('0x' + h.slice(1)) : BigInt('0x' + h));
const sigIn = (s) => ({ R: { x: big(s.Rx), y: big(s.Ry) }, s: big(s.s), e: big(s.e) });
const sigOut = (s) => ({ Rx: H(s.R.x), Ry: H(s.R.y), s: H(s.s), e: H(s.e) });
const pkIn = (p) => ({ x: big(p.x), y: big(p.y) });
const msg = (r) => Buffer.from(r.msgHex, 'hex');
const seeded = async (seed, f) => { globalThis.__xmblEntropy = seededStream(seed); try { return await f(); } finally { globalThis.__xmblEntropy = undefined; } };
const tryOr = (f) => { try { return f(); } catch (e) { return { error: e.message }; } };
const ctxOf = (r) => (r.ctx === undefined ? undefined : rv(r.ctx));

const ops = {
  keygen: (r) => seeded(r.seed, () => { const { sk, pk } = S.keyGen(); return { sk: H(sk), pk: P(pk) }; }),
  sign: (r) => seeded(r.seed, () => tryOr(() => sigOut(S.sign(msg(r), big(r.sk), pkIn(r.pk), ctxOf(r))))),
  verify: (r) => {
    const sig = sigIn(r.sig), pk = pkIn(r.pk), ctx = ctxOf(r);
    const ok = tryOr(() => ({ ok: S.verify(msg(r), sig, pk, ctx) }));
    const detail = tryOr(() => { const d = S.verifyDetail(msg(r), sig, pk, ctx); return { ok: d.ok, e: H(d.e), lhs: P(d.lhs), rhs: P(d.rhs) }; });
    const normal = tryOr(() => { const n = S.planeNormal(ctx); return { n: [H(n.nx), H(n.ny), H(n.nz)] }; });
    return { verify: ok, detail, normal };
  },
  ser: (r) => ({ sig: S.serializeSignature(sigIn(r.sig)), pk: S.serializePublicKey(pkIn(r.pk)), sk: S.serializePrivateKey(big(r.sk)) }),
  de: (r) => ({
    sig: tryOr(() => sigOut(S.deserializeSignature(r.sig))),
    pk: tryOr(() => P(S.deserializePublicKey(r.pk))),
    sk: tryOr(() => ({ sk: H(S.deserializePrivateKey(r.sk)) })),
  }),
  signer: (r) => seeded(r.seed, async () => {
    const opts = { scheme: 'cubic' };
    if (r.ctx !== undefined) opts.cubeContext = rv(r.ctx);
    if (r.pk) opts.pk = pkIn(r.pk);
    try { return { sig: await signer.sign(msg(r), r.sk, opts) }; } catch (e) { return { error: e.message }; }
  }),
  signerVerify: async (r) => {
    const opts = { scheme: 'cubic' };
    if (r.ctx !== undefined) opts.cubeContext = rv(r.ctx);
    try { return { valid: await signer.verify(msg(r), r.sig, r.pk, opts) }; } catch (e) { return { error: e.message }; }
  },
  curve: (r) => {
    const req = rv(r.req), src = new CS.CubicCurveSource();
    const block = tryOr(() => { const b = src.getCurveParams(req); const { a, b: bb } = CS.CubicCurveSource.unpackParams(b); return { block: Buffer.from(b).toString('hex'), a: H(a), b: H(bb) }; });
    const trace = tryOr(() => {
      const d = src.describeDerivation(req);
      return {
        p: H(d.p), canonical: d.canonical, d12: d.d12.map(H), d13: d.d13.map(H), normal: [H(d.normal.nx), H(d.normal.ny), H(d.normal.nz)],
        seed: H(d.seed), a: H(d.a), b: H(d.b), delta: H(d.delta), nonSingular: d.nonSingular, attempts: d.attempts,
        point: d.point ? [H(d.point.x), H(d.point.y)] : null, pointOnCurve: d.pointOnCurve,
      };
    });
    const canonical = tryOr(() => ({ canonical: CS.canonicalizeRequest(req) }));
    return { block, trace, canonical, describe: src.describe() };
  },
  rank: (r) => ({ rank: CS.matrixRankModP(r.rows.map((row) => row.map(BigInt)), BigInt(r.p)) }),
  field: (r) => {
    const F = new CS.CubicField(BigInt(r.p));
    const args = r.args.map(([t, v]) => (t === 'b' ? BigInt(v) : t === 'h' ? Buffer.from(v, 'hex') : v));
    return {
      sqrt: r.ns.map((n) => { const x = F.sqrt(BigInt(n)); return x === null ? null : H(x); }),
      inv: r.ns.map((n) => H(F.inv(BigInt(n)))),
      pow: r.ns.map((n) => H(F.pow(BigInt(n), BigInt(r.e)))),
      hash: H(F.hashToField(...args)),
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
