// The JS half of tests/js_settlement.rs: one JSON request per stdin line, one JSON answer per stdout line, through
// the JS node's own settlement code (settlement.js releaseAndSign / verifyRelease / chainAddress, seal.js), whose
// `randomBytes` is drawn from the seeded stream the Rust side draws from when a request names a seed.
import { register } from 'node:module';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

register('./seeded_hooks.mjs', import.meta.url);
const { seededStream } = await import('./seeded_crypto.mjs');
const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { releaseAndSign, verifyRelease, chainAddress, sealChainKey } = await import(join(root, 'packages/identity/src/settlement.js'));
const { sealSecret, sealKeyPair, openSecret } = await import(join(root, 'packages/identity/src/seal.js'));

let key = null;
const ops = {
  keygen() {
    key = sealKeyPair();
    return { pk: { A: key.pk.A.map((r) => r.map(Number)), b: key.pk.b.map(Number), n: key.pk.n, q: { __bigint__: key.pk.q.toString() } }, s: key.sk.s.map(Number) };
  },
  release({ chain, envelope, payload }) {
    const r = releaseAndSign(chain, key.sk, envelope, payload);
    return { address: r.address, publicKey: r.publicKey, signature: r.signature, digest: r.digest, verified: verifyRelease(chain, payload, r.signature, r.publicKey) };
  },
  verify({ chain, payload, signature, publicKey }) { return { verified: verifyRelease(chain, payload, signature, publicKey) }; },
  sealChain({ chain, receiver, authorization }) { return sealChainKey(chain, key.pk, receiver, authorization); },
  openWith({ s, q, envelope }) {
    try { return { plaintext: openSecret({ s: s.map(BigInt), q: BigInt(q) }, envelope).toString('hex') }; } catch (e) { return { error: e.message }; }
  },
  sealSeeded({ seed, n, secret, receiver, meta, allowWeak }) {
    globalThis.__xmblEntropy = seededStream(seed);
    try {
      const kp = sealKeyPair({ n });
      try { return { envelope: sealSecret(kp.pk, Buffer.from(secret, 'hex'), { receiver, meta, allowWeak }) }; }
      catch (e) { return { error: e.message }; }
    } finally { globalThis.__xmblEntropy = undefined; }
  },
  open({ envelope }) {
    try { return { plaintext: openSecret(key.sk, envelope).toString('hex') }; } catch (e) { return { error: e.message }; }
  },
  seal({ secret, receiver, meta }) { return { envelope: sealSecret(key.pk, Buffer.from(secret, 'hex'), { receiver, meta }) }; },
  address({ chain, publicKey }) { return { address: chainAddress(chain, publicKey) }; },
};

const rl = createInterface({ input: process.stdin });
console.log(JSON.stringify({ ready: true }));
for await (const line of rl) {
  const req = JSON.parse(line);
  try { console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) })); }
  catch (e) { console.log(JSON.stringify({ id: req.id, ok: false, error: e.message })); }
}
