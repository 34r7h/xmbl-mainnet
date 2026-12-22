// The JS half of tests/js_settlement.rs: one JSON request per stdin line, one JSON answer per stdout line, through
// the JS node's own settlement code (settlement.js releaseAndSign / verifyRelease / chainAddress, seal.js).
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { releaseAndSign, verifyRelease, chainAddress } = await import(join(root, 'packages/identity/src/settlement.js'));
const { sealSecret, sealKeyPair, openSecret } = await import(join(root, 'packages/identity/src/seal.js'));

let key = null;
const ops = {
  keygen() {
    key = sealKeyPair();
    return { pk: { A: key.pk.A.map((r) => r.map(Number)), b: key.pk.b.map(Number), n: key.pk.n, q: { __bigint__: key.pk.q.toString() } }, s: key.sk.s.map(Number) };
  },
  release({ chain, envelope, payload }) {
    const r = releaseAndSign(chain, key.sk, envelope, payload);
    return { address: r.address, publicKey: r.publicKey, verified: verifyRelease(chain, payload, r.signature, r.publicKey) };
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
