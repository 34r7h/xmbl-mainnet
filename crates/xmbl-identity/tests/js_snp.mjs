// The JS half of tests/js_snp.rs: one JSON request per stdin line, one JSON answer per stdout line, through the JS
// node's own attestation code (attestation.js snpVerifier / releaseKeyToAttested / openAttestedKey).
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createPrivateKey } from 'node:crypto';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { snpVerifier, releaseKeyToAttested, openAttestedKey } = await import(join(root, 'packages/identity/src/attestation.js'));

const verifier = ({ arks, policy, now }) => snpVerifier({ trustedArks: arks, ...policy, now: () => new Date(now) });
const x25519 = (hex) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'pkcs8' });

const ops = {
  async verify(r) {
    const v = await verifier(r).verify(r.tee, r.bind === undefined ? {} : { bind: r.bind });
    return { attested: v.attested, reason: v.reason ?? null, claims: v.claims ?? null };
  },
  async release(r) {
    try {
      const s = await releaseKeyToAttested(Buffer.from(r.secret, 'hex'), r.tee, { verifier: verifier(r), recipientPub: r.recipientPub, nonce: r.nonce });
      return { sealed: s };
    } catch (e) { return { error: e.message }; }
  },
  open(r) {
    try { return { secret: openAttestedKey(r.sealed, x25519(r.vmPriv), r.recipientPub).toString('hex') }; }
    catch (e) { return { error: e.message }; }
  },
};

const rl = createInterface({ input: process.stdin });
console.log(JSON.stringify({ ready: true }));
for await (const line of rl) {
  const req = JSON.parse(line);
  try { console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) })); }
  catch (e) { console.log(JSON.stringify({ id: req.id, ok: false, error: e.message })); }
}
