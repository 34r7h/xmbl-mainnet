// The JS half of tests/js_delegation.rs: one JSON request per stdin line, one JSON answer per stdout line, through the
// JS node's own delegation code (delegation.js mint* / signAction / verifyChain, attestation.js snpVerifier).
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const D = await import(join(root, 'packages/identity/src/delegation.js'));
const { snpVerifier } = await import(join(root, 'packages/identity/src/attestation.js'));
const MAYO = await import(join(root, 'packages/identity/src/signer.js'));

// the fake signer of delegation.test.mjs, as it is there
const fakeSigner = {
  async sign(message, sk) {
    const seed = String(sk).slice(2);
    return 'sig:' + createHash('sha256').update(seed + '|' + message).digest('hex');
  },
  async verify(message, sig, pub) {
    const seed = Buffer.from(String(pub), 'base64').toString().slice(2);
    return sig === 'sig:' + createHash('sha256').update(seed + '|' + message).digest('hex');
  },
};
const signerOf = (name) => (name === 'mayo' ? { sign: MAYO.sign, verify: MAYO.verify } : fakeSigner);

const ops = {
  async mint(r) {
    const S = { signer: signerOf(r.signer) };
    const grant = await D.mintGrant(r.root, r.grant, S);
    const token = await D.mintZspToken(r.coord, { ...r.token, grant }, S);
    const { sig, nonce } = await D.signAction(r.agent, { token, action: r.action, args: r.args, nonce: r.nonce }, S);
    return { grant, token, actionSig: sig, nonce, grantHash: D.grantHash(grant), tokenHash: D.tokenHash(token) };
  },
  hashes(r) { return { grantHash: D.grantHash(r.grant), tokenHash: D.tokenHash(r.token) }; },
  async verify(r) {
    const p = r.policy;
    const revoked = new Set(p.revoked || []);
    const policy = {
      rootAddress: p.rootAddress, now: p.now, requireAttestation: p.requireAttestation,
      isRevoked: p.revoked ? (h) => revoked.has(h) : undefined, signer: signerOf(p.signer),
    };
    if ('aud' in p) policy.aud = p.aud;
    if (p.snp) policy.attestationVerifier = snpVerifier({ trustedArks: p.snp.arks, measurements: p.snp.measurements });
    try { return { decision: await D.verifyChain(r.pres, policy) }; }
    catch (e) { return { threw: String(e && e.message) }; }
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
