// The JS half of tests/js_mayo.rs: one JSON request per stdin line, one JSON answer per stdout line, through the
// JS node's own identity code (signer.js over the committed MAYO WASM artifact, Identity.deriveAddress, the
// agent keystore). Byte strings travel as base64.
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const { sign, verify } = await import(join(root, 'packages/identity/src/signer.js'));
const { Identity } = await import(join(root, 'packages/identity/src/identity.js'));
const ks = await import(join(root, 'packages/identity/src/agent-keystore.js'));

const bytes = (b64) => new Uint8Array(Buffer.from(b64, 'base64'));
const ops = {
  async keygen() {
    const id = await Identity.create();
    return { publicKey: id.publicKey, privateKey: id.privateKey, address: id.address };
  },
  async sign({ msg, sk }) { return { sig: await sign(bytes(msg), sk) }; },
  async verify({ msg, sig, pk }) { return { valid: await verify(bytes(msg), sig, pk) }; },
  // Transactions travel as JSON text, so the key order each side produced is the order the other side reads.
  async sign_tx({ tx, pk, sk }) { return { tx: JSON.stringify(await new Identity(pk, sk).signTransaction(JSON.parse(tx))) }; },
  async verify_tx({ tx, pk }) { return { valid: await Identity.verifyTransaction(JSON.parse(tx), pk) }; },
  async address({ pk }) { return { address: Identity.deriveAddress(pk) }; },
  async encrypt({ plaintext, master, agent_id }) {
    return { envelope: ks.encryptSecret(plaintext, Buffer.from(master, 'hex'), agent_id) };
  },
  async ensure_at_path({ path, master }) {
    const opts = { masterKey: Buffer.from(master, 'hex') };
    const rec = await ks.ensureIdentityAtPath(path, opts);
    const id = await ks.loadIdentityAtPath(path, opts);
    return { publicKey: id.publicKey, privateKey: id.privateKey, address: id.address, recordAddress: rec.address };
  },
};

console.log(JSON.stringify({ ready: true }));
for await (const line of createInterface({ input: process.stdin })) {
  let req;
  try { req = JSON.parse(line); } catch { continue; }
  try {
    console.log(JSON.stringify({ id: req.id, ok: true, ...(await ops[req.op](req)) }));
  } catch (e) {
    console.log(JSON.stringify({ id: req.id, ok: false, error: String(e?.message || e) }));
  }
}
