// `node:crypto` with `randomBytes` drawn from globalThis.__xmblEntropy when a harness sets it (see seeded_hooks.mjs).
import * as real from 'node:crypto';
export * from 'node:crypto';
export default real.default;
export function randomBytes(n, cb) {
  const b = globalThis.__xmblEntropy ? globalThis.__xmblEntropy(n) : real.randomBytes(n);
  if (cb) { cb(null, b); return undefined; }
  return b;
}
/** The shared seeded stream: SHA-256(seed ‖ u32be(counter)) blocks, consumed in order across calls. */
export function seededStream(seedHex) {
  const seed = Buffer.from(seedHex, 'hex');
  let ctr = 0, buf = Buffer.alloc(0);
  return (n) => {
    if (buf.length < n) {
      const parts = [buf];
      for (let have = buf.length; have < n; have += 32) {
        const c = Buffer.alloc(4); c.writeUInt32BE(ctr++);
        parts.push(real.createHash('sha256').update(seed).update(c).digest());
      }
      buf = Buffer.concat(parts);
    }
    const out = Buffer.from(buf.subarray(0, n));
    buf = buf.subarray(n);
    return out;
  };
}
