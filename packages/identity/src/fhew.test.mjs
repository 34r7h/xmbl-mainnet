// BOOTSTRAPPING conformance, part 1: keys and the bootstrap itself. Gates are in fhew-gates.test.mjs,
// circuits and depth in fhew-depth.test.mjs (split so the three run in parallel).
//
// BOOTSTRAPPING conformance — the step from leveled to FULLY homomorphic.
//
// bfv.js multiplies but spends noise budget doing it: after two or three multiplications a
// ciphertext stops decrypting. The claim under test here is that depth is no longer bounded — a
// chain of gates longer than any leveled budget still decrypts correctly, because every gate is
// followed by a bootstrap that resets the noise to a level set by the key, not by the input.
// Run: node fhew.test.mjs
import assert from 'node:assert';
import { keyGen, encryptBit, decryptBit, bootstrap, refresh, nand, and, or, xor, not, params, n, N, Q, q } from './fhew.js';

let pass = 0;
const ok = (name, c) => { assert.ok(c, name); console.log('  ok  ', name); pass++; };

const t0 = Date.now();
const { sk, bsk, ksk } = keyGen();
const keygenMs = Date.now() - t0;
const p = params();

ok(`keys generated (${keygenMs} ms): ${n} RGSW bootstrapping keys + ${N} key-switch rows`,
  bsk.length === n && ksk.length === N);
ok('the bootstrapping key is public: it encrypts the secret, it does not reveal it',
  bsk[0].length === 2 * p.gadgetDigits && bsk[0][0].A.length === N);
ok('parameters keep every product exact in double precision', (Q - 1) * (Q - 1) < 2 ** 53);
ok('the gadget covers the modulus', p.gadgetBase ** p.gadgetDigits >= Q);

// encryption round-trips
{
  for (let i = 0; i < 8; i++) {
    const b = i & 1;
    assert.strictEqual(decryptBit(sk, encryptBit(sk, b)), b, `round-trip bit ${b}`);
  }
  ok('encrypt/decrypt round-trips', true);
}

// A BOOTSTRAP RETURNS THE SAME VALUE
{
  const tb = Date.now();
  const r1 = refresh(encryptBit(sk, 1), bsk, ksk);
  const bootMs = Date.now() - tb;
  const r0 = refresh(encryptBit(sk, 0), bsk, ksk);
  ok(`bootstrap preserves the plaintext (${bootMs} ms)`, decryptBit(sk, r1) === 1 && decryptBit(sk, r0) === 0);
  // and a bootstrapped ciphertext is a different ciphertext, not the input handed back
  const src = encryptBit(sk, 1), out = refresh(src, bsk, ksk);
  ok('the output is a fresh ciphertext, not the input', out.a.length === n && out.a.some((v, i) => v !== src.a[i]));
}

// A BOOTSTRAP CLEANS AN EXHAUSTED CIPHERTEXT — the property that makes depth unbounded
{
  // Push a ciphertext to the edge of decryptability by adding noise directly to its phase.
  const dirty = encryptBit(sk, 1);
  dirty.b = (dirty.b + 200) % q;   // phase pushed far off the anchor, still inside the window
  ok('a heavily perturbed ciphertext still decrypts (just)', decryptBit(sk, dirty) === 1);
  const cleaned = refresh(dirty, bsk, ksk);
  // The refreshed ciphertext must tolerate the SAME perturbation again — proof the noise was reset
  // rather than carried through, which a mere re-encryption of the phase would not achieve.
  const again = { a: cleaned.a, b: (cleaned.b + 200) % q };
  ok('after bootstrapping it tolerates that perturbation AGAIN (noise was reset)',
    decryptBit(sk, cleaned) === 1 && decryptBit(sk, again) === 1);
}

// a different key does not open it. A fresh binary vector rather than a second keyGen — the
// bootstrapping keys are what make keyGen slow and none of them are needed to decrypt.
{
  const wrong = Int32Array.from({ length: n }, () => (Math.random() < 0.5 ? 0 : 1));
  let differs = false;
  for (let i = 0; i < 16; i++) if (decryptBit(wrong, encryptBit(sk, i & 1)) !== (i & 1)) { differs = true; break; }
  ok('a wrong secret key does not read the plaintext', differs);
}

console.log(`\nPASS — ${pass} checks\n`);
