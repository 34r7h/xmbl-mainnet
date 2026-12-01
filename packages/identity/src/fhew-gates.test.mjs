// BOOTSTRAPPING conformance, part 2: the gates (split from fhew.test.mjs so the three files run in parallel;
// each pays its own ~10 s keyGen instead of one file paying ~60 s in a row).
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

// NAND is functionally complete: this one gate plus bootstrapping is a universal evaluator
{
  let all = true;
  for (const [x, y, want] of [[0, 0, 1], [0, 1, 1], [1, 0, 1], [1, 1, 0]]) {
    if (decryptBit(sk, nand(encryptBit(sk, x), encryptBit(sk, y), bsk, ksk)) !== want) all = false;
  }
  ok('NAND truth table over ciphertext (4/4)', all);
}

// the other gates
{
  ok('NOT is free (no bootstrap) and correct', decryptBit(sk, not(encryptBit(sk, 1))) === 0 && decryptBit(sk, not(encryptBit(sk, 0))) === 1);
  ok('AND(1,1)=1 and AND(1,0)=0', decryptBit(sk, and(encryptBit(sk, 1), encryptBit(sk, 1), bsk, ksk)) === 1
    && decryptBit(sk, and(encryptBit(sk, 1), encryptBit(sk, 0), bsk, ksk)) === 0);
  ok('OR(0,1)=1 and OR(0,0)=0', decryptBit(sk, or(encryptBit(sk, 0), encryptBit(sk, 1), bsk, ksk)) === 1
    && decryptBit(sk, or(encryptBit(sk, 0), encryptBit(sk, 0), bsk, ksk)) === 0);
  ok('OR(1,1)=1', decryptBit(sk, or(encryptBit(sk, 1), encryptBit(sk, 1), bsk, ksk)) === 1);
}


console.log(`\nPASS — ${pass} checks\n`);
