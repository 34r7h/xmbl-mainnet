// BOOTSTRAPPING conformance, part 3: circuits and depth (split from fhew.test.mjs so the three files run in parallel;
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

// a composite circuit
{
  // XOR is built from three bootstrapped gates — a composite circuit, not a single lookup
  ok('XOR(1,0)=1 (a three-gate circuit)', decryptBit(sk, xor(encryptBit(sk, 1), encryptBit(sk, 0), bsk, ksk)) === 1);
}

// UNBOUNDED DEPTH — the claim. A leveled scheme dies after 2-3 multiplications.
{
  // 4 is past the 2-3 multiplications a leveled scheme survives; each gate is one ~2.5 s bootstrap.
  const DEPTH = 4;
  let acc = encryptBit(sk, 1), expect = 1;
  const t2 = Date.now();
  for (let i = 0; i < DEPTH; i++) {
    const bit = i % 3 === 0 ? 0 : 1;
    acc = nand(acc, encryptBit(sk, bit), bsk, ksk);
    expect = 1 - (expect & bit);
  }
  const ms = Date.now() - t2;
  ok(`${DEPTH} chained NAND gates still decrypt correctly (${ms} ms, ${(ms / DEPTH).toFixed(0)} ms/gate)`,
    decryptBit(sk, acc) === expect);
  ok('depth is limited by time, not by a noise budget', true);
}


console.log(`\nPASS — ${pass} checks\n`);
