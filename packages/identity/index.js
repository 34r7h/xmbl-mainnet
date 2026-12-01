export { MAYOWasm } from './src/wasm-wrapper.js';
export { Identity, signingMessage } from './src/identity.js';
export { KeyManager } from './src/key-manager.js';
export { batchSign, batchVerify } from './src/batch.js';
export { Signer, sign, verify, signTagged, SIGNER_SCHEME, verifyStats } from './src/signer.js';
export { CurveSource, CubicCurveSource, CubicField, canonicalizeRequest, matrixRankModP, CURVE_PARAM_BLOCK_SIZE, SECP256K1_P, SECP256K1_N } from './src/curve-source.js';
export { keyGen as cubicSigKeyGen, sign as cubicSigSign, verify as cubicSigVerify, verifyDetail as cubicSigVerifyDetail, planeNormal } from './src/cubic-sig.js';
export { keyGen as cubicLweKeyGen, encapsulate, decapsulate, encryptBit, decryptBit, decryptBitDetail, sampleTernary, addCiphertexts } from './src/cubic-lwe.js';
export {
  ensureAgentIdentity,
  loadAgentIdentity,
  ensureIdentityAtPath,
  loadIdentityAtPath,
  getPublicRecord,
  encryptSecret,
  decryptSecret,
  loadMasterKey,
} from './src/agent-keystore.js';
export {
  mintGrant,
  mintZspToken,
  signAction,
  verifyChain,
  grantHash,
  tokenHash,
  makeAuthorizer,
  RevocationSet,
  NonceRegistry,
  NO_ATTESTATION,
} from './src/delegation.js';
export { DurableNonceRegistry } from './src/durable-nonce-registry.js';
export { sealSecret, openSecret, sealKeyPair } from './src/seal.js';
// REMOTE ATTESTATION (P6): AMD SEV-SNP report verifier for verifyChain's attestationVerifier seam, and key release
// only to the X25519 key a verified report binds. Fails closed; TDX answers tdx-unsupported. ⛔ AUDIT gate.
export { snpVerifier, snpReportData, parseSnpReport, attestedKeyPair, keyReleaseBinding, releaseKeyToAttested, openAttestedKey } from './src/attestation.js';
// CHAIN-AGNOSTIC SETTLEMENT (operator, 2026-09-24): value stays under the control of KEYS and XMBL
// enforces who the key releases to, so one mechanism settles on Solana, EVM, Sui and Bitcoin with no
// per-chain consensus code and nothing for the settling chain to verify about XMBL.
export { sealChainKey, releaseAndSign, verifyRelease, chainAddress, CHAINS, SUPPORTED_CHAINS, base58, bech32 } from './src/settlement.js';
export { MAINNET_N } from './src/cubic-lwe.js';

// Leveled homomorphic encryption (BFV over Z_q[X]/(X^4096+1)) — ciphertexts ADD and MULTIPLY with
// no secret key, on integers mod 65537 rather than single bits. `cubic-lwe` remains the identity
// KEM and the sealing primitive at the cubic dimensions; this is a separate ring, because
// multiplication needs a power-of-two one. Namespaced `fhe*` so neither scheme shadows the other.
export {
  keyGen as fheKeyGen, encrypt as fheEncrypt, decrypt as fheDecrypt,
  encryptInt as fheEncryptInt, decryptInt as fheDecryptInt, encode as fheEncode, decode as fheDecode,
  addCipher as fheAdd, subCipher as fheSub, mulCipher as fheMul,
  addPlain as fheAddPlain, mulPlain as fheMulPlain, relinearize as fheRelinearize,
  serialize as fheSerialize, deserialize as fheDeserialize,
  noiseBudget as fheNoiseBudget, params as fheParams,
  encodeBatch as fheEncodeBatch, decodeBatch as fheDecodeBatch,
  encryptVec as fheEncryptVec, decryptVec as fheDecryptVec, SLOTS as FHE_SLOTS,
} from './src/bfv.js';

// BOOTSTRAPPING — the step from leveled to FULLY homomorphic. bfv spends noise budget on every
// multiplication and stops decrypting after two or three; these gates bootstrap after each one, so
// the noise is reset to a level set by the key rather than by the input and depth is unbounded.
// NAND is functionally complete, so `bootNand` plus refreshing is a universal homomorphic evaluator.
export {
  keyGen as bootKeyGen, encryptBit as bootEncryptBit, decryptBit as bootDecryptBit,
  bootstrap as bootBootstrap, refresh as bootRefresh,
  nand as bootNand, and as bootAnd, or as bootOr, xor as bootXor, not as bootNot,
  params as bootParams,
} from './src/fhew.js';

// THE VERSION OF THE CODE THIS PROCESS LOADED. Read once at import time from this package's own manifest, so a
// running node can report what it is actually executing — an install that lands on disk after this module was
// loaded changes the file, not this constant. Consumed by @xmbl/core's control socket (`status`.versions).
import { readFileSync as __readPkg } from 'node:fs';
export const VERSION = JSON.parse(__readPkg(new URL('./package.json', import.meta.url), 'utf8')).version;
