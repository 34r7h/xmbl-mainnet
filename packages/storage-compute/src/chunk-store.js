// CLIENT-SIDE ENCRYPTED, CONTENT-DEFINED-CHUNKED OBJECT STORE.
//
// The node that holds a shard never sees plaintext: every byte handed to a backend is AES-256-GCM
// ciphertext under a key derived from a per-object `objectKey` that only the client holds, and the id a
// backend is asked to store under is sha256 of that CIPHERTEXT. The manifest is plaintext JSON but carries
// no key and no plaintext hash — the per-chunk plaintext hashes needed to re-derive chunk keys live in
// `encryptedIndex`, sealed under the objectKey. The manifest is signed by its owner (MAYO, via the
// @xmbl/identity signer seam), and a reader verifies that signature before it fetches a single chunk.
//
// Encryption is convergent WITHIN one object only: chunkKey/nonce = HKDF(objectKey, sha256(plaintext)), so
// a chunk that repeats inside an object is stored once, while the same plaintext under another objectKey
// produces unrelated ciphertext and an unrelated id — no cross-object/cross-owner equality leak.
import { createHash, createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { Identity, sign as idSign, verify as idVerify } from '@xmbl/identity';

const sha256 = (b) => createHash('sha256').update(b).digest();
const sha256hex = (b) => createHash('sha256').update(b).digest('hex');

// ── CONTENT-DEFINED CHUNKING (FastCDC, gear hash, normalized) ──
// Fixed, reproducible gear table: entry i = first 4 bytes (BE) of sha256('xmbl-fastcdc-gear-v1|' + i).
export const GEAR = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) t[i] = sha256(`xmbl-fastcdc-gear-v1|${i}`).readUInt32BE(0);
  return t;
})();

// Masks select the TOP bits of the 32-bit gear hash: with h = (h << 1) + G[b], bit k depends on the last
// k+1 bytes, so the high bits carry the full 32-byte window and the low bits almost none.
const topMask = (bits) => (bits <= 0 ? 0 : (((0xffffffff << (32 - bits)) >>> 0)));

function cutPoint(buf, start, end, min, avg, max, maskS, maskL) {
  let n = end - start;
  if (n <= min) return n;
  if (n > max) n = max;
  const normal = Math.min(avg, n);
  let h = 0;
  let i = min;
  for (; i < normal; i++) {
    h = ((h << 1) + GEAR[buf[start + i]]) >>> 0;
    if ((h & maskS) === 0) return i + 1;
  }
  for (; i < n; i++) {
    h = ((h << 1) + GEAR[buf[start + i]]) >>> 0;
    if ((h & maskL) === 0) return i + 1;
  }
  return n;
}

/**
 * Split `buf` into content-defined chunks (FastCDC with normalized chunking, level 1).
 * @param {Buffer|Uint8Array} buf
 * @param {{min?:number, avg?:number, max?:number}} [opts]
 * @returns {Buffer[]} views into `buf` (empty input → [])
 */
export function chunkCDC(buf, { min = 16 * 1024, avg = 64 * 1024, max = 256 * 1024 } = {}) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  if (!(min > 0 && min <= avg && avg <= max)) throw new Error('chunkCDC: require 0 < min <= avg <= max');
  const bits = Math.round(Math.log2(avg));
  const maskS = topMask(Math.min(32, bits + 1));
  const maskL = topMask(Math.max(1, bits - 1));
  const out = [];
  for (let off = 0; off < b.length;) {
    const len = cutPoint(b, off, b.length, min, avg, max, maskS, maskL);
    out.push(b.subarray(off, off + len));
    off += len;
  }
  return out;
}

// ── CRYPTO ──
function deriveChunkKey(objectKey, ptHashHex) {
  const okm = Buffer.from(hkdfSync('sha256', objectKey, Buffer.alloc(0), Buffer.from('xmbl-chunk|' + ptHashHex), 44));
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32, 44) };
}
function deriveIndexKey(objectKey) {
  return Buffer.from(hkdfSync('sha256', objectKey, Buffer.alloc(0), Buffer.from('xmbl-index'), 32));
}
function gcmSeal(key, nonce, pt, aad) {
  const c = createCipheriv('aes-256-gcm', key, nonce);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]);
}
function gcmOpen(key, blob, aad) {
  if (blob.length < 28) throw new Error('decryption failed: blob too short');
  const c = createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12));
  if (aad) c.setAAD(aad);
  c.setAuthTag(blob.subarray(blob.length - 16));
  try {
    return Buffer.concat([c.update(blob.subarray(12, blob.length - 16)), c.final()]);
  } catch {
    throw new Error('decryption failed: authentication tag mismatch (wrong objectKey or corrupted data)');
  }
}

/** Deterministic JSON with recursively sorted object keys — the exact bytes a manifest signature covers. */
export function canonicalJSON(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalJSON).join(',') + ']';
  return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort()
    .map((k) => JSON.stringify(k) + ':' + canonicalJSON(v[k])).join(',') + '}';
}
const manifestBytes = (m) => Buffer.from(canonicalJSON(m), 'utf8');

/** Adapt an @xmbl/identity `Identity` (MAYO keypair) to the signer shape this store takes. */
export function identitySigner(identity) {
  return {
    publicKey: identity.publicKey,
    address: identity.address,
    sign: (bytes) => idSign(bytes, identity.privateKey, identity.scheme || 'mayo'),
    verify: (bytes, sig, pub) => idVerify(bytes, sig, pub, identity.scheme || 'mayo'),
  };
}

/**
 * Verify a signed manifest. Throws an Error containing "signature" on ANY failure (bad sig, verifier
 * throw, malformed input, or an `owner` that is not the address of `publicKey`).
 */
export async function verifyManifest({ manifest, signature, publicKey }, verify = idVerify) {
  let good = false;
  try {
    good = !!manifest && typeof signature === 'string' && typeof publicKey === 'string'
      && manifest.owner === Identity.deriveAddress(publicKey)
      && (await verify(manifestBytes(manifest), signature, publicKey)) === true;
  } catch { good = false; }
  if (!good) throw new Error('manifest signature verification failed');
  return true;
}

export class EncryptedChunkStore {
  /**
   * @param {{backend:{put(id:string,bytes:Buffer):Promise<any>, get(id:string):Promise<Uint8Array>},
   *          signer?:{publicKey:string, sign(bytes):Promise<string>|string, verify?(bytes,sig,pub):Promise<boolean>|boolean, address?:string},
   *          cdc?:{min?:number, avg?:number, max?:number}}} opts
   */
  constructor({ backend, signer = null, cdc = {} } = {}) {
    if (!backend || typeof backend.put !== 'function' || typeof backend.get !== 'function') {
      throw new Error('EncryptedChunkStore: backend with put(id, bytes) and get(id) is required');
    }
    this.backend = backend;
    this.signer = signer;
    this.cdc = cdc;
    this._verify = signer && typeof signer.verify === 'function' ? signer.verify.bind(signer) : idVerify;
  }

  /**
   * Chunk, encrypt and store `plaintext`; return the signed manifest. `objectKey` is returned to the
   * caller ONLY — it never reaches the backend or the manifest.
   * @returns {Promise<{manifest:object, signature:string, publicKey:string, objectKey:Buffer}>}
   */
  async putObject(plaintext) {
    if (!this.signer || typeof this.signer.sign !== 'function' || !this.signer.publicKey) {
      throw new Error('EncryptedChunkStore.putObject: a signer with sign() and publicKey is required');
    }
    const pt = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
    const objectKey = randomBytes(32);
    const objectId = randomBytes(16).toString('hex');
    const chunks = [];
    const ptHashes = [];
    const stored = new Set();
    for (const piece of chunkCDC(pt, this.cdc)) {
      const h = sha256hex(piece);
      const { key, nonce } = deriveChunkKey(objectKey, h);
      const blob = gcmSeal(key, nonce, piece);
      const id = sha256hex(blob);
      if (!stored.has(id)) { await this.backend.put(id, blob); stored.add(id); }
      chunks.push({ id, size_ct: blob.length });
      ptHashes.push(h);
    }
    const encryptedIndex = gcmSeal(deriveIndexKey(objectKey), randomBytes(12),
      Buffer.from(JSON.stringify(ptHashes)), Buffer.from(objectId)).toString('base64');
    const manifest = {
      v: 1,
      objectId,
      size: pt.length,
      chunks,
      encryptedIndex,
      created: Date.now(),
      owner: Identity.deriveAddress(this.signer.publicKey),
    };
    const signature = await this.signer.sign(manifestBytes(manifest));
    return { manifest, signature, publicKey: this.signer.publicKey, objectKey };
  }

  /** Verify the manifest signature, fetch + integrity-check every chunk, decrypt, return the exact plaintext. */
  async getObject({ manifest, signature, objectKey, publicKey }) {
    await verifyManifest({ manifest, signature, publicKey }, this._verify);
    const key = Buffer.isBuffer(objectKey) ? objectKey : Buffer.from(objectKey || []);
    if (key.length !== 32) throw new Error('decryption failed: objectKey must be 32 bytes');
    const ptHashes = JSON.parse(gcmOpen(deriveIndexKey(key), Buffer.from(manifest.encryptedIndex, 'base64'),
      Buffer.from(manifest.objectId)).toString('utf8'));
    if (!Array.isArray(ptHashes) || ptHashes.length !== manifest.chunks.length) {
      throw new Error('integrity: encrypted index does not match the manifest chunk list');
    }
    const parts = [];
    for (let i = 0; i < manifest.chunks.length; i++) {
      const { id } = manifest.chunks[i];
      const raw = await this.backend.get(id);
      if (!raw) throw new Error(`integrity: chunk ${id} missing from backend`);
      const blob = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (sha256hex(blob) !== id) throw new Error(`integrity: chunk ${id} does not hash to its id`);
      const piece = gcmOpen(deriveChunkKey(key, ptHashes[i]).key, blob);
      if (sha256hex(piece) !== ptHashes[i]) throw new Error(`integrity: chunk ${id} plaintext hash mismatch`);
      parts.push(piece);
    }
    const out = Buffer.concat(parts);
    if (out.length !== manifest.size) throw new Error('integrity: reassembled size does not match manifest');
    return out;
  }
}

/**
 * Append-only index of signed manifests keyed by objectId. Stores ONLY {manifest, signature, publicKey} —
 * never an objectKey, even when handed the full putObject() result.
 */
export class ManifestIndex {
  constructor({ verify = idVerify } = {}) {
    this._verify = verify;
    this._entries = new Map();
  }

  /** Verify and append. Re-adding the identical entry is a no-op; a different entry for a known objectId is refused. */
  async add({ manifest, signature, publicKey }) {
    await verifyManifest({ manifest, signature, publicKey }, this._verify);
    const entry = { manifest: JSON.parse(JSON.stringify(manifest)), signature, publicKey };
    const prev = this._entries.get(manifest.objectId);
    if (prev) {
      if (canonicalJSON(prev) === canonicalJSON(entry)) return prev;
      throw new Error(`ManifestIndex is append-only: objectId ${manifest.objectId} already present`);
    }
    this._entries.set(manifest.objectId, entry);
    return entry;
  }

  get(objectId) { return this._entries.get(objectId) || null; }

  list(owner) {
    const all = [...this._entries.values()];
    return owner === undefined ? all : all.filter((e) => e.manifest.owner === owner);
  }

  get size() { return this._entries.size; }

  toJSON() { return { v: 1, entries: [...this._entries.values()] }; }

  serialize() { return JSON.stringify(this.toJSON()); }

  /** Rebuild from serialize()/toJSON() output, re-verifying every signature. */
  static async deserialize(json, opts = {}) {
    const data = typeof json === 'string' ? JSON.parse(json) : json;
    if (!data || data.v !== 1 || !Array.isArray(data.entries)) throw new Error('ManifestIndex: unrecognised serialization');
    const idx = new ManifestIndex(opts);
    for (const e of data.entries) await idx.add(e);
    return idx;
  }
}

/**
 * Backend adapter over a StorageNode. Each chunk is stored as a shard whose index is the chunkId (stable
 * and deterministic), and the node's shardId (sha256(index || data)) is remembered per chunkId.
 */
export class StorageNodeBackend {
  constructor(node) {
    if (!node || typeof node.storeShard !== 'function') throw new Error('StorageNodeBackend: a StorageNode is required');
    this.node = node;
    this.shardIds = new Map(); // chunkId -> shardId
  }

  async put(id, bytes) {
    if (this.shardIds.has(id)) return this.shardIds.get(id);
    const shardId = await this.node.storeShard({ index: id, data: Buffer.from(bytes) });
    this.shardIds.set(id, shardId);
    return shardId;
  }

  async get(id) {
    const shardId = this.shardIds.get(id);
    if (!shardId) throw new Error(`StorageNodeBackend: unknown chunk ${id}`);
    const { data } = await this.node.getShard(shardId);
    return Buffer.from(data);
  }
}
