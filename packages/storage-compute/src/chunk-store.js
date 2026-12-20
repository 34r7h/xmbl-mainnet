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

/**
 * chunkCDC over a stream: yields the SAME chunks chunkCDC yields for the concatenated input (a cut only looks `max`
 * bytes ahead, so it is taken once `max` bytes are buffered or the input ended). Holds at most max + one input piece.
 * @param {AsyncIterable<Buffer|Uint8Array>|Iterable<Buffer|Uint8Array>} source
 * @returns {AsyncGenerator<Buffer>}
 */
export async function* chunkCDCStream(source, { min = 16 * 1024, avg = 64 * 1024, max = 256 * 1024 } = {}) {
  if (!(min > 0 && min <= avg && avg <= max)) throw new Error('chunkCDC: require 0 < min <= avg <= max');
  const bits = Math.round(Math.log2(avg));
  const maskS = topMask(Math.min(32, bits + 1));
  const maskL = topMask(Math.max(1, bits - 1));
  let buf = Buffer.alloc(0);
  for await (const part of source) {
    if (!part || part.length === 0) continue;
    const b = Buffer.isBuffer(part) ? part : Buffer.from(part.buffer ?? part, part.byteOffset ?? 0, part.byteLength ?? part.length);
    buf = buf.length ? Buffer.concat([buf, b]) : b;
    let off = 0;
    while (buf.length - off >= max) {
      const len = cutPoint(buf, off, buf.length, min, avg, max, maskS, maskL);
      yield Buffer.from(buf.subarray(off, off + len)); // a copy: the caller may keep it past the next refill
      off += len;
    }
    buf = off ? buf.subarray(off) : buf;
  }
  for (let off = 0; off < buf.length;) {
    const len = cutPoint(buf, off, buf.length, min, avg, max, maskS, maskL);
    yield Buffer.from(buf.subarray(off, off + len));
    off += len;
  }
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

/**
 * Run `fn(item, i)` over `items` with at most `limit` in flight; each item gets `tries` attempts with exponential
 * backoff from `backoffMs`. Rejects with the first item's final error once every in-flight item settles.
 */
export async function mapLimit(items, limit, fn, { tries = 1, backoffMs = 200 } = {}) {
  const out = new Array(items.length);
  let next = 0;
  let failed = null;
  const worker = async () => {
    while (failed === null && next < items.length) {
      const i = next++;
      for (let t = 1; ; t++) {
        try { out[i] = await fn(items[i], i); break; } catch (err) {
          if (t >= tries) { failed ??= err; return; }
          await new Promise((r) => setTimeout(r, backoffMs * 2 ** (t - 1)));
        }
      }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  if (failed) throw failed;
  return out;
}

export class EncryptedChunkStore {
  /**
   * @param {{backend:{put(id:string,bytes:Buffer,opts?:{ref?:string}):Promise<any>, get(id:string,placement?:any):Promise<Uint8Array>, delete?(id:string,placement?:any,opts?:{ref?:string}):Promise<any>},
   *          signer?:{publicKey:string, sign(bytes):Promise<string>|string, verify?(bytes,sig,pub):Promise<boolean>|boolean, address?:string},
   *          cdc?:{min?:number, avg?:number, max?:number},
   *          concurrency?:number, tries?:number, backoffMs?:number}} opts
   *   concurrency (default 8): chunks put or fetched at once. tries (default 3): attempts per chunk put/get.
   *   Whatever backend.put resolves to (other than the id or nothing) is kept in the result's `placements` and passed
   *   back to backend.get / backend.delete — PlacementService.asBackend() returns each chunk's placement record.
   */
  constructor({ backend, signer = null, cdc = {}, concurrency = 8, tries = 3, backoffMs = 200 } = {}) {
    if (!backend || typeof backend.put !== 'function' || typeof backend.get !== 'function') {
      throw new Error('EncryptedChunkStore: backend with put(id, bytes) and get(id) is required');
    }
    this.backend = backend;
    this.signer = signer;
    this.cdc = cdc;
    this.concurrency = concurrency;
    this.tries = tries;
    this.backoffMs = backoffMs;
    this._verify = signer && typeof signer.verify === 'function' ? signer.verify.bind(signer) : idVerify;
  }

  /**
   * Chunk, encrypt and store `plaintext`; return the signed manifest. `objectKey` is returned to the
   * caller ONLY — it never reaches the backend or the manifest.
   *
   * INCREMENTAL: pass `opts.base` = an earlier putObject result (manifest + objectKey [+ placements]) and the new
   * object is a new generation of it: same objectKey, so every chunk whose plaintext did not change encrypts to the
   * same ciphertext and id, is NOT uploaded again, and its placement is carried over from the base. `opts.ref` is
   * passed to backend.put (default: the backend's own default). The result's `stats` counts
   * { chunks, unique, uploaded, reused, bytesUploaded }.
   * @returns {Promise<{manifest:object, signature:string, publicKey:string, objectKey:Buffer, placements:object, stats:object}>}
   */
  async putObject(plaintext, { base = null, ref } = {}) {
    const pt = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
    return this.putStream([pt], { base, ref });
  }

  /**
   * putObject over a stream, for objects that do not fit in memory (a multi-GB snapshot): `source` is any async
   * iterable of Buffers (a Node Readable, a file stream, an async generator). Chunks are cut, encrypted and uploaded
   * as they arrive with at most `concurrency` uploads in flight, so memory stays bounded by
   * concurrency × (one chunk + its shards) + `cdc.max`, whatever the object's size. Same chunks, ids, `base`
   * reuse, `ref`, result and stats as putObject (putObject is putStream over one Buffer). A chunk whose upload
   * fails `tries` times stops the read and rejects with that error.
   * @returns {Promise<{manifest:object, signature:string, publicKey:string, objectKey:Buffer, placements:object, stats:object}>}
   */
  async putStream(source, { base = null, ref } = {}) {
    if (!this.signer || typeof this.signer.sign !== 'function' || !this.signer.publicKey) {
      throw new Error('EncryptedChunkStore.putObject: a signer with sign() and publicKey is required');
    }
    let objectKey = randomBytes(32);
    const reusable = new Map(); // chunk id -> placement (or true) carried from the base
    if (base) {
      const bk = Buffer.isBuffer(base.objectKey) ? base.objectKey : Buffer.from(base.objectKey || [], typeof base.objectKey === 'string' ? 'base64' : undefined);
      if (bk.length !== 32) throw new Error('putObject: base.objectKey must be 32 bytes');
      if (!base.manifest || !Array.isArray(base.manifest.chunks)) throw new Error('putObject: base.manifest is required');
      objectKey = Buffer.from(bk);
      for (const c of base.manifest.chunks) reusable.set(c.id, base.placements?.[c.id] ?? true);
    }
    const objectId = randomBytes(16).toString('hex');
    const chunks = [];
    const ptHashes = [];
    const seen = new Set();
    const placements = {};
    let reused = 0, uploaded = 0, bytesUploaded = 0, size = 0;
    const inflight = new Set();
    let failed = null;
    const upload = async (id, blob) => {
      for (let t = 1; ; t++) {
        try {
          const res = await this.backend.put(id, blob, ref !== undefined ? { ref } : {});
          if (res !== undefined && res !== id) placements[id] = res;
          uploaded++; bytesUploaded += blob.length;
          return;
        } catch (err) {
          if (t >= this.tries) throw err;
          await new Promise((r) => setTimeout(r, this.backoffMs * 2 ** (t - 1)));
        }
      }
    };
    for await (const piece of chunkCDCStream(source, this.cdc)) {
      if (failed) break;
      size += piece.length;
      const h = sha256hex(piece);
      const { key, nonce } = deriveChunkKey(objectKey, h);
      const blob = gcmSeal(key, nonce, piece);
      const id = sha256hex(blob);
      chunks.push({ id, size_ct: blob.length });
      ptHashes.push(h);
      if (seen.has(id)) continue;
      seen.add(id);
      if (reusable.has(id)) { const pl = reusable.get(id); if (pl !== true) placements[id] = pl; reused++; continue; }
      const p = upload(id, blob).catch((err) => { failed ??= err; }).finally(() => inflight.delete(p));
      inflight.add(p);
      if (inflight.size >= Math.max(1, this.concurrency)) await Promise.race(inflight);
    }
    await Promise.all(inflight);
    if (failed) throw failed;
    const stats = { chunks: chunks.length, unique: uploaded + reused, uploaded, reused, bytesUploaded };
    const encryptedIndex = gcmSeal(deriveIndexKey(objectKey), randomBytes(12),
      Buffer.from(JSON.stringify(ptHashes)), Buffer.from(objectId)).toString('base64');
    const manifest = {
      v: 1,
      objectId,
      size,
      chunks,
      encryptedIndex,
      created: Date.now(),
      owner: Identity.deriveAddress(this.signer.publicKey),
    };
    const signature = await this.signer.sign(manifestBytes(manifest));
    return { manifest, signature, publicKey: this.signer.publicKey, objectKey, placements, stats };
  }

  /**
   * Drop an object's chunks from the backend, except chunks that any object in `opts.keep` (other putObject
   * results, e.g. the live generations of the same lineage) still uses. Needs backend.delete. `opts.ref` is passed
   * through. Returns { chunks, dropped, kept, results }.
   */
  async dropObject(obj, { keep = [], ref } = {}) {
    if (typeof this.backend.delete !== 'function') throw new Error('dropObject: the backend has no delete(id)');
    const live = new Set(keep.flatMap((o) => (o?.manifest?.chunks || []).map((c) => c.id)));
    const ids = [...new Set(obj.manifest.chunks.map((c) => c.id))];
    const drop = ids.filter((id) => !live.has(id));
    const results = await mapLimit(drop, this.concurrency,
      (id) => this.backend.delete(id, obj.placements?.[id], ref !== undefined ? { ref } : {}),
      { tries: this.tries, backoffMs: this.backoffMs });
    return { chunks: ids.length, dropped: drop.length, kept: ids.length - drop.length, results };
  }

  /** Verify the manifest signature, fetch + integrity-check every chunk, decrypt, return the exact plaintext. */
  async getObject({ manifest, signature, objectKey, publicKey, placements }) {
    await verifyManifest({ manifest, signature, publicKey }, this._verify);
    const key = Buffer.isBuffer(objectKey) ? objectKey : Buffer.from(objectKey || [], typeof objectKey === 'string' ? 'base64' : undefined);
    if (key.length !== 32) throw new Error('decryption failed: objectKey must be 32 bytes');
    const ptHashes = JSON.parse(gcmOpen(deriveIndexKey(key), Buffer.from(manifest.encryptedIndex, 'base64'),
      Buffer.from(manifest.objectId)).toString('utf8'));
    if (!Array.isArray(ptHashes) || ptHashes.length !== manifest.chunks.length) {
      throw new Error('integrity: encrypted index does not match the manifest chunk list');
    }
    // Each distinct chunk is fetched once, `concurrency` at a time, then the object is assembled in order.
    const ids = [...new Set(manifest.chunks.map((c) => c.id))];
    const blobs = new Map();
    await mapLimit(ids, this.concurrency, async (id) => {
      const raw = await this.backend.get(id, placements?.[id]);
      if (!raw) throw new Error(`integrity: chunk ${id} missing from backend`);
      const blob = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (sha256hex(blob) !== id) throw new Error(`integrity: chunk ${id} does not hash to its id`);
      blobs.set(id, blob);
    }, { tries: this.tries, backoffMs: this.backoffMs });
    const parts = [];
    for (let i = 0; i < manifest.chunks.length; i++) {
      const { id } = manifest.chunks[i];
      const piece = gcmOpen(deriveChunkKey(key, ptHashes[i]).key, blobs.get(id));
      if (sha256hex(piece) !== ptHashes[i]) throw new Error(`integrity: chunk ${id} plaintext hash mismatch`);
      parts.push(piece);
    }
    const out = Buffer.concat(parts);
    if (out.length !== manifest.size) throw new Error('integrity: reassembled size does not match manifest');
    return out;
  }

  /**
   * getObject as a stream: yields the plaintext chunk by chunk, in order, fetching up to `concurrency` chunks ahead,
   * so a multi-GB object restores with memory bounded by the window, not the object. Every chunk is integrity-checked
   * as in getObject; a chunk that repeats within the last `cacheChunks` (default 256) positions is not fetched
   * again. The total length is checked against the manifest after the last chunk; on any failure the generator
   * throws, so a consumer writing to disk must treat a throw as a partial file.
   * @returns {AsyncGenerator<Buffer>}
   */
  async *getStream({ manifest, signature, objectKey, publicKey, placements }, { cacheChunks = 256 } = {}) {
    await verifyManifest({ manifest, signature, publicKey }, this._verify);
    const key = Buffer.isBuffer(objectKey) ? objectKey : Buffer.from(objectKey || [], typeof objectKey === 'string' ? 'base64' : undefined);
    if (key.length !== 32) throw new Error('decryption failed: objectKey must be 32 bytes');
    const ptHashes = JSON.parse(gcmOpen(deriveIndexKey(key), Buffer.from(manifest.encryptedIndex, 'base64'),
      Buffer.from(manifest.objectId)).toString('utf8'));
    if (!Array.isArray(ptHashes) || ptHashes.length !== manifest.chunks.length) {
      throw new Error('integrity: encrypted index does not match the manifest chunk list');
    }
    const fetchOne = async (id) => {
      for (let t = 1; ; t++) {
        try {
          const raw = await this.backend.get(id, placements?.[id]);
          if (!raw) throw new Error(`integrity: chunk ${id} missing from backend`);
          const blob = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
          if (sha256hex(blob) !== id) throw new Error(`integrity: chunk ${id} does not hash to its id`);
          return blob;
        } catch (err) {
          if (t >= this.tries) throw err;
          await new Promise((r) => setTimeout(r, this.backoffMs * 2 ** (t - 1)));
        }
      }
    };
    const recent = new Map(); // id -> Promise<blob>, insertion-ordered: the oldest is evicted first
    const want = (i) => {
      const { id } = manifest.chunks[i];
      let p = recent.get(id);
      if (p) { recent.delete(id); recent.set(id, p); return p; }
      p = fetchOne(id);
      p.catch(() => {}); // observed when its turn comes; never an unhandled rejection meanwhile
      recent.set(id, p);
      while (recent.size > Math.max(cacheChunks, this.concurrency + 1)) recent.delete(recent.keys().next().value);
      return p;
    };
    const window = [];
    const n = manifest.chunks.length;
    let ahead = 0;
    let total = 0;
    for (let i = 0; i < n; i++) {
      while (ahead < n && ahead < i + Math.max(1, this.concurrency)) window.push(want(ahead++));
      const blob = await window.shift();
      const piece = gcmOpen(deriveChunkKey(key, ptHashes[i]).key, blob);
      if (sha256hex(piece) !== ptHashes[i]) throw new Error(`integrity: chunk ${manifest.chunks[i].id} plaintext hash mismatch`);
      total += piece.length;
      yield piece;
    }
    if (total !== manifest.size) throw new Error('integrity: reassembled size does not match manifest');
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

  async delete(id, _placement, { ref } = {}) {
    const shardId = this.shardIds.get(id);
    if (!shardId) return { deleted: false };
    const r = await this.node.unrefLocal(shardId, { ref: ref ?? null });
    if (r.deleted) this.shardIds.delete(id);
    return r;
  }
}
