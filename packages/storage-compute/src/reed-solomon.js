// Systematic Reed-Solomon erasure coding over GF(2^8), primitive polynomial 0x11d.
//
// sharding.js uses XOR parity, which recovers at most ONE loss per parity group. This coder is MDS:
// any k of the k+m shards rebuild the original, so ANY m shards may be lost.
//
// Encoding matrix is [ I_k ; C ] where C is an m×k Cauchy matrix C[i][j] = 1 / (x_i + y_j) with
// y_j = j (0..k-1) and x_i = k + i (k..k+m-1), all distinct field elements (k+m <= 255). Every square
// submatrix of a Cauchy matrix is nonsingular, so every k×k submatrix of [I ; C] is invertible: any k
// surviving rows determine the data. Data shards are stored verbatim (systematic).

// ── GF(256) tables ──
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}

// Full 256×256 product table: MUL[(a << 8) | b] = a·b. 64 KiB; makes the hot loop a single lookup.
const MUL = new Uint8Array(65536);
for (let a = 1; a < 256; a++) {
  const la = LOG[a];
  const row = a << 8;
  for (let b = 1; b < 256; b++) MUL[row | b] = EXP[la + LOG[b]];
}

function gfInv(a) {
  if (a === 0) throw new Error('reed-solomon: inverse of zero in GF(256)');
  return EXP[255 - LOG[a]];
}

// dst ^= c · src, over the first n bytes.
function mulAdd(dst, src, c, n) {
  if (c === 0) return;
  if (c === 1) {
    for (let i = 0; i < n; i++) dst[i] ^= src[i];
    return;
  }
  const off = c << 8;
  for (let i = 0; i < n; i++) dst[i] ^= MUL[off | src[i]];
}

// Invert an n×n matrix (array of Uint8Array rows) by Gauss-Jordan elimination. Returns new rows.
function invert(matrix) {
  const n = matrix.length;
  const a = matrix.map((r) => Uint8Array.from(r));
  const inv = [];
  for (let i = 0; i < n; i++) {
    const r = new Uint8Array(n);
    r[i] = 1;
    inv.push(r);
  }
  for (let col = 0; col < n; col++) {
    let piv = col;
    while (piv < n && a[piv][col] === 0) piv++;
    if (piv === n) throw new Error('reed-solomon: singular decode matrix');
    if (piv !== col) {
      [a[piv], a[col]] = [a[col], a[piv]];
      [inv[piv], inv[col]] = [inv[col], inv[piv]];
    }
    const pr = a[col], ir = inv[col];
    const s = gfInv(pr[col]);
    if (s !== 1) {
      const off = s << 8;
      for (let j = 0; j < n; j++) { pr[j] = MUL[off | pr[j]]; ir[j] = MUL[off | ir[j]]; }
    }
    for (let r = 0; r < n; r++) {
      if (r === col) continue;
      const f = a[r][col];
      if (f === 0) continue;
      const off = f << 8, ar = a[r], vr = inv[r];
      for (let j = 0; j < n; j++) { ar[j] ^= MUL[off | pr[j]]; vr[j] ^= MUL[off | ir[j]]; }
    }
  }
  return inv;
}

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  throw new TypeError('reed-solomon: data must be a Buffer or Uint8Array');
}

const isShard = (s) => s instanceof Uint8Array;

export class ReedSolomon {
  constructor(k, m) {
    if (!Number.isInteger(k) || !Number.isInteger(m) || k < 1 || m < 0 || k + m > 255) {
      throw new RangeError(`reed-solomon: invalid parameters k=${k}, m=${m} (need integers 1<=k, 0<=m, k+m<=255)`);
    }
    this.k = k;
    this.m = m;
    this.n = k + m;
    // Cauchy parity rows.
    this.parity = [];
    for (let i = 0; i < m; i++) {
      const row = new Uint8Array(k);
      const x = k + i;
      for (let j = 0; j < k; j++) row[j] = gfInv(x ^ j);
      this.parity.push(row);
    }
  }

  // Encoding-matrix row for shard index r.
  _row(r) {
    if (r >= this.k) return this.parity[r - this.k];
    const row = new Uint8Array(this.k);
    row[r] = 1;
    return row;
  }

  encode(data) {
    const buf = toBuffer(data);
    const { k, m } = this;
    const length = buf.length;
    const shardSize = Math.ceil(length / k);
    const shards = new Array(k + m);
    for (let j = 0; j < k; j++) {
      const s = Buffer.alloc(shardSize);
      const start = j * shardSize;
      if (start < length) buf.copy(s, 0, start, Math.min(start + shardSize, length));
      shards[j] = s;
    }
    for (let i = 0; i < m; i++) {
      const p = Buffer.alloc(shardSize);
      const row = this.parity[i];
      for (let j = 0; j < k; j++) mulAdd(p, shards[j], row[j], shardSize);
      shards[k + i] = p;
    }
    return { k, m, length, shardSize, shards };
  }

  // Validates the shard array; returns { present: index[], shardSize }.
  _survey(shards) {
    if (!Array.isArray(shards) || shards.length !== this.n) {
      throw new Error(`reed-solomon: expected an array of ${this.n} shards (null for missing)`);
    }
    const present = [];
    let shardSize = -1;
    for (let i = 0; i < this.n; i++) {
      const s = shards[i];
      if (s === null || s === undefined) continue;
      if (!isShard(s)) throw new TypeError(`reed-solomon: shard ${i} is not a Buffer/Uint8Array`);
      if (shardSize === -1) shardSize = s.length;
      else if (s.length !== shardSize) {
        throw new Error(`reed-solomon: shard ${i} has size ${s.length}, expected ${shardSize}`);
      }
      present.push(i);
    }
    if (present.length < this.k) {
      throw new Error(`reed-solomon: unrecoverable — ${present.length} of ${this.n} shards present, need ${this.k}`);
    }
    return { present, shardSize };
  }

  // Returns the k data shards (as Uint8Array/Buffer), recovering missing ones.
  _dataShards(shards, present, shardSize) {
    const { k } = this;
    const data = new Array(k);
    const missing = [];
    for (let j = 0; j < k; j++) {
      if (shards[j]) data[j] = shards[j];
      else missing.push(j);
    }
    if (missing.length === 0) return data;
    // present is ascending, so the first k prefers surviving data shards.
    const rows = present.slice(0, k);
    const inv = invert(rows.map((r) => this._row(r)));
    for (const j of missing) {
      const out = Buffer.alloc(shardSize);
      const coeffs = inv[j];
      for (let t = 0; t < k; t++) mulAdd(out, shards[rows[t]], coeffs[t], shardSize);
      data[j] = out;
    }
    return data;
  }

  decode(shards, length) {
    const { present, shardSize } = this._survey(shards);
    const total = this.k * shardSize;
    if (!Number.isInteger(length) || length < 0 || length > total) {
      throw new RangeError(`reed-solomon: length ${length} out of range for ${this.k}×${shardSize} shards`);
    }
    const data = this._dataShards(shards, present, shardSize);
    const out = Buffer.allocUnsafe(length);
    let off = 0;
    for (let j = 0; j < this.k && off < length; j++) {
      const take = Math.min(shardSize, length - off);
      out.set(take === shardSize ? data[j] : data[j].subarray(0, take), off);
      off += take;
    }
    return out;
  }

  reconstruct(shards) {
    const { present, shardSize } = this._survey(shards);
    const { k, m } = this;
    const data = this._dataShards(shards, present, shardSize);
    const out = new Array(k + m);
    for (let j = 0; j < k; j++) out[j] = toBuffer(data[j]);
    for (let i = 0; i < m; i++) {
      const idx = k + i;
      if (shards[idx]) { out[idx] = toBuffer(shards[idx]); continue; }
      const p = Buffer.alloc(shardSize);
      const row = this.parity[i];
      for (let j = 0; j < k; j++) mulAdd(p, data[j], row[j], shardSize);
      out[idx] = p;
    }
    return out;
  }
}

export function rsEncode(data, k, m) {
  return new ReedSolomon(k, m).encode(data);
}

export function rsDecode(encoded) {
  if (!encoded || typeof encoded !== 'object') throw new TypeError('reed-solomon: rsDecode expects {k,m,length,shards}');
  return new ReedSolomon(encoded.k, encoded.m).decode(encoded.shards, encoded.length);
}
