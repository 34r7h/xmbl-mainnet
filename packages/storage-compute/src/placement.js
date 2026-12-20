// PLACEMENT AND REPAIR: an object becomes k+m Reed-Solomon shards on k+m DISTINCT peers, spread across failure
// domains and weighted toward free capacity; any m of them can be lost. A repair pass probes every holder and,
// for a holder that has been unreachable (or has lost the shard) for longer than `repairAfterMs`, rebuilds the
// shard from any k survivors and places it on a fresh peer in a domain the object does not already use.
//
// The placement RECORD is plain JSON and is the caller's to keep (microbox keeps it in etcd and anchors each
// placement epoch as a type-7 tx). Nothing here holds it durably: `records` is a cache.
//
// Peers are named libp2p peer ids. `peers()` supplies the candidate set (default: every connected peer); each is
// asked for its `stat` over the shard protocol, so only peers that run with storage.acceptPeerPuts and have room
// are chosen.
import { ReedSolomon } from './reed-solomon.js';

export class PlacementService {
  /**
   * @param {object} o
   * @param {import('./storage-node.js').StorageNode} o.storage  this node's StorageNode (network attached)
   * @param {number} [o.k=4] data shards     @param {number} [o.m=2] parity shards (any m losable)
   * @param {() => Promise<string[]>|string[]} [o.peers]  candidate peer ids; default xn.getConnectedPeers()
   * @param {number} [o.repairAfterMs=600000]  how long a holder may be gone before its shard is rebuilt elsewhere
   * @param {boolean} [o.includeSelf=false]  may this node hold shards of its own objects
   * @param {() => number} [o.now]
   * @param {number} [o.statCacheMs=5000]  reuse a peer's `stat` answer (and a failed stat) for this long
   * @param {string[]|((peer:string)=>number|null)} [o.prefer]  peers to place on first: an ordered list (earlier
   *   wins) or a rank function (lower wins, null = not preferred). Preferred peers are taken before domain spread.
   * @param {number} [o.putRetries=3]  how many spare peers a shard may move to when its chosen peer refuses or fails
   */
  constructor({ storage, k = 4, m = 2, peers, repairAfterMs = 10 * 60 * 1000, includeSelf = false, now = Date.now,
    statCacheMs = 5000, prefer = null, putRetries = 3 } = {}) {
    if (!storage) throw new Error('PlacementService needs a StorageNode');
    this.storage = storage;
    this.k = k; this.m = m;
    this.rs = new ReedSolomon(k, m);
    this.repairAfterMs = repairAfterMs;
    this.includeSelf = includeSelf;
    this.now = now;
    this.statCacheMs = statCacheMs;
    this.putRetries = putRetries;
    this.setPrefer(prefer);
    this._peers = peers || (() => (storage.xn?.getConnectedPeers?.() || []).map(String));
    this._stats = new Map(); // peer -> { at, stat|null, inflight }
    this.records = new Map(); // objectId -> record (cache only)
  }

  /** Set the preferred peers: an ordered array of peer ids, a rank function (lower wins, null = not preferred), or null. */
  setPrefer(prefer) {
    if (Array.isArray(prefer)) { const order = prefer.map(String); this._rank = (p) => { const i = order.indexOf(String(p)); return i < 0 ? null : i; }; }
    else if (typeof prefer === 'function') this._rank = (p) => { const r = prefer(String(p)); return Number.isFinite(r) ? r : null; };
    else this._rank = () => null;
  }

  _self() { return this.storage.xn?.getPeerId?.()?.toString?.() || null; }

  /** One peer's stat, from cache when younger than statCacheMs. A failed stat is cached as null for the same window. */
  async _stat(peer) {
    const self = this._self();
    if (peer === self) return { free: this.storage.capacity - this.storage.used, failureDomain: this.storage.failureDomain, acceptPeerPuts: true, durable: this.storage.durable === true };
    const now = Date.now();
    const c = this._stats.get(peer);
    if (c && c.inflight) return c.inflight;
    if (c && now - c.at < this.statCacheMs) return c.stat;
    const inflight = this.storage.peerStat(peer).catch(() => null).then((stat) => { this._stats.set(peer, { at: Date.now(), stat }); return stat; });
    this._stats.set(peer, { ...(c || { at: 0, stat: null }), inflight });
    return inflight;
  }

  /** Forget cached stats (one peer, or all). */
  invalidateStats(peer) { if (peer === undefined) this._stats.clear(); else this._stats.delete(String(peer)); }

  /** Ask every candidate for its stats; keep the ones that accept puts and have room for `need` bytes. */
  async candidates(need = 0, exclude = new Set()) {
    const self = this._self();
    const ids = [...new Set((await this._peers()).map(String))].filter((p) => !exclude.has(p) && (this.includeSelf || p !== self));
    const stats = await Promise.all(ids.map(async (peer) => {
      const s = await this._stat(peer);
      if (!s) return null;
      return { peer, free: s.free, domain: s.failureDomain || `peer:${peer}`, rank: this._rank(peer), ok: s.acceptPeerPuts && s.durable !== false && s.free >= need };
    }));
    return stats.filter((s) => s && s.ok);
  }

  /**
   * Choose `n` distinct peers: preferred peers first (by rank), then one per failure domain (largest free capacity
   * first), then fill from the remaining capacity if there are fewer domains than shards. Throws if fewer than `n`
   * peers qualify. `opts.spares` returns the unpicked candidates too, best first, as `picked.spares`.
   */
  static choose(cands, n, usedDomains = new Set(), { spares = false } = {}) {
    const byFree = [...cands].sort((a, b) => b.free - a.free);
    const preferred = byFree.filter((c) => c.rank != null).sort((a, b) => a.rank - b.rank);
    const picked = [];
    const domains = new Set(usedDomains);
    for (const c of preferred) { if (picked.length < n) { picked.push(c); domains.add(c.domain); } }
    for (const c of byFree) { if (picked.length < n && !picked.includes(c) && !domains.has(c.domain)) { picked.push(c); domains.add(c.domain); } }
    for (const c of byFree) { if (picked.length < n && !picked.includes(c)) picked.push(c); }
    if (picked.length < n) throw new Error(`placement needs ${n} distinct peers with room; only ${picked.length} qualify`);
    if (spares) picked.spares = byFree.filter((c) => !picked.includes(c));
    return picked;
  }

  _put(peer, shard, ref) {
    return peer === this._self()
      ? this.storage.storeShard(shard, null, { ref }).then((shardId) => ({ shardId }))
      : this.storage.pushShard(peer, shard, { ref });
  }

  _get(peer, shardId) {
    return peer === this._self() ? this.storage.getShard(shardId) : this.storage.fetchShard(peer, shardId);
  }

  _unref(peer, shardId, ref) {
    return peer === this._self() ? this.storage.unrefLocal(shardId, { ref }) : this.storage.unrefShard(peer, shardId, { ref });
  }

  /**
   * Put shard `i` on `first`; if that fails, move it to the next spare (a peer not already holding a shard of this
   * object), up to putRetries times. `taken` is the set of peers this object already uses and is updated.
   */
  async _placeOne(i, bytes, objectId, ref, first, spares, taken) {
    let target = first;
    let lastErr;
    for (let attempt = 0; attempt <= this.putRetries && target; attempt++) {
      try {
        const { shardId } = await this._put(target.peer, { index: i, data: bytes, objectId }, ref);
        return { i, shardId, peer: target.peer, domain: target.domain };
      } catch (err) {
        lastErr = err;
        this._stats.delete(target.peer);
        target = spares.find((c) => !taken.has(c.peer)) || null;
        if (target) taken.add(target.peer);
      }
    }
    throw new Error(`placement: shard ${i} of ${objectId} could not be placed: ${lastErr?.message || lastErr}`);
  }

  /**
   * Encode and place an object. Returns the placement record (JSON-safe). `opts.ref` (default the objectId) is the
   * ref each holder keeps the shard under; give every generation of one lineage the same ref, or a per-generation
   * ref, and drop it with delete().
   */
  async put(objectId, data, { ref = objectId } = {}) {
    const enc = this.rs.encode(data);
    const n = this.k + this.m;
    const chosen = PlacementService.choose(await this.candidates(enc.shardSize), n, new Set(), { spares: true });
    const taken = new Set(chosen.map((c) => c.peer));
    const now = this.now();
    const placed = await Promise.all(enc.shards.map((bytes, i) => this._placeOne(i, bytes, objectId, ref, chosen[i], chosen.spares, taken)));
    const shards = placed.map((p) => ({ ...p, lastSeen: now, missingSince: null }));
    const record = { v: 1, objectId, k: this.k, m: this.m, length: enc.length, shardSize: enc.shardSize, epoch: 1, ref: String(ref), shards };
    this.records.set(objectId, record);
    return record;
  }

  /**
   * Drop this node's ref on every shard of an object (opts.ref, default the record's ref). A holder deletes a shard
   * once no ref remains on it. Returns { objectId, deleted, kept, failed: [{ i, peer, error }] }.
   */
  async delete(recordOrId, { ref } = {}) {
    const record = typeof recordOrId === 'string' ? this.records.get(recordOrId) : recordOrId;
    if (!record) throw new Error('unknown object');
    const r = ref ?? record.ref ?? record.objectId;
    const res = await Promise.allSettled(record.shards.map((s) => this._unref(s.peer, s.shardId, r)));
    const out = { objectId: record.objectId, deleted: 0, kept: 0, failed: [] };
    res.forEach((x, j) => {
      if (x.status === 'rejected') out.failed.push({ i: record.shards[j].i, peer: record.shards[j].peer, error: x.reason?.message || String(x.reason) });
      else if (x.value.deleted) out.deleted++; else out.kept++;
    });
    if (!out.failed.length) this.records.delete(record.objectId);
    return out;
  }

  /** Read an object back from any k reachable shards. */
  async get(recordOrId) {
    const record = typeof recordOrId === 'string' ? this.records.get(recordOrId) : recordOrId;
    if (!record) throw new Error('unknown object');
    const got = new Array(record.k + record.m).fill(null);
    let have = 0;
    // Data shards first (no decode math needed when all k arrive), then parity, until k are in hand.
    const order = [...record.shards].sort((a, b) => a.i - b.i);
    let next = 0;
    while (have < record.k && next < order.length) {
      const batch = order.slice(next, next + (record.k - have));
      next += batch.length;
      const res = await Promise.allSettled(batch.map((s) => this._get(s.peer, s.shardId)));
      res.forEach((r, j) => { if (r.status === 'fulfilled') { got[batch[j].i] = Buffer.from(r.value.data); have++; } });
    }
    if (have < record.k) throw new Error(`unrecoverable: only ${have} of the needed ${record.k} shards are reachable`);
    return new ReedSolomon(record.k, record.m).decode(got, record.length);
  }

  /**
   * Probe every holder; rebuild and re-place any shard whose holder has been gone (or lost it) for longer than
   * repairAfterMs. Mutates and returns the record with `epoch` bumped when anything moved, plus a report.
   */
  async repair(recordOrId, { afterMs = this.repairAfterMs } = {}) {
    const record = typeof recordOrId === 'string' ? this.records.get(recordOrId) : recordOrId;
    if (!record) throw new Error('unknown object');
    const now = this.now();
    await Promise.all(record.shards.map(async (s) => {
      let held = false;
      try { held = s.peer === this._self() ? this.storage.shards.has(s.shardId) : await this.storage.peerHasShard(s.peer, s.shardId); } catch { held = false; }
      if (held) { s.lastSeen = now; s.missingSince = null; } else if (s.missingSince == null) s.missingSince = now;
    }));
    const due = record.shards.filter((s) => s.missingSince != null && now - s.missingSince >= afterMs);
    const report = { objectId: record.objectId, checked: record.shards.length, missing: record.shards.filter((s) => s.missingSince != null).length, repaired: [], failed: [] };
    if (!due.length) return { record, report };

    // Gather any k healthy shards and rebuild the full set.
    const full = new Array(record.k + record.m).fill(null);
    let have = 0;
    for (const s of record.shards.filter((x) => x.missingSince == null)) {
      if (have >= record.k) break;
      try { full[s.i] = Buffer.from((await this._get(s.peer, s.shardId)).data); have++; } catch { s.missingSince = now; }
    }
    if (have < record.k) throw new Error(`unrecoverable: only ${have} healthy shards, ${record.k} needed`);
    const rebuilt = new ReedSolomon(record.k, record.m).reconstruct(full);

    const holders = new Set(record.shards.filter((s) => s.missingSince == null).map((s) => s.peer));
    const usedDomains = new Set(record.shards.filter((s) => s.missingSince == null).map((s) => s.domain));
    const exclude = new Set([...holders, ...due.map((s) => s.peer)]);
    const fresh = PlacementService.choose(await this.candidates(record.shardSize, exclude), due.length, usedDomains, { spares: true });
    const taken = new Set([...exclude, ...fresh.map((c) => c.peer)]);
    const ref = record.ref ?? record.objectId;
    // PARTIAL PROGRESS IS KEPT. A shard that cannot be re-placed this pass stays missing in the record (and is
    // reported in `failed`); every shard that did move is written into the record and the epoch is bumped.
    await Promise.allSettled(due.map(async (s, j) => {
      try {
        const { shardId, peer, domain } = await this._placeOne(s.i, rebuilt[s.i], record.objectId, ref, fresh[j], fresh.spares, taken);
        report.repaired.push({ i: s.i, from: s.peer, to: peer });
        Object.assign(s, { shardId, peer, domain, lastSeen: now, missingSince: null });
      } catch (err) {
        report.failed.push({ i: s.i, peer: s.peer, error: err?.message || String(err) });
      }
    }));
    if (report.repaired.length) record.epoch += 1;
    report.missing = record.shards.filter((x) => x.missingSince != null).length;
    return { record, report };
  }

  // ── BACKEND ADAPTER: lets EncryptedChunkStore keep its ciphertext chunks erasure-coded across peers ──
  // put() resolves to the chunk's placement record, which EncryptedChunkStore keeps in its result's `placements`
  // and hands back to get()/delete(), so a reader needs no state from the writer's process.
  async putChunk(id, bytes, opts) { return this.put(id, bytes, opts); }
  async getChunk(id, record) { return this.get(record || id); }
  asBackend() {
    return {
      put: (id, bytes, opts = {}) => this.put(id, bytes, { ref: opts.ref ?? id }),
      get: (id, record) => this.get(record || id),
      delete: (id, record, opts = {}) => this.delete(record || id, opts),
    };
  }
}
