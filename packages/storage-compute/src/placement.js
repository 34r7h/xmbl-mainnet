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
   */
  constructor({ storage, k = 4, m = 2, peers, repairAfterMs = 10 * 60 * 1000, includeSelf = false, now = Date.now } = {}) {
    if (!storage) throw new Error('PlacementService needs a StorageNode');
    this.storage = storage;
    this.k = k; this.m = m;
    this.rs = new ReedSolomon(k, m);
    this.repairAfterMs = repairAfterMs;
    this.includeSelf = includeSelf;
    this.now = now;
    this._peers = peers || (() => (storage.xn?.getConnectedPeers?.() || []).map(String));
    this.records = new Map(); // objectId -> record (cache only)
  }

  _self() { return this.storage.xn?.getPeerId?.()?.toString?.() || null; }

  /** Ask every candidate for its stats; keep the ones that accept puts and have room for `need` bytes. */
  async candidates(need = 0, exclude = new Set()) {
    const self = this._self();
    const ids = [...new Set((await this._peers()).map(String))].filter((p) => !exclude.has(p) && (this.includeSelf || p !== self));
    const stats = await Promise.all(ids.map(async (peer) => {
      try {
        const s = peer === self
          ? { free: this.storage.capacity - this.storage.used, failureDomain: this.storage.failureDomain, acceptPeerPuts: true, durable: this.storage.durable === true }
          : await this.storage.peerStat(peer);
        return { peer, free: s.free, domain: s.failureDomain || `peer:${peer}`, ok: s.acceptPeerPuts && s.durable !== false && s.free >= need };
      } catch { return null; }
    }));
    return stats.filter((s) => s && s.ok);
  }

  /**
   * Choose `n` distinct peers: one per failure domain first (largest free capacity first), then fill from the
   * remaining capacity if there are fewer domains than shards. Throws if fewer than `n` peers qualify.
   */
  static choose(cands, n, usedDomains = new Set()) {
    const byFree = [...cands].sort((a, b) => b.free - a.free);
    const picked = [];
    const domains = new Set(usedDomains);
    for (const c of byFree) { if (picked.length < n && !domains.has(c.domain)) { picked.push(c); domains.add(c.domain); } }
    for (const c of byFree) { if (picked.length < n && !picked.includes(c)) picked.push(c); }
    if (picked.length < n) throw new Error(`placement needs ${n} distinct peers with room; only ${picked.length} qualify`);
    return picked;
  }

  _put(peer, shard) {
    return peer === this._self() ? this.storage.storeShard(shard).then((shardId) => ({ shardId })) : this.storage.pushShard(peer, shard);
  }

  _get(peer, shardId) {
    return peer === this._self() ? this.storage.getShard(shardId) : this.storage.fetchShard(peer, shardId);
  }

  /** Encode and place an object. Returns the placement record (JSON-safe). */
  async put(objectId, data) {
    const enc = this.rs.encode(data);
    const n = this.k + this.m;
    const chosen = PlacementService.choose(await this.candidates(enc.shardSize), n);
    const now = this.now();
    const shards = await Promise.all(enc.shards.map(async (bytes, i) => {
      const { peer, domain } = chosen[i];
      const { shardId } = await this._put(peer, { index: i, data: bytes, objectId });
      return { i, shardId, peer, domain, lastSeen: now, missingSince: null };
    }));
    const record = { v: 1, objectId, k: this.k, m: this.m, length: enc.length, shardSize: enc.shardSize, epoch: 1, shards };
    this.records.set(objectId, record);
    return record;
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
  async repair(recordOrId) {
    const record = typeof recordOrId === 'string' ? this.records.get(recordOrId) : recordOrId;
    if (!record) throw new Error('unknown object');
    const now = this.now();
    await Promise.all(record.shards.map(async (s) => {
      let held = false;
      try { held = s.peer === this._self() ? this.storage.shards.has(s.shardId) : await this.storage.peerHasShard(s.peer, s.shardId); } catch { held = false; }
      if (held) { s.lastSeen = now; s.missingSince = null; } else if (s.missingSince == null) s.missingSince = now;
    }));
    const due = record.shards.filter((s) => s.missingSince != null && now - s.missingSince >= this.repairAfterMs);
    const report = { objectId: record.objectId, checked: record.shards.length, missing: record.shards.filter((s) => s.missingSince != null).length, repaired: [] };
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
    const fresh = PlacementService.choose(await this.candidates(record.shardSize, exclude), due.length, usedDomains);
    await Promise.all(due.map(async (s, j) => {
      const { peer, domain } = fresh[j];
      const { shardId } = await this._put(peer, { index: s.i, data: rebuilt[s.i], objectId: record.objectId });
      report.repaired.push({ i: s.i, from: s.peer, to: peer });
      Object.assign(s, { shardId, peer, domain, lastSeen: now, missingSince: null });
    }));
    record.epoch += 1;
    report.missing = record.shards.filter((x) => x.missingSince != null).length;
    return { record, report };
  }

  // ── BACKEND ADAPTER: lets EncryptedChunkStore keep its ciphertext chunks erasure-coded across peers ──
  async putChunk(id, bytes) { return this.put(id, bytes); }
  async getChunk(id) { return this.get(id); }
  asBackend() {
    return { put: (id, bytes) => this.put(id, bytes).then(() => id), get: (id) => this.get(id) };
  }
}
