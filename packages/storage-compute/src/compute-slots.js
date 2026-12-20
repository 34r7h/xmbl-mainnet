// COMPUTE CAPACITY AS LEASABLE SLOTS. A host that offers compute to the mesh declares a slot shape (memory and CPUs
// per slot) and a reserve it keeps for itself; xmbl turns that into a slot count from the host's live memory and
// CPU count, and leases slots to named peers for a bounded time. A lease carries a FENCING EPOCH: every lease gets
// a fresh, strictly larger epoch, renew and release must present it, and a lease that expired is gone — so a
// lessee that went quiet past its ttl can never act on slots that were since leased to someone else.
//
// xmbl does not run what the slots are for. A lease is an admission decision plus events ('lease', 'renew',
// 'release', 'expire'); the host software that runs workloads listens to them and starts or stops its own work.
// Untrusted WASM still goes through ComputeRuntime, behind its own audit gate.
//
// Over the mesh it is one request per stream on /xmbl/compute/1.0.0: {op:'cap'|'lease'|'renew'|'release'}. The
// lessee is the peer id the connection authenticated, never a field in the request.
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import { writeJSON, frameReader } from './stream-frames.js';
import { hostProbe } from './host-memory.js';

export const COMPUTE_PROTOCOL = '/xmbl/compute/1.0.0';
const MB = 1024 * 1024;

export class ComputeSlots extends EventEmitter {
  /**
   * @param {object} o
   * @param {object} [o.xn]                 started XNNode (for attachNetwork and the client calls)
   * @param {number} [o.slotMemMb=2048]     memory per slot
   * @param {number} [o.slotCpus=1]         CPUs per slot
   * @param {number} [o.reserveMemMb=1024]  memory the host keeps for itself
   * @param {number} [o.reserveCpus=0]      CPUs the host keeps for itself
   * @param {number} [o.maxSlots]           hard ceiling on slots offered
   * @param {string[]} [o.lessees]          peer ids allowed to lease (default: any peer)
   * @param {number} [o.defaultTtlMs=60000] @param {number} [o.maxTtlMs=600000]
   * @param {string} [o.failureDomain]
   * @param {{totalmem():number, freemem():number, cpus():number}} [o.host]  host probe (tests inject one)
   * @param {number} [o.callTimeoutMs=15000] deadline for this node's outbound calls
   */
  constructor({ xn = null, slotMemMb = 2048, slotCpus = 1, reserveMemMb = 1024, reserveCpus = 0, maxSlots = Infinity,
    lessees = null, defaultTtlMs = 60000, maxTtlMs = 600000, failureDomain = null, host = null, callTimeoutMs = 15000,
    protocol = COMPUTE_PROTOCOL, sweepMs = 1000 } = {}) {
    super();
    if (!(slotMemMb > 0) || !(slotCpus > 0)) throw new Error('ComputeSlots: slotMemMb and slotCpus must be > 0');
    Object.assign(this, { xn, slotMemMb, slotCpus, reserveMemMb, reserveCpus, maxSlots, defaultTtlMs, maxTtlMs, failureDomain, callTimeoutMs, protocol });
    this.lessees = Array.isArray(lessees) ? new Set(lessees.map(String)) : null;
    // The default probe reads AVAILABLE memory (host-memory.js), not os.freemem(): on macOS freemem read 80 MB on an 18 GB
    // machine with 5.7 GB reclaimable, which offered 0 slots of 2 GB.
    this.host = host || hostProbe();
    this._leases = new Map(); // leaseId -> lease
    // Epochs start at the wall clock in ms and only grow, so they stay increasing across a restart (leases do not
    // survive one: a lessee whose renew answers "unknown lease" leases again).
    this._epoch = Date.now();
    this._attached = false;
    this._sweeper = sweepMs > 0 ? setInterval(() => this._sweep(), sweepMs) : null;
    this._sweeper?.unref?.();
  }

  setLessees(list) { this.lessees = Array.isArray(list) ? new Set(list.map(String)) : null; }

  /** Slots this host can offer at all, from its total memory and CPUs less the reserve. */
  totalSlots() {
    const mem = Math.floor((this.host.totalmem() / MB - this.reserveMemMb) / this.slotMemMb);
    const cpu = Math.floor((this.host.cpus() - this.reserveCpus) / this.slotCpus);
    return Math.max(0, Math.min(mem, cpu, this.maxSlots));
  }

  leasedSlots() { this._sweep(); let n = 0; for (const l of this._leases.values()) n += l.slots; return n; }

  /**
   * Live capacity: free = min(total − leased, what the host's FREE memory less the reserve can hold now). Memory
   * that leased workloads already use is gone from freemem, so the second term never lets the host oversubscribe.
   */
  capacity() {
    const total = this.totalSlots();
    const leased = this.leasedSlots();
    const freeMemMb = this.host.freemem() / MB;
    const byMem = Math.max(0, Math.floor((freeMemMb - this.reserveMemMb) / this.slotMemMb));
    return {
      slotMemMb: this.slotMemMb, slotCpus: this.slotCpus, totalSlots: total, leasedSlots: leased,
      freeSlots: Math.max(0, Math.min(total - leased, byMem)), hostFreeMemMb: Math.floor(freeMemMb),
      reserveMemMb: this.reserveMemMb, failureDomain: this.failureDomain, leases: this._leases.size,
    };
  }

  _assertLessee(lessee) {
    if (this.lessees && !this.lessees.has(String(lessee))) throw new Error(`peer ${lessee} is not an allowed lessee on this node`);
  }

  _ttl(ttlMs) { return Math.max(1, Math.min(this.maxTtlMs, Number(ttlMs) || this.defaultTtlMs)); }

  _view(l) { return { leaseId: l.leaseId, epoch: l.epoch, lessee: l.lessee, slots: l.slots, slotMemMb: this.slotMemMb, slotCpus: this.slotCpus, expiresAt: l.expiresAt, meta: l.meta }; }

  /** Lease `slots` slots to `lessee` for ttlMs. Throws when the lessee is not allowed or the slots are not free. */
  lease({ lessee, slots = 1, ttlMs, meta = null } = {}) {
    if (lessee == null) throw new Error('lease: lessee is required');
    this._assertLessee(lessee);
    const n = Math.floor(Number(slots));
    if (!(n >= 1)) throw new Error('lease: slots must be >= 1');
    const cap = this.capacity();
    if (n > cap.freeSlots) throw Object.assign(new Error(`lease: ${n} slots asked, ${cap.freeSlots} free`), { code: 'NO_CAPACITY' });
    this._epoch = Math.max(this._epoch + 1, Date.now());
    const l = { leaseId: randomBytes(12).toString('hex'), epoch: this._epoch, lessee: String(lessee), slots: n, expiresAt: Date.now() + this._ttl(ttlMs), meta };
    this._leases.set(l.leaseId, l);
    const v = this._view(l);
    this.emit('lease', v);
    return v;
  }

  _held(leaseId, epoch, lessee) {
    this._sweep();
    const l = this._leases.get(leaseId);
    if (!l) throw Object.assign(new Error(`lease ${leaseId} is unknown or expired`), { code: 'NO_LEASE' });
    if (Number(epoch) !== l.epoch) throw Object.assign(new Error(`lease ${leaseId}: stale epoch ${epoch} (current ${l.epoch})`), { code: 'STALE_EPOCH' });
    if (lessee != null && String(lessee) !== l.lessee) throw Object.assign(new Error(`lease ${leaseId} belongs to another peer`), { code: 'NOT_LESSEE' });
    return l;
  }

  /** Extend a lease by ttlMs from now. Needs the lease's epoch (and, over the mesh, the same lessee). */
  renew(leaseId, epoch, { lessee, ttlMs } = {}) {
    const l = this._held(leaseId, epoch, lessee);
    l.expiresAt = Date.now() + this._ttl(ttlMs);
    const v = this._view(l);
    this.emit('renew', v);
    return v;
  }

  /** End a lease now. Needs its epoch (and, over the mesh, the same lessee). */
  release(leaseId, epoch, { lessee } = {}) {
    const l = this._held(leaseId, epoch, lessee);
    this._leases.delete(leaseId);
    const v = this._view(l);
    this.emit('release', v);
    return { released: true, leaseId, epoch: l.epoch };
  }

  /** Every live lease. */
  leases() { this._sweep(); return [...this._leases.values()].map((l) => this._view(l)); }

  _sweep() {
    const now = Date.now();
    for (const [id, l] of this._leases) {
      if (l.expiresAt <= now) { this._leases.delete(id); this.emit('expire', this._view(l)); }
    }
  }

  close() { if (this._sweeper) clearInterval(this._sweeper); this._sweeper = null; }

  // ── ON THE MESH ──
  /** Serve /xmbl/compute/1.0.0 on the attached XNNode. Idempotent. Call after xn.start(). */
  async attachNetwork() {
    if (this._attached || !this.xn?.started || typeof this.xn.handleStream !== 'function') return this._attached;
    this._attached = true;
    await this.xn.handleStream(this.protocol, (stream, info) => this._serve(stream, info));
    return true;
  }

  async _serve(stream, info) {
    let reply;
    try {
      const req = await frameReader(stream).json();
      const lessee = info?.peer;
      if (req.op === 'cap') reply = { ok: true, ...this.capacity(), lessee: this.lessees ? this.lessees.has(String(lessee)) : true };
      else if (req.op === 'lease') reply = { ok: true, lease: this.lease({ lessee, slots: req.slots, ttlMs: req.ttlMs, meta: req.meta ?? null }) };
      else if (req.op === 'renew') { this._assertLessee(lessee); reply = { ok: true, lease: this.renew(req.leaseId, req.epoch, { lessee, ttlMs: req.ttlMs }) }; }
      else if (req.op === 'release') { this._assertLessee(lessee); reply = { ok: true, ...this.release(req.leaseId, req.epoch, { lessee }) }; }
      else throw new Error(`unknown op ${req.op}`);
    } catch (err) {
      reply = { ok: false, error: err?.message || String(err), code: err?.code };
    }
    await writeJSON(stream, reply);
    await stream.close();
  }

  async _call(peer, req, { timeoutMs } = {}) {
    if (!this.xn || typeof this.xn.openStream !== 'function') throw new Error('no network attached');
    const ms = timeoutMs ?? this.callTimeoutMs;
    const ac = new AbortController();
    let stream = null;
    let timer;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => {
        const err = Object.assign(new Error(`peer ${peer}: compute ${req.op} did not finish within ${ms} ms`), { code: 'COMPUTE_TIMEOUT' });
        ac.abort(err); try { stream?.abort?.(err); } catch {}
        reject(err);
      }, ms);
    });
    const work = (async () => {
      ({ stream } = await this.xn.openStream(peer, this.protocol, { signal: ac.signal }));
      await writeJSON(stream, req);
      await stream.close();
      const reply = await frameReader(stream).json();
      if (!reply.ok) throw Object.assign(new Error(`peer ${peer}: ${reply.error}`), { code: reply.code || 'PEER_REFUSED' });
      return reply;
    })();
    work.catch(() => {});
    try { return await Promise.race([work, deadline]); } finally { clearTimeout(timer); }
  }

  /** A peer's live compute capacity (see capacity()), plus `lessee`: whether this node may lease there. */
  async peerCapacity(peer, opts) { const { ok: _ok, ...cap } = await this._call(peer, { op: 'cap' }, opts); return cap; }

  /** Lease slots on a peer. Returns the lease ({ leaseId, epoch, slots, expiresAt, ... }) plus `peer`. */
  async leaseOn(peer, { slots = 1, ttlMs, meta, ...opts } = {}) {
    return { ...(await this._call(peer, { op: 'lease', slots, ttlMs, meta }, opts)).lease, peer: String(peer) };
  }

  async renewOn(peer, lease, { ttlMs, ...opts } = {}) {
    return { ...(await this._call(peer, { op: 'renew', leaseId: lease.leaseId, epoch: lease.epoch, ttlMs }, opts)).lease, peer: String(peer) };
  }

  async releaseOn(peer, lease, opts) {
    const { ok: _ok, ...r } = await this._call(peer, { op: 'release', leaseId: lease.leaseId, epoch: lease.epoch }, opts);
    return r;
  }

  /**
   * Ask each peer for its capacity (in parallel, failures skipped) and return the ones with at least `slots` free
   * that would admit this node, most free slots first: [{ peer, ...capacity }].
   */
  async findCapacity(peers, { slots = 1, ...opts } = {}) {
    const res = await Promise.all([...new Set(peers.map(String))].map((p) => this.peerCapacity(p, opts).then((c) => ({ peer: p, ...c })).catch(() => null)));
    return res.filter((c) => c && c.lessee && c.freeSlots >= slots).sort((a, b) => b.freeSlots - a.freeSlots);
  }
}
