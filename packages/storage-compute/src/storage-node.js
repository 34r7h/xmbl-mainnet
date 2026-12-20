import { createHash, randomBytes } from 'crypto';
import { writeFrame, writeJSON, frameReader } from './stream-frames.js';

export const SHARD_PROTOCOL = '/xmbl/shard/1.0.0';
import { Level } from 'level';

/** Thrown by a shard call that fails fast because the peer was marked down by an earlier failed dial or deadline. */
export class PeerDownError extends Error {
  constructor(peer, until) {
    super(`peer ${peer} is down (a recent dial or deadline failed); retry after ${new Date(until).toISOString()}`);
    this.code = 'PEER_DOWN'; this.peer = peer; this.until = until;
  }
}

/** Thrown by a shard call that did not finish within its deadline. */
export class ShardCallTimeoutError extends Error {
  constructor(peer, op, ms) {
    super(`peer ${peer}: shard ${op} did not finish within ${ms} ms`);
    this.code = 'SHARD_TIMEOUT'; this.peer = peer; this.op = op; this.timeoutMs = ms;
  }
}

const SELF = 'self';

/**
 * Availability-probe proof: sha256(nonce || shard bytes). The prober picks a
 * fresh nonce per probe, so a responder cannot pre-compute or replay proofs —
 * it must hold the actual shard bytes at probe time. Both sides (responder
 * here, verifier wherever the shard was sourced from) use this same function.
 */
export function computeProbeProof(nonce, data) {
  const hash = createHash('sha256');
  hash.update(String(nonce));
  hash.update(data);
  return hash.digest('hex');
}

export class StorageNode {
  constructor(options = {}) {
    this.capacity = options.capacity || 1000000; // 1MB default
    this.used = 0;
    this.dbPath = options.dbPath || './data/storage';
    this.db = null; // Will be initialized async
    // DURABILITY IS A THREE-STATE, AND null IS THE POINT. `true`/`false` are only meaningful once _init
    // has settled; before that the answer is NOT KNOWN, and it must not read as healthy. `this.db` cannot
    // carry this — `new Level(...)` is assigned SYNCHRONOUSLY and only replaced in the catch AFTER the
    // await, so a caller that inspected `db` straight after `new` saw a Level handle on a node that was
    // about to fail. Await ready() (or any async method) before trusting this field.
    this.durable = null;
    this.initError = null;
    // Opt-in to a node that keeps shards in memory only. Nothing implicit sets this: an in-memory node is
    // something a caller ASKS for, never something it is quietly given (see _init).
    this.volatile = options.volatile === true;
    this.shards = new Map(); // shardId -> Shard metadata
    this.shardsStored = 0; // cumulative count of shards persisted (metrics: shards_stored)
    this._initPromise = this._init();

    // Integration: xn for P2P networking
    this.xn = options.xn || null;
    this.requestTopic = options.requestTopic || 'storage:shard_request';
    this.responseTopic = options.responseTopic || 'storage:shard_response';
    this.probeRequestTopic = options.probeRequestTopic || 'storage:probe_request';
    this.probeResponseTopic = options.probeResponseTopic || 'storage:probe_response';
    
    // Integration: xpc for payment consensus
    this.xpc = options.xpc || null;
    
    // Integration: xclt for payment recording
    this.xclt = options.xclt || null;
    
    // Peer writes (another node pushing a shard here over a direct stream) are OFF unless asked for: a node
    // that accepts bytes from any peer is a free disk for the mesh, so the operator opts in.
    this.acceptPeerPuts = options.acceptPeerPuts === true;
    // WHO MAY WRITE HERE. With acceptPeerPuts on and no list, any peer may put (and unref its own refs). A list of
    // libp2p peer ids narrows put/unref/list to those peers; the id is the one the connection authenticated
    // (noise), never a claim inside the request. setWriters() changes it at runtime.
    this.writers = Array.isArray(options.writers) ? new Set(options.writers.map(String)) : null;
    // DEADLINES AND THE CIRCUIT BREAKER. Every outbound shard call (dial + request + reply) must finish within
    // callTimeoutMs or it rejects with ShardCallTimeoutError. A call whose dial fails or misses its deadline marks
    // the peer down for downForMs, and calls to a down peer reject at once with PeerDownError instead of waiting
    // out another dial. A peer that answers — even with an error — is up.
    this.callTimeoutMs = options.callTimeoutMs ?? 30000;
    this.downForMs = options.downForMs ?? 10000;
    this._down = new Map(); // peer -> { until, error }
    this.opsServed = {}; // op -> count of inbound shard-protocol requests answered (metrics)
    // Where this node can fail together with others (a rack, a host, a region). Placement spreads an object's
    // shards across distinct domains. Defaults to unique-per-node, which is only true if each node is its own box.
    this.failureDomain = options.failureDomain || null;
    this.shardProtocol = options.shardProtocol || SHARD_PROTOCOL;
    this._pending = new Map(); // shardId -> [{ resolve, timer }] for requestShard over pubsub
    this._attached = false;

    // ⛔ A StorageNode built BEFORE xn.start() used to stay off the network for life: the subscribe block
    // below ran only `if (xn.started)`, and core constructs StorageNode in its constructor, before
    // `await xn.start()`. So every real node stored shards it could never serve. attachNetwork() is the
    // subscribe step on its own; core calls it right after the network starts, and calling it here too
    // keeps the old behaviour for a caller that hands in an already-started node.
    if (this.xn && this.xn.started) this.attachNetwork().catch(() => {});
  }

  /**
   * Put this node on the network: subscribe to the shard and probe topics and serve the direct-stream shard
   * protocol. Idempotent. Call after `xn.start()`.
   */
  async attachNetwork() {
    if (this._attached || !this.xn || !this.xn.started) return this._attached;
    this._attached = true;
    const sub = (topic, fn) => {
      this.xn.subscribe(topic).catch(() => {});
      this.xn.on(`message:${topic}`, fn);
    };
    sub(this.requestTopic, (data) => this._handleShardRequest(data));
    sub(this.responseTopic, (data) => this._handleShardResponse(data));
    sub(this.probeRequestTopic, (data) => this._handleProbeRequest(data));
    if (typeof this.xn.handleStream === 'function') {
      await this.xn.handleStream(this.shardProtocol, (stream, info) => this._serveShardStream(stream, info));
    }
    return true;
  }

  // ── DIRECT-STREAM SHARD PROTOCOL ─────────────────────────────────────────────────────────────────────
  // One request per stream. Request: a JSON frame {op:'get'|'has'|'put'|'probe', ...}; for 'put' a second
  // frame carries the bytes. Response: a JSON frame {ok, ...}; for 'get' a second frame carries the bytes.
  async _serveShardStream(stream, info) {
    const r = frameReader(stream);
    let reply;
    let bytes = null;
    try {
      const req = await r.json();
      this.opsServed[req.op] = (this.opsServed[req.op] || 0) + 1;
      if (req.op === 'get') {
        const shard = await this.getShard(req.shardId);
        reply = { ok: true, shardId: shard.shardId, index: shard.index, size: shard.data.length };
        bytes = shard.data;
      } else if (req.op === 'stat') {
        reply = { ok: true, capacity: this.capacity, used: this.used, free: this.capacity - this.used,
          failureDomain: this.failureDomain, acceptPeerPuts: this.acceptPeerPuts, durable: this.durable === true };
      } else if (req.op === 'has') {
        reply = { ok: true, has: this.shards.has(req.shardId) };
      } else if (req.op === 'probe') {
        reply = { ok: true, ...(await this.respondToProbe(req)) };
      } else if (req.op === 'put') {
        this._assertWriter(info?.peer);
        const data = Buffer.from(await r.next());
        const meta = req.meta && typeof req.meta === 'object' ? req.meta : {};
        const { ref: _r, refs: _rs, ...cleanMeta } = meta;
        const shardId = await this.storeShard({ ...cleanMeta, index: req.index, data }, null, { writer: info?.peer, ref: req.ref });
        reply = { ok: true, shardId, from: info?.peer };
      } else if (req.op === 'unref') {
        this._assertWriter(info?.peer);
        reply = { ok: true, ...(await this.unrefLocal(req.shardId, { writer: info?.peer, ref: req.ref })) };
      } else if (req.op === 'list') {
        this._assertWriter(info?.peer);
        reply = { ok: true, ...this.listLocal({ writer: info?.peer, ref: req.ref, after: req.after, limit: req.limit }) };
      } else {
        throw new Error(`unknown op ${req.op}`);
      }
    } catch (err) {
      reply = { ok: false, error: err?.message || String(err) };
    }
    await writeJSON(stream, reply);
    if (bytes) await writeFrame(stream, bytes);
    await stream.close();
  }

  _assertWriter(peer) {
    if (!this.acceptPeerPuts) throw new Error('this node does not accept shards from peers (acceptPeerPuts is off)');
    if (this.writers && !this.writers.has(String(peer))) throw new Error(`peer ${peer} is not an allowed writer on this node`);
  }

  /** Replace the writer allowlist (an array of peer ids), or pass null to admit any peer when acceptPeerPuts is on. */
  setWriters(list) { this.writers = Array.isArray(list) ? new Set(list.map(String)) : null; }

  /** Is `peer` currently marked down by the circuit breaker? Returns { until, error } or null. */
  peerDown(peer) {
    const d = this._down.get(String(peer));
    if (!d) return null;
    if (d.until <= Date.now()) { this._down.delete(String(peer)); return null; }
    return d;
  }

  /** Every peer the circuit breaker currently holds down: [{ peer, until, error }]. */
  downPeers() {
    return [...this._down.keys()].map((p) => ({ peer: p, ...this.peerDown(p) })).filter((d) => d.until);
  }

  /** Forget a peer's down mark (e.g. after the caller learns it reconnected). */
  markPeerUp(peer) { this._down.delete(String(peer)); }

  async _shardCall(peer, req, payload = null, { allowRelay = true, signal, timeoutMs } = {}) {
    if (!this.xn || typeof this.xn.openStream !== 'function') throw new Error('no network attached');
    const key = String(peer);
    const down = this.peerDown(key);
    if (down) throw new PeerDownError(key, down.until);
    const ms = timeoutMs ?? this.callTimeoutMs;
    const ac = new AbortController();
    const onOuter = () => ac.abort(signal.reason);
    if (signal) { if (signal.aborted) ac.abort(signal.reason); else signal.addEventListener('abort', onOuter, { once: true }); }
    let stream = null;
    let answered = false;
    let timer;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => {
        const err = new ShardCallTimeoutError(key, req.op, ms);
        ac.abort(err);
        try { stream?.abort?.(err); } catch {}
        reject(err);
      }, ms);
    });
    const work = (async () => {
      const opened = await this.xn.openStream(peer, this.shardProtocol, { allowRelay, signal: ac.signal });
      stream = opened.stream;
      await writeJSON(stream, req);
      if (payload) await writeFrame(stream, payload);
      await stream.close();
      const r = frameReader(stream);
      const reply = await r.json();
      answered = true;
      if (!reply.ok) throw Object.assign(new Error(`peer ${peer}: ${reply.error}`), { code: 'PEER_REFUSED', peer: key });
      const data = req.op === 'get' ? Buffer.from(await r.next()) : null;
      return { reply, data, relayed: opened.relayed };
    })();
    work.catch(() => {});
    try {
      const out = await Promise.race([work, deadline]);
      this._down.delete(key);
      return out;
    } catch (err) {
      // A peer that answered is up, whatever it said. One that never answered (dial failed, deadline passed,
      // stream died before the reply) is marked down so the next call fails fast instead of waiting again.
      if (!answered && !(signal && signal.aborted && err === signal.reason)) {
        this._down.set(key, { until: Date.now() + this.downForMs, error: err?.message || String(err) });
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onOuter);
    }
  }

  /** Fetch a shard's bytes from a named peer over a direct stream. Verifies the bytes hash to `shardId`. */
  async fetchShard(peer, shardId, opts) {
    const { reply, data, relayed } = await this._shardCall(peer, { op: 'get', shardId }, null, opts);
    if (this._hashShard({ index: reply.index, data }) !== shardId) throw new Error(`integrity: shard ${shardId} from ${peer} does not hash to its id`);
    return { shardId, index: reply.index, data, relayed };
  }

  /**
   * Store a shard on a named peer (it must run with acceptPeerPuts, and list this node if it keeps a writer list).
   * `opts.ref` names what holds the shard there (e.g. an object or lineage id); the peer keeps the bytes while any
   * ref remains, and only the writer that added a ref can drop it (unrefShard). Returns the shardId the peer computed.
   */
  async pushShard(peer, shard, opts = {}) {
    const { data, index, ...meta } = shard;
    const { ref, ...callOpts } = opts || {};
    const expect = this._hashShard({ index, data });
    const { reply, relayed } = await this._shardCall(peer, { op: 'put', index, meta, ...(ref != null ? { ref: String(ref) } : {}) }, data, callOpts);
    if (reply.shardId !== expect) throw new Error(`integrity: peer ${peer} stored ${reply.shardId}, expected ${expect}`);
    return { shardId: reply.shardId, relayed };
  }

  /**
   * Drop this node's ref on a shard held by a named peer. With `opts.ref` only that ref goes; without it every ref
   * this node holds on the shard goes. The peer deletes the bytes when no ref from any writer remains.
   * Returns { shardId, deleted, refs } — `refs` is how many refs (all writers) still hold the shard.
   */
  async unrefShard(peer, shardId, opts = {}) {
    const { ref, ...callOpts } = opts || {};
    return (await this._shardCall(peer, { op: 'unref', shardId, ...(ref != null ? { ref: String(ref) } : {}) }, null, callOpts)).reply;
  }

  /** List the shards a named peer holds for this node (optionally only under `ref`), paged: { shards:[{shardId,size,refs}], next }. */
  async listPeerShards(peer, { ref, after, limit, ...callOpts } = {}) {
    const { reply } = await this._shardCall(peer, { op: 'list', ...(ref != null ? { ref: String(ref) } : {}), after, limit }, null, callOpts);
    return { shards: reply.shards, next: reply.next ?? null };
  }

  /** A named peer's storage stats: { capacity, used, free, failureDomain, acceptPeerPuts, durable }. */
  async peerStat(peer, opts) {
    return (await this._shardCall(peer, { op: 'stat' }, null, opts)).reply;
  }

  /** Does a named peer hold this shard? */
  async peerHasShard(peer, shardId, opts) {
    return (await this._shardCall(peer, { op: 'has', shardId }, null, opts)).reply.has === true;
  }

  /** Probe a named peer for possession with a fresh nonce; true only if its proof matches `expectedData`. */
  async probePeer(peer, shardId, expectedData, opts) {
    const nonce = randomBytes(16).toString('hex');
    const { reply } = await this._shardCall(peer, { op: 'probe', shardId, nonce }, null, opts);
    return reply.held === true && reply.proof === computeProbeProof(nonce, expectedData);
  }

  /**
   * Ask the whole mesh for a shard over pubsub (no peer named). Resolves with the first response whose bytes
   * hash to `shardId`; rejects after `timeoutMs`. Bulk transfers should use fetchShard on a named peer.
   */
  requestShard(shardId, { timeoutMs = 10000 } = {}) {
    if (!this.xn || !this.xn.started) return Promise.reject(new Error('no network attached'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const list = (this._pending.get(shardId) || []).filter((w) => w.timer !== timer);
        if (list.length) this._pending.set(shardId, list); else this._pending.delete(shardId);
        reject(new Error(`shard ${shardId} not received within ${timeoutMs} ms`));
      }, timeoutMs);
      const list = this._pending.get(shardId) || [];
      list.push({ resolve, timer });
      this._pending.set(shardId, list);
      this.xn.publish(this.requestTopic, { shardId }).catch((err) => { clearTimeout(timer); reject(err); });
    });
  }

  async _handleProbeRequest(data) {
    if (!data || !data.shardId) return;
    const response = await this.respondToProbe(data);
    if (this.xn && this.xn.started) {
      try {
        await this.xn.publish(this.probeResponseTopic, response);
      } catch (error) {
        // Silently handle network errors
      }
    }
  }

  /**
   * Answer an availability probe: prove this node holds the shard's bytes.
   * @param {{shardId: string, nonce?: string|number, probeId?: string}} probe
   * @returns {Promise<{shardId: string, held: boolean, proof?: string, probeId?: string}>}
   *   held:true with proof = computeProbeProof(nonce, data) when the shard is
   *   held; held:false (no proof) when it is absent.
   */
  async respondToProbe(probe) {
    const { shardId, nonce = '', probeId } = probe;
    try {
      const shard = await this.getShard(shardId);
      return { shardId, probeId, held: true, proof: computeProbeProof(nonce, shard.data) };
    } catch (error) {
      return { shardId, probeId, held: false };
    }
  }
  
  async _handleShardRequest(data) {
    // Handle incoming shard request
    if (data.shardId) {
      try {
        const shard = await this.getShard(data.shardId);
        if (this.xn && this.xn.started) {
          try {
            await this.xn.publish(this.responseTopic, {
              shardId: shard.shardId,
              shard: {
                index: shard.index,
                data: shard.data.toString('base64')
              }
            });
          } catch (error) {
            // Silently handle network errors
          }
        }
      } catch (error) {
        // Shard not found, ignore
      }
    }
  }
  
  _handleShardResponse(msg) {
    const waiters = msg && this._pending.get(msg.shardId);
    if (!waiters || !msg.shard) return;
    const data = Buffer.from(msg.shard.data, 'base64');
    if (this._hashShard({ index: msg.shard.index, data }) !== msg.shardId) return; // a forged or corrupt answer is ignored, not delivered
    this._pending.delete(msg.shardId);
    for (const w of waiters) { clearTimeout(w.timer); w.resolve({ shardId: msg.shardId, index: msg.shard.index, data }); }
  }

  // ⛔ A FAILED OPEN USED TO BE SILENT, AND THAT SILENCE WAS A DATA-LOSS TRAP.
  //
  // This catch block used to read, in its entirety: `this.db = new Map()` under the comment "If LevelDB
  // fails, use in-memory storage". No throw, no flag, no log. The node then behaved EXACTLY like a healthy
  // one — storeShard returned a shard id, getShard read the bytes back, getUsed() counted them — and every
  // byte died at the next restart with nothing having said so. A caller could not detect it either: a
  // write-then-read canary PASSES in this state, because the Map serves the read it just took.
  //
  // It is reached by an ordinary operational accident, not an exotic one. LevelDB takes an EXCLUSIVE LOCK
  // on its directory, so a second node on the same dbPath — two processes from one working directory, or a
  // deploy whose restart overlaps the outgoing process — degrades one of them to RAM. Both production
  // callers (packages/core/index.js, packages/desktop-app) pass `config.storage?.dbPath`, which is
  // routinely undefined and collapses to the shared default './data/storage'.
  //
  // AND IT MADE THE NODE LIE TO THE AVAILABILITY PROTOCOL. respondToProbe answers `held: true` with a
  // valid fresh-nonce proof for bytes that exist only in this process's memory. The proof is sound — the
  // bytes are there right now — so the mesh correctly concludes the shard is held, and is wrong about the
  // only thing it asked, which is whether the shard is STORED. A storage market cannot price custody it
  // cannot distinguish from a cache.
  //
  // So: the in-memory path still exists, because a volatile node is a legitimate thing to want, but it is
  // now something a caller ASKS FOR (`{ volatile: true }`) rather than something it is handed after a
  // failure it was never told about. Undeclared, a non-durable node refuses to store (see storeShard).
  async _init() {
    try {
      this.db = new Level(this.dbPath, { valueEncoding: 'buffer' });
      await this.db.open();
      // Reload persisted shard metadata so held shards (and the quota
      // accounting they consume) survive a restart.
      for await (const [key, value] of this.db.iterator({ gte: 'meta:', lt: 'meta:\xff' })) {
        try {
          const meta = JSON.parse(value.toString());
          this.shards.set(meta.shardId, meta);
          this.used += meta.size;
        } catch {
          // Skip unreadable metadata rather than fail the whole store.
        }
      }
      this.durable = true;
    } catch (error) {
      this.durable = false;
      this.initError = error;
      this.db = new Map();   // the node still FUNCTIONS; what it must never do is pass for durable
      const why = `${this.dbPath}: ${error?.message || error}`;
      if (this.volatile) console.warn(`[xsc] storage is in-memory by request (volatile) — ${why}`);
      else console.error(`[xsc] STORAGE IS NOT DURABLE — ${why}. Shards will NOT survive a restart and storeShard will refuse. A second node on the same dbPath is the usual cause (LevelDB holds an exclusive lock). Pass { volatile: true } to accept in-memory storage deliberately.`);
    }
  }

  async _ensureInit() {
    await this._initPromise;
  }

  /**
   * Await initialisation and report what this node actually is. The ONE call a caller needs before it
   * trusts the rung: `durable` is authoritative here and nowhere earlier, because _init settles async.
   * Returns { durable, volatile, dbPath, error, used, capacity, shards }.
   */
  async ready() {
    await this._ensureInit();
    return {
      durable: this.durable === true,
      volatile: this.volatile,
      dbPath: this.dbPath,
      error: this.initError ? (this.initError.message || String(this.initError)) : null,
      used: this.used,
      capacity: this.capacity,
      shards: this.shards.size,
    };
  }

  async storeShard(shard, paymentTx = null, { writer = SELF, ref = null } = {}) {
    await this._ensureInit();

    // "Stored" has to mean stored. Accepting bytes into a store that cannot keep them — and returning a
    // shard id that says it did — is the failure this guard exists to make impossible; a caller that
    // genuinely wants a memory-only node declares it and is let through.
    if (this.durable !== true && !this.volatile) {
      throw new Error(`Storage not durable (${this.dbPath}${this.initError ? `: ${this.initError.message || this.initError}` : ''}) — refusing to store bytes that will not survive a restart. Pass { volatile: true } to accept in-memory storage deliberately.`);
    }
    
    // Integration: Verify payment if xpc available
    if (this.xpc && paymentTx) {
      // Check if payment is finalized in consensus
      const stats = this.xpc.getMempoolStats();
      // In real system, would verify payment amount and finalization
    }
    
    const shardId = this._hashShard(shard);
    const w = String(writer ?? SELF);
    const refName = ref == null ? '' : String(ref);

    // THE SAME SHARD TWICE IS ONE SHARD. Its id is its content, so a second put (another generation that kept the
    // chunk, a retry) adds a ref and nothing else: no second copy of the bytes, no second charge against capacity.
    const have = this.shards.get(shardId);
    if (have) {
      const refs = have.refs || {};
      const list = refs[w] || [];
      if (!list.includes(refName)) {
        have.refs = { ...refs, [w]: [...list, refName] };
        await this._putMeta(have);
      }
      return shardId;
    }

    if (this.used + shard.data.length > this.capacity) {
      throw new Error('Storage full');
    }

    // Metadata is persisted alongside the bytes so the shard set (and its
    // quota accounting) can be rebuilt on restart. `data` stays out of the
    // metadata record — it lives under the shard: key.
    const { data: _data, ...rest } = shard;
    const meta = { ...rest, shardId, size: shard.data.length, refs: { [w]: [refName] } };
    if (this.db instanceof Map) {
      this.db.set(`shard:${shardId}`, shard.data);
    } else {
      await this.db.put(`shard:${shardId}`, shard.data);
      await this.db.put(`meta:${shardId}`, Buffer.from(JSON.stringify(meta)));
    }

    this.shards.set(shardId, meta);
    this.used += shard.data.length;
    this.shardsStored += 1;
    
    // Integration: Record payment in ledger if xclt available
    if (this.xclt && paymentTx) {
      try {
        await this.xclt.addTransaction(paymentTx);
      } catch (error) {
        console.warn('Failed to record payment in ledger:', error.message);
      }
    }
    
    return shardId;
  }

  async getShard(shardId) {
    await this._ensureInit();
    
    const shard = this.shards.get(shardId);
    if (!shard) {
      throw new Error('Shard not found');
    }
    
    let data;
    if (this.db instanceof Map) {
      data = this.db.get(`shard:${shardId}`);
    } else {
      data = await this.db.get(`shard:${shardId}`);
    }
    
    if (!data) {
      throw new Error('Shard data not found');
    }
    
    return { ...shard, data };
  }

  async _putMeta(meta) {
    if (!(this.db instanceof Map)) await this.db.put(`meta:${meta.shardId}`, Buffer.from(JSON.stringify(meta)));
  }

  /**
   * Drop `writer`'s ref (or all of its refs when `ref` is undefined) on a shard held here; delete the bytes when no
   * ref from any writer remains. A shard stored before refs existed has none recorded and is deleted by any allowed
   * writer. Returns { shardId, deleted, refs } (refs = remaining ref count across writers). Unknown shard → deleted:false, refs:0.
   */
  async unrefLocal(shardId, { writer = SELF, ref } = {}) {
    await this._ensureInit();
    const have = this.shards.get(shardId);
    if (!have) return { shardId, deleted: false, refs: 0, missing: true };
    const w = String(writer ?? SELF);
    const refs = { ...(have.refs || {}) };
    if (have.refs) {
      if (!refs[w]) {
        const n = Object.values(refs).reduce((a, l) => a + l.length, 0);
        return { shardId, deleted: false, refs: n };
      }
      if (ref === undefined || ref === null) delete refs[w];
      else {
        const left = refs[w].filter((x) => x !== String(ref));
        if (left.length) refs[w] = left; else delete refs[w];
      }
    }
    const remaining = Object.values(refs).reduce((a, l) => a + l.length, 0);
    if (have.refs && remaining > 0) {
      have.refs = refs;
      await this._putMeta(have);
      return { shardId, deleted: false, refs: remaining };
    }
    await this.deleteShard(shardId);
    return { shardId, deleted: true, refs: 0 };
  }

  /**
   * The shards `writer` holds a ref on here (all shards when writer is null), optionally under one `ref`, sorted by
   * id and paged by `after`/`limit` (max 5000). Returns { shards: [{ shardId, size, refs }], next }.
   */
  listLocal({ writer = SELF, ref, after, limit = 1000 } = {}) {
    const w = writer == null ? null : String(writer);
    const lim = Math.max(1, Math.min(5000, Number(limit) || 1000));
    const ids = [...this.shards.keys()].sort().filter((id) => !after || id > after);
    const out = [];
    let next = null;
    for (const id of ids) {
      const m = this.shards.get(id);
      const mine = w == null ? Object.values(m.refs || {}).flat() : (m.refs?.[w] || []);
      if (w != null && !mine.length) continue;
      if (ref != null && !mine.includes(String(ref))) continue;
      if (out.length >= lim) { next = out[out.length - 1].shardId; break; }
      out.push({ shardId: id, size: m.size, refs: mine });
    }
    return { shards: out, next };
  }

  async deleteShard(shardId) {
    await this._ensureInit();
    
    const shard = this.shards.get(shardId);
    if (shard) {
      if (this.db instanceof Map) {
        this.db.delete(`shard:${shardId}`);
      } else {
        await this.db.del(`shard:${shardId}`);
        await this.db.del(`meta:${shardId}`);
      }
      this.used -= shard.size;
      this.shards.delete(shardId);
    }
  }

  getCapacity() {
    return this.capacity;
  }

  getUsed() {
    return this.used;
  }

  _hashShard(shard) {
    const hash = createHash('sha256');
    hash.update(shard.index.toString());
    hash.update(shard.data);
    return hash.digest('hex');
  }
}

