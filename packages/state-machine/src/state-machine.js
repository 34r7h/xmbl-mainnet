import { VerkleStateTree } from './verkle-tree.js';
import { StateDiff } from './state-diff.js';
import { StateShard } from './sharding.js';
import { StateAssembler } from './state-assembly.js';
import { Level } from 'level';
import { stateDiffWrites } from '@xmbl/cubic-ledger';
import { EventEmitter } from 'events';

// ⛔ StateMachine WAS a plain class, and _handleCubeComplete called `this.emit?.('state:committed', ...)`.
// `this.emit` was undefined, so the optional call swallowed itself and the event never existed: the one
// moment the chain commits a state root to a cube was unobservable to anything outside this file. Optional
// chaining on a method you own is not defensive, it is a silent no-op with a `?.` in front of it.
export class StateMachine extends EventEmitter {
  constructor(options = {}) {
    super();
    const dbPath = options.dbPath || './data/xvsm';
    this.db = new Level(dbPath);
    this._dbOpen = false;
    
    this.stateTree = new VerkleStateTree({ db: this.db });
    this.assembler = new StateAssembler();
    this.shards = [];
    this.totalShards = options.totalShards || 4;
    this.diffs = [];
    this._diffIndex = new Map();
    this.transactionLog = [];
    
    // Initialize shards
    for (let i = 0; i < this.totalShards; i++) {
      this.shards.push(new StateShard(i, this.totalShards));
    }
    
    // Integration: xclt for state commitments from ledger
    this.xclt = options.xclt || null;
    
    // Initialize database. KEEP THE PROMISE: `_dbOpen` flips true the moment Level opens, long before the
    // diff sweep and the tree rehydration have finished, so anything that polls `_dbOpen` and then reads a
    // count is reading a store mid-rebuild. `ready()` is the only genuine join point.
    this._ready = this._initDb().catch(() => {});
    
    // Listen to ledger events if available
    if (this.xclt) {
      this.xclt.on('block:added', async (block) => {
        await this._handleLedgerBlock(block);
      });
      
      // NAMED evt, NOT cube, because it is not one: the ledger emits
      // { cube, cubeId, validatorAverageTimestamp, level }. Calling the parameter `cube` here is what made
      // the envelope defect invisible for as long as it lasted — the wiring read as a promise the emitter
      // never made. _handleCubeComplete unwraps either shape; this name stops the next reader re-deriving it.
      this.xclt.on('cube:complete', (evt) => {
        this._handleCubeComplete(evt);
      });
    }
  }
  
  // Resolves once the store is open, the tree rehydrated from `state:`, and the diff rows swept and loaded.
  ready() { return this._ready || Promise.resolve(); }

  async _initDb() {
    try {
      await this.db.open();
      this._dbOpen = true;
      // The tree rehydrates itself from the `state:` keyspace; wait for it before deciding whether the diff
      // rows still need to be replayed, or an unfinished load reads as an empty tree.
      await this.stateTree.ready();
      await this._loadDiffs();
      await this._loadCanonKeys();
      await this._loadTransactionLog();
    } catch (error) {
      this._dbOpen = false;
    }
  }

  // THE CANONICAL KEY SET OUTLIVES THE PROCESS (v0.1.31). appendCanonical extends the set the tree was last rebuilt
  // to, and that set lived only in memory, so every restart refused the first append and the node paid a full
  // rebuild (about 60 s and every block row rewritten on the live set) to get back to where it already was. The set
  // is written as one `canon:k:<key>` row per key plus a count, `canon:n`, written last by a rebuild and in the same
  // batch as the keys by an append. It is restored only when the rows found match the count: a set that is not
  // whole is not used, and the next tick rebuilds as before.
  async _loadCanonKeys() {
    let n = null;
    try {
      const raw = await this.db.get('canon:n');
      if (raw !== undefined && raw !== null) n = Number(raw.toString());
    } catch { /* never written */ }
    if (!Number.isSafeInteger(n) || n < 0) return;
    const keys = new Set();
    try {
      for await (const [k] of this.db.iterator({ gte: 'canon:k:', lt: 'canon:k;' })) keys.add(k.toString().slice('canon:k:'.length));
    } catch { return; }
    if (keys.size === n) this._canonKeys = keys;
    else console.warn(`[XVSM] canonical key set not restored: ${keys.size} row(s), count says ${n}; the next tick rebuilds`);
  }
  
  async _loadDiffs() {
    if (!this._dbOpen) return;
    
    try {
      // ⛔ REPLAY, don't just collect. This loop used to restore `this.diffs` and stop there, leaving
      // `this.stateTree` EMPTY — so the Verkle root reset to 64 zeros on every restart even with every diff
      // sitting on disk. Same bug class as validation_tasks_mempool: persisted but never rehydrated.
      // Replay is safe to do in iterator order because the tree is a key->value map: the root is a function
      // of the final key set, not of application order (proven in verkle-integration.test.mjs, "same set in
      // any order yields the SAME root"). Later diffs for the same key legitimately overwrite earlier ones.
      // RE-KEY SWEEP. Rows written before content identity existed are keyed `diff:<block.id>`, so the same
      // anchor re-submitted under a fresh tx id left one row per submission and every one of them came back
      // here on boot. Rewriting each row under `diff:<identity>` collapses them: the identity-keyed row is
      // PUT first and the old key deleted only after, so nothing is lost if this is interrupted. Measured on
      // a live store 2026-09-15: 92,505 rows over 50,497 distinct anchors, 42,008 of them redundant.
      const loaded = [];
      let rekeyed = 0;
      for await (const [key, value] of this.db.iterator({ gt: 'diff:', lt: 'diff:\xFF' })) {
        const diffData = JSON.parse(value.toString());
        const diff = new StateDiff(diffData.txId, diffData.changes);
        diff.timestamp = diffData.timestamp;
        const want = this._diffKey(diff);
        const have = key.toString();
        if (have !== want) {
          try { await this.db.put(want, value); await this.db.del(have); rekeyed++; } catch { /* leave it */ }
        }
        if (this._recordDiff(diff)) loaded.push(diff);
      }
      if (rekeyed) console.log(`[XVSM] diff rows re-keyed to content identity: ${rekeyed}, distinct now ${this.diffs.length}`);

      // ⛔ REPLAY ONLY AS RECOVERY. This loop replayed every diff into the tree unconditionally, which is how
      // it papered over the real defect — VerkleStateTree._loadState restored the key map but never rebuilt
      // the trie, so the root read 64 zeros and the replay was the only thing putting keys back through
      // insert(). With the trie rebuilt on open, an unconditional replay is actively harmful: it reinstates
      // every key that rebuildFromCanonical deliberately dropped, so the canonical root a node adopts SURVIVES
      // until its next restart and no further. MEASURED 2026-09-15: rebuild to root 02eaf3e76c over 10
      // canonical anchors, restart, root 4bc7dd2813 over 50 keys — the node left the canonical set by booting.
      // Replay stays for the one case it is still needed: a store whose `state:` keyspace is genuinely empty.
      let replayed = 0;
      if (this.stateTree.state.size === 0 && loaded.length) {
        loaded.sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0) || String(a.txId).localeCompare(String(b.txId)));
        for (const diff of loaded) {
          for (const [k, v] of Object.entries(diff.changes || {})) {
            if (v === null) { await this.stateTree.delete?.(k); continue; }
            await this.stateTree.insert(k, v);
            replayed++;
          }
        }
      }
      if (replayed) console.log(`[XVSM] verkle tree recovered from diffs (state: keyspace was empty): ${replayed} change(s) from ${loaded.length} diff(s), root=${this.stateTree.getRoot().slice(0, 16)}…`);
    } catch (error) {
      // Ignore load errors
    }
  }
  
  async _loadTransactionLog() {
    if (!this._dbOpen) return;
    
    try {
      const logData = await this.db.get('transactionLog').catch(() => null);
      if (logData) {
        this.transactionLog = JSON.parse(logData.toString());
      }
    } catch (error) {
      // Ignore load errors
    }
  }
  
  async _saveDiff(diff) {
    if (!this._dbOpen) return;
    
    try {
      await this.db.put(this._diffKey(diff), JSON.stringify({
        txId: diff.txId,
        changes: diff.changes,
        timestamp: diff.timestamp
      }));
    } catch (error) {
      // Ignore save errors
    }
  }
  
  async _saveTransactionLog() {
    if (!this._dbOpen) return;
    
    try {
      await this.db.put('transactionLog', JSON.stringify(this.transactionLog));
    } catch (error) {
      // Ignore save errors
    }
  }
  
  // Derive the sparse Verkle state diff for ANY finalized transaction type.
  //
  // ⛔ THE BUG THIS FIXES: this handler used to apply a block only when `block.tx.type === 'state_diff'`.
  // Nothing in the system emits that type — every real transaction is an `anchor`, a `tx` (type-6), a `utxo`,
  // an `identity`, a `token_creation` or a `contract`. So the Verkle tree received NOTHING: measured live
  // 2026-08-02, state_root was 64 zeros with applied_tx_count 0 and state_diffs 0 while the ledger held 396
  // blocks and 14 cubes. A fully implemented state tree that no transaction could ever reach.
  //
  // Every transaction type IS a state change, so each maps to its natural key space. Keys are namespaced by
  // type so two kinds can never collide, and values carry only consensus-derived fields — nothing node-local,
  // because the state root is a cross-node commitment.
  // applied_tx_count COUNTED APPLY CALLS, NOT TRANSACTIONS. Every apply site appended to `this.diffs`
  // unconditionally while persisting to `diff:<txId>`, a key that OVERWRITES. So a second apply_backfill over
  // an unchanged block set left the verkle root identical (the root is a function of the final key SET) and
  // still added one array entry per block: MEASURED on node xmb0844bbed..., 82910 -> 104446 over the same
  // 21536 blocks, then 88486 after a restart reloaded the deduped rows from disk. A monitoring number that
  // moves on a repeated no-op cannot tell work from a replay, and /api/v1/xmbl/status publishes this one.
  // Upsert by txId so the in-memory set matches the durable one it was always meant to mirror.
  //
  // REPLACE, don't skip: re-applying a txId with different changes is a legitimate later state for that key
  // and the disk already resolves it that way. Skipping would leave the array disagreeing with the tree.
  //
  // INDEXED BY CONTENT IDENTITY, NOT BY TX ID, so the in-memory set matches the durable one key-for-key. Two
  // submissions of the same anchor carry different tx ids and are the SAME state change; keying either side
  // by the tx id makes them two of everything. See StateDiff.identity().
  _recordDiff(diff) {
    const id = diff.identity();
    const at = this._diffIndex.get(id);
    if (at === undefined) { this._diffIndex.set(id, this.diffs.length); this.diffs.push(diff); return true; }
    this.diffs[at] = diff;
    return false;
  }

  // The one place a diff's durable key is spelled. Every writer goes through it, or the re-key sweep in
  // _loadDiffs is fighting a writer that still uses the block id.
  _diffKey(diff) { return `diff:${diff.identity()}`; }

  _stateChangesFor(block) {
    const tx = block?.tx;
    if (!tx || typeof tx !== 'object') return null;
    switch (tx.type) {
      case 'state_diff': {
        // A state_diff writes xmbl datums under their micromined keys, or a contract's own receipt — the same rule
        // the door (validateShape) asks, so a block that reached this tree some other way (sync, rebuild) still
        // cannot write identity:, utxo:, spend:, tx:, token:, contract:, anchor: or xcl/ keys.
        const w = stateDiffWrites(tx);
        return w.ok ? w.changes : null;
      }
      case 'anchor':
        // An anchor asserts "this event hash existed at this time". The assertion is the state.
        if (!tx.event || !tx.hash) return null;
        return { [`anchor:${tx.event}:${tx.hash}`]: { ts: tx.ts ?? null } };
      case 'tx': {
        // Type-6 value tx: the xid is content-addressed, so it is its own key.
        if (!tx.xid) return null;
        return { [`tx:${tx.xid}`]: {
          chain: tx.chain ?? null, from: tx.from ?? null, to: tx.to ?? null,
          asset: tx.asset ?? null, amount: tx.amount ?? null, unspent: tx.unspent ?? null } };
      }
      case 'utxo':
        if (!tx.from || !tx.to) return null;
        return { [`utxo:${block.id}`]: { from: tx.from, to: tx.to, amount: tx.amount ?? null } };
      case 'identity':
        if (!tx.publicKey) return null;
        return { [`identity:${tx.from ?? block.id}`]: { publicKey: tx.publicKey } };
      case 'token_creation':
        if (!tx.tokenId) return null;
        return { [`token:${tx.tokenId}`]: { creator: tx.creator ?? null } };
      case 'contract':
        if (!tx.contractHash) return null;
        return { [`contract:${tx.contractHash}`]: { abi: tx.abi ?? null } };
      default:
        return null;
    }
  }

  async _handleLedgerBlock(block) {
    // JOIN THE STORE BEFORE TOUCHING IT. This handler is wired to `block:added` in the CONSTRUCTOR, so the
    // ledger can deliver a block while `_initDb` is still opening the db and rehydrating the tree. Both
    // writes below swallow their errors (by design — an in-memory fallback must not take the node down),
    // which means an early block was applied to the in-memory tree and persisted NOWHERE: the root looked
    // right for the life of the process and came back 64 zeros on the next boot, with nothing logged.
    // MEASURED: applying two blocks before `ready()` resolved gave root ad778ca2… in-process and
    // 0000000000… after a restart; awaiting `ready()` first, the same root survives.
    await this.ready();
    const changes = this._stateChangesFor(block);
    if (!changes || !Object.keys(changes).length) return;
    try {
      const diff = new StateDiff(block.id, changes);
      this._recordDiff(diff);
      for (const [key, value] of Object.entries(changes)) {
        await this.stateTree.insert(key, value);
      }
      if (this._dbOpen !== false) {
        // StateDiff.serialize() ALREADY returns a JSON string — wrapping it in JSON.stringify again
        // double-encodes, so _loadDiffs parses back a string instead of an object and `changes` comes out
        // undefined, silently replaying nothing. Store the serialized form directly.
        try { await this.db.put(this._diffKey(diff), diff.serialize()); }
        catch { /* in-memory fallback */ }
      }
    } catch (error) {
      console.warn('Failed to apply ledger block to state tree:', error.message);
    }
  }

  // BACKFILL — apply every block the LEDGER already holds on disk, without waiting for a seal round.
  //
  // WHY THIS EXISTS AND IS NOT MERELY A CONVENIENCE. The `block:added` doorbell was missing entirely, so on a
  // deployment that has been running for weeks the tree is empty while the ledger holds thousands of blocks
  // (measured 2026-08-17: 711 txs, 5,594 block rows, 202 cubes, applied_tx_count 0). Restoring the emit fixes
  // the FUTURE; it cannot recover the past, because a diff is DERIVED at apply time and none were ever
  // derived — _loadDiffs replays an empty set no matter how long it runs. Worse, the emit rides the sealed
  // path, and sealing needs a validation quorum: where a node cannot reach `required` leads, no seal round
  // agrees, the emit never fires, and apply stays at 0 with a correct patch installed. This walks the
  // persisted rows directly, so it depends on neither the doorbell nor the quorum.
  //
  // IDEMPOTENT BY CONSTRUCTION, safe to run repeatedly and concurrently with live applies: the Verkle root is
  // a function of the final key SET, not of application order (proven in verkle-integration.test.mjs, "same
  // set in any order yields the SAME root"), and re-inserting a key with the same value is a no-op on the
  // root. Blocks whose type maps to nothing are skipped, not failed.
  //
  // `ledgerDb` defaults to the ledger this state machine was constructed with. Returns counts rather than
  // logging them, so a caller (control socket, test, ops script) reports the real number instead of a claim.
  async backfillFromLedger(ledgerDb = null) {
    const db = ledgerDb || (this.xclt && this.xclt.db) || null;
    const out = { scanned: 0, applied: 0, skipped: 0, failed: 0, state_root: null, started: true };
    if (!db) { out.started = false; out.error = 'no ledger db available to backfill from'; return out; }
    for await (const [, value] of db.iterator({ gte: 'block:', lt: 'block;' })) {
      out.scanned++;
      let block;
      try { block = JSON.parse(value.toString()); }
      catch { out.failed++; continue; }
      // The persisted row is plain JSON, and _stateChangesFor only reads block.tx / block.id — no Block
      // instance is needed, and constructing one would risk re-deriving a hash that must not change.
      const changes = this._stateChangesFor(block);
      if (!changes || !Object.keys(changes).length) { out.skipped++; continue; }
      try {
        const diff = new StateDiff(block.id, changes);
        this._recordDiff(diff);
        for (const [key, val] of Object.entries(changes)) await this.stateTree.insert(key, val);
        if (this._dbOpen !== false) {
          try { await this.db.put(this._diffKey(diff), diff.serialize()); } catch { /* in-memory fallback */ }
        }
        out.applied++;
      } catch { out.failed++; }
    }
    out.state_root = this.stateTree.getRoot();
    return out;
  }

  // AUTHORITATIVE REBUILD from the broker's canonical anchor set. The nodes sit on separate private networks
  // and cannot gossip blocks to each other, so their ledgers drift and their roots diverge. Every node CAN
  // reach the broker over HTTPS, so it fetches the ONE canonical set and rebuilds its verkle state from
  // exactly that — clearing first so no stale/extra key survives. The root is a pure function of the applied
  // set (apply-path.test.mjs), so every node that runs this lands on the identical root. Returns counts + the
  // resulting root. `anchors` is [{event,hash,ts}] — the shape GET /xmbl/anchors/canonical serves.
  async rebuildFromCanonical(anchors) {
    const list = Array.isArray(anchors) ? anchors : [];
    const out = { requested: list.length, applied: 0, skipped: 0, state_root: null, started: true };
    // The persisted key set goes first, its count before its rows, so a rebuild that dies part way leaves no set a
    // boot would restore.
    this._canonKeys = null;
    if (this._dbOpen) {
      try { await this.db.del('canon:n'); } catch { /* none */ }
      try { await this.db.clear({ gte: 'canon:k:', lt: 'canon:k;' }); } catch { /* none */ }
    }
    await this.stateTree.clear();
    this.diffs = [];
    this._diffIndex.clear();
    // ⛔ THE DURABLE ROWS COME TOO. Clearing `this.diffs` in memory while 92,505 `diff:` rows stay on disk is
    // not an authoritative rebuild — it is one that lasts until the next boot reads them back. The tree's
    // `state:` keyspace is cleared above for exactly this reason; the diff keyspace is the same commitment
    // written twice, and leaving half of it behind is what made the canonical set un-adoptable across a
    // restart. The blocks themselves are untouched in the ledger: backfillFromLedger regenerates local
    // history on demand, and the canonical rows are re-persisted below.
    if (this._dbOpen) {
      try {
        if (typeof this.db.clear === 'function') await this.db.clear({ gte: 'diff:', lt: 'diff:\xFF' });
        else for await (const [k] of this.db.iterator({ gte: 'diff:', lt: 'diff:\xFF' })) { try { await this.db.del(k); } catch { /* */ } }
      } catch { /* best-effort */ }
    }
    // ⛔ RECORD A DIFF FOR EVERY ANCHOR APPLIED, or applied_tx_count IS ZERO BY CONSTRUCTION. This loop wrote
    // straight into the tree and never touched `this.diffs`, which it had just emptied — and
    // getStatistics().totalTransactions is transactionLog.length + diffs.length. So the moment a node runs the
    // convergence primitive, the number every node reads as "is this node applying anything" resets to 0
    // and STAYS 0 no matter how many anchors it applied. MEASURED 2026-09-15: this node held a correct root
    // over 3,941 applied anchors and published applied_tx_count 0; across the nodes 42 of 46 reporting nodes
    // read 0, and a design ruling was written on the premise that 41 of them had "applied nothing". They had.
    // The diff is not bookkeeping — it is the same StateDiff the block path records, keyed by the anchor's own
    // content, so a rebuild and a live apply of the same anchor upsert to ONE row rather than two.
    const keys = new Set();
    for (const a of list) {
      if (!a || !a.event || !a.hash) { out.skipped++; continue; }
      try {
        const key = await this._insertCanonical(a);
        keys.add(key);
        out.applied++;
      } catch { out.skipped++; }
    }
    // The key set this tree was rebuilt to, kept for appendCanonical: an append extends exactly this set and
    // removes anything else, so the tree stays the same function of the canonical set a rebuild makes it.
    // Persisted in batches, the count last.
    if (this._dbOpen) {
      try {
        let ops = [];
        for (const key of keys) {
          ops.push({ type: 'put', key: `canon:k:${key}`, value: '' });
          if (ops.length >= 1000) { await this.db.batch(ops); ops = []; }
        }
        ops.push({ type: 'put', key: 'canon:n', value: String(keys.size) });
        await this.db.batch(ops);
      } catch { /* not persisted: the next boot holds no set and rebuilds, as before */ }
    }
    this._canonKeys = keys;
    out.state_root = this.stateTree.getRoot();
    return out;
  }

  async _insertCanonical(a) {
    const key = `anchor:${a.event}:${a.hash}`;
    const value = { ts: a.ts ?? null };
    await this.stateTree.insert(key, value);
    const diff = new StateDiff(key, { [key]: value });
    this._recordDiff(diff);
    if (this._dbOpen) { try { await this.db.put(this._diffKey(diff), diff.serialize()); } catch { /* in-memory fallback */ } }
    return key;
  }

  // EXTEND THE CANONICAL TREE BY A DELTA — the incremental half of rebuildFromCanonical, and the same result.
  //
  // rebuildFromCanonical clears the tree and inserts one key per canonical anchor, so after it the tree holds
  // exactly the canonical keys: anything a sealed face applied between ticks (a live value tx, an anchor the
  // broker has not journaled yet) is gone on the next rebuild. An append must leave the same tree a rebuild of
  // the extended set would, so it does both halves surgically: every key not in the set this tree was rebuilt
  // to (or added since) is forgotten, then the delta's keys are inserted. Refused (started:false) when this
  // process has not rebuilt the tree yet, because then there is no set to extend.
  async appendCanonical(anchors) {
    const list = Array.isArray(anchors) ? anchors : [];
    const out = { requested: list.length, applied: 0, skipped: 0, forgot: 0, state_root: null, started: true };
    if (!(this._canonKeys instanceof Set)) return { ...out, started: false, error: 'no canonical rebuild in this process to append to' };
    await this.ready();
    const incoming = new Set();
    for (const a of list) if (a && a.event && a.hash) incoming.add(`anchor:${a.event}:${a.hash}`);
    const keep = (key) => this._canonKeys.has(key) || incoming.has(key);
    const stray = [];
    for (const key of this.stateTree.state.keys()) if (!keep(key)) stray.push(key);
    for (const key of stray) await this.stateTree.delete(key);
    out.forgot = stray.length;
    // The diffs a rebuild would leave are exactly one per canonical key; any other (a block's multi-key diff, a
    // stray's single-key one) goes, in memory and on disk, in ONE pass — forget() re-indexes per key, which is
    // quadratic on the tens of thousands of strays a rebuild's in-flight block handlers can leave behind.
    if (stray.length || this.diffs.length > this._canonKeys.size) {
      const kept = [];
      for (const d of this.diffs) {
        if (keep(d.identity())) { kept.push(d); continue; }
        if (this._dbOpen) { try { await this.db.del(this._diffKey(d)); } catch { /* already gone */ } }
      }
      if (kept.length !== this.diffs.length) {
        this.diffs = kept;
        this._diffIndex.clear();
        this.diffs.forEach((d, i) => this._diffIndex.set(d.identity(), i));
      }
    }
    const added = [];
    for (const a of list) {
      if (!a || !a.event || !a.hash) { out.skipped++; continue; }
      try {
        const key = await this._insertCanonical(a);
        if (!this._canonKeys.has(key)) { this._canonKeys.add(key); added.push(key); }
        out.applied++;
      } catch { out.skipped++; }
    }
    // The new keys and the new count in one batch; an append that adds no key writes nothing here.
    if (added.length && this._dbOpen) {
      const ops = added.map((key) => ({ type: 'put', key: `canon:k:${key}`, value: '' }));
      ops.push({ type: 'put', key: 'canon:n', value: String(this._canonKeys.size) });
      try { await this.db.batch(ops); }
      catch { try { await this.db.del('canon:n'); } catch { /* the boot finds a count that does not match */ } }
    }
    out.state_root = this.stateTree.getRoot();
    return out;
  }

  // FORGET SPECIFIC KEYS — the surgical counterpart to rebuildFromCanonical's wholesale replace. A canonical
  // rebuild can only drop a key by rebuilding the WHOLE tree from a set that omits it, which is exactly the
  // operation a node holding un-rescuable blocks is forbidden to run. This removes named keys and nothing
  // else: the `state:` row (via stateTree.delete), the in-memory diff, and the durable `diff:` row that
  // _loadDiffs would otherwise replay back into an empty tree on the next boot. Leaving that row behind is
  // what makes a deletion last until the next restart and no further.
  //
  // Returns what it ACTUALLY removed per key, never a claim: `was_present` is read from the tree BEFORE the
  // delete, so a caller can tell "this node never held it" from "this node held it and now does not".
  async forget(keys) {
    const list = Array.isArray(keys) ? keys : [keys];
    const out = { requested: list.length, removed: 0, absent: 0, keys: [], state_root: null };
    for (const key of list) {
      if (typeof key !== 'string' || !key) { out.keys.push({ key, was_present: null, removed: false, error: 'not a key' }); continue; }
      const was = this.stateTree.state.has(key);
      try {
        await this.stateTree.delete(key);
        // The diff for a single-key change is keyed by the key itself (StateDiff.identity()), so the durable
        // row is `diff:<key>` — delete it by that name rather than hunting the array for a txId.
        const at = this._diffIndex.get(key);
        if (at !== undefined) {
          this.diffs.splice(at, 1);
          // Splicing shifts every later index, so the whole index is rebuilt — a stale index is how a later
          // _recordDiff would overwrite the wrong row.
          this._diffIndex.clear();
          this.diffs.forEach((d, i) => this._diffIndex.set(d.identity(), i));
        }
        if (this._dbOpen) { try { await this.db.del(`diff:${key}`); } catch { /* already gone */ } }
        if (was) out.removed++; else out.absent++;
        out.keys.push({ key, was_present: was, removed: true });
      } catch (e) {
        out.keys.push({ key, was_present: was, removed: false, error: String(e?.message || e) });
      }
    }
    out.state_root = this.stateTree.getRoot();
    return out;
  }

  // COMMIT the state root INTO the cube. Previously this only console.logged it, so a cube carried no state
  // commitment at all and the Verkle root was unverifiable from the chain structure. The root is a pure
  // function of the applied diffs, so two nodes that applied the same finalized set produce the same value —
  // making it a legitimate cross-node check, and a mismatch a real divergence signal.
  // ⛔ SECOND HALF OF THE SAME BUG. The ledger emits cube:complete with an ENVELOPE —
  // { cube, cubeId, validatorAverageTimestamp, level } — not the Cube itself. This handler took the argument
  // to BE the cube, so on the real wiring it set `stateRoot` on a throwaway envelope and read `.id` off it as
  // undefined. The Cube the ledger then re-persists (ledger.js, "COMMIT THE VERKLE STATE ROOT INTO THE
  // PERSISTED CUBE") checks `cube.stateRoot` — which was never set — so the re-put was skipped and no cube
  // ever carried a state commitment. The existing unit test passed throughout because it calls this method
  // DIRECTLY with a Cube, which is the one shape production never sends. Accept both, and commit to the real
  // cube whichever arrives.
  _handleCubeComplete(evt) {
    const stateRoot = this.stateTree.getRoot();
    const cube = (evt && typeof evt === 'object' && evt.cube && typeof evt.cube === 'object') ? evt.cube : evt;
    if (cube && typeof cube === 'object') {
      cube.stateRoot = stateRoot;
      this.emit('state:committed', { cubeId: cube.id ?? (evt && evt.cubeId) ?? null, stateRoot });
    }
    return stateRoot;
  }

  // executeTransaction(...) was REMOVED. It ran contract WASM through the deleted
  // WASMExecutor — whose only working path was a fake fallback that fabricated a state
  // transition (counter += input.increment) when the "WASM" failed to compile, which on a
  // chain is a silent correctness hole. Contract execution now lives where it belongs: the
  // hardened sandbox in @xmbl/storage-compute, driven by @xmbl/contracts' ContractHost,
  // which reads and writes THIS module's VerkleStateTree via the XCL host ABI. The state
  // machine no longer executes WASM.

  getState(key, timestamp = null) {
    if (timestamp) {
      return this.assembler.getStateAtTimestamp(this.diffs, timestamp);
    }
    
    // Try shard first
    const shardIndex = StateShard.getShardForKey(key, this.totalShards);
    const shard = this.shards[shardIndex];
    const shardState = shard.get(key);
    
    if (shardState) {
      return shardState;
    }
    
    // Assemble from diffs
    return this.assembler.assemble(this.diffs);
  }

  generateProof(key) {
    // Check if key exists in tree first
    const value = this.stateTree.get(key);
    if (value === undefined) {
      throw new Error(`Key ${key} not found in state tree`);
    }
    return this.stateTree.generateProof(key);
  }

  verifyProof(key, value, proof) {
    return VerkleStateTree.verifyProof(key, value, proof);
  }

  getStateRoot() {
    return this.stateTree.getRoot();
  }

  getStatistics() {
    return {
      // applied_tx_count — count applied state diffs (the ledger-block application path).
      // transactionLog holds only legacy persisted entries now that executeTransaction is
      // gone; it no longer grows here.
      totalTransactions: this.transactionLog.length + this.diffs.length,
      appliedDiffs: this.diffs.length,
      totalDiffs: this.diffs.length,
      stateRoot: this.stateTree.getRoot(),
      shards: this.shards.map((s, i) => ({
        index: i,
        keyCount: s.getAllKeys().length
      }))
    };
  }
}

