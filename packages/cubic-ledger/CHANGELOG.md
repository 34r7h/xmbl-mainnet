# @xmbl/cubic-ledger

## 0.1.54

### Patch Changes

- @xmbl/identity@0.1.54

## 0.1.53

### Patch Changes

- @xmbl/identity@0.1.53

## 0.1.52

### Patch Changes

- @xmbl/identity@0.1.52

## 0.1.51

### Patch Changes

- @xmbl/identity@0.1.51

## 0.1.50

### Patch Changes

- @xmbl/identity@0.1.50

## 0.1.49

### Patch Changes

- @xmbl/identity@0.1.49

## 0.1.48

### Patch Changes

- @xmbl/identity@0.1.48

## 0.1.47

### Patch Changes

- @xmbl/identity@0.1.47

## 0.1.46

### Patch Changes

- @xmbl/identity@0.1.46

## 0.1.45

### Patch Changes

- @xmbl/identity@0.1.45

## 0.1.44

### Patch Changes

- @xmbl/identity@0.1.44

## 0.1.43

### Patch Changes

- @xmbl/identity@0.1.43

## 0.1.42

### Patch Changes

- @xmbl/identity@0.1.42

## 0.1.41

### Patch Changes

- bde9538: Rust: `xmbl_cubic_ledger::cube_geometry` ports the ledger's geometry, Face, Cube, face sealing and cube extraction, checked against JS vectors.
  - @xmbl/identity@0.1.41

## 0.1.40

### Patch Changes

- @xmbl/identity@0.1.40

## 0.1.39

### Patch Changes

- @xmbl/identity@0.1.39

## 0.1.38

### Patch Changes

- 886bb5b: Rust: `xmbl_cubic_ledger::tx_validator` ports the transaction validator (shape, xid, state_diff writes, micromineBody,
  micromineTx and the type tables). Every stage gives the JS verdict, message and code for 400 wire transactions emitted
  by the JS; the crate carries byte-identical copies of tokens.json and app-types.json.
  - @xmbl/identity@0.1.38

## 0.1.37

### Patch Changes

- Updated dependencies [d1b42f9]
  - @xmbl/identity@0.1.37

## 0.1.36

### Patch Changes

- Updated dependencies [7ade2c5]
  - @xmbl/identity@0.1.36

## 0.1.35

### Patch Changes

- @xmbl/identity@0.1.35

## 0.1.34

### Patch Changes

- @xmbl/identity@0.1.34

## 0.1.33

### Patch Changes

- @xmbl/identity@0.1.33

## 0.1.32

### Patch Changes

- @xmbl/identity@0.1.32

## 0.1.31

### Patch Changes

- 24dfdc6: **No downgrade past 0.1.31.** The first boot on 0.1.31 moves the membership pool from the one `pool:membership` key to one `pool:m:<id>` key per member and deletes the old key. 0.1.30 reads only `pool:membership`, so a 0.1.30 binary on a 0.1.31 store boots with an empty pool.

  The ledger writes O(change) bytes, and nothing on an idle tick. The pool is one key per member; a persist writes only adds and removes, in batches of 1000. `appendFromAnchors` with no fresh anchors and nothing to seal writes nothing. A rebuild persists the pool once, after its seal loop. Measured on 0.1.30: an 11 GB ledger directory for ~230 MB of live rows, 3.04 MB per pool write at 160k members. On 0.1.31: 20 idle ticks 0 ops; 23.0 pool bytes per pooled block; a rebuild with 30 concurrent admissions 69 pool bytes in 3 ops.

  Store limits: a write fault (LEVEL_IO_ERROR, LEVEL_CORRUPTION, ENOSPC, EIO) makes `xmbl-node` exit 74 so its supervisor reopens the store; every admission is refused (LEDGER_DISK_LOW) while free disk is under max(1 GiB, 2 x live ledger bytes); at boot a directory over 64 MiB with live rows under half of it is compacted once in the background. The boot scan counts live bytes in the existing block-row pass (a second full pass set off seek compactions, +11 to +24 MB per boot on a copy of a live ledger).

- 331d762: **A restart no longer costs a full rebuild.** Up to 0.1.30 a boot restored anchor keys and pools but not faces or cubes, and the canonical cursor was process-local, so the first set after every restart was a full `rebuild_ledger`: every block row rewritten (on a live ledger 458,463 write ops, 406 MB, 19,861 faces, 6,675 cubes).

  - Each sealed block row carries a seal stamp `{s, k, c?}`. A boot replays the stamps in counter order through the sealing code (no writes, gossip or events) and restores the same faces, cubes, face slots and pending cube faces as before the restart. Any unstamped sealed row, hole in the counter, malformed stamp, untyped row or envelope-keyed row fails the replay closed: the boot runs the 0.1.30 path.
  - The state machine persists its canonical key set (`canon:k:<key>`, `canon:n`).
  - The control socket keeps the canonical cursor in one ledger row (`canon:cursor`). It is deleted before any op writes either store, written after `rebuild_ledger` or `append_canonical` finishes in both, and restored at boot only when the seal log replayed and the key set has the size it was written over; otherwise the row is deleted.
  - Gate (restart-append.test.mjs): restart-then-append equals never-restarted on xclt root, cubes, face slots, anchor keys, pool, pending faces, blocks, xvsm root, canon keys and the `block:`, `cube:`, `pool:` rows byte for byte, consensus v1 and v2; a reopen writes nothing. 5/5 here; 0/5 on 0.1.30 and on the write-bounds commit.
  - Measured on a copy of a live ledger (178,753 block rows): three boots of a stamped store 6.0-7.1 s, 0 writes, RSS ~726 MB (the running 0.1.30 node holding the same ledger: 680 MB), same root and 6,675 cubes each time.

  Stores written before 0.1.31 have no seal stamps, so the first boot on 0.1.31 holds no cursor and does one full rebuild. Measured on the same copy before that rebuild: three boots ~1 s, RSS ~190 MB, 0 writes after the first (9 ops, 199 B: the pool-key migration).

  A sealed row removed by `evict` stops the seal log until the next full rebuild, so a boot in between fails the replay closed.

- Updated dependencies [28aae2a]
  - @xmbl/identity@0.1.31

## 0.1.30

### Patch Changes

- A full canonical rebuild seals quietly (no block:added per face), which is what drove the in-flight state-trie writes behind nondeterministic rebuild roots; `appendFromAnchors` appends only the new anchors of a delta (quiet seal, no db.put of pooled rows), and after an append the anchor keys, block count and faces equal a full rebuild's. The append logs a line only for untyped or rejected anchors, or under debug.
  - @xmbl/identity@0.1.30

## 0.1.29

### Patch Changes

- A canonical rebuild prints one summary line, not one per face and cube: the six per-face/cube progress lines print only under LOG_LEVEL=debug|trace or XMBL_LEDGER_DEBUG=1, and the [XCLT] canonical rebuild summary stays on.
  - @xmbl/identity@0.1.29

## 0.1.25

### Patch Changes

- **A datum's nonce search runs once per (content, type) per process.** A node searched the same datum at the
  door, at validation, at finalize and in the tree. The memo is keyed by type and oid, the oid is still hashed
  from the data on every call, and XMBL_MICROMINE_MEMO_MAX (16384) bounds it. micromine-memo 7/7.

## 0.1.21

### Patch Changes

- **A state_diff writes xmbl datums under their micromined keys, and nothing else.** `validateShape` refuses a
  state*diff unless every write is `<xid>*<nonce>`→`{oid, nonce, data}`: the key and record the xmbl app's
`set()` makes, the datum's type in the xid's prefix (`0`+ code), and the key the one`micromine(data, type)`yields at the lowest nonce — so the same data of the same type has exactly one key.`nonce`is a number.
Typed data (1–9) carries exactly its type's fields with the app's runtime types, in any order, as`set()`admits; the bytes decide the key, so another key order is another key, as in the app. A value unit (type 6)
is refused — it enters as chain type`tx`— and so is a pointer (type 7) saying how`spend`or`anchor`. A
contract's own receipts keep exactly `{params, writes}`(contract_call) and`{chain, address, authorization}`(settlement_seal). Any other key —`utxo:`, `identity:`, `spend:`, `tx:`, `token:`, `contract:`, `anchor:`,
`xcl/`, `app:<kind>:<…>` — is refused.
- **New exports:** `stateDiffWrites(tx)` (the rule; the state machine asks it too), `datumWrite(data, type)`
  (the write for one datum), `appTypeOf`, `APP_LEXICON`. `app-types.json` carries the app's lexicon (datum, app,
  component, update, action, event, tx, pointer, trait, type) and type schemas, copied from the xmbl app's
  `public/defaults/config.json`.
- **Golden vectors:** a line-for-line port of the app's `hash()`/`set()` onto WebCrypto, sharing no code with
  `micromine.js`, gives the same key and record as `datumWrite` for a type-0 post (`00c015a9…_73`), a component in
  two key orders (`02bb5c19…_77`, `0215c71b…_51`) and a pointer (`07746193…_128`).

## 0.1.18

### Patch Changes

- **An eviction now survives a canonical rebuild, which it never did.** `this._evicted`'s own comment
  has claimed since 0.1.9 that the set survives "a restart AND a canonical rebuild" — not clearing the
  `evicted:` keyspace was only half of that, and `rebuildFromAnchors` never CONSULTED the set, so any
  feed still carrying an evicted anchor minted the block straight back on the next ~90s convergence
  tick. All three admission paths refuse it now, the rescue pass included, and the reply carries
  `evicted_skipped`.

- **An eviction is matched by BOTH of a row's names.** A canonical row carries its `<event>:<hash>`
  content key AND its mined `xid`, and `evict` accepts either — but the filters built only the content
  key, so evicting by xid removed the block and let the verkle key return on the next apply.
  `isEvicted(key)` and `isEvictedRow(row)` are the public predicates every caller now uses.

## 0.1.16

### Patch Changes

- **SECURITY — 0.1.15 still leaked the AIR trace, by a second route.** The mask added in 0.1.13
  closed the linear attack; it did not close this one, and the published 0.1.15 bytes return the
  exact secret.

  Base-field Merkle leaves were `H('l:' + value)` and the field is 31 bits. Every opening hands the
  verifier its authentication path, whose FIRST element is the level-0 SIBLING's leaf hash —
  inverting it is a sweep of 2^31 SHA-256, measured at **450 seconds** for the whole field, once,
  reusable against every proof ever made. So each of the `2*nc` trace openings donated one more
  evaluation of `col'` for nothing: **80 opened + 80 swept = 160** points against a polynomial of
  degree `T + blindDeg = 104` that needs **105**. Interpolate, evaluate at `g^0`, read row 0.
  Measured against published 0.1.15: `RECOVERED 570682118` / `ACTUAL 570682118`. The blind cannot
  see this — `blindDeg = 2*nc + 8` is sized against what is opened DIRECTLY.

  **Fix**: `@xmbl/zero-knowledge` exports `merkleSalted`, `mverifySalted` and `randomSalts`; a
  base-field leaf is now `H('ls:' + value + ':' + salt)` with a fresh 128-bit salt per leaf, carried
  in the opening as `sCur`/`sNxt`. A missing or short salt is refused, so a salt-stripped proof does
  not verify. Extension-field leaves are ~124 bits and stay unsalted.

  **BREAKING for AIR proofs**: the statement tag is versioned `zk3` and the opening shape gained the
  salts, so **no proof made by 0.1.13–0.1.15 verifies on 0.1.16**. Re-prove. `airSetup`/`airProve`/
  `airVerify`/`AIR_STATEMENTS` signatures are unchanged.

  `xzk` (the cube-curve statement) is unaffected and deliberately not salted: its FRI layer 0 IS the
  curve codeword in the clear, `Pt` is public by construction, and its hiding is the witness family
  (`Pt = P + Z_R*B`, a 2-parameter family per proof) rather than leaf secrecy.

  The standing regression check is no longer a guess at the next attack. It is a COUNT: the points
  an adversary can hold must stay strictly below `T + blindDeg + 1`. At the shipped parameters that
  is `80 + 0 < 105`; un-salting the leaves makes it `160 < 105` and fails.

## 0.1.15

### Patch Changes

- **The Linux and Windows desktop builds still failed at v0.1.14; both are fixed.** v0.1.14 attached
  the macOS dmg (x64 + arm64), both web bundles and the extension zip — the first downloadable
  builds this repo has ever produced — but two targets were still missing:

  - **Linux** — the default deb/AppImage artifact name is `${name}_${version}_${arch}`, and `name`
    is the SCOPED package name `@xmbl/desktop-app`, so fpm tried to write into `dist/@xmbl/` and
    died with "Parent directory does not exist". Artifacts are now named explicitly.
  - **Windows** — electron-builder rebuilt every native dependency in the hoisted workspace tree
    for the electron ABI, and `classic-level`'s node-gyp build fails on Windows, so the `.exe` was
    never produced. Nothing in the desktop app loads a native module (`main.js` and
    `src/core/xmbl-core.js` require only `electron` and `path`), so the rebuild is skipped.

  No change to any published package's code in this release.

## 0.1.14

### Patch Changes

- **Every prebuilt binary was broken; all four causes are fixed.** `gh release list` returned
  nothing for any version of this repo. The release workflow gated its artifacts job on the
  crates.io job, which had no token from the first tag onward, so packaging was SKIPPED on every
  release ever cut — and underneath that, all three packaging jobs would have failed anyway:

  - **desktop** — `packages/desktop-app` is `"type": "module"`, so the CommonJS
    `electron-builder.config.js` threw on load and electron-builder fell back to a `build` key that
    does not exist: appId, targets, output directory and file globs were all dead. Renamed `.cjs`
    and passed explicitly. `electron` was also a runtime dependency (electron-builder refuses to
    package at all) and npm workspaces hoist it out of the project, so the version could not be
    computed. Both fixed, with the author/maintainer fields `deb` and `AppImage` require, both
    target architectures for mac/win/linux, and the `deb` target the workflow always globbed for.
  - **web** — `apps/app-builder/vite.config.js` aliased `buffer` into the app's own
    `node_modules`, which npm workspaces hoist to the root, so `vite build` died with ENOENT. Two
    Vue templates also carried `:id="@xmbl/identity"`, which is not a JavaScript expression.
  - **extension** — `@xmbl/lng`'s exports map had no `browser` condition, so bundlers resolved the
    node entry, which reads its own `package.json` through `node:fs` at module scope. **`@xmbl/lng`
    now declares `browser` -> `dist/lng.browser.js` in `exports`**, which is the one change in this
    release that affects consumers: a bundler targeting the browser now gets the prebuilt bundle
    (same export surface, including `VERSION`) instead of failing on `node:fs`.

## 0.1.13

### Patch Changes

- **SECURITY — the AIR zero-knowledge path leaked the entire secret trace.** Reported against
  0.1.12 and reproduced: the batching challenges `alpha` and `beta` are public and the composition
  `C(x) = alpha*u + beta*v` is an `F_p^4` element over two base-field unknowns, so every FRI opening
  was four equations in two unknowns. Solving two limbs for `v` gives `col'(x)` directly, and the
  `2*nq` layer-0 openings interpolate the blinded trace column — row 0 IS the witness. It returned
  the secret exactly, in about a second. The `(x^T - 1)` blind could not help: it is sized for the
  `2*nc` direct openings and vanishes on the trace domain by construction.

  The composition is now MASKED before FRI sees it: a uniformly random extension-valued polynomial
  `M` of degree `< K` is committed first, `gamma` is drawn from a transcript that includes its root,
  and FRI runs on `C + gamma*M`. Each opening is four equations in six unknowns. The verifier opens
  `M` against its own root at the consistency points. A mask that is not of degree `< K` would pin
  `gamma` to one value out of ~2^124, so masking cannot hide a false statement.

  `setup` now doubles `K` until it exceeds everything the transcript reveals
  (`nq*(log2 K + 1) + nc`, plus margin): `K = 2048`, `N = 16384`. `nc` is raised 16 -> 40, because
  each consistency point is `-log2(K/N) = 3` bits and `nc = 16` was a ~48-bit check behind a
  ~100-bit FRI. Coset evaluation is now an NTT, so proving is faster than 0.1.12 despite the larger
  domain. **PROOFS FROM 0.1.12 DO NOT VERIFY ON 0.1.13** — the proof carries new commitments
  (`rootM`, `rootD`) and the derived parameters moved.

  `xzk` (the cube-curve statement) was attacked the same way and survives: the committed curve is
  fully recoverable from its FRI openings, but `Pt = P + Z_R*B` with `B` uniform of degree 18 over a
  witness quotient of degree 1, so the same proof is carried by a 2-parameter family of witnesses.

  The attack is now a permanent check in `air.test.mjs` and `xzk.test.mjs`.

## 0.1.12

### Patch Changes

- Updated dependencies
  - @xmbl/identity@1.0.0

## 0.1.11

### Patch Changes

- Return every `@xmbl/*` protocol package to ONE version line (0.1.11) after a night of per-package
  hotfix publishes (cubic-ledger reached 0.1.10 while zero-knowledge sat at 0.1.1, crates at 0.1.0).

  Changes since the last unified line (0.1.0), carried as one PATCH line — 0.1.x stays the pre-mainnet line until the ⛔ AUDIT gates close:

  - cubic-ledger: block ids address CONSENSUS CONTENT (`consensusBody`) instead of the whole tx envelope; an
    anchor's `hash` must be a sha-256 digest; invalid txs are evicted for good (`evict`, `evicted:` keyspace);
    legacy envelope-keyed rows converge to content ids on the next boot; a canonical rebuild preserves every
    non-anchor block and reports what it wiped; `ready()` is the boot join point. `capabilities()` (hardcoded
    flags) is gone; `census.mjs` (an operator one-off) no longer ships in the tarball. A FORGERY CAN NO LONGER
    DELETE THE TRANSACTION IT IMPERSONATES: an invalid typed datum is evicted under a digest of its own bytes,
    never under the xid it claims (a datum fails `validateXid` precisely when that xid is somebody else's), and
    the anchor dedup key claimed before validation is released on every failure. Both doors are closed on BOTH
    entry points — `addTransaction` and `addSealedBatch`, the path a finalized transaction actually takes — and
    one invalid entry in a batch no longer discards the genuine transactions behind it.
  - consensus: a content-addressed type-6 value tx is admitted on its content address (it carries no in-body
    signature by design); a malformed anchor is refused at the door by the ledger's own `validateTransaction`;
    `finalizeTransaction` preserves the signed `id`.
  - identity: one canonical `signingMessage`; `signingStatus()` / `verifySigning()`; `Identity.fromPrivateKey`
    (a stub that only threw) is removed.
  - state-machine: the verkle trie is rebuilt on load; diffs are keyed by content identity; `ready()`.
  - networking: self-elected circuit-relay server; NO_FATAL transport tolerance; throttled bootstrap warnings.
  - storage-compute: `CoordinateDelivery` (broken: `require` in ESM, keyed on the public key) is removed.
  - core: ships the node daemon as the `xmbl-node` bin; the control socket implements the coordinator
    contract (`xsc`, `submit_batch`, `ledger_capabilities`, `identity_status`, a signed `chain` claim, genuine
    `submit_tx` rejections) and reports the RUNNING versions; boot waits for the stores.
  - every package exports a load-time `VERSION`.
  - PROTOCOL (operator, 2026-09-16): every transaction is typed by its xid (tokens.json type codes; `micromineTx`/
    `validateXid`; untyped rows deleted on boot, skipped by a canonical rebuild; an anchor's wire tx carries `prior`);
    consensus validates in order — can it happen, is the xid correct, is the placement right (`validate.js`,
    `verifyPlacement`); block hashes are content-only so every node seals the same cubes.
  - ROLLOUT (operator, 2026-09-16): a node proves its version (`build` digest of the loaded code, signed into the
    `chain` claim; `release` op), suspends itself when behind the npm `latest` of @xmbl/core (no submits, validations
    or seals), installs the latest over the air and restarts (exit 75 under a supervisor).
  - lng: ships its BROWSER build — `dist/lng.browser.js` (`@xmbl/lng/browser`), one dependency-free ES module
    generated from the same `src/*.js` the node runs and byte-checked by the gate (same surface, same bytes, runs
    with no Node globals); the sources no longer assume `process`/`Buffer`.
  - lng: the `~bytes` BYTE-STRING TYPE reaches the WASM backend — a (pointer, length) pair on the operand
    stack, never a 256-bit word: a literal's bytes live in a data segment with a compile-time length, a runtime
    value (a UTXO id from `xmbl_input_id`) is host-written into fresh memory with its length in a local. A
    `~bytes` FIELD or PARAM is now REFUSED — committed state and the call ABI are both 32-byte words with
    nowhere to put a length, and until now both compiled SILENTLY as words. New opt-in host modes
    `compile(src, { crypto: true })` (`xmbl.mayo.verify` / `xmbl.cubic.verify`) and `{ utxo: true }` (the
    five-entry value ABI), so a contract written in LNG verifies a signature and spends a UTXO the caller
    presented. The value ABI's `-1` sentinel TRAPS instead of widening to 2^256-1. The typechecker refuses
    arithmetic/bitwise/ordering on `~bytes` and now walks `~contract` method bodies at all, which it never did.
    A contract with no byte literals emits a byte-identical, import-free module.
  - storage-compute: THE ERASURE CODER RETURNED CORRUPTED DATA WITHOUT SAYING SO. `StorageShard.decode`
    recovers a lost data shard by XOR-ing its parity group, and XOR parity recovers AT MOST ONE loss per
    group — but when two members of one group were missing it filled the hole with zeros and returned the
    buffer as if decoding had succeeded, with no error, no flag and no short read. MEASURED on k=4, m=2:
    losing data shards 0 and 2 handed back a buffer that differed from the original and nothing downstream
    could tell. Two independent causes are fixed: the group is now checked for completeness before the XOR
    is trusted, and `m` — the encoding's PARITY DEGREE — is carried on every shard as the new optional
    `parityCount` field instead of being inferred from however many parity shards happened to survive (that
    inference was wrong exactly when a parity shard was among the losses: given data 0,1,2 and parity 4 only,
    the inferred m was 1, the recovery group became {0,1,2,3} instead of {0,2}, and decode returned wrong
    bytes). An unrecoverable decode now THROWS and names every missing shard. Proven exhaustively over all
    63 non-empty subsets of a k=4/m=2 encoding: every subset either decodes to the exact original or throws,
    and none returns wrong bytes. COMPAT: `parityCount` is additive and optional, so a shard written by an
    older node reads back fine — a new node treats it as legacy and REFUSES parity recovery rather than
    guessing, which fails loudly where the old code failed silently. Shard metadata persists as JSON
    (`meta:<id>`), so an old reader ignores the extra field.
  - core: a boot crash. `Config._applyEnvOverrides()` assigned into `config.network` / `config.logging`
    without creating them, so a node started with `XN_PORT` or `LOG_LEVEL` set against a config that omitted
    those sections died on `undefined.port` before it could log why. The sections are created on demand.
  - the protocol gate is 75 suites (was 67), and line coverage across the twelve protocol packages is 85.5%
    (was 80.6%). `scripts/coverage-report.mjs` is the instrument: `NODE_V8_COVERAGE` + a V8-range reducer,
    since nothing in the tree measured coverage at all. Ten protocol files that no suite had ever loaded now
    have one; four remain, all process entry points.
  - NODE 22 IS NOW DECLARED, because it was already REQUIRED. Every published package gains
    `engines: { node: ">=22" }`; the workspace root's `">=20"` was simply false. `@xmbl/identity` imports
    `node:sqlite` (Node 22.5+) for the durable nonce registry, `@xmbl/storage-compute` meters jobs with
    `process.threadCpuUsage` (22.10+), and libp2p's own dependency chain calls `Promise.withResolvers`
    (22.0). On Node 20 a consumer installed cleanly and crashed at import instead of being told at install
    time. MEASURED: the protocol gate scores 54/75 on Node 20.20.2 and 75/75 on Node 22 — the twenty-one
    failures were the runtime, not the code. CI and the release workflow now run Node 22 as well.

### Patch Changes

- Updated dependencies
  - @xmbl/identity@0.1.11
