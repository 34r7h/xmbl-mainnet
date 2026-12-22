# @xmbl/networking

## 0.1.54

## 0.1.53

## 0.1.52

## 0.1.51

## 0.1.50

## 0.1.49

## 0.1.48

## 0.1.47

## 0.1.46

## 0.1.45

## 0.1.44

## 0.1.43

## 0.1.42

## 0.1.41

## 0.1.40

## 0.1.39

## 0.1.38

## 0.1.37

## 0.1.36

## 0.1.35

## 0.1.34

## 0.1.33

### Patch Changes

- d004df7: Rust crates serve storage and compute to the mesh (feature `net`, Rust 1.88+):

  - `xmbl-networking::net::NetNode`: a rust-libp2p node (TCP, noise, yamux, identify, ping) that reads the JS node's
    peer-key file, dials, accepts and opens protocol streams.
  - `xmbl-storage-compute::net`: `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0`, server and client, wire-compatible with
    the JS nodes in both directions (`ShardClient`, `ComputeClient::{lease_on, renew_on, release_on, find_capacity}`),
    and `Placement` (erasure-coded put / get / delete / repair over peers), which `BlockingPlacement` plugs into
    `ObjectStore` for `put_stream` / `get_stream` / `repair_object` over the network. `shard_store::ShardStore` keeps
    shards in memory or durably in a directory.
  - `xmbl-core`: the `xmbl-node` binary (`cargo install xmbl-core --features net`): `start | stop | status | call`
    on the JS node config, the JS pidfile, status file and one-node-per-machine lock, and the JS control-socket ops
    `status`, `roles`, `peers`, `addrs`, `connect`, `compute_capacity` (slots and live leases), `xsc`, `store_shard`.
    It refuses `roles.validate`, `roles.lead` and `roles.contracts`, which it does not run.

  Measured: `crates/xmbl-storage-compute/tests/interop.rs` runs a JS peer against Rust peers (shards 3 → 0 on each
  side, leases 1 → 0 on each side, a 700 kB object put, read after a lost shard, repaired onto the spare, dropped to
  0 shards); `crates/xmbl-core/tests/daemon.rs` starts the binary, leases 2 of 4 slots and stores 3 shards on it from a
  Rust client, reads them back after a restart with the same peer id. CI's Rust job now installs Node and runs the
  interop test as required.

## 0.1.32

### Patch Changes

- cf5c4ec: `dialTimeoutMs` / `addressDialTimeoutMs` (or `XMBL_DIAL_TIMEOUT_MS` / `XMBL_ADDRESS_DIAL_TIMEOUT_MS`) set libp2p's dial
  timeouts; the address timeout is capped at the dial timeout. `openStream(peer, protocol, {signal, timeoutMs})` abandons
  a silent peer at the deadline (measured 1002 ms against 1000 ms). `dialTimeouts` is exported.

## 0.1.31

### Patch Changes

- 5015c82: `XMBL_MDNS=0` turns mDNS off for every node in the process that has no `mdns` option of its own. An explicit `mdns: true` or `mdns: false` still decides for that node. Any other value, or none, keeps mDNS on as before. The test runner (`scripts/run-node-tests.mjs`) sets `XMBL_MDNS=0`, so a node a suite starts on a machine that runs a live node does not find that node over LAN multicast and join its mesh. A node with mDNS off logs `[xn] mDNS off`. Checked by outcome: with `XMBL_MDNS=0` a started node holds no UDP 5353 socket and has 0 peers; lsof's view is first proved on a bare socket bound to 5353.
- 28aae2a: Microbox storage. `@xmbl/storage-compute` serves `/xmbl/shard/1.0.0` (get, put, stat, has, probe) and adds `ReedSolomon(k, m)` over GF(256), a `PlacementService` that spreads shards over distinct peers and failure domains and repairs them after a timeout, and an `EncryptedChunkStore` (FastCDC chunks, AES-256-GCM, keys held by the client, MAYO-signed manifests). `@xmbl/networking` adds `handleStream`, `openStream` and `linkKind` over direct libp2p streams, with a relay fallback capped by `XMBL_RELAY_DATA_LIMIT`. `@xmbl/identity` adds `snpVerifier`, which fails closed against a pinned AMD ARK, and `releaseKeyToAttested`. `@xmbl/core` attaches its `StorageNode` to the network after `xn.start()`; before this, a storage node built before start never heard a request. Checked by outcome: reed-solomon 52/52, chunk-store 37/37, attestation 31/31, storage-net 13/13, placement 11/11, microbox-e2e 7/7, streams 6/6, storage-wiring 4/4.
- 28aae2a: Module manager. `packages/core/modules.js` holds one manifest of base and optional modules, each switched on by a `roles.<flag>`. It enables, disables and checks modules, refuses a change that breaks a dependency, reads each module's status from its live object, and lazy-loads `@xmbl/contracts`. Reach it with `xmbl-node modules list|enable|disable|check|status` or the control-socket op `modules`. `roles.storage` turns on `acceptPeerPuts`, `roles.relay` forces the circuit-relay server, and `failure_domain` is a top-level config key. Checked by outcome: modules 27/27. The Rust crates add JS-vector parity ports for core, identity, cubic-ledger, storage-compute and consensus: `scripts/gen-rust-vectors.mjs` writes `crates/*/tests/vectors` from the JS, which ship inside each `.crate`, and `--check` exits 1 on drift. `cargo test --workspace` passes 34/34, and `crates/PORTING.md` records every suite as ported or not portable, with the reason.

## 0.1.30

## 0.1.29

## 0.1.25

### Patch Changes

- **The relay-discovery walk is paced.** libp2p's random walk ran getClosestPeers back to back for as long as a
  node held no relay reservation, and kad-dht keeps each inbound query's stream alive 10 s, so two idle nodes
  sent each other about 500 DHT queries a second (15,794 in 30 s) and the heap grew with them. A walk now waits
  2 s between queries, doubling to 60 s while no new peer turns up; the first query is immediate and a new
  peer resets the wait. Measured: 18 queries in 30 s; on 2 nodes x 504 txs, CPU 7.0-7.7 -> 3.5-4.9 ms per tx and
  heap kept 20-32 -> 6-10 KB per tx. random-walk-pace: 14 messages in 10 s (600 unpaced).

## 0.1.22

### Patch Changes

- **No peer is the way in; the seed role is deleted.** The addresses in `bootstrap_peers` were the only ones
  dialed at boot, the only ones kept connected, and the only source of a NAT'd node's relay. Now a node keeps
  one list of candidates (the peers it met before, from `known-peers.json`, plus the addresses it was given)
  and dials all of them while it holds fewer than 4 peers; any one that answers is enough. A NAT'd node takes
  its relay from any connected peer that runs a relay server.
- **A stale peer id no longer isolates a node.** When an address answers under a different key (the box was
  re-keyed), the node dials the same address without the id and uses the id that answered. Measured
  2026-10-09: every config written before 173.255.233.69 was re-keyed on 09-20 named its old id, and every
  NAT'd node holding one sat at 0 peers.

## 0.1.21

### Patch Changes

- **No seed is load-bearing after a node's first join.** A node remembered no peer across a restart, so its
  seed list was its only way back in. It now records the peers it actually connected to in
  `<data_dir>/known-peers.json` (`peer-cache.js`; write-then-rename with the last good file kept as `.prev`,
  capped at 64, relay and private addrs never kept) and dials them on boot before any seed.
  peer-cache.test.mjs: the only seed dies, the node restarts and reaches a peer from memory (1 peer); the
  same restart without the cache reaches 0.
- **The random walk no longer leaks every peer it meets.** libp2p 3.3.11's `RandomWalk.walk()` waits with
  p-event, which adds an abort listener to a long-lived signal and never removes it; circuit-relay discovery
  walks forever on a public node, so every walked peer stayed on the heap (2,838 of each object between
  two snapshots 7.5 min apart; the seed node ran out of heap 12 times on 2026-09-29). `random-walk-leak.js`
  replaces `walk()` with the same loop on listeners it removes. random-walk-leak.test.mjs: 2,999 of 3,000
  walked peers freed with the fix, 0 of 3,000 without.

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
