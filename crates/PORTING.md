# JS → Rust suite porting

The JS packages in `packages/` are the reference. The Rust crates prove parity against **vectors the JS emits**, not
against tests written to match the Rust:

```
node scripts/gen-rust-vectors.mjs           # run the JS, rewrite crates/<crate>/tests/vectors/*.json
node scripts/gen-rust-vectors.mjs --check   # exit 1 if any vector file differs from what the JS outputs now
node scripts/gen-rust-vectors.mjs --snp     # also re-mint the SEV-SNP chain (openssl, random; --check skips it)
cargo test --workspace
```

Each crate's `tests/js_parity.rs` loads its vectors with `include_str!`, so the vectors ship inside the published
`.crate` and `cargo test` on the extracted crate re-checks parity with no repo checkout.

A suite is **ported** when its pure logic has a Rust counterpart checked against JS vectors. A suite is **not
portable now** when what it tests is a runtime the Rust crates do not have yet (libp2p mesh, SQLite store, daemon
control socket, OTA, the XCL/EVM toolchain, browser or desktop shells). Porting those means porting the runtime,
not the test.

## Ported

| JS suite | Rust | Test (`tests/js_parity.rs`) |
|---|---|---|
| storage-compute `reed-solomon.test` | `xmbl_storage_compute::reed_solomon` | parity matrix, byte-identical encode, every loss pattern (17 366) decodes, bad params |
| storage-compute `chunk-store.test` (pure part) | `cdc`, `chunk_crypto` | FastCDC gear + cut points, chunk/index keys, sealed blobs and ids, canonical JSON |
| storage-compute `placement.test` (choice) | `placement::choose` | same peers in the same order for every case |
| storage-compute `availability-probe.test` (proof) | `probe_proof` | proof bytes |
| storage-compute `chunk-store` `chunkCDCStream` | `cdc::CdcStream`, `cdc::CdcReader` | 21 streamed runs (one byte at a time, random pieces) cut exactly where the JS stream cuts |
| storage-compute `placement` (`prefer`, `spares`) | `placement::choose_preferring`, `prefer_list` | 36 preferred-placement cases: picks, spares and refusals |
| storage-compute `EncryptedChunkStore` (`putStream`, `getObject`, `getStream`, `dropObject`, `verifyManifest`) | `object_store::ObjectStore` (sync, injected signer / verifier / randomness / clock) | Rust reads JS-stored objects (whole and streamed); a Rust generation over a JS base uploads exactly the chunks JS uploads, byte-identical, same stats and carried placements; every refusal message; JS `Identity.deriveAddress` owner form and Node's lenient base64 |
| storage-compute `ComputeSlots` (state machine) | `compute_slots::ComputeSlots` (explicit `now`) | 10 scripted scenarios: every capacity, lease, renew, release, expiry, refusal message and code, and event, in order |
| storage-compute `host-memory` (parsers) | `host_memory::parse_vm_stat`, `parse_mem_available` | `vm_stat` and `/proc/meminfo` texts incl. odd page sizes and malformed lines |
| storage-compute `StorageNode` (writer refs, capacity, listing, writer allowlist, breaker) | `shard_index::ShardIndex`, `shard_index::PeerBreaker` | 6 scenarios driving a JS `StorageNode`: every id, ref count, delete, page and `next`, `used` and shard count after each step; breaker marks, expiry, order and the `PeerDownError` text (ISO time incl. year 10000) |
| core `core-config` (`toCoreConfig`) | `xmbl_core::node_config::to_core_config` | every valid node config × 5 data dirs (path joins normalised like `path.posix.join`) |
| networking dial budgets (`dialTimeouts`) | `xmbl_networking::dial::dial_timeouts` | 18 options × 6 environments (`Number()` coercion of strings, hex, exponents, blanks) |
| core `modules.test` (pure part) | `xmbl_core::modules` | manifest, list / enable / disable / check, every refusal message |
| core node-config | `xmbl_core::node_config` | defaults, normalize, validate messages |
| cubic-ledger `digital-root.test` | `xmbl_cubic_ledger::placement_root` | 300 tx roots (all of 1-9 reached), hash roots |
| cubic-ledger `micromine.golden.test` | `xmbl_cubic_ledger::micromine` | golden v1/v2 oid, nonce, xid; 45 bodies across types 0-9; verify incl. wrong nonce / wrong type |
| cubic-ledger `micromine-memo.test` (answers) | `micromine` (no memo: every call searches) | the memo's contract is "same answer as an unmemoised search"; Rust IS the unmemoised search and matches the JS answers |
| cubic-ledger `deterministic-placement.test` | `xmbl_cubic_ledger::deterministic_placement` | faces, cubes, placements, pending, unplaceable for 0-500 blocks; reversed input identical; level-2 from 109 cubes; timestamp / slot / merkle / face / cube primitives |
| identity `attestation.test` (SEV-SNP) | `xmbl_identity::snp` | REPORT_DATA binding, parser, every non-chain verdict reason-for-reason, policy edges, opening a JS-sealed key |
| consensus `seal-agreement` (pure policy; `byzantine-matrix` imports it) | `xmbl_consensus::seal_agreement` | candidate prefix for 66 size/chunk cases incl. `maxChunks` 0 and equal keys, order-free set hash, 400 `decideRound` cases (seal/adopt/stall all >50) |
| consensus `seal-round` (orchestrator under `byzantine-matrix`) | `xmbl_consensus::seal_round` | 5 scripted bus scenarios replayed step by step: every tick result, every broadcast in order, final sealed sets, vouching window capped at 12; idle/seal/adopt/stall-adopt/stall all hit. The `byzantine-matrix` suite's own matrix is not replayed |
| consensus `leader-election.test` | `xmbl_consensus::leader_election` (explicit `now`) | 600 random ops + exact edges: pulse at exactly 60 000 ms counts, +1 ms resets, rotation at exactly 4 h; running mean bit-identical |

### ⛔ SEV-SNP gap
`xmbl_identity::snp` does **not** verify the ARK → ASK → VCEK chain, certificate validity periods, or the ARK pin.
`check_report_with_vcek` trusts the VCEK it is handed. The parity test proves the three chain-only refusals the JS
makes are **accepted** by Rust — the gap is tested, not hidden. Use the JS verifier (`snpVerifier`) for any
attestation decision until the chain check is ported.

## Not portable now (needs a runtime the crates lack)

- **storage-compute**: `availability`, `compute`, `durability`, `microbox-e2e`, `sharding`, `storage-net`, and the
  I/O halves: the `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0` stream protocols, StorageNode's LevelDB store,
  PlacementService repair over the mesh, the WASM sandbox. The bookkeeping those protocols drive (shard refs,
  breaker, compute leases, encrypted objects) IS ported (above); the wire is not, because `xmbl-networking` has no
  libp2p runtime. A Rust host serves storage or compute to the mesh through the JS node.
- **core**: `boot-gate`, `canon-append`, `canon-cursor-restart`, `canonical-self-feed`, `chain-during-write`,
  `contract-ops`, `contract-settlement`, `control-socket-lines`, `control-socket-ops`, `evict-op`,
  `ledger-capabilities`, `ledger-op-lock`, `lifecycle-log`, `ota-preflight`, `ota-restart`, `processing-role`,
  `release`, `runtime-primitives`, `seal-quorum`, `storage-wiring`, `suspension`, `version-guard`,
  `workspace-ranges`, `zk-additive`, and the boot/CLI/control-socket half of `modules`.
- **cubic-ledger**: the remaining 18 suites (`anchor-timestamp`, `anchoring-pipeline`, `content-id-*`,
  `cube-extraction`, `cube-membership-persist`, `cube-sync*`, `eviction-survives-rebuild`, `ledger-determinism`,
  `ledger-write-bounds`, `membership-backfill`, `rebuild-*`, `store-*`, `xid-poisoning`) construct the SQLite
  `Ledger` or the cube-sync manager. `micromine-memo`'s memo bounds and poisoning checks are about the JS cache,
  which Rust does not have. `verifyPlacement` (consensus stage 3) has no suite of its own and is not ported yet.
- **identity**: `agent-keystore`, `bfv`, `cubic-crypto`, `delegation`, `durable-nonce-registry`, `fhew`,
  `mayo-cache`, `seal`, `settlement`, `signing-status`, `signtx-invariant` — MAYO, FHE and keystore code with no
  Rust implementation yet.
- **consensus** (8 left, plus `byzantine-matrix`'s own matrix): `recovery-sweep`, `validation-tasks`, `processing-tier`, `ingress-guard`,
  `invalid-eviction` drive `workflow.js` (SQLite mempool + the cubic-ledger `Ledger`); `gossip-batch` needs the
  gossip transport (`events` + network); `validation-worker` the worker's event loop over the workflow;
  `signer-keys` needs `@xmbl/identity` MAYO keys.
- **state-machine** (9): `verkle-compression`, `verkle-independent-verify` and the in-memory half of
  `verkle-clear-race` construct `VerkleStateTree()` with no db — `verkle-tree.js` (469 lines, sha256 only) is
  portable in that mode and not yet ported; the other half of `verkle-clear-race` passes a `level` db.
  `applied-count` runs `StateMachine` in memory (`dbPath: null`); `apply-path`, `rehydration`, `restart-append`,
  `state-diff-confinement`, `verkle-integration` run it on LevelDB over the cubic-ledger `Ledger`. `StateMachine`
  (590 lines + state-diff / sharding / assembly) is not ported.
- **networking** (12): libp2p — `node.js` (join, relay election, random walk, mDNS, WAN discovery, streams, peer
  cache), `@libp2p/crypto` keys (`peer-identity`), `@multiformats/multiaddr` (`own-logic`, `join-warn-throttle`
  via `discovery.js`).
- **zero-knowledge** (2): `air` and `xzk` test the AIR/FRI prover (`air.js` 354 + `fri.js` 306 + `xzk.js` 120 lines,
  `node:crypto` only). Portable, not yet ported; proofs draw `randomBytes`, so vectors need a seeded source first.
- **contracts** (5), **lng** (10), **cli** (12), **desktop-app** (3), **browser-extension** (2), **simulator** (2):
  toolchains and shells, not protocol crates; they stay JS.

## Module manager

`xmbl_core::modules` is the same manifest as `packages/core/modules.js` (checked by the vectors): base modules
(identity, networking, cubic-ledger, state-machine, consensus) are always on; optional modules (storage, compute,
contracts → requires compute, validate, lead, relay) are `roles.<flag>` in the node config. On a node:

```
xmbl-node modules list [--json]
xmbl-node modules enable <module> [--with-required]
xmbl-node modules disable <module>
xmbl-node modules check
xmbl-node modules status [--json]      # asks the RUNNING node (control-socket op `modules`)
```

## Rust-only helpers
`xmbl_cubic_ledger::sealed_faces(n)` equals the JS face count for `n` placeable blocks (checked in the placement
test). `sealed_cubes(faces)` is only an **upper bound**: cubes are slotted by face root mod 3, so the real count is
set by the emptiest slot; use `deterministic_placement::place` for it. `digital_root(u64)` is numeric and has no JS
counterpart.
