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
| core `modules.test` (pure part) | `xmbl_core::modules` | manifest, list / enable / disable / check, every refusal message |
| core node-config | `xmbl_core::node_config` | defaults, normalize, validate messages |
| cubic-ledger `digital-root.test` | `xmbl_cubic_ledger::placement_root` | 300 tx roots (all of 1-9 reached), hash roots |
| identity `attestation.test` (SEV-SNP) | `xmbl_identity::snp` | REPORT_DATA binding, parser, every non-chain verdict reason-for-reason, policy edges, opening a JS-sealed key |

### ⛔ SEV-SNP gap
`xmbl_identity::snp` does **not** verify the ARK → ASK → VCEK chain, certificate validity periods, or the ARK pin.
`check_report_with_vcek` trusts the VCEK it is handed. The parity test proves the three chain-only refusals the JS
makes are **accepted** by Rust — the gap is tested, not hidden. Use the JS verifier (`snpVerifier`) for any
attestation decision until the chain check is ported.

## Not portable now (needs a runtime the crates lack)

- **storage-compute**: `availability`, `compute`, `durability`, `microbox-e2e`, `sharding`, `storage-net`, and the
  I/O halves of `chunk-store` / `placement` (StorageNode, shard protocol, PlacementService repair, WASM sandbox).
- **core**: `boot-gate`, `canon-append`, `canon-cursor-restart`, `canonical-self-feed`, `chain-during-write`,
  `contract-ops`, `contract-settlement`, `control-socket-lines`, `control-socket-ops`, `evict-op`,
  `ledger-capabilities`, `ledger-op-lock`, `lifecycle-log`, `ota-preflight`, `ota-restart`, `processing-role`,
  `release`, `runtime-primitives`, `seal-quorum`, `storage-wiring`, `suspension`, `version-guard`,
  `workspace-ranges`, `zk-additive`, and the boot/CLI/control-socket half of `modules`.
- **cubic-ledger**: every suite except `digital-root` drives the SQLite store, anchoring pipeline, cube sync or
  eviction (`anchor-timestamp` … `xid-poisoning`). `micromine.golden` / `micromine-memo` and
  `deterministic-placement` are the next pure candidates.
- **identity**: `agent-keystore`, `bfv`, `cubic-crypto`, `delegation`, `durable-nonce-registry`, `fhew`,
  `mayo-cache`, `seal`, `settlement`, `signing-status`, `signtx-invariant` — MAYO, FHE and keystore code with no
  Rust implementation yet.
- **consensus** (10), **state-machine** (9), **networking** (12), **zero-knowledge** (2): no Rust implementation of
  the workflow, Verkle tree, libp2p node or AIR prover yet.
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
