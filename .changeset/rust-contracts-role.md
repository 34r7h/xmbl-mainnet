---
"@xmbl/core": patch
---

Rust node: the contracts role. `xmbl-node` answers `contract_deploy` (LNG source or wasm), `contract_call`, `contracts`
and `settlement_seal` as the JS control socket does, on a Rust XCL host (wasmi) and LNG compiler whose modules are
byte-identical to `@xmbl/lng`. Deploys and receipts are anchored as ledger txs and replayed at boot, and a face the
Rust ledger seals is now applied to the state machine (the JS `block:added`). Coordinator checklist: 27 of 28 (row 28, consensus v2, is not done).
Not on the Rust node: the zk / he / fhe / air contract host ABIs (`contracts` reports them false).
