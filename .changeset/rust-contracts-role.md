---
"@xmbl/core": patch
---

Rust node: the contracts role. `xmbl-node` answers `contract_deploy` (LNG source or wasm), `contract_call`, `contracts`
and `settlement_seal` as the JS control socket does, on a Rust XCL host (wasmi) and LNG compiler whose modules are
byte-identical to `@xmbl/lng`. Deploys and receipts are anchored as ledger txs and replayed at boot, and a face the
Rust ledger seals is now applied to the state machine (the JS `block:added`). Consensus v2 (`XPC_CONSENSUS_V2=1`, which the coordinator always sets): the Rust ledger no longer seals on a local
count; L1 and L2 seal rounds agree each face and cube over `seal_proposal` gossip, agreed faces and cubes replay at
boot, and stuck raw txs and this node's reports are re-gossiped by the validation retry sweep. Every JS control-socket op
(36: the 35 `case` ops and `subscribe`) is answered, with `wallet`, `leaders`, `list_cube_keys`, `earnings`, `modules`,
`identity_status`, `zk`, `publish`, `subscribe` and `compute_job` (wasm jobs metered to `resource_caps`, also over
`compute:job_request` / `compute:job_response`) new. Coordinator checklist: 29 of 29.
Not on the Rust node: the zk / he / fhe / air contract host ABIs (`contracts` reports them false), zk commitments
(`zk` reports enabled false), and relay as a live module. Rust to JS pubsub (gossipsub with floodsub support) has no
cross-implementation test.
