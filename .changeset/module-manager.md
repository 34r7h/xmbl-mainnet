---
"@xmbl/core": patch
"@xmbl/networking": patch
---

Module manager. `packages/core/modules.js` holds one manifest of base and optional modules, each switched on by a `roles.<flag>`. It enables, disables and checks modules, refuses a change that breaks a dependency, reads each module's status from its live object, and lazy-loads `@xmbl/contracts`. Reach it with `xmbl-node modules list|enable|disable|check|status` or the control-socket op `modules`. `roles.storage` turns on `acceptPeerPuts`, `roles.relay` forces the circuit-relay server, and `failure_domain` is a top-level config key. Checked by outcome: modules 27/27. The Rust crates add JS-vector parity ports for core, identity, cubic-ledger, storage-compute and consensus: `scripts/gen-rust-vectors.mjs` writes `crates/*/tests/vectors` from the JS, which ship inside each `.crate`, and `--check` exits 1 on drift. `cargo test --workspace` passes 34/34, and `crates/PORTING.md` records every suite as ported or not portable, with the reason.
