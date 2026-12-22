---
"@xmbl/core": patch
---

xmbl-node (Rust): answers the coordinator's ledger ops over the JS node's stores (`<data_dir>/ledger` and `<data_dir>/xvsm`): `chain` with the MAYO-signed statement, `ledger_capabilities`, `apply_canonical`, `apply_backfill`, `state_tree` and `evict` (a durable `evicted:` row every later canonical set is filtered by, the block rows and the tree key removed; `evict_op` true), one ledger write at a time (busy, join, unchanged, `chain` during_write). The verkle root hashes about ten times faster (SHA-256 instructions on 64-bit ARM, and each one-child row resumes from its zero prefix).
