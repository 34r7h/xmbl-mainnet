---
"@xmbl/core": patch
---

The Rust xmbl-node now runs the validate and lead roles: `submit_tx`, `submit_batch` and `validations` over the
control socket with the JS replies, the consensus workflow on a LevelDB mempool, validation tasks and reports over
gossip, and the lead's finalize and seal into the cubic ledger. `chain` reports the mempool, tx_count, recent_tx
and validations_completed. The contracts role is still refused.
