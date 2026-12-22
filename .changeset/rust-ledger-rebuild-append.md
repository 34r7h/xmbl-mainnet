---
"@xmbl/core": patch
---

The Rust xmbl-node now answers the coordinator's `rebuild_ledger` and `append_canonical` with the JS ledger's
semantics: a content-addressed cubic ledger over the node's LevelDB store that seals faces and cubes, rescues
non-anchor blocks, refuses an untyped rebuild that would empty the chain, and keeps the canonical cursor across a
restart. `ledger_capabilities` reports `appends_canonical`, `requires_typed_anchors` and `rescues_non_anchor_blocks`.
