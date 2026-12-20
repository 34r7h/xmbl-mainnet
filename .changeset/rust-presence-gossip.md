---
"@xmbl/consensus": patch
---

The Rust node speaks consensus gossip: `xmbl-networking` gains floodsub-compatible pubsub, `xmbl-consensus` the gossip wire format and presence registry, and `xmbl-node` announces its presence (keystore address and key, roles, `caps: ["batch"]`) on `consensus:raw_tx` and keeps every peer's, shown by the new `presence` control op. Its presence carries no `version`, so JS nodes do not take it for an @xmbl/core release. It listens through one presence round before its first announce and does not announce while another node announces its address, so a Rust node must have its own `identity_path`, not the JS node's keystore.
