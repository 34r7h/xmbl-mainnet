---
"@xmbl/core": patch
---

xmbl-node (Rust): the repairing node is a holder and a candidate like any other peer. A shard it holds is checked,
read and put in its own store (libp2p cannot dial itself), so a record that names the node no longer fails every pass
with "only 0 qualify". `ShardClient::with_local(store)` answers calls to the node's own peer id from its store, and a
`Placement` over such a client places on the node too.
