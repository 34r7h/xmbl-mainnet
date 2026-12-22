---
"@xmbl/core": patch
---

Rust storage: `Placement::sweep(records, peers)` drops the refs a writer still holds on shards that a repair moved away from a holder that was down and later came back. Without it, each such holder kept one replica's worth of bytes for good, under both client and node repair. A shard id that none of the given records lists is never touched, so a sweep is safe to run alongside puts.
