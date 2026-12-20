---
"@xmbl/storage-compute": patch
---

Rust `Placement::repair` puts a lost shard back on the holder that lost it, under the same shard id, when too few fresh peers qualify and that holder answers and has room (`inPlace: true` in the report). A pool of exactly k + m peers now heals; an unreachable holder is still never used.
