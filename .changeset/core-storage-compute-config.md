---
"@xmbl/core": patch
---

Node config gains `storage_writers`, `dial_timeout_ms`, `compute_slots` {slot_mem_mb, slot_cpus, reserve_mem_mb,
reserve_cpus, max_slots, max_ttl_ms} and `compute_lessees`. With the compute role and `slot_mem_mb > 0` the node serves
`/xmbl/compute/1.0.0`. The control socket's `xsc` op reports storage writers, down peers and ops served plus compute
slot capacity and leases; new op `compute_capacity`.
