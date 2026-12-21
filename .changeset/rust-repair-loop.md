---
"@xmbl/core": patch
---

xmbl-node (Rust): node-side repair of placement records. `placement_track` hands the node a client's placement records;
every `XMBL_REPAIR_INTERVAL_MS` (default 60 s) it rebuilds each shard whose holder has been gone for the record's
`after_ms` (default 10 min) onto a fresh storage peer, bumping the epoch and marking the shard `placedBy` the node.
`placement_get` reads the current records, `repair` reports or runs a pass, and `placement_untrack` with `delete`
drops the node's refs on the shards it placed. Records persist in `<data_dir>/placements`.
