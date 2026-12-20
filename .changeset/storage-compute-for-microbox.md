---
"@xmbl/storage-compute": patch
---

Shard calls carry a deadline and a per-peer breaker: `callTimeoutMs` (default 30 s) bounds every `/xmbl/shard/1.0.0`
call and a peer that never answered is refused with `PEER_DOWN` for `downForMs` (default 10 s); a peer that answers
`ok:false` is not marked down. Measured: a hung holder fails in 1504 ms against a 1500 ms deadline, the next call in 1.2 ms.

Shards are reference-counted per writer: `put` is idempotent per shardId and records `{writer: [ref]}`; new ops `unref`
(`unrefShard`) and `list` (`listPeerShards`, paged); `writers` / `setWriters()` is an allowlist for put, unref and list.
Refs survive a restart. `PlacementService` gains a stat cache (`statCacheMs`), `prefer` (rank peers first),
`putRetries` onto spare peers, `delete(record, {ref})`, and a partial `repair` that reports `failed`.
`EncryptedChunkStore.putObject(data, {base, ref})` uploads only chunks the base lacks (measured 1 of 70 on a one-chunk
edit), in parallel (`concurrency`, `tries`, `backoffMs`), returns `placements` and `stats`; `dropObject(obj, {keep})`
deletes only chunks no kept object uses (measured 426 → 420 → 0 shards, 0 bytes). `mapLimit` is exported.

`ComputeSlots` (`/xmbl/compute/1.0.0`) leases slots of a node's memory and CPU with a TTL and a fencing epoch:
`lease`, `renew`, `release`, `capacity`, `findCapacity`; `NO_CAPACITY`, `STALE_EPOCH`, `NOT_LESSEE`, `NO_LEASE`.
It schedules capacity; it runs no workload.

ComputeSlots counts memory the host can hand a new workload (host-memory.js), not `os.freemem()`: on darwin
free + inactive + purgeable + speculative pages from `vm_stat`, on linux `MemAvailable` capped by the cgroup v2 headroom.
Measured on an 18 GB Mac: `os.freemem()` 80 MB offered 0 slots of 2 GB; the probe reads 5.7 GB and offers 2.

`EncryptedChunkStore.putStream(asyncIterable, {base, ref})` and `getStream(obj)` (an async generator) move objects
that do not fit in memory: chunks are cut (`chunkCDCStream`, the same cuts as `chunkCDC`), encrypted and uploaded or
fetched with at most `concurrency` in flight. Measured, 1 GiB through 3 storage peers (k=2 m=1), client and peers in one
process: put 8.0 s, RSS +55 MB; get 3.7 s, RSS +143 MB; sha256 identical. `putObject` is `putStream` over one Buffer
(a 256 MB `putObject` held +498 MB).

Rust: the crate `xmbl-storage-compute` ports the same logic and is checked against JS vectors: `ComputeSlots`,
`host_memory`, `ShardIndex` (writer refs, paged list, capacity) and `PeerBreaker`, `ObjectStore`
(put/putStream/get/getStream/drop over a `ChunkBackend`, reading objects JS stored and reusing what JS reuses),
`CdcStream`/`CdcReader` and `choose_preferring`; `xmbl-networking` gains `dial_timeouts`; `xmbl-core` gains
`to_core_config`. The `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0` wire protocols are not in Rust: xmbl-networking
has no libp2p runtime, so a Rust host reaches peers through the JS node.
