---
"@xmbl/core": patch
"@xmbl/storage-compute": patch
"@xmbl/networking": patch
---

Rust crates serve storage and compute to the mesh (feature `net`, Rust 1.88+):

- `xmbl-networking::net::NetNode`: a rust-libp2p node (TCP, noise, yamux, identify, ping) that reads the JS node's
  peer-key file, dials, accepts and opens protocol streams.
- `xmbl-storage-compute::net`: `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0`, server and client, wire-compatible with
  the JS nodes in both directions (`ShardClient`, `ComputeClient::{lease_on, renew_on, release_on, find_capacity}`),
  and `Placement` (erasure-coded put / get / delete / repair over peers), which `BlockingPlacement` plugs into
  `ObjectStore` for `put_stream` / `get_stream` / `repair_object` over the network. `shard_store::ShardStore` keeps
  shards in memory or durably in a directory.
- `xmbl-core`: the `xmbl-node` binary (`cargo install xmbl-core --features net`): `start | stop | status | call`
  on the JS node config, the JS pidfile, status file and one-node-per-machine lock, and the JS control-socket ops
  `status`, `roles`, `peers`, `addrs`, `connect`, `compute_capacity` (slots and live leases), `xsc`, `store_shard`.
  It refuses `roles.validate`, `roles.lead` and `roles.contracts`, which it does not run.

Measured: `crates/xmbl-storage-compute/tests/interop.rs` runs a JS peer against Rust peers (shards 3 → 0 on each
side, leases 1 → 0 on each side, a 700 kB object put, read after a lost shard, repaired onto the spare, dropped to
0 shards); `crates/xmbl-core/tests/daemon.rs` starts the binary, leases 2 of 4 slots and stores 3 shards on it from a
Rust client, reads them back after a restart with the same peer id. CI's Rust job now installs Node and runs the
interop test as required.
