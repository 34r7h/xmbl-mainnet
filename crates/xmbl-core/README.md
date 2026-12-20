XMBL node runtime — orchestrates identity, networking, cubic ledger, state machine, consensus, and storage/compute.

With feature `net` (unix, Rust 1.88+) this crate ships `xmbl-node`, the storage and compute node: it serves
`/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0` to the mesh from the JS node config, with the JS control socket
(`compute_capacity` lists slots and live leases). `cargo install xmbl-core --features net`, then
`xmbl-node start --config config.node.json`. See `crates/PORTING.md`.
