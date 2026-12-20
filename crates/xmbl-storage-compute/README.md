XMBL storage and compute market: availability-proved P2P storage and sandboxed WASM compute.

With feature `net` (Rust 1.88+): the `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0` protocols, server and client
(`serve_shards`, `serve_compute`, `ShardClient`, `ComputeClient` with `lease_on` / `renew_on` / `release_on` /
`find_capacity`), and `Placement` (erasure-coded put / get / delete / repair over peers), which `BlockingPlacement`
plugs into `ObjectStore` for `put_stream` / `get_stream` / `repair_object` over the network. Wire-compatible with
the JS nodes.
