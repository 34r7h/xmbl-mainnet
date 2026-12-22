---
"@xmbl/core": patch
---

Rust node: an incoming protocol stream is queued, never dropped. `libp2p-stream` 0.2.0-alpha handed each accepted protocol a zero-buffer channel and dropped (reset) any stream that arrived before the previous one was taken, so a holder serving two callers at once (a node's repair loop and a client's read) reset healthy streams and tripped the caller's peer breaker; with one holder down a read then failed with "only 1 of the needed 2 shards are reachable". `xmbl-networking` now carries its own stream behaviour (same `Control` / `IncomingStreams` API) with an unbounded inbound queue, bounded by the yamux cap of 512 streams per connection now set on every transport, and drops the `libp2p-stream` dependency. A read that cannot reach `k` shards now names each failed shard, its peer and the error.
