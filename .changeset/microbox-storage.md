---
"@xmbl/storage-compute": patch
"@xmbl/networking": patch
"@xmbl/identity": patch
"@xmbl/core": patch
---

Microbox storage. `@xmbl/storage-compute` serves `/xmbl/shard/1.0.0` (get, put, stat, has, probe) and adds `ReedSolomon(k, m)` over GF(256), a `PlacementService` that spreads shards over distinct peers and failure domains and repairs them after a timeout, and an `EncryptedChunkStore` (FastCDC chunks, AES-256-GCM, keys held by the client, MAYO-signed manifests). `@xmbl/networking` adds `handleStream`, `openStream` and `linkKind` over direct libp2p streams, with a relay fallback capped by `XMBL_RELAY_DATA_LIMIT`. `@xmbl/identity` adds `snpVerifier`, which fails closed against a pinned AMD ARK, and `releaseKeyToAttested`. `@xmbl/core` attaches its `StorageNode` to the network after `xn.start()`; before this, a storage node built before start never heard a request. Checked by outcome: reed-solomon 52/52, chunk-store 37/37, attestation 31/31, storage-net 13/13, placement 11/11, microbox-e2e 7/7, streams 6/6, storage-wiring 4/4.
