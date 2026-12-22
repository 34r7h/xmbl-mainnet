---
"@xmbl/core": patch
---

Rust node: mints its own identity and master key at boot when the configured `identity_path` does not exist, as the JS node's `ensureIdentityAtPath` does, so a box no longer needs npm `@xmbl/identity` to bring a node up. The record, its encrypted secret key and the master key file are byte-compatible with the JS keystore (both 0600); the JS keystore opens and signs with a key the Rust node minted, and an existing record missing fields is refused, never overwritten.
