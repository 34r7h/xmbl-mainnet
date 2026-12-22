---
"@xmbl/core": patch
---

Rust node: mints its own identity and master key at boot when the configured `identity_path` does not exist, as the JS node's `ensureIdentityAtPath` does, so a box no longer needs npm `@xmbl/identity` to bring a node up. The record, its encrypted secret key and the master key file are byte-compatible with the JS keystore (both 0600); the JS keystore opens and signs with a key the Rust node minted, and an existing record missing fields is refused, never overwritten.

`status` and `release` now carry the JS node's version proof: `versions` under its package names (`versions.core`) and `build`, the running binary's sha256 (the digest `chain` signs), so a deployment check reads the same fields from either node.
