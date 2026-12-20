---
"@xmbl/identity": patch
---

Rust: `xmbl_identity::tx` signs and verifies transactions over the same bytes as JS `signingMessage` (a byte-exact `JSON.stringify` in `xmbl_identity::jsjson`), base64 is read the way Node's `Buffer.from` reads it, and `xmbl_consensus::signer_keys` keeps a carried signer key only when it derives to its address.
