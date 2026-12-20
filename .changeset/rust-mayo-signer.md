---
"@xmbl/identity": patch
---

Rust: `xmbl-identity` gains MAYO-1 signatures (feature `mayo`, built from the same vendored MAYO-C as the JS WASM
artifact), the JS address form for `derive_address` (`xmb` + 40 hex digits), and a reader for the agent keystore
record and its sealed secret. The Rust `xmbl-node` opens its identity's secret with the machine master key (it never
creates one), runs the JS signing self-test at boot, and reports it in `status` and the new `signing` op.
