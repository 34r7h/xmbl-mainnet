---
"@xmbl/core": patch
---

Rust node: every contract capability host the JS ContractHost offers. The additive-HE host (`env.xmbl_he_add`), the zero-knowledge FRI and xzk prover and verifier with the `zk_verify` host and `XZK_COMMIT=1` face commitments, the AIR prover and verifier with the `xmbl_air_verify` host, and the BFV host (`env.xmbl_fhe_add`, `_mul` with relinearization, `_digest`). `contract_ops` reports `zk`, `he`, `fhe` and `air` as `wasm`. Each host is checked call by call against the JS host on shared vectors, including malformed inputs.
