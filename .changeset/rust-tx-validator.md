---
"@xmbl/cubic-ledger": patch
---

Rust: `xmbl_cubic_ledger::tx_validator` ports the transaction validator (shape, xid, state_diff writes, micromineBody,
micromineTx and the type tables). Every stage gives the JS verdict, message and code for 400 wire transactions emitted
by the JS; the crate carries byte-identical copies of tokens.json and app-types.json.
