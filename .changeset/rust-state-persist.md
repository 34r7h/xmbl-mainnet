---
"@xmbl/state-machine": patch
---

Rust: `xmbl_state_machine::persist` keeps the state machine in a LevelDB store in the JS node's row format (`state:`, `diff:`, `canon:`, `transactionLog`), with the JS boot sweep and replay, checked against JS vectors and a store the JS node wrote.
