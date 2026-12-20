---
"@xmbl/state-machine": patch
---

getState sorts a copy of the diffs, so forget() removes the diff it names; the Rust crate ports the in-memory StateMachine core.
