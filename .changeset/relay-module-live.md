---
"@xmbl/core": patch
---

Rust node: the `modules` op's relay row is live when the node runs the circuit-relay server (forced by
`XMBL_RELAY_SERVER=1`, `roles.relay`, or self-elected), as the JS node reads `xn.relayServer`; it was always
reported `live: false`.
