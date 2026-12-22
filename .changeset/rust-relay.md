---
"@xmbl/core": patch
---

Rust xmbl-node: the circuit relay v2 server (forced by `XMBL_RELAY_SERVER=1`, `roles.relay`, or self-elected on a public own address, as the JS node decides it) and the relay client and dcutr on every node, so a node behind NAT reserves on a relay and is dialable at `…/p2p-circuit/p2p/<id>`; `settlement_chains` answers with the JS reply; `contracts`, `contract_deploy`, `contract_call` and `settlement_seal` answer as the JS node does without the contracts role.
