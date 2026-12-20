---
"@xmbl/core": patch
---

Rust node: each presence entry carries `peerId` (the peer id that signed the presence) and `multiaddrs` (the stated
addresses for that peer id plus those identify listed), so the `presence` control-socket op says where to dial every
live peer; the Rust presence states its own peer id and listen addresses. `NetNode::known_addrs` in
xmbl-networking. JS nodes ignore the new fields.
