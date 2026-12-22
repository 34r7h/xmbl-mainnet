---
"@xmbl/core": patch
---

Rust node: replace a peer's peerstore and DHT addresses on reconnect and identify, and only merge live-connection addresses into presence, so a peer that restarts on a new port is announced with only its live address.
