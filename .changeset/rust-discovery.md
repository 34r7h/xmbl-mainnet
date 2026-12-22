---
"@xmbl/core": patch
---

Rust node: peer discovery as the JS node runs it. kad-dht on `/xmbl/kad/1.0.0` in server mode, and mDNS on the LAN unless `XMBL_MDNS=0`. Every peer either one finds is dialled once, and `connect` to a peer with no known address asks the DHT. Tested both ways against the JS node's DHT.
