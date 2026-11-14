---
"@xmbl/networking": patch
---

`XMBL_MDNS=0` turns mDNS off for every node in the process that has no `mdns` option of its own. An explicit `mdns: true` or `mdns: false` still decides for that node. Any other value, or none, keeps mDNS on as before. The test runner (`scripts/run-node-tests.mjs`) sets `XMBL_MDNS=0`, so a node a suite starts on a machine that runs a live node does not find that node over LAN multicast and join its mesh. A node with mDNS off logs `[xn] mDNS off`. Checked by outcome: with `XMBL_MDNS=0` a started node holds no UDP 5353 socket and has 0 peers; lsof's view is first proved on a bare socket bound to 5353.
