---
"@xmbl/networking": patch
---

`dialTimeoutMs` / `addressDialTimeoutMs` (or `XMBL_DIAL_TIMEOUT_MS` / `XMBL_ADDRESS_DIAL_TIMEOUT_MS`) set libp2p's dial
timeouts; the address timeout is capped at the dial timeout. `openStream(peer, protocol, {signal, timeoutMs})` abandons
a silent peer at the deadline (measured 1002 ms against 1000 ms). `dialTimeouts` is exported.
