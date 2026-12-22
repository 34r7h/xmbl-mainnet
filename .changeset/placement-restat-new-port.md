---
"@xmbl/core": patch
---

Storage placement no longer drops a live peer after one failed stat: before a put or a repair settles for fewer
peers than it needs, every peer whose stat failed is asked once more past the breaker, and a shard put that fails
with no spare left is retried once on the same peer when its stat still answers with room. Outbound dials take a
new local port instead of the listen port, so a macOS node's redial to an address it used before no longer fails
with EADDRINUSE (os error 48).
