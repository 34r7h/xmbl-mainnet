---
"@xmbl/core": patch
---

xmbl-node (Rust): a placement record tracked without `peers` is now repaired onto any connected peer that takes
shards durably and has room (the storage peers presence names are dialled first). Before, it was repaired only onto
presence storage peers, so a node that had heard no presence could not repair it at all.
