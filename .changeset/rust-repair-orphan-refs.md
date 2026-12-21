---
"@xmbl/core": patch
---

xmbl-core: the node's repair loop drops orphan refs. A ref the node holds on a shard it no longer lists (a shard it
placed that moved again while the holder it left was down, a holder down when `placement_untrack` with `delete` ran,
a shard placed for a record replaced during the pass) goes on `<data_dir>/placements/orphans.list`; every pass tries
to unref it again until the holder answers or 30 days pass, and drops it from the list without an unref when a
tracked record lists that shard again. The pass summary reports `unrefd` and `orphans`; the `repair` op lists
`orphans`.
