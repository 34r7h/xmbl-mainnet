---
"@xmbl/cubic-ledger": patch
"@xmbl/state-machine": patch
"@xmbl/core": patch
---

**A restart no longer costs a full rebuild.** Up to 0.1.30 a boot restored anchor keys and pools but not faces or cubes, and the canonical cursor was process-local, so the first set after every restart was a full `rebuild_ledger`: every block row rewritten (on a live ledger 458,463 write ops, 406 MB, 19,861 faces, 6,675 cubes).

- Each sealed block row carries a seal stamp `{s, k, c?}`. A boot replays the stamps in counter order through the sealing code (no writes, gossip or events) and restores the same faces, cubes, face slots and pending cube faces as before the restart. Any unstamped sealed row, hole in the counter, malformed stamp, untyped row or envelope-keyed row fails the replay closed: the boot runs the 0.1.30 path.
- The state machine persists its canonical key set (`canon:k:<key>`, `canon:n`).
- The control socket keeps the canonical cursor in one ledger row (`canon:cursor`). It is deleted before any op writes either store, written after `rebuild_ledger` or `append_canonical` finishes in both, and restored at boot only when the seal log replayed and the key set has the size it was written over; otherwise the row is deleted.
- Gate (restart-append.test.mjs): restart-then-append equals never-restarted on xclt root, cubes, face slots, anchor keys, pool, pending faces, blocks, xvsm root, canon keys and the `block:`, `cube:`, `pool:` rows byte for byte, consensus v1 and v2; a reopen writes nothing. 5/5 here; 0/5 on 0.1.30 and on the write-bounds commit.
- Measured on a copy of a live ledger (178,753 block rows): three boots of a stamped store 6.0-7.1 s, 0 writes, RSS ~726 MB (the running 0.1.30 node holding the same ledger: 680 MB), same root and 6,675 cubes each time.

Stores written before 0.1.31 have no seal stamps, so the first boot on 0.1.31 holds no cursor and does one full rebuild. Measured on the same copy before that rebuild: three boots ~1 s, RSS ~190 MB, 0 writes after the first (9 ops, 199 B: the pool-key migration).

A sealed row removed by `evict` stops the seal log until the next full rebuild, so a boot in between fails the replay closed.
