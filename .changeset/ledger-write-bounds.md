---
"@xmbl/cubic-ledger": patch
"@xmbl/core": patch
---

**No downgrade past 0.1.31.** The first boot on 0.1.31 moves the membership pool from the one `pool:membership` key to one `pool:m:<id>` key per member and deletes the old key. 0.1.30 reads only `pool:membership`, so a 0.1.30 binary on a 0.1.31 store boots with an empty pool.

The ledger writes O(change) bytes, and nothing on an idle tick. The pool is one key per member; a persist writes only adds and removes, in batches of 1000. `appendFromAnchors` with no fresh anchors and nothing to seal writes nothing. A rebuild persists the pool once, after its seal loop. Measured on 0.1.30: an 11 GB ledger directory for ~230 MB of live rows, 3.04 MB per pool write at 160k members. On 0.1.31: 20 idle ticks 0 ops; 23.0 pool bytes per pooled block; a rebuild with 30 concurrent admissions 69 pool bytes in 3 ops.

Store limits: a write fault (LEVEL_IO_ERROR, LEVEL_CORRUPTION, ENOSPC, EIO) makes `xmbl-node` exit 74 so its supervisor reopens the store; every admission is refused (LEDGER_DISK_LOW) while free disk is under max(1 GiB, 2 x live ledger bytes); at boot a directory over 64 MiB with live rows under half of it is compacted once in the background. The boot scan counts live bytes in the existing block-row pass (a second full pass set off seek compactions, +11 to +24 MB per boot on a copy of a live ledger).
