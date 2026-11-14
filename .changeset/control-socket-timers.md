---
"@xmbl/core": patch
---

The control socket clears an op's time limit when the op settles. Up to 0.1.30 every answered `submit_tx`,
`submit_batch`, `evict`, `contract_call`, `connect`, `publish`, `store_shard`, `identity_status`, `compute_job` and
signed `chain` left its limit timer pending for the full limit (5 s, 30 s for `contract_call`), holding the call's
closure until it fired. Measured: 200 settled calls left 200 pending timers before, 0 after; a call that does not
settle still fails with `<label> timed out`.
