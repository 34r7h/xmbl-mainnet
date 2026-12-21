---
"@xmbl/core": patch
---

Rust node: its presence states `failureDomain` (its config's `failure_domain`) and `resourceCaps` (`disk_mb`, what
its shard store holds, and `slots`, the compute slots it leases, 0 without compute), so placement learns a member's
domain and size from presence without dialing it. Each `presence` entry carries the `failureDomain`,
`resourceCaps`, `implementation` and `implementationVersion` its peer states (null when it does not say). The Rust
presence still states no `version` (a JS node would take it for an @xmbl/core release); `implementationVersion` is
the Rust build. JS nodes ignore the new fields.
