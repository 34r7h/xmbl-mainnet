---
"@xmbl/core": patch
---

Rust node: compute capacity (the `compute_capacity` control-socket op and the `cap` reply peers read) carries
`diskFreeBytes` and `diskTotalBytes` for the node's data dir and `kvm` (whether `/dev/kvm` opens for the node's
user), so a scheduler can place VMs by disk and hardware virtualization. A host that does not say (a JS node) leaves
them out.
