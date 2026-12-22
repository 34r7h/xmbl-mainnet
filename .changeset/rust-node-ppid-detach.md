---
"@xmbl/core": patch
---

xmbl-node (rust): `--ppid <pid>` stops the node once its launcher is gone, and the `detach` op cancels that watch, as the JS node does.
