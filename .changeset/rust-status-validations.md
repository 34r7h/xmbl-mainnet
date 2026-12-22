---
"@xmbl/core": patch
---

Rust node: the `status` reply carries `validations` (the recent validations, newest first, as the `validations` op returns them), as the JS status does, so a client reading `status.validations` sees the Rust node's validations without a second call.
