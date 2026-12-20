# MAYO-C, the subset xmbl-identity builds

A byte-identical copy of the files of `packages/identity/mayo-cube/` (MAYO-C pinned at upstream PQCMayo/MAYO-C
`4b7cd94c96b9522864efe40c6ad1fa269584a807`, with the one `fips202.h` divergence recorded in that directory's
`VENDOR.md` and `packages/identity/MAYO-PROVENANCE.md`) that the MAYO-1 opt build reads. It is here, inside the crate,
because a published crate cannot reach outside its own directory. `tests/mayo_vendor.rs` fails if any file here
differs from its original in the monorepo.

Licensed Apache-2.0: see `LICENSE` and `NOTICE`.
