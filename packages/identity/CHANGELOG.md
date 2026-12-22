# @xmbl/identity

## 0.1.54

## 0.1.53

## 0.1.52

## 0.1.51

## 0.1.50

## 0.1.49

## 0.1.48

## 0.1.47

## 0.1.46

## 0.1.45

## 0.1.44

## 0.1.43

## 0.1.42

## 0.1.41

## 0.1.40

## 0.1.39

## 0.1.38

## 0.1.37

### Patch Changes

- d1b42f9: Rust: `xmbl_identity::tx` signs and verifies transactions over the same bytes as JS `signingMessage` (a byte-exact `JSON.stringify` in `xmbl_identity::jsjson`), base64 is read the way Node's `Buffer.from` reads it, and `xmbl_consensus::signer_keys` keeps a carried signer key only when it derives to its address.

## 0.1.36

### Patch Changes

- 7ade2c5: Rust: `xmbl-identity` gains MAYO-1 signatures (feature `mayo`, built from the same vendored MAYO-C as the JS WASM
  artifact), the JS address form for `derive_address` (`xmb` + 40 hex digits), and a reader for the agent keystore
  record and its sealed secret. The Rust `xmbl-node` opens its identity's secret with the machine master key (it never
  creates one), runs the JS signing self-test at boot, and reports it in `status` and the new `signing` op.

## 0.1.35

## 0.1.34

## 0.1.33

## 0.1.32

## 0.1.31

### Patch Changes

- 28aae2a: Microbox storage. `@xmbl/storage-compute` serves `/xmbl/shard/1.0.0` (get, put, stat, has, probe) and adds `ReedSolomon(k, m)` over GF(256), a `PlacementService` that spreads shards over distinct peers and failure domains and repairs them after a timeout, and an `EncryptedChunkStore` (FastCDC chunks, AES-256-GCM, keys held by the client, MAYO-signed manifests). `@xmbl/networking` adds `handleStream`, `openStream` and `linkKind` over direct libp2p streams, with a relay fallback capped by `XMBL_RELAY_DATA_LIMIT`. `@xmbl/identity` adds `snpVerifier`, which fails closed against a pinned AMD ARK, and `releaseKeyToAttested`. `@xmbl/core` attaches its `StorageNode` to the network after `xn.start()`; before this, a storage node built before start never heard a request. Checked by outcome: reed-solomon 52/52, chunk-store 37/37, attestation 31/31, storage-net 13/13, placement 11/11, microbox-e2e 7/7, streams 6/6, storage-wiring 4/4.

## 0.1.30

## 0.1.29

## 0.1.25

### Patch Changes

- **One MAYO module per scheme, one verify per signature.** Every sign and verify instantiated a fresh Emscripten
  module, and a node verified the same signed tx at the door, at validation, at finalize and in the ledger. 2
  nodes x 500 went 41 -> 158 tx/s. mayo-cache 7/7.

## 0.1.20

### Patch Changes

- **⛔ Every EVM settlement address since 0.1.18 was one no key controls.** `CHAINS.evm` carried no
  `compressed` flag, so `sealChainKey('evm')` minted with the 33-byte COMPRESSED public key and
  `address()` hashed its x coordinate — an account nobody holds the key to, so USDC funded to it
  could never be swept. MEASURED on published 0.1.19: opening the envelope and deriving the address
  from the secret differed from the reported address 5/5. `CHAINS.evm` is now `compressed: false`
  and `address()` decompresses whatever it is handed, so the 33-byte `public_key` a 0.1.18/0.1.19
  mint returned now yields the true account too.

  Every check passed while broken because each compared the module to itself. The suites now derive
  the address from the OPENED SECRET and `ecrecover` the release signature the way the EVM does;
  against the unfixed code they fail on EVM only (identity 3, core 1). Cross-checked against
  `@ethereumjs/util`: minted == ecrecover(EIP-712 signature) == privateToAddress(opened key), 5/5.

## 0.1.18

### Patch Changes

- **Chain-agnostic settlement (`settlement.js`)** — the operator's ruling of 2026-09-24: value stays
  under the control of KEYS, and XMBL enforces who the key releases to. `sealChainKey` mints a fresh
  account key for `solana`, `evm`, `sui` or `bitcoin` and seals it to a payee's XMBL identity, with
  the authorizing contract bound into the AAD; `releaseAndSign` opens it and signs a payload in that
  chain's own format; `verifyRelease` checks it the way that chain would. The secret never leaves
  `sealChainKey` — a caller gets the ADDRESS to fund and the ENVELOPE to publish, nothing else.

  Chain-specific code is exactly three functions per chain — address derivation, the digest signed,
  the signature encoding — so nothing about the settling chain reaches XMBL consensus. The address
  derivations are proven against KNOWN-ANSWER VECTORS from the chains themselves (BIP-173 bech32,
  BIP-84 P2WPKH, the canonical EVM keypair, base58 leading-zero handling), because a derivation that
  only agrees with itself will happily send a payout into the void.

  ⛔ **This is a KEY RELEASE, not an escrow the settling chain enforces**, and the distinction is
  asserted in the suite so it cannot be quietly assumed away: no XMBL signature is verifiable on the
  EVM (Cubic-SIG uses the secp256k1 field but is not ECDSA; there is no MAYO precompile), so no chain
  can check an XMBL decision. The residual trust is the sealer — mint per payout and fund with exactly
  the payout amount. 41 checks in `settlement.test.mjs`.

  Adds `@noble/curves` and `@noble/hashes` as declared dependencies (keccak256, blake2b-256,
  ripemd160, ed25519 and secp256k1 with recovery — none of which node:crypto provides in the shapes
  these chains need).

## 0.1.16

### Patch Changes

- **SECURITY — 0.1.15 still leaked the AIR trace, by a second route.** The mask added in 0.1.13
  closed the linear attack; it did not close this one, and the published 0.1.15 bytes return the
  exact secret.

  Base-field Merkle leaves were `H('l:' + value)` and the field is 31 bits. Every opening hands the
  verifier its authentication path, whose FIRST element is the level-0 SIBLING's leaf hash —
  inverting it is a sweep of 2^31 SHA-256, measured at **450 seconds** for the whole field, once,
  reusable against every proof ever made. So each of the `2*nc` trace openings donated one more
  evaluation of `col'` for nothing: **80 opened + 80 swept = 160** points against a polynomial of
  degree `T + blindDeg = 104` that needs **105**. Interpolate, evaluate at `g^0`, read row 0.
  Measured against published 0.1.15: `RECOVERED 570682118` / `ACTUAL 570682118`. The blind cannot
  see this — `blindDeg = 2*nc + 8` is sized against what is opened DIRECTLY.

  **Fix**: `@xmbl/zero-knowledge` exports `merkleSalted`, `mverifySalted` and `randomSalts`; a
  base-field leaf is now `H('ls:' + value + ':' + salt)` with a fresh 128-bit salt per leaf, carried
  in the opening as `sCur`/`sNxt`. A missing or short salt is refused, so a salt-stripped proof does
  not verify. Extension-field leaves are ~124 bits and stay unsalted.

  **BREAKING for AIR proofs**: the statement tag is versioned `zk3` and the opening shape gained the
  salts, so **no proof made by 0.1.13–0.1.15 verifies on 0.1.16**. Re-prove. `airSetup`/`airProve`/
  `airVerify`/`AIR_STATEMENTS` signatures are unchanged.

  `xzk` (the cube-curve statement) is unaffected and deliberately not salted: its FRI layer 0 IS the
  curve codeword in the clear, `Pt` is public by construction, and its hiding is the witness family
  (`Pt = P + Z_R*B`, a 2-parameter family per proof) rather than leaf secrecy.

  The standing regression check is no longer a guess at the next attack. It is a COUNT: the points
  an adversary can hold must stay strictly below `T + blindDeg + 1`. At the shipped parameters that
  is `80 + 0 < 105`; un-salting the leaves makes it `160 < 105` and fails.

## 0.1.15

### Patch Changes

- **The Linux and Windows desktop builds still failed at v0.1.14; both are fixed.** v0.1.14 attached
  the macOS dmg (x64 + arm64), both web bundles and the extension zip — the first downloadable
  builds this repo has ever produced — but two targets were still missing:

  - **Linux** — the default deb/AppImage artifact name is `${name}_${version}_${arch}`, and `name`
    is the SCOPED package name `@xmbl/desktop-app`, so fpm tried to write into `dist/@xmbl/` and
    died with "Parent directory does not exist". Artifacts are now named explicitly.
  - **Windows** — electron-builder rebuilt every native dependency in the hoisted workspace tree
    for the electron ABI, and `classic-level`'s node-gyp build fails on Windows, so the `.exe` was
    never produced. Nothing in the desktop app loads a native module (`main.js` and
    `src/core/xmbl-core.js` require only `electron` and `path`), so the rebuild is skipped.

  No change to any published package's code in this release.

## 0.1.14

### Patch Changes

- **Every prebuilt binary was broken; all four causes are fixed.** `gh release list` returned
  nothing for any version of this repo. The release workflow gated its artifacts job on the
  crates.io job, which had no token from the first tag onward, so packaging was SKIPPED on every
  release ever cut — and underneath that, all three packaging jobs would have failed anyway:

  - **desktop** — `packages/desktop-app` is `"type": "module"`, so the CommonJS
    `electron-builder.config.js` threw on load and electron-builder fell back to a `build` key that
    does not exist: appId, targets, output directory and file globs were all dead. Renamed `.cjs`
    and passed explicitly. `electron` was also a runtime dependency (electron-builder refuses to
    package at all) and npm workspaces hoist it out of the project, so the version could not be
    computed. Both fixed, with the author/maintainer fields `deb` and `AppImage` require, both
    target architectures for mac/win/linux, and the `deb` target the workflow always globbed for.
  - **web** — `apps/app-builder/vite.config.js` aliased `buffer` into the app's own
    `node_modules`, which npm workspaces hoist to the root, so `vite build` died with ENOENT. Two
    Vue templates also carried `:id="@xmbl/identity"`, which is not a JavaScript expression.
  - **extension** — `@xmbl/lng`'s exports map had no `browser` condition, so bundlers resolved the
    node entry, which reads its own `package.json` through `node:fs` at module scope. **`@xmbl/lng`
    now declares `browser` -> `dist/lng.browser.js` in `exports`**, which is the one change in this
    release that affects consumers: a bundler targeting the browser now gets the prebuilt bundle
    (same export surface, including `VERSION`) instead of failing on `node:fs`.

## 0.1.13

### Patch Changes

- **SECURITY — the AIR zero-knowledge path leaked the entire secret trace.** Reported against
  0.1.12 and reproduced: the batching challenges `alpha` and `beta` are public and the composition
  `C(x) = alpha*u + beta*v` is an `F_p^4` element over two base-field unknowns, so every FRI opening
  was four equations in two unknowns. Solving two limbs for `v` gives `col'(x)` directly, and the
  `2*nq` layer-0 openings interpolate the blinded trace column — row 0 IS the witness. It returned
  the secret exactly, in about a second. The `(x^T - 1)` blind could not help: it is sized for the
  `2*nc` direct openings and vanishes on the trace domain by construction.

  The composition is now MASKED before FRI sees it: a uniformly random extension-valued polynomial
  `M` of degree `< K` is committed first, `gamma` is drawn from a transcript that includes its root,
  and FRI runs on `C + gamma*M`. Each opening is four equations in six unknowns. The verifier opens
  `M` against its own root at the consistency points. A mask that is not of degree `< K` would pin
  `gamma` to one value out of ~2^124, so masking cannot hide a false statement.

  `setup` now doubles `K` until it exceeds everything the transcript reveals
  (`nq*(log2 K + 1) + nc`, plus margin): `K = 2048`, `N = 16384`. `nc` is raised 16 -> 40, because
  each consistency point is `-log2(K/N) = 3` bits and `nc = 16` was a ~48-bit check behind a
  ~100-bit FRI. Coset evaluation is now an NTT, so proving is faster than 0.1.12 despite the larger
  domain. **PROOFS FROM 0.1.12 DO NOT VERIFY ON 0.1.13** — the proof carries new commitments
  (`rootM`, `rootD`) and the derived parameters moved.

  `xzk` (the cube-curve statement) was attacked the same way and survives: the committed curve is
  fully recoverable from its FRI openings, but `Pt = P + Z_R*B` with `B` uniform of degree 18 over a
  witness quotient of degree 1, so the same proof is carried by a 2-parameter family of witnesses.

  The attack is now a permanent check in `air.test.mjs` and `xzk.test.mjs`.

## 0.1.12

### Minor Changes

- Zero-knowledge for arbitrary computation, and unbounded-depth homomorphic encryption.

  **`@xmbl/zero-knowledge`**

  - `airProve` / `airVerify` prove ARBITRARY computation, not only the cube-curve statement. A caller
    supplies an execution trace and the polynomial constraints a correct execution satisfies; each
    column is blinded by a multiple of `x^T - 1` (which vanishes on every row, so the constraints are
    untouched while the openings stay underdetermined), evaluated on a coset, committed, and the
    composition is proved low-degree with FRI. `K` and `N` are derived from the trace length and
    constraint degree. `AIR_STATEMENTS` is a fixed registry of named statements for contract use.
  - Fiat-Shamir challenges now come from the quartic extension `F_p[X]/(X^4-11)` (~124 bits) instead
    of the 31-bit base field, the rate is 1/16 with 88 queries, and the query transcript carries 20
    bits of proof-of-work. Soundness goes from ~8 bits to ~100 bits provable.
  - `friVerify` takes the degree bound, domain size, query count, grinding bits and leaf encoding as
    VERIFIER parameters; a proof can no longer declare its own. The AIR transcript binds the whole
    statement, not just the column roots.
  - The cube-curve blind is fresh randomness per proof, and `xzk.verify` binds the low-degree test to
    the constraint openings.

  **`@xmbl/identity`**

  - `fhe*`: leveled homomorphic encryption (BFV over `Z_q[X]/(X^4096+1)`). Ciphertexts ADD and
    MULTIPLY with no secret key, on integers mod 65537, with 4096 SIMD slots — one multiply produces
    4096 products.
  - `boot*`: bootstrapping. A gate is computed on LWE ciphertexts and refreshed by homomorphically
    evaluating the decryption circuit, so noise is reset after every gate and depth is unbounded.
    NAND is functionally complete, so this is a universal homomorphic evaluator.
  - `cubic-lwe` and `seal` are unchanged: the cubic dimensions remain the identity KEM and the
    sealing primitive.

  **`@xmbl/contracts`**

  - `fheHost` — `env.xmbl_fhe_add` / `_mul` / `_digest`, handle-based, no decryption on any surface.
  - `airHost` — `env.xmbl_air_verify`, gating state on a proof of arbitrary computation. The
    constraint system is named from the fixed registry; the claimed value comes from guest memory.
  - The zk host builds its verifier parameters from module defaults, so a caller can no longer stage
    the degree bound its own proof is checked against.

## 0.1.11

### Patch Changes

- Return every `@xmbl/*` protocol package to ONE version line (0.1.11) after a night of per-package
  hotfix publishes (cubic-ledger reached 0.1.10 while zero-knowledge sat at 0.1.1, crates at 0.1.0).

  Changes since the last unified line (0.1.0), carried as one PATCH line — 0.1.x stays the pre-mainnet line until the ⛔ AUDIT gates close:

  - cubic-ledger: block ids address CONSENSUS CONTENT (`consensusBody`) instead of the whole tx envelope; an
    anchor's `hash` must be a sha-256 digest; invalid txs are evicted for good (`evict`, `evicted:` keyspace);
    legacy envelope-keyed rows converge to content ids on the next boot; a canonical rebuild preserves every
    non-anchor block and reports what it wiped; `ready()` is the boot join point. `capabilities()` (hardcoded
    flags) is gone; `census.mjs` (an operator one-off) no longer ships in the tarball. A FORGERY CAN NO LONGER
    DELETE THE TRANSACTION IT IMPERSONATES: an invalid typed datum is evicted under a digest of its own bytes,
    never under the xid it claims (a datum fails `validateXid` precisely when that xid is somebody else's), and
    the anchor dedup key claimed before validation is released on every failure. Both doors are closed on BOTH
    entry points — `addTransaction` and `addSealedBatch`, the path a finalized transaction actually takes — and
    one invalid entry in a batch no longer discards the genuine transactions behind it.
  - consensus: a content-addressed type-6 value tx is admitted on its content address (it carries no in-body
    signature by design); a malformed anchor is refused at the door by the ledger's own `validateTransaction`;
    `finalizeTransaction` preserves the signed `id`.
  - identity: one canonical `signingMessage`; `signingStatus()` / `verifySigning()`; `Identity.fromPrivateKey`
    (a stub that only threw) is removed.
  - state-machine: the verkle trie is rebuilt on load; diffs are keyed by content identity; `ready()`.
  - networking: self-elected circuit-relay server; NO_FATAL transport tolerance; throttled bootstrap warnings.
  - storage-compute: `CoordinateDelivery` (broken: `require` in ESM, keyed on the public key) is removed.
  - core: ships the node daemon as the `xmbl-node` bin; the control socket implements the coordinator
    contract (`xsc`, `submit_batch`, `ledger_capabilities`, `identity_status`, a signed `chain` claim, genuine
    `submit_tx` rejections) and reports the RUNNING versions; boot waits for the stores.
  - every package exports a load-time `VERSION`.
  - PROTOCOL (operator, 2026-09-16): every transaction is typed by its xid (tokens.json type codes; `micromineTx`/
    `validateXid`; untyped rows deleted on boot, skipped by a canonical rebuild; an anchor's wire tx carries `prior`);
    consensus validates in order — can it happen, is the xid correct, is the placement right (`validate.js`,
    `verifyPlacement`); block hashes are content-only so every node seals the same cubes.
  - ROLLOUT (operator, 2026-09-16): a node proves its version (`build` digest of the loaded code, signed into the
    `chain` claim; `release` op), suspends itself when behind the npm `latest` of @xmbl/core (no submits, validations
    or seals), installs the latest over the air and restarts (exit 75 under a supervisor).
  - lng: ships its BROWSER build — `dist/lng.browser.js` (`@xmbl/lng/browser`), one dependency-free ES module
    generated from the same `src/*.js` the node runs and byte-checked by the gate (same surface, same bytes, runs
    with no Node globals); the sources no longer assume `process`/`Buffer`.
  - lng: the `~bytes` BYTE-STRING TYPE reaches the WASM backend — a (pointer, length) pair on the operand
    stack, never a 256-bit word: a literal's bytes live in a data segment with a compile-time length, a runtime
    value (a UTXO id from `xmbl_input_id`) is host-written into fresh memory with its length in a local. A
    `~bytes` FIELD or PARAM is now REFUSED — committed state and the call ABI are both 32-byte words with
    nowhere to put a length, and until now both compiled SILENTLY as words. New opt-in host modes
    `compile(src, { crypto: true })` (`xmbl.mayo.verify` / `xmbl.cubic.verify`) and `{ utxo: true }` (the
    five-entry value ABI), so a contract written in LNG verifies a signature and spends a UTXO the caller
    presented. The value ABI's `-1` sentinel TRAPS instead of widening to 2^256-1. The typechecker refuses
    arithmetic/bitwise/ordering on `~bytes` and now walks `~contract` method bodies at all, which it never did.
    A contract with no byte literals emits a byte-identical, import-free module.
  - storage-compute: THE ERASURE CODER RETURNED CORRUPTED DATA WITHOUT SAYING SO. `StorageShard.decode`
    recovers a lost data shard by XOR-ing its parity group, and XOR parity recovers AT MOST ONE loss per
    group — but when two members of one group were missing it filled the hole with zeros and returned the
    buffer as if decoding had succeeded, with no error, no flag and no short read. MEASURED on k=4, m=2:
    losing data shards 0 and 2 handed back a buffer that differed from the original and nothing downstream
    could tell. Two independent causes are fixed: the group is now checked for completeness before the XOR
    is trusted, and `m` — the encoding's PARITY DEGREE — is carried on every shard as the new optional
    `parityCount` field instead of being inferred from however many parity shards happened to survive (that
    inference was wrong exactly when a parity shard was among the losses: given data 0,1,2 and parity 4 only,
    the inferred m was 1, the recovery group became {0,1,2,3} instead of {0,2}, and decode returned wrong
    bytes). An unrecoverable decode now THROWS and names every missing shard. Proven exhaustively over all
    63 non-empty subsets of a k=4/m=2 encoding: every subset either decodes to the exact original or throws,
    and none returns wrong bytes. COMPAT: `parityCount` is additive and optional, so a shard written by an
    older node reads back fine — a new node treats it as legacy and REFUSES parity recovery rather than
    guessing, which fails loudly where the old code failed silently. Shard metadata persists as JSON
    (`meta:<id>`), so an old reader ignores the extra field.
  - core: a boot crash. `Config._applyEnvOverrides()` assigned into `config.network` / `config.logging`
    without creating them, so a node started with `XN_PORT` or `LOG_LEVEL` set against a config that omitted
    those sections died on `undefined.port` before it could log why. The sections are created on demand.
  - the protocol gate is 75 suites (was 67), and line coverage across the twelve protocol packages is 85.5%
    (was 80.6%). `scripts/coverage-report.mjs` is the instrument: `NODE_V8_COVERAGE` + a V8-range reducer,
    since nothing in the tree measured coverage at all. Ten protocol files that no suite had ever loaded now
    have one; four remain, all process entry points.
  - NODE 22 IS NOW DECLARED, because it was already REQUIRED. Every published package gains
    `engines: { node: ">=22" }`; the workspace root's `">=20"` was simply false. `@xmbl/identity` imports
    `node:sqlite` (Node 22.5+) for the durable nonce registry, `@xmbl/storage-compute` meters jobs with
    `process.threadCpuUsage` (22.10+), and libp2p's own dependency chain calls `Promise.withResolvers`
    (22.0). On Node 20 a consumer installed cleanly and crashed at import instead of being told at install
    time. MEASURED: the protocol gate scores 54/75 on Node 20.20.2 and 75/75 on Node 22 — the twenty-one
    failures were the runtime, not the code. CI and the release workflow now run Node 22 as well.
