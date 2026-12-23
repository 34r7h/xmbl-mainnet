# JS → Rust suite porting

The JS packages in `packages/` are the reference. The Rust crates prove parity against **vectors the JS emits**, not
against tests written to match the Rust:

```
node scripts/gen-rust-vectors.mjs           # run the JS, rewrite crates/<crate>/tests/vectors/*.json
node scripts/gen-rust-vectors.mjs --check   # exit 1 if any vector file differs from what the JS outputs now
node scripts/gen-rust-vectors.mjs --snp     # also re-mint the SEV-SNP chain (openssl, random; --check skips it)
cargo test --workspace
```

Each crate's `tests/js_parity.rs` loads its vectors with `include_str!`, so the vectors ship inside the published
`.crate` and `cargo test` on the extracted crate re-checks parity with no repo checkout.

A suite is **ported** when its pure logic has a Rust counterpart checked against JS vectors. A suite is **not
portable now** when what it tests is a runtime the Rust crates do not have yet (libp2p mesh, SQLite store, daemon
control socket, OTA, the XCL/EVM toolchain, browser or desktop shells). Porting those means porting the runtime,
not the test.

## Ported

| JS suite | Rust | Test (`tests/js_parity.rs`) |
|---|---|---|
| storage-compute `reed-solomon.test` | `xmbl_storage_compute::reed_solomon` | parity matrix, byte-identical encode, every loss pattern (17 366) decodes, bad params |
| storage-compute `chunk-store.test` (pure part) | `cdc`, `chunk_crypto` | FastCDC gear + cut points, chunk/index keys, sealed blobs and ids, canonical JSON |
| storage-compute `placement.test` (choice) | `placement::choose` | same peers in the same order for every case |
| storage-compute `availability-probe.test` (proof) | `probe_proof` | proof bytes |
| storage-compute `chunk-store` `chunkCDCStream` | `cdc::CdcStream`, `cdc::CdcReader` | 21 streamed runs (one byte at a time, random pieces) cut exactly where the JS stream cuts |
| storage-compute `placement` (`prefer`, `spares`) | `placement::choose_preferring`, `prefer_list` | 36 preferred-placement cases: picks, spares and refusals |
| storage-compute `EncryptedChunkStore` (`putStream`, `getObject`, `getStream`, `dropObject`, `verifyManifest`) | `object_store::ObjectStore` (sync, injected signer / verifier / randomness / clock) | Rust reads JS-stored objects (whole and streamed); a Rust generation over a JS base uploads exactly the chunks JS uploads, byte-identical, same stats and carried placements; every refusal message; JS `Identity.deriveAddress` owner form and Node's lenient base64 |
| storage-compute `ComputeSlots` (state machine) | `compute_slots::ComputeSlots` (explicit `now`) | 10 scripted scenarios: every capacity, lease, renew, release, expiry, refusal message and code, and event, in order |
| storage-compute `host-memory` (parsers) | `host_memory::parse_vm_stat`, `parse_mem_available` | `vm_stat` and `/proc/meminfo` texts incl. odd page sizes and malformed lines |
| (Rust only) host disk and KVM in capacity | `host_memory::disk_bytes`, `kvm_usable`, `HostProbe::disk`/`kvm`, `Capacity` `diskFreeBytes`/`diskTotalBytes`/`kvm` | unit test against statvfs of the temp dir; `xmbl-core/tests/daemon.rs`: `compute_capacity` and a peer's `cap` reply carry the data dir's disk total and whether `/dev/kvm` opens; the JS vectors are unchanged (a scripted host says neither, so neither is reported) |
| storage-compute `StorageNode` (writer refs, capacity, listing, writer allowlist, breaker) | `shard_index::ShardIndex`, `shard_index::PeerBreaker` | 6 scenarios driving a JS `StorageNode`: every id, ref count, delete, page and `next`, `used` and shard count after each step; breaker marks, expiry, order and the `PeerDownError` text (ISO time incl. year 10000) |
| lng `compile` (lexer, parser, determinism gate, WASM/XCL backend) | `xmbl_storage_compute::lng` | `tests/lng.rs`: every JS-emitted module byte-identical (same content-addressed contract id), every compile error |
| contracts XCL host (`runtime.js`: deploy, call, frames, staged writes, host ABIs) | `xmbl_storage_compute::xcl` (feature `contracts`, wasmi) | `tests/xcl.rs`: JS-emitted call vectors — results, write sets, frames, reverts, refusals, byte-state keys; zk / he / fhe / air hosts against JS verdicts (fhe: add, mul with and without relinearization, digests of computed and staged ciphertexts) |
| core `core-config` (`toCoreConfig`) | `xmbl_core::node_config::to_core_config` | every valid node config × 5 data dirs (path joins normalised like `path.posix.join`) |
| storage-compute `storage-net` wire (`/xmbl/shard/1.0.0`) | `xmbl_storage_compute::net::{serve_shards, ShardClient}` (feature `net`) | `tests/interop.rs`: Rust pushes, lists, fetches, probes, unrefs on a JS `StorageNode` and JS does the same on Rust; shard counts on both sides after each step; refusal codes |
| storage-compute `compute` wire (`/xmbl/compute/1.0.0`) | `net::{serve_compute, ComputeClient}` (feature `net`) | `tests/interop.rs`: capacity, lease, renew, findCapacity, release both ways; JS and Rust lease counts; `NO_LEASE` and over-lease refusals |
| storage-compute `PlacementService` (put, get, delete, repair) and `EncryptedChunkStore` over it | `net::Placement`, `net::BlockingPlacement` + `object_store::ObjectStore` | `tests/interop.rs`: 3 Rust + 1 JS durable peers; shards on distinct peers, get after a loss, repair onto the spare (epoch 2), delete to 0; 700 kB streamed object put / get / repair / drop |
| core `bin/xmbl-node.js` + `control-socket.js` (storage and compute) | `xmbl_core::daemon`, binary `xmbl-node` (feature `net`, unix) | `crates/xmbl-core/tests/daemon.rs`: start / status / stop, pidfile, status file, machine lock (second node refused), socket mode 0600, every op's reply; a Rust client leases slots and stores shards over libp2p and the socket counts them; restart keeps the peer id and shards; bootstrap dial; refuses `roles.contracts` without `roles.compute`, and `roles.validate`/`roles.lead` without a keystore record; a contracts node deploys (LNG and wasm), calls, reverts, seals settlements, refuses as JS does, anchors every receipt and replays them after a restart (`daemon_runs_contracts`); a validate+lead node takes `submit_tx`/`submit_batch` (every refusal, the 500 cap), validates, finalizes and seals 9 txs (`chain` tx_count, mempool final, validations_completed, faces sealed, the signed stmt agreeing), `validations` names it as validator, a restart keeps the count, and a second node's submitted raw txs reach it over gossip |
| (Rust only) node-side repair of placement records | `xmbl_core::repair` (`Tracker`, `Repairer`), daemon ops `placement_track`, `placement_get`, `placement_untrack`, `repair` | unit test: records checked, tracked by epoch (an older one refused), kept across a reopen; `xmbl-core/tests/daemon.rs`: 4 holder daemons, a client places k=2 m=1 and hands the record to a fifth; a holder stops and the node rebuilds its shard on the fresh holder (epoch 2, `placedBy` the node, the fresh holder's shard count 0 to 1), the client's older record is refused, the object reads with a second holder stopped, untrack with `delete` takes the fresh holder back to 0 shards; with `XMBL_REPAIR_INTERVAL_MS=0` the record stays at epoch 1; the same again tracked without `peers` (the node re-places on the peers it is connected to); the node as holder and candidate (`ShardClient::with_local`): a pass with nothing missing reports no error, a lost shard is rebuilt into the node's own store and checked there, the object reads from the node alone, and untrack with `delete` takes it back to 0 shards; orphan refs (`orphans.list`): a shard the node placed moves twice and the holder it left, back up, goes to 0 shards on the next pass, and a holder down at untrack with `delete` goes to 0 once it is back (without the sweep it stays at 1); unit test: orphans kept once each across a reopen |
| networking dial budgets (`dialTimeouts`) | `xmbl_networking::dial::dial_timeouts` | 18 options × 6 environments (`Number()` coercion of strings, hex, exponents, blanks) |
| core `modules.test` (pure part) | `xmbl_core::modules` | manifest, list / enable / disable / check, every refusal message |
| core node-config | `xmbl_core::node_config` | defaults, normalize, validate messages |
| cubic-ledger `digital-root.test` | `xmbl_cubic_ledger::placement_root` | 300 tx roots (all of 1-9 reached), hash roots |
| cubic-ledger `micromine.golden.test` | `xmbl_cubic_ledger::micromine` | golden v1/v2 oid, nonce, xid; 45 bodies across types 0-9; verify incl. wrong nonce / wrong type |
| cubic-ledger `micromine-memo.test` (answers) | `micromine` (no memo: every call searches) | the memo's contract is "same answer as an unmemoised search"; Rust IS the unmemoised search and matches the JS answers |
| cubic-ledger `deterministic-placement.test` | `xmbl_cubic_ledger::deterministic_placement` | faces, cubes, placements, pending, unplaceable for 0-500 blocks; reversed input identical; level-2 from 109 cubes; timestamp / slot / merkle / face / cube primitives |
| cubic-ledger `transaction-validator.js` (no suite of its own) | `xmbl_cubic_ledger::tx_validator` | 400 wire transactions × every stage (`validateShape`, `validateXid`, `validateTransaction`, `micromineBody`, `micromineTx`, `stateDiffWrites`): verdict, message and `UNTYPED` / `XID_MISMATCH` code identical; all seven types mined and mutated (xid, nonce as `1e21` / `-0` / `N.0`, envelope, extra and `__proto__` fields); anchor digests; `Object.prototype` and array types; datum keys, shapes, pointers and receipts; type tables. `tables/tokens.json` and `tables/app-types.json` held byte-identical to the package |
| cubic-ledger `geometry.js`, `face.js`, `cube.js`, `face-sealing.js`, `cube-extraction.js` (`extractCube`, `serializeExtraction`) | `xmbl_cubic_ledger::cube_geometry` | 618 geometry calls (positions, faces, cube coords at levels 1-4, 0, -1, 1.5 and `null`, string cube indices, vectors, absolute coords, fractal addresses); 40 faces add by add (dedupe, full-face `false`, hash-sort into positions, merkle root incl. missing, empty, `null` and `0` hashes, average timestamp incl. the BigInt errors); 14 seals; 30 cubes face by face (id, completion, merkle root, average and validator-average timestamps, colliding face timestamps); 17 extractions at levels 1 and 2 incl. every structural error; 9 serializations. Orders are byte order where JS uses `localeCompare` (identical on the lowercase-hex hashes); a non-numeric array or object timestamp reads as NaN; a string cube index's last 6 are chars, not UTF-16 units. `SuperCube` and `extractFromLedger` need the `Ledger` and are not ported |
| cubic-ledger `ledger.js` (`rebuildFromCanonical`, `appendCanonical`, boot replay, evict) and core `canon-digest.js` | `xmbl_cubic_ledger::ledger::Ledger` over a `Kv` (LevelDB in the daemon, `MemKv` in tests), `canon_d0`, `verify_canon_run` | `tests/ledger.rs`: every step of a JS-seeded ledger (rebuild, append, held, untyped, rejected, evicted-skipped, refusal, restart replay): reply, in-memory counts and the whole keyspace byte-identical; canonical digest runs. `xmbl-core/tests/daemon.rs`: `rebuild_ledger` and `append_canonical` over the socket, cursor kept across a restart |
| identity `attestation.js` (SEV-SNP: `snpVerifier`, `releaseKeyToAttested`, `openAttestedKey`, `attestedKeyPair`) | `xmbl_identity::snp` (`SnpVerifier`, `release_key_to_attested`, `open_attested_key`, `attested_key_pair`) | `tests/js_parity.rs`: all 12 JS-minted RSA-PSS cases, verdict, reason and claims, and each certificate's expiry edge; `tests/js_snp.rs` against the JS `snpVerifier` itself: ECDSA chains minted and bent (validity edges in UTCTime and GeneralizedTime, issuer names equal and unequal under OpenSSL's canonical compare, AKID key id / serial / directoryName, keyUsage, invalid extensions, bent signatures and algorithm identifiers, signers that are not the issuer, ARK pins as PEM and as fingerprints, every envelope shape, every report policy refusal), the JS vector chains at every window edge, the same verdict, reason and claims from both; a key Rust releases opens in JS and one JS releases opens in Rust, and both refuse a stale nonce, a lapsed chain and a missing recipient with the same error. Stricter than the JS: SHA-1 and ECDSA other than P-384/SHA-384 are refused |
| identity `delegation.js` (`mintGrant`, `mintZspToken`, `signAction`, `verifyChain`, `Authorizer`, `RevocationSet`, `NonceRegistry`) and `durable-nonce-registry.js` | `xmbl_identity::delegation`; `xmbl_storage_compute::xcl::ContractHost::authorizer` for gated contracts | `tests/js_delegation.rs` against the JS module itself: grants, tokens and action signatures byte-identical when minted with the same inputs; 6 000 presentations (minted, then fields bent across JS's value kinds: numbers, strings, arrays, objects, null, missing) give the same decision (all 23 outcomes reached: acceptance, each refusal, a throw) — reason, tier, `attested`, `verifier`, token hash and nonce — or both throw, with and without `SnpVerifier` judging the grant's `tee` (and `requireAttestation`); MAYO chains minted on either side verify on the other; an action is spent once, and a durable burn survives a reopen. `xmbl-storage-compute/tests/xcl_gated.rs`: a gated contract runs only under an accepted presentation and refuses replays, other functions and arguments, narrower scope and other roots with the JS reason |
| identity `settlement.js` (`sealChainKey`, `releaseAndSign`, `verifyRelease`, `chainAddress`) over `seal.js` (`sealSecret`, `openSecret`, `sealKeyPair`) | `xmbl_identity::settlement` (feature `settlement`) | `tests/js_settlement.rs` against the JS modules: keys Rust seals open and sign in JS at the address Rust minted, and keys JS seals release in Rust at the JS address; on all 4 chains the Rust `release_and_sign` signature (RFC 6979 low-S ECDSA, ed25519, the Sui serialized form) and digest equal the JS ones, each side verifies the other's and refuses a changed payload; from a seeded stream `seal_secret_with` builds the JS `sealSecret` envelope byte for byte at N=729 and the stamped weak N=27; the legacy decimal `kem` form opens on both sides; the open refusals (ring n or q not the receiver key's, unknown alg, bad tag) and the seal refusals match |
| identity `cubic-lwe.js` | `xmbl_identity::cubic_lwe` | `tests/js_cubic_lwe.rs` against the JS module from the same seeded stream: secret, matrix A and b, bit ciphertexts, `decryptBit` / `decryptBitDetail`, `addCiphertexts`, the KEM ciphertexts and shared secret, `sampleTernary` / `sampleUniform` byte-identical at N=27, N=729 and q=1099511627689 (the JS BigInt path); fresh-randomness encryptions and encapsulations opened both ways; the sum's dimension refusal |
| identity `curve-source.js` (`CubicCurveSource`, `canonicalizeRequest`, `CubicField`, `matrixRankModP`) and `cubic-sig.js` (`keyGen`, `sign`, `verify`, `verifyDetail`, `planeNormal`, the signature and key encodings), the `Signer` cubic seam (`scheme: 'cubic'`) — the `cubic-crypto` suite's modules | `xmbl_identity::{curve_source, cubic_sig}` | `tests/js_cubic_sig.rs` against the JS modules: 5 cube contexts and 16 bent ones (null, missing, string, short, collinear, non-numeric, NaN and Infinity coordinates, `__bigint__` tags mixed with numbers): the same parameter block, `describe()` text, or the same thrown error; `CubicField` arithmetic, `sqrt` (p ≡ 3 mod 4 and Tonelli-Shanks) and `matrixRankModP` over 5 primes; keys and signatures byte-identical from a seeded stream; 8 verify trials per context and message (changed message, `s`, `e`, `R`, key, context) with the same verdict and detail; encodings both ways and malformed envelopes and private keys refused with the JS text; the seam signs in Rust and verifies in JS and back. `tests/cubic_sig.rs`: the JS-emitted vectors |
| identity `signer.js` verify memo (`mayo-cache` suite: one verify per signature, `verifyStats`, `XMBL_VERIFY_MEMO_MAX`) | `xmbl_identity::mayo::{verify_b64, verify_stats}`; the `chain` op's `perf.verify` | `mayo::tests::a_repeated_verify_is_a_lookup_with_the_same_answer` (acceptance and refusal remembered, the JS key); `daemon_v2_two_leads_agree_each_seal`: both nodes report `perf.verify` with a verify per tx and later checks as hits. The suite's one-WASM-module half has no Rust counterpart: MAYO is linked C, never instantiated |
| identity `signtx-invariant` (`signTransaction` overwrites `from`; `submitTransaction` forwards a content-addressed type-6 unsigned) | `xmbl_identity::tx::sign_transaction`; `xmbl_core::consensus_ops` `prepare` | `tx::tests::sign_then_verify`: a node-authored `from` and a content-addressed array `from` both become the signer's address; `prepare` returns a content-addressed tx as it is |
| cubic-ledger `cube-sync.js` (`verifyCube`, digests, diffs, adoption plan), `cube-sync-manager.js`, `ledger.adoptCube`, `deterministic-placement.js` `verifyPlacement` | `xmbl_cubic_ledger::cube_sync`, `Ledger::{local_cubes, build_payload, adopt_cube}`, `deterministic_placement::verify_placement`; `xmbl_core::cube_sync_ops` (`sync:digest` / `sync:list` / `sync:cube` over gossip, `XCS_SYNC*` as JS reads them) | `tests/cube_sync.rs` against JS-emitted vectors: every verify verdict and reason, plans, diffs and digests as `JSON.stringify` text, a ledger adopting a peer's cube row for row as the JS ledger does (and refusing it twice), the payloads JS serves; `xmbl-core/tests/daemon.rs` `daemon_follows_the_chain_from_peers`: under consensus v2 a node that validates and leads nothing converges on a lead's cubes from the lead alone and keeps them across a restart |
| identity MAYO-1 (`signer.js` over `mayo-cube/mayo.wasm`), `Identity.deriveAddress`, `agent-keystore` (reading) | `xmbl_identity::{mayo, derive_address, keystore}` | built from a byte-identical copy of the same MAYO-C with the same sources and defines (`tests/mayo_vendor.rs` compares every file); `tests/js_mayo.rs` against the JS code itself: JS keys sign in Rust and verify in JS, Rust keys sign in JS and verify in Rust, for empty, ASCII, UTF-8 and 100 KB messages, flipped signature, key and message bits refused on both sides; a JS-sealed secret opens in Rust only under its master key and agent id; a record `ensureIdentityAtPath` wrote opens and signs. `xmbl-core/tests/daemon.rs`: the daemon signs as that record, reads the master key where the JS node does, never creates one, and reports a mismatched keypair |
| identity `signingMessage`, `signTransaction`, `Identity.verifyTransaction` (`mayo` scheme) | `xmbl_identity::{tx, jsjson}` | `tests/js_parity.rs`: `signingMessage(JSON.parse(text))` byte-identical for 29 wire texts (array-index key hoisting incl. `4294967294`/`4294967295`, duplicate keys, `__proto__`, nested `sig`/`publicKey` kept, every number form through f64 incl. `1e+21`, `1e-7`, 2^53+1, 30-digit integers, every escape); JS-readable text Rust refuses (lone surrogates, `1e400`) asserted as refused. `tests/js_mayo.rs`: for every one of those txs JS signs and Rust verifies, Rust signs and JS verifies, the same key gives the same message on both, and both sides agree on a changed field, another `from`, an empty `sig` (refused) and an unpadded base64 `sig`, a `publicKey` field, `sig` moved first (accepted); reordered keys refused on both |
| state-machine `verkle-compression.test`, `verkle-independent-verify.test`, `verkle-clear-race.test` (in-memory half) | `xmbl_state_machine::verkle_tree` (in memory) | 6 scripted scenarios, 2 300 ops replayed op for op: the suite's 209-key golden (roots, every proof and key path, the whole shape) and its GOLDEN digests recomputed; the seeded 1 500-op run; children keeping arrival order through re-inserts, splits and collapses; 26 value forms hashed as `JSON.stringify` text; tree shapes across depth and count bounds and every refused `at`; 63 `verifyProof` cases, genuine, tampered and malformed, verdict for verdict, throw for throw. Gap: a byte-array or array-like hash, which JS's `Buffer.from` coerces, Rust refuses (`Err`), so it never accepts what JS refuses |
| state-machine `state-machine.js`, `state-diff.js`, `state-sharding.js`, `state-assembly.js` (in memory) | `xmbl_state_machine::state_machine` (in memory, explicit `now`) | `tests/state_machine.rs`: `_stateChangesFor` over 700 blocks of every type with fields mutated across JS's value kinds (truthiness, `??`, template-literal coercion); 5 scripted scenarios, 341 ops replayed op for op (live apply, backfill from ledger rows, canonical rebuild / append, forget, cube commit, `getState` at a time, proofs, statistics) with the state root and every diff checked after each op; diff identity as JS's `Map` holds it (object and array ids never match, `1` and `'1'` are two). Fixed in JS first: `getState` sorted `StateMachine.diffs` in place, so `forget` removed the wrong diff (`get-state-index.test`) |
| state-machine `state-machine.js` and `verkle-tree.js` over `level` (`rehydration`, `restart-append`, `verkle-clear-race`'s LevelDB half) | `xmbl_state_machine::persist::PersistentStateMachine` (rusty-leveldb, the JS store format) | `tests/state_persist.rs`: the 5 scenarios above again with 28 restarts between ops, and 6 seeded stores (legacy `diff:<block id>` rows re-keyed, an empty `state:` keyspace replayed oldest first with a null change, a corrupt or `null` row stopping the sweep, `canon:n` matched against its rows through `Number()` (`' 0x6 '`, `''`, `'-0'`, `'7e0'`), the legacy log, rows at and past the `state:\xFF` bound): after every op the root, the diffs and every row of the store byte-identical to the JS store's; a store the JS node wrote (a compacted snappy table plus a log) opened from `tests/fixtures/js_store`. Gaps, on rows neither writer produces: replay ties break by byte order where JS uses `localeCompare`; a non-number `timestamp` loads as 0; a non-array, non-string `transactionLog` counts 0 |
| identity `bfv.js` | `xmbl_identity::bfv` | `tests/js_bfv.rs` against the JS module, its `randomBytes` fed the same seeded stream as the Rust `Entropy`: secret, public and relinearization keys byte-identical; 5 encryptions (single values, negatives, values past `t`, 4096-slot batches) byte-identical, each decrypting on the other side to the same values, raw plaintext and noise budget; fresh-randomness ciphertexts opened both ways; add, sub, plaintext add and multiply, the relinearized and 3-part multiply, recompose, batch encode / decode and serialize equal on the same inputs; also the fhe contract host vectors in `xmbl-storage-compute/tests/xcl.rs` |
| identity `fhew.js` | `xmbl_identity::fhew` | `tests/js_fhew.rs` the same way: the LWE secret, the RLWE secret, the 512 RGSW bootstrapping-key entries and the 1024×5 key-switching key byte-identical (digests over every coefficient); bit encryptions, NAND, AND, OR, XOR, NOT and refresh byte-identical with the same decrypted bit and noise margin, each gate's bit checked against its truth table; 64 fresh-randomness encryptions opened both ways; `params()` equal |
| consensus `signer-keys.test` | `xmbl_consensus::signer_keys::SignerKeys` | `tests/signer_keys.rs`: the JS suite case for case with real MAYO identities |
| consensus `seal-agreement` (pure policy; `byzantine-matrix` imports it) | `xmbl_consensus::seal_agreement` | candidate prefix for 66 size/chunk cases incl. `maxChunks` 0 and equal keys, order-free set hash, 400 `decideRound` cases (seal/adopt/stall all >50) |
| consensus `seal-round` (orchestrator under `byzantine-matrix`) | `xmbl_consensus::seal_round` | 5 scripted bus scenarios replayed step by step: every tick result, every broadcast in order, final sealed sets, vouching window capped at 12; idle/seal/adopt/stall-adopt/stall all hit. The `byzantine-matrix` suite's own matrix is not replayed |
| consensus `gossip.js` wire format (`_handleMessage`, `broadcastPresence`, `everyLivePeerHas`) | `xmbl_consensus::gossip` | unit tests for every message type, batch expansion with signer keys, nested batches and unknown types dropped, presence version filter, the stated `peerId` and `multiaddrs` filters; and `xmbl-core/tests/daemon.rs` against the real JS `ConsensusGossip` over libp2p: each side's registry holds the other's address, key, roles and caps, the JS node still batches, the Rust entry for the JS node carries the peer id that signed its presence and the addresses identify listed for it, the Rust presence states its peer id and listen addresses, a presence that states another peer id or another peer's address is not believed, the Rust presence states its `failureDomain`, `resourceCaps` (`disk_mb`, compute `slots`) and `implementation`/`implementation_version` and no `version`, and the Rust entry for a peer carries the failure domain and resource caps it states (Rust-only fields: JS keeps none of them) |
| consensus `gossip.js` batching sender (`_enqueue`, `flush`, `XPC_GOSSIP_FLUSH_MS`, the 1 MiB cap, `stats`) | `xmbl_consensus::gossip::Outbox`, driven by the consensus thread in `xmbl_core::consensus_ops`; the `presence` op reports `gossip` stats and the `chain` op `perf.gossip`, as the JS `chain` op does | `crates/xmbl-consensus/tests/gossip_batch.rs` against vectors the JS `ConsensusGossip` wrote: byte-equal wire messages and stats for mixed signers, a lone keyed raw tx, a lone report, a signer whose key changes, presence never held, and a 1000-item flush split where the JS splits it; the receiver hears every tx with its signer's key; `daemon_v2_two_leads_agree_each_seal` checks 27 submitted txs leave in batches once every live peer states caps `["batch"]`, and `chain` reports the same counts under `perf.gossip` |
| consensus `workflow.js`, `validation-worker.js`, the lead's finalize and seal (`recovery-sweep`, `validation-tasks`, `processing-tier`, `ingress-guard`, `invalid-eviction`) | `xmbl_consensus::{workflow, node}` (mempool on a `Kv`, explicit clock) | `tests/workflow_vector.rs`: the JS pipeline driven step by step (`vectors/workflow.json`): every reply, event, gossip queued, the workflow's memory and the change to both keyspaces; in the daemon `xmbl_core::consensus_ops` (see the daemon row) |
| consensus `leader-election.test` | `xmbl_consensus::leader_election` (explicit `now`) | 600 random ops + exact edges: pulse at exactly 60 000 ms counts, +1 ms resets, rotation at exactly 4 h; running mean bit-identical |

## Not portable now (needs a runtime the crates lack)

- **storage-compute**: the suites `availability`, `compute`, `durability`, `microbox-e2e`, `sharding`, `storage-net`
  are not replayed as such; their wire protocols, placement and repair are covered by `tests/interop.rs` against a
  live JS peer (above). Not ported: StorageNode's LevelDB format (a Rust node uses its own `xsc-shards` directory).
- **core**: `boot-gate`, `canon-append`, `canon-cursor-restart`, `canonical-self-feed`, `chain-during-write`,
  `contract-ops`, `contract-settlement`, `control-socket-lines`, `control-socket-ops`, `evict-op`,
  `ledger-capabilities`, `ledger-op-lock`, `lifecycle-log`, `ota-preflight`, `ota-restart`, `processing-role`,
  `release`, `runtime-primitives`, `seal-quorum`, `storage-wiring`, `suspension`, `version-guard`,
  `workspace-ranges`, `zk-additive`, and the boot/CLI/control-socket half of `modules`. The storage and compute
  daemon and its control-socket ops ARE ported (above), and so is presence gossip on `consensus:raw_tx` (floodsub-
  compatible gossipsub in `xmbl-networking`, `presence` op), and so are the validator, leader and contracts roles
  (`daemon_runs_contracts` ports `contract-ops`).
  The Rust `status` reply matches the JS fields the coordinator and broker read (`pid`, `peer_id`, `address`,
  `roles`, `listen_addrs`, `versions`, `build`, `validations`, `suspended`, `ota`); it has no `canonical_feed`:
  a Rust node does not fetch a canonical set from the broker. It follows the chain from its xmbl peers by cube sync
  (`xmbl_core::cube_sync_ops`, below), and `append_canonical` / `apply_canonical` stay as ops for whoever wants to
  push one. Nothing outside xmbl is needed for a node to run: `xmbl-node start` turns on consensus v2 and a 15-minute
  finalized-tx TTL itself (`daemon::NETWORK_ENV_DEFAULTS`; the environment overrides each), dials the published seed
  nodes when its config names no `bootstrap_peers` (`daemon::PUBLISHED_SEEDS`; `XMBL_BOOTSTRAP_PEERS` replaces
  them), and keeps its master key under `~/.xmbl/keys` (`XMBL_MASTER_KEY` first; a box that already has a key under
  the legacy `~/.handoff` places keeps reading it there, in Rust and JS alike).
- **cubic-ledger**: the remaining 18 suites (`anchor-timestamp`, `anchoring-pipeline`, `content-id-*`,
  `cube-extraction`, `cube-membership-persist`, `eviction-survives-rebuild`, `ledger-determinism`,
  `ledger-write-bounds`, `membership-backfill`, `rebuild-*`, `store-*`, `xid-poisoning`) construct the SQLite
  `Ledger` (cube sync is ported, below; `cube-extraction`'s `extractCube` / `serializeExtraction` cases are ported
  through vectors, its `extractFromLedger` cases are not). `micromine-memo`'s memo bounds and poisoning checks are about the JS cache,
  which Rust does not have. `verifyPlacement` (consensus stage 3) is ported: `deterministic_placement::verify_placement`,
  and `xmbl_consensus::validate::validate_placement_stage` as the stage, checked against JS verdicts and reasons.
  The validator keeps one JS behaviour on purpose, for parity: a type is looked up by `String(tx.type)` but compared
  to `"anchor"` / `"state_diff"` strictly, so `type: ["state_diff"]` passes shape without the write check and
  `["anchor"]` without the digest check. Nothing downstream coerces the type (the ledger and state machine compare
  with `===`), so such a transaction is admitted but never applied as a state_diff or an anchor.
- **identity**: every module is ported (`seal`, `settlement`, `cubic-lwe`, `curve-source`, `cubic-sig` against the
  modules rather than their suites; `mayo-cache` and `signtx-invariant` above). Keystore
  creation is ported (`keystore::ensure_identity_at_path`, `ensure_master_key`: the node mints a missing record at
  boot, as the JS node's `ensureIdentityAtPath`; `daemon_mints_its_identity_as_the_js_keystore_would` has the JS
  keystore open and sign with it). Transactions whose JSON text holds a lone
  surrogate escape or a number beyond a double are signed by JS and refused by Rust (`jsjson` docs).
- **state-machine** (6): `applied-count` runs `StateMachine` in memory (`dbPath: null`); `apply-path`,
  `rehydration`, `restart-append`, `state-diff-confinement`, `verkle-integration` run it on LevelDB over the
  JS cubic-ledger `Ledger` and its events. `StateMachine`, its LevelDB store and the `Ledger` are ported (above),
  and the daemon hands each sealed cube to the state machine; these suites drive the JS objects themselves.
- **networking** (12): libp2p — `node.js` (join, random walk, peer cache;
  dial, accept, streams, WebSockets, kad-dht on `/xmbl/kad/1.0.0`, mDNS, the circuit relay server and client and dcutr ARE ported as `xmbl_networking::net`, feature
  `net`, and the relay election as `xmbl_core::daemon::relay_server`), `@libp2p/crypto` keys (`peer-identity`), `@multiformats/multiaddr` (`own-logic`, `join-warn-throttle`
  via `discovery.js`).
- **zero-knowledge** (2): `air` and `xzk` test the AIR/FRI prover (`air.js` 354 + `fri.js` 306 + `xzk.js` 120 lines,
  `node:crypto` only). Ported as `xmbl_storage_compute::zk` (`fri`, `xzk`, `air`): `tests/zk.rs` and `tests/air.rs`
  replay JS proofs built from a seeded `randomBytes`, byte for byte, with every tamper verdict.
- **contracts** (5), **cli** (12), **desktop-app** (3), **browser-extension** (2), **simulator** (2):
  toolchains and shells, not protocol crates; they stay JS. **lng**'s compiler IS ported
  (`xmbl_storage_compute::lng`, byte-identical modules, `tests/lng.rs`).

## Module manager

`xmbl_core::modules` is the same manifest as `packages/core/modules.js` (checked by the vectors): base modules
(identity, networking, cubic-ledger, state-machine, consensus) are always on; optional modules (storage, compute,
contracts → requires compute, validate, lead, relay) are `roles.<flag>` in the node config. On a node:

```
xmbl-node modules list [--json]
xmbl-node modules enable <module> [--with-required]
xmbl-node modules disable <module>
xmbl-node modules check
xmbl-node modules status [--json]      # asks the RUNNING node (control-socket op `modules`)
```

## Rust-only helpers
`xmbl_cubic_ledger::sealed_faces(n)` equals the JS face count for `n` placeable blocks (checked in the placement
test). `sealed_cubes(faces)` is only an **upper bound**: cubes are slotted by face root mod 3, so the real count is
set by the emptiest slot; use `deterministic_placement::place` for it. `digital_root(u64)` is numeric and has no JS
counterpart.

## Toolchains

Default features build on the workspace MSRV, Rust 1.75 (resolve the lockfile with
`CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback`). Feature `net` (`xmbl-networking`, `xmbl-storage-compute`,
`xmbl-core` and the `xmbl-node` binary) needs Rust 1.88 or newer: rust-libp2p's `multiaddr` → `multibase` →
`base45` 3.2 uses `slice_as_chunks`. Checked with `cargo +1.88 check --features …/net --tests` on a fresh
lockfile. Feature `mayo` of `xmbl-identity` (which `net` turns on) needs a C compiler: it builds MAYO-C with `cc`.

## The Rust node

```
cargo install xmbl-core --features net        # installs xmbl-node
xmbl-node start  --config config.node.json    # same config as the JS node; roles.storage / roles.compute
xmbl-node status --config config.node.json
xmbl-node call '{"op":"compute_capacity"}' --config config.node.json
xmbl-node stop   --config config.node.json
```

It keeps shards in `<data_dir>/xsc-shards`, never the JS node's `<data_dir>/storage`. One node per machine, as for
the JS node (`XMBL_MACHINE_LOCK`, `XMBL_ALLOW_COLOCATED_NODES=1`).

## Coordinator replacement checklist

The Rust node replaces the JS node under handoff's `coord-xmbl-node.mjs` and `handoff-coordinator.mjs` only when
every row below is done. Each row is an op or role those callers depend on, the fields they read, and its state.

| # | op / role | caller reads | state |
|---|---|---|---|
| 1 | `status` | ok, address, peer_id, roles | done |
| 2 | `addrs` | peer_id, addrs | done |
| 3 | `roles` | roles | done |
| 4 | `peers` | count | done |
| 5 | `connect {address}` | ok | done |
| 6 | writer grants (`storage_writer_authorities`, `WriterGrant`) | shard admit | done (0.1.48) |
| 7 | `detach` and `--ppid <pid>` (the launcher watch, 3 s) | ok, armed, already, was | done |
| 8 | `chain` | state_root, applied_tx_count, tx_count, cube_curve.*, mempool.*, stmt/sig/pk | done (MAYO-signed stmt; mempool, tx_count, recent_tx and validations_completed from the consensus pipeline since row 15) |
| 9 | `ledger_capabilities` | capabilities.*, canon_cursor, writing | done (rescues_non_anchor_blocks, requires_typed_anchors and appends_canonical true since rows 12 and 13) |
| 10 | `apply_canonical {anchors}` | applied, evicted_skipped, state_root | done |
| 11 | `evict {keys, reason}` | requested, evicted, blocks_deleted, state_keys_present, root_moved, keys[] | done (`evict_op` true, which opens the broker xop channel for rows 20-26) |
| 12 | `rebuild_ledger {anchors, gen, root}` | preserved, untyped, rejected, state_root, faces_sealed, cubes, canon_cursor | done (the untyped-wipe refusal, a stored cursor restored at boot) |
| 13 | `append_canonical {gen, since, prev_root, to_seq, to_root, anchors}` | busy, stale, reset, appended, forgot, canon_cursor | done (every reset, stale and unchanged branch with the JS reason) |
| 14 | ledger write lock (busy, join, unchanged) and `chain` during_write | busy, during_write | done |
| 15 | `submit_tx {tx}` / `submit_batch` | ok | done (micromined and signed as the node, 5 s timeout, 500 cap, `rejectedAtIngress`; also `validations`) |
| 16 | role `validate` | — | done (needs the keystore record; tasks answered over gossip) |
| 17 | role `lead` | — | done (finalizes and seals into the cubic ledger; recovery, drain, reap, bound and finalized sweeps) |
| 18 | role `contracts` | — | done (needs `roles.compute`; deploys and calls anchored as ledger txs, replayed at boot; a sealed face is applied to the state machine as JS `block:added` does) |
| 19 | `status` pid (handoff-lib `xmblNodeRunningFrom`) | pid | done |
| 20 | `apply_backfill` (broker xop) | state_root_before, started, applied | done |
| 21 | `state_tree {key}` (broker xop) | mode, key path | done |
| 22 | `contracts` (broker xop, the inventory whose ok is the gate) | ok | done (the JS capabilities; hosts zk, he, fhe and air are `wasm` as on the JS node) |
| 23 | `contract_deploy` (broker xop) | receipt | done (LNG source or wasm, the 262144-byte cap, every JS refusal) |
| 24 | `contract_call` (broker xop) | result, write_set, state_root_before/after | done (30 s deadline, revert leaves the root, receipt anchored) |
| 25 | `settlement_chains` (broker xop) | chains | done (no role; the JS reply, chains in `@xmbl/identity` order) |
| 26 | `settlement_seal` (broker xop) | sealed key | done (every chain, the JS refusals, the receipt anchored) |
| 27 | role `relay` (circuit relay server) and the relay client | reserve, `/p2p-circuit` addrs | done (forced, `roles.relay` or self-elected on a public own address, as `node.js`; every node reserves on a relay it meets, plus dcutr) |
| 28 | `XPC_CONSENSUS_V2=1` (on by default in `xmbl-node start`; `XPC_CONSENSUS_V2=0` turns it off): no local seal on a count; L1 and L2 seal rounds agree the face and cube sets over `seal_proposal` gossip (`sealAgreedBlocks`, `sealAgreedCube`, `pool:pendingfaces`, agreed faces replayed at boot), and the validation retry sweep | seal stamps `k: 'a'`, `c` | done (quorum a strict majority of `XPC_LEAD_ALLOWLIST`, one when unset; the agreed keyspace byte-identical to the JS ledger's; an agreed face does not count in `faces_sealed_since_boot`, as JS) |
| 29 | every op of `packages/core/control-socket.js` (35 `case` ops and `subscribe`) | no `unknown op` | done (`daemon_answers_every_js_control_op` reads the op list from the JS source; also `wallet`, `leaders`, `list_cube_keys`, `earnings`, `modules`, `identity_status`, `zk`, `publish`, `subscribe` and `compute_job` with the JS replies) |
| 30 | WebSockets: listen on a `/ws` listen address; dial `/ws`, `/wss` and `/tls/ws` by IP or DNS name, including the JS `/http-path/<path>` form a broker's `mesh_join` gives (`/dns4/h/tcp/443/tls/ws/http-path/xmbl-p2p/p2p/<id>`) | `connect` that address, peers on both ends | done (`daemon_dials_tls_ws_http_path_and_listens_on_ws`: through a TLS WebSocket reverse proxy, as the broker's nginx; the certificate checked against the webpki roots and `XMBL_TLS_CA_FILE`, an untrusted one refused; a JS node and the daemon over `/ws` both ways. `/wss` listening is not: it needs a server certificate, which the proxy holds) |
| 31 | Peer discovery: kad-dht on the mesh's own `/xmbl/kad/1.0.0` (server mode, every address kept, as the JS `passthroughMapper`), mDNS unless `XMBL_MDNS=0`, every discovered peer dialled once, `connect` to a peer with no known address asks the DHT | peers found that no one gave the node | done (`xmbl-networking/tests/discovery.rs`: Rust nodes given only a hub meet; two Rust nodes given only a JS node meet through the JS DHT; a JS node given only a Rust node finds a third through the Rust DHT and dials it; `connect` by peer id alone; mDNS meets on the LAN, and with `XMBL_MDNS=0` no UDP 5353 socket) |

Rows 29's ops, as the JS node answers them: `wallet` (address, public key); `identity_status` (a real MAYO sign and
verify, no key material); `leaders` (live leads, `seal_quorum`, `required_validations` from `XPC_VALIDATIONS`,
`XPC_LEAD_ALLOWLIST`); `list_cube_keys` (sorted cube ids and merkle roots, `set_digest` the sha256 of `id:root`
joined by `|`); `earnings` (paper rates validate 1, storage 1, compute 1, lead 5); `modules` (the manifest with live
probes); `publish` (no subscribed peer is `ok`, as floodsub); `subscribe` (a stream of `message` lines; closing it
drops the listener, not the topic, as JS); `compute_job` and the `compute:job_request` / `compute:job_response`
topics (`ComputeNode.runJob`: wasm on the XCL engine, metered to `resource_caps.compute_cpu_ms` and
`compute_mem_mb`, no imports, a killed job billed, the market price). The `modules` relay row is live when the
node runs the circuit-relay server (row 27), as JS reads `xn.relayServer`. Pubsub with a JS node is gossipsub with floodsub support (`xmbl-networking`):
`daemon_pubsub_and_compute_jobs_with_a_js_node` has a JS XNNode hear the daemon's `publish`, the daemon's `subscribe`
hear JS, and a JS `compute:job_request` answered on `compute:job_response`. The validation retry sweep matches JS by
reading, with no test of its own.
