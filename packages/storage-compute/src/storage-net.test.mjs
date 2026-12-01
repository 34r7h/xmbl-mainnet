// STORAGE ON THE NETWORK, BY OUTCOME. Two real libp2p nodes, each with a StorageNode built BEFORE its network
// started (the order core uses). A shard stored on A must come back to B byte-identical: over pubsub with no peer
// named, and over the direct-stream shard protocol with A named. Before attachNetwork() existed, B never got an
// answer, because A's StorageNode had never subscribed (section 1 proves the old order was deaf).
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XNNode } from '@xmbl/networking';
import { StorageNode } from './storage-node.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const dir = mkdtempSync(join(tmpdir(), 'xsc-net-'));

const xa = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
const xb = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
// Built before start(), exactly as packages/core/index.js builds xsc.
const A = new StorageNode({ xn: xa, dbPath: join(dir, 'a'), capacity: 256 * 1024 * 1024 });
const B = new StorageNode({ xn: xb, dbPath: join(dir, 'b'), capacity: 256 * 1024 * 1024, acceptPeerPuts: true });
await xa.start(); await xb.start();
await A.ready(); await B.ready();
await xb.connect(xa.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
const aId = xa.getPeerId().toString();
const bId = xb.getPeerId().toString();

const small = { index: 0, data: randomBytes(4096) };
const smallId = await A.storeShard(small);

// ── 1. THE OLD ORDER: built before start, never attached → deaf ──
ok('before attach: A is not on the network', A._attached === false);
await B.attachNetwork();
await sleep(500);
let deaf = false;
try { await B.requestShard(smallId, { timeoutMs: 1500 }); } catch { deaf = true; }
ok('before attach: a shard held only by an unattached node is never served', deaf);

// ── 2. ATTACHED: pubsub request with no peer named ──
await A.attachNetwork();
ok('attachNetwork is idempotent', (await A.attachNetwork()) === true);
await sleep(1000); // floodsub subscription exchange
const got = await B.requestShard(smallId, { timeoutMs: 5000 });
ok('pubsub: B received the shard byte-identical from A', Buffer.compare(got.data, small.data) === 0);

// ── 3. DIRECT STREAM: fetch a 32 MiB shard from a named peer ──
const big = { index: 7, data: randomBytes(32 * 1024 * 1024) };
const bigId = await A.storeShard(big);
const t0 = performance.now();
const fetched = await B.fetchShard(aId, bigId);
const secs = (performance.now() - t0) / 1000;
ok(`stream fetch: 32 MiB byte-identical (sha ${sha(fetched.data).slice(0, 12)}…)`, sha(fetched.data) === sha(big.data) && fetched.index === 7);
ok('stream fetch: the link was direct', fetched.relayed === false);
console.log(`     stream fetch: ${(32 / secs).toFixed(1)} MB/s`);
let missing = false;
try { await B.fetchShard(aId, 'f'.repeat(64)); } catch (e) { missing = /not found/i.test(e.message); }
ok('stream fetch: an unknown shard is refused with "not found"', missing);

// ── 4. PUSH: store on a named peer ──
const push = { index: 3, data: randomBytes(1024 * 1024) };
const pushed = await A.pushShard(bId, push);
const onB = await B.getShard(pushed.shardId);
ok('push: B (acceptPeerPuts) stored the shard byte-identical', Buffer.compare(onB.data, push.data) === 0);
let refused = false;
try { await B.pushShard(aId, push); } catch (e) { refused = /acceptPeerPuts/.test(e.message); }
ok('push: A (acceptPeerPuts off) refuses bytes from a peer', refused && !A.shards.has(pushed.shardId));

// ── 5. HAS + POSSESSION PROBE ──
ok('has: B reports it holds the pushed shard', await A.peerHasShard(bId, pushed.shardId));
ok('has: A reports it does not', (await B.peerHasShard(aId, pushed.shardId)) === false);
ok('probe: B proves possession with a fresh nonce', await A.probePeer(bId, pushed.shardId, push.data));
ok('probe: a wrong expectation fails', (await A.probePeer(bId, pushed.shardId, randomBytes(16))) === false);

await xa.stop(); await xb.stop();
await A.db?.close?.(); await B.db?.close?.();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
