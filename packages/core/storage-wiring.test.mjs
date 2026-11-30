// STORAGE IS ON THE NETWORK ON A REAL NODE. core builds xsc in its constructor, before the network starts; the
// StorageNode's subscriptions only take on a started network, so until start() called xsc.attachNetwork() every
// node stored shards it never served. Two real XMBLCore nodes: a shard stored on A is fetched by B over the
// direct-stream shard protocol and over pubsub, and pushed from A to B (B opted in with storage.acceptPeerPuts).
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { XMBLCore } from './index.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('ok   ' + name); } else { fail++; console.log('FAIL ' + name); } };
const dir = mkdtempSync(join(tmpdir(), 'xmbl-storage-wiring-'));
const mk = (name, storage = {}) => new XMBLCore({
  network: { addresses: ['/ip4/127.0.0.1/tcp/0'], mdns: false },
  ledger: { dbPath: join(dir, name, 'ledger') }, stateMachine: { dbPath: join(dir, name, 'vsm') },
  storage: { dbPath: join(dir, name, 'xsc'), capacity: 64 * 1024 * 1024, ...storage }, consensus: { dbPath: join(dir, name, 'xpc') },
});
const a = mk('a');
const b = mk('b', { acceptPeerPuts: true });
await a.start(); await b.start();
ok('start(): A\'s storage is attached to the network', a.xsc._attached === true);
await b.xn.connect(a.xn.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
await new Promise((r) => setTimeout(r, 1000));

const shard = { index: 1, data: randomBytes(8 * 1024 * 1024) };
const id = await a.xsc.storeShard(shard);
const viaStream = await b.xsc.fetchShard(a.xn.getPeerId().toString(), id);
ok('B fetched A\'s 8 MiB shard over /xmbl/shard/1.0.0, byte-identical', Buffer.compare(viaStream.data, shard.data) === 0);
const small = { index: 2, data: randomBytes(2048) };
const smallId = await a.xsc.storeShard(small);
const viaPubsub = await b.xsc.requestShard(smallId, { timeoutMs: 5000 });
ok('B received a shard over pubsub with no peer named, byte-identical', Buffer.compare(viaPubsub.data, small.data) === 0);
const pushed = await a.xsc.pushShard(b.xn.getPeerId().toString(), { index: 9, data: randomBytes(1024 * 1024) });
ok('A pushed a shard to B (storage.acceptPeerPuts) and B holds it', b.xsc.shards.has(pushed.shardId));

for (const c of [a, b]) { try { await c.stop(); } catch {} }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
