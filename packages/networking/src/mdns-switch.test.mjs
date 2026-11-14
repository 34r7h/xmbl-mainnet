// A NODE A TEST STARTS DOES NOT JOIN THE LIVE MESH OVER mDNS.
//
// mDNS is LAN multicast. A suite that starts a node on a machine that also runs a live node found that live node
// over mDNS, and the suite's peers, gossip and seals reached the live chain. XMBL_MDNS=0 (set by
// scripts/run-node-tests.mjs) turns mDNS off for every node in the process that does not say otherwise.
//
// The outcome is read off the process's own sockets: an mDNS responder holds UDP 5353. The detector is proved
// first on a bare socket bound to 5353 that never joins the multicast group and never sends.
import { test } from 'node:test';
import assert from 'node:assert';
import dgram from 'node:dgram';
import { spawnSync } from 'node:child_process';
import { XNNode, mdnsEnabled } from './node.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const haveLsof = !spawnSync('lsof', ['-v'], { stdio: 'ignore' }).error;
const mdnsSockets = () => spawnSync('lsof', ['-nP', '-a', '-p', String(process.pid), '-iUDP:5353'], { encoding: 'utf8' }).stdout
  .split('\n').filter((l) => /:5353\b/.test(l));

test('the option decides for one node; with no option XMBL_MDNS=0 turns it off; otherwise it stays on', () => {
  assert.strictEqual(mdnsEnabled({}, {}), true, 'no option, no env: on, as before');
  assert.strictEqual(mdnsEnabled({}, { XMBL_MDNS: '1' }), true);
  assert.strictEqual(mdnsEnabled({}, { XMBL_MDNS: '0' }), false);
  assert.strictEqual(mdnsEnabled({ mdns: false }, {}), false);
  assert.strictEqual(mdnsEnabled({ mdns: true }, { XMBL_MDNS: '0' }), true, 'an explicit option beats the env');
  assert.strictEqual(mdnsEnabled({ mdns: false }, { XMBL_MDNS: '1' }), false);
});

test('with XMBL_MDNS=0 a started node holds no mDNS socket and has no peers', { skip: haveLsof ? false : 'lsof not installed' }, async () => {
  // The detector sees a socket on 5353, and stops seeing it once the socket is closed.
  const probe = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  await new Promise((res, rej) => { probe.once('error', rej); probe.bind(5353, '0.0.0.0', res); });
  const seen = mdnsSockets();
  await new Promise((r) => probe.close(r));
  assert.strictEqual(seen.length, 1, `lsof sees the bound probe socket on UDP 5353 (saw ${seen.length})`);
  assert.deepStrictEqual(mdnsSockets(), [], 'and nothing after it is closed');

  const prev = process.env.XMBL_MDNS;
  process.env.XMBL_MDNS = '0';
  const n = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
  try {
    await n.start();
    assert.strictEqual(n.mdns, false, 'the node took the env');
    await sleep(3000);   // @libp2p/mdns binds and queries at start, then every 10 s
    assert.deepStrictEqual(mdnsSockets(), [], 'no UDP 5353 socket in this process');
    assert.strictEqual(n.node.getPeers().length, 0, 'no peers');
    assert.strictEqual(n.node.getConnections().length, 0, 'no connections');
  } finally {
    await n.stop();
    if (prev === undefined) delete process.env.XMBL_MDNS; else process.env.XMBL_MDNS = prev;
  }
});
