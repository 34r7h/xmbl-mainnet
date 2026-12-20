// THE DIAL BUDGET REACHES LIBP2P. libp2p's defaults (10 s per dial, 6 s per address) fail a reachable peer over a
// lossy or relayed link; dialTimeoutMs / addressDialTimeoutMs (or XMBL_DIAL_TIMEOUT_MS) must land in the dial queue
// the node actually dials with, and openStream's timeoutMs must bound a dial to a peer that never answers.
import net from 'node:net';
import { XNNode, dialTimeouts } from '../index.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };

ok('no option, no env → library defaults (null)', dialTimeouts({}, {}) === null);
ok('env XMBL_DIAL_TIMEOUT_MS is read', dialTimeouts({}, { XMBL_DIAL_TIMEOUT_MS: '30000' })?.dialTimeout === 30000);
ok('per-address budget is capped at the dial budget', dialTimeouts({ dialTimeoutMs: 5000, addressDialTimeoutMs: 9000 }, {}).addressDialTimeout === 5000);

const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'], dialTimeoutMs: 30000, addressDialTimeoutMs: 20000 });
await xn.start();
const dq = xn.node.components?.connectionManager?.dialQueue;
ok(`the running dial queue uses 30000/20000 (got ${dq?.dialTimeout}/${dq?.addressDialTimeout})`, dq?.dialTimeout === 30000 && dq?.addressDialTimeout === 20000);

// A TCP listener that accepts and never speaks: the dial hangs in the security handshake.
const sink = net.createServer(() => {}).listen(0, '127.0.0.1');
await new Promise((r) => sink.once('listening', r));
const other = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
await other.start();
const fakeAddr = `/ip4/127.0.0.1/tcp/${sink.address().port}/p2p/${other.getPeerId().toString()}`;
const t0 = performance.now();
let err = null;
try { await xn.openStream(fakeAddr, '/xmbl/none/1.0.0', { timeoutMs: 1000 }); } catch (e) { err = e; }
const ms = performance.now() - t0;
ok(`openStream timeoutMs: a silent peer is abandoned in ${ms.toFixed(0)} ms (budget 1000, dial budget 30000)`, !!err && ms < 2500);

sink.close(); await other.stop(); await xn.stop();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
