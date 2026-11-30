// DIRECT STREAMS, MEASURED. Two named peers move bulk bytes over a libp2p stream: once over a direct link and
// once forced through a circuit relay. Every transfer is checked by sha256 of what arrived against what was sent,
// and the throughput is printed — the number sandbox-api compares against the handoff relay's 0.1–0.3 MB/s.
import { createHash, randomBytes } from 'node:crypto';
import { XNNode } from './node.js';
import { writeFrame, writeJSON, frameReader } from './streams.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PROTO = '/xmbl-test/bulk/1.0.0';
const MB = 1024 * 1024;

// A sink that reads frames until the sender's END frame, then answers the sha256 and byte count it received.
async function sink(stream) {
  const r = frameReader(stream);
  const h = createHash('sha256'); let n = 0;
  for (;;) { const f = await r.next(); if (f.length === 0) break; h.update(f); n += f.length; }
  await writeJSON(stream, { sha: h.digest('hex'), bytes: n });
  await stream.close();
}

async function send(stream, data, chunk = 4 * MB) {
  const t0 = performance.now();
  for (let o = 0; o < data.length; o += chunk) await writeFrame(stream, data.subarray(o, Math.min(o + chunk, data.length)));
  await writeFrame(stream, new Uint8Array(0));
  await stream.close();
  const reply = await frameReader(stream).json();
  const secs = (performance.now() - t0) / 1000;
  return { ...reply, secs, mbps: data.length / MB / secs };
}

const until = async (fn, ms = 15000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await fn()) return true; await new Promise((r) => setTimeout(r, 100)); } return false; };

// ── 1. DIRECT LINK, 64 MiB ──
const a = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
const b = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
await a.start(); await b.start();
await b.handleStream(PROTO, (s) => sink(s));
await a.connect(b.getAddresses().find((m) => !String(m).includes('p2p-circuit')));
const data = randomBytes(64 * MB);
{
  const { stream, relayed } = await a.openStream(b.getPeerId().toString(), PROTO);
  ok('direct: the link is reported direct', relayed === false && a.linkKind(b.getPeerId().toString()) === 'direct');
  const r = await send(stream, data);
  ok(`direct: 64 MiB arrived byte-identical (sha256 match, ${r.bytes} bytes)`, r.sha === sha(data) && r.bytes === data.length);
  console.log(`     direct throughput: ${r.mbps.toFixed(1)} MB/s (${r.secs.toFixed(2)} s)`);
}
await a.stop(); await b.stop();

// ── 2. FORCED THROUGH A CIRCUIT RELAY ──
process.env.XMBL_RELAY_SERVER = '1';
process.env.XMBL_RELAY_DATA_LIMIT = String(1024 * MB);
const relay = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
await relay.start();
delete process.env.XMBL_RELAY_SERVER;
const c = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
const d = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] });
await c.start(); await d.start();
await d.handleStream(PROTO, (s) => sink(s));
const relayAddr = relay.getAddresses().find((m) => !String(m).includes('p2p-circuit'));
await c.connect(relayAddr); await d.connect(relayAddr);
const reserved = await until(() => d.getAddresses().some((m) => String(m).includes('/p2p-circuit')));
ok('relay: the listener holds a relay reservation', reserved);
const circuit = `${relayAddr}/p2p-circuit/p2p/${d.getPeerId()}`;
const relayData = randomBytes(16 * MB);
{
  const { stream, relayed } = await c.openStream(circuit, PROTO);
  ok('relay: the stream rides the relayed link', relayed === true);
  const r = await send(stream, relayData, 1 * MB);
  ok(`relay: 16 MiB arrived byte-identical through the relay (${r.bytes} bytes)`, r.sha === sha(relayData) && r.bytes === relayData.length);
  console.log(`     relayed throughput: ${r.mbps.toFixed(1)} MB/s (${r.secs.toFixed(2)} s)`);
}
{
  let refused = false;
  try { await c.openStream(circuit, PROTO, { allowRelay: false }); } catch { refused = true; }
  ok('relay: allowRelay:false refuses a relay-only path', refused || c.linkKind(d.getPeerId().toString()) === 'direct');
}
await c.stop(); await d.stop(); await relay.stop();

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
