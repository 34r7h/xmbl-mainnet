// COMPUTE SLOTS, BY OUTCOME. Capacity comes from the host's memory and CPUs less the reserve; leases are admitted
// only into free slots, carry a fencing epoch, expire, and are refused to peers off the lessee list. Over real
// libp2p nodes the lessee is the authenticated peer, and a hung host is bounded by the call deadline.
import { XNNode } from '@xmbl/networking';
import { ComputeSlots, COMPUTE_PROTOCOL } from './compute-slots.js';

process.env.XMBL_MDNS = '0';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const GB = 1024 ** 3;
let freeMem = 30 * GB;
const host = { totalmem: () => 32 * GB, freemem: () => freeMem, cpus: () => 8 };

// ── LOCAL ──
const s = new ComputeSlots({ host, slotMemMb: 4096, slotCpus: 2, reserveMemMb: 4096, reserveCpus: 1, sweepMs: 0 });
let c = s.capacity();
ok(`capacity: 32 GiB/8 CPU less 4 GiB/1 CPU reserve at 4 GiB/2 CPU slots → ${c.totalSlots} slots (cpu-bound 3)`, c.totalSlots === 3 && c.freeSlots === 3);
freeMem = 9 * GB;
ok(`capacity: free memory 9 GiB less 4 GiB reserve → ${s.capacity().freeSlots} slot free`, s.capacity().freeSlots === 1);
freeMem = 30 * GB;
const events = [];
for (const e of ['lease', 'renew', 'release', 'expire']) s.on(e, (v) => events.push(`${e}:${v.leaseId.slice(0, 4)}`));
const l1 = s.lease({ lessee: 'p1', slots: 2, ttlMs: 60000 });
ok(`lease: 2 slots leased, ${s.capacity().freeSlots} free`, s.capacity().freeSlots === 1 && s.capacity().leasedSlots === 2);
let noCap = null;
try { s.lease({ lessee: 'p2', slots: 2 }); } catch (e) { noCap = e; }
ok('lease: asking for more than is free is refused (NO_CAPACITY)', noCap?.code === 'NO_CAPACITY' && s.leases().length === 1);
const l2 = s.lease({ lessee: 'p2', slots: 1, ttlMs: 50 });
ok('epoch: each lease has a strictly larger epoch', l2.epoch > l1.epoch);
let stale = null;
try { s.renew(l1.leaseId, l1.epoch - 1); } catch (e) { stale = e; }
ok('fencing: renew with a stale epoch is refused (STALE_EPOCH)', stale?.code === 'STALE_EPOCH');
let wrong = null;
try { s.renew(l1.leaseId, l1.epoch, { lessee: 'p2' }); } catch (e) { wrong = e; }
ok('fencing: another peer cannot renew a lease (NOT_LESSEE)', wrong?.code === 'NOT_LESSEE');
await sleep(80);
ok(`expiry: the 50 ms lease is gone after 80 ms; ${s.capacity().freeSlots} free`, s.leases().length === 1 && s.capacity().freeSlots === 1);
let gone = null;
try { s.renew(l2.leaseId, l2.epoch); } catch (e) { gone = e; }
ok('expiry: renewing an expired lease is refused (NO_LEASE)', gone?.code === 'NO_LEASE');
const r1 = s.renew(l1.leaseId, l1.epoch, { ttlMs: 120000 });
ok('renew: extends expiry, keeps the epoch', r1.epoch === l1.epoch && r1.expiresAt > l1.expiresAt);
s.release(l1.leaseId, l1.epoch);
ok(`release: 0 leases, ${s.capacity().freeSlots} free`, s.leases().length === 0 && s.capacity().freeSlots === 3);
ok(`events: ${events.join(' ')}`, events.join(',').replace(/:[0-9a-f]{4}/g, '') === 'lease,lease,expire,renew,release');
const listed = new ComputeSlots({ host, lessees: ['p1'], sweepMs: 0 });
let notAllowed = null;
try { listed.lease({ lessee: 'p9' }); } catch (e) { notAllowed = e; }
ok('lessees: an unlisted lessee is refused and holds nothing', /not an allowed lessee/.test(notAllowed?.message) && listed.leases().length === 0);

// ── OVER THE MESH ──
const mk = async () => { const xn = new XNNode({ addresses: ['/ip4/127.0.0.1/tcp/0'] }); await xn.start(); return xn; };
const addr = (xn) => xn.getAddresses().find((m) => !String(m).includes('p2p-circuit'));
const hx = await mk(), cx = await mk(), ox = await mk(), hungX = await mk();
const hostSlots = new ComputeSlots({ xn: hx, host, slotMemMb: 4096, slotCpus: 2, reserveMemMb: 4096, reserveCpus: 1, lessees: [cx.getPeerId().toString()] });
await hostSlots.attachNetwork();
const client = new ComputeSlots({ xn: cx, host, callTimeoutMs: 1500 });
const other = new ComputeSlots({ xn: ox, host });
await cx.connect(addr(hx)); await ox.connect(addr(hx));
const hid = hx.getPeerId().toString();
const cap = await client.peerCapacity(hid);
ok(`mesh: capacity read from the host: ${cap.freeSlots} free, admits this client`, cap.freeSlots === 3 && cap.lessee === true);
const found = await client.findCapacity([hid], { slots: 2 });
ok('mesh: findCapacity lists the host for 2 slots', found.length === 1 && found[0].peer === hid);
const ml = await client.leaseOn(hid, { slots: 2, ttlMs: 30000, meta: { vm: 'x' } });
ok(`mesh: lease granted to the authenticated client (lessee ${ml.lessee.slice(-6)})`, ml.lessee === cx.getPeerId().toString() && hostSlots.leases().length === 1);
let oRefused = null;
try { await other.leaseOn(hid, { slots: 1 }); } catch (e) { oRefused = e; }
ok('mesh: an unlisted peer is refused a lease', /not an allowed lessee/.test(oRefused?.message) && hostSlots.leases().length === 1);
const mr = await client.renewOn(hid, ml, { ttlMs: 60000 });
ok('mesh: renew over the mesh extends expiry', mr.expiresAt > ml.expiresAt && mr.epoch === ml.epoch);
let mStale = null;
try { await client.renewOn(hid, { ...ml, epoch: ml.epoch - 1 }); } catch (e) { mStale = e; }
ok('mesh: stale epoch refused over the mesh', mStale?.code === 'STALE_EPOCH');
await client.releaseOn(hid, ml);
ok(`mesh: release frees the slots (${hostSlots.capacity().freeSlots} free)`, hostSlots.leases().length === 0 && hostSlots.capacity().freeSlots === 3);
await hungX.handleStream(COMPUTE_PROTOCOL, () => {});
await cx.connect(addr(hungX));
const t0 = performance.now();
let hung = null;
try { await client.peerCapacity(hungX.getPeerId().toString()); } catch (e) { hung = e; }
ok(`mesh: a hung host rejects within the deadline (${(performance.now() - t0).toFixed(0)} ms)`, hung?.code === 'COMPUTE_TIMEOUT' && performance.now() - t0 < 2500);

hostSlots.close(); client.close(); other.close();
for (const x of [hx, cx, ox, hungX]) await x.stop();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
