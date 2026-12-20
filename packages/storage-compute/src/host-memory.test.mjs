// A slot host must count memory the kernel would hand a new workload, not os.freemem(). Measured on an 18 GB Mac:
// os.freemem() 80 MB, so ComputeSlots with the shipped 2048/1024 slot shape offered 0 slots; vm_stat's reclaimable
// pages put 5.7 GB in reach and it offers 2.
import os from 'node:os';
import { parseVmStat, parseMemAvailable, readAvailableMemBytes, hostProbe } from './host-memory.js';
import { ComputeSlots } from './compute-slots.js';

let pass = 0, fail = 0;
const ok = (n, c, x = '') => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n + (x ? ' — ' + x : '')); } };
const MB = 1024 * 1024;

const vm = `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     7262.
Pages active:                                 226532.
Pages inactive:                               389262.
Pages speculative:                              1130.
Pages throttled:                                   0.
Pages wired down:                             223784.
Pages purgeable:                                3691.
`;
ok('vm_stat: (free + inactive + purgeable + speculative) × 16 KiB pages', parseVmStat(vm) === (7262 + 389262 + 3691 + 1130) * 16384);
ok('vm_stat: a missing page-size line falls back to 4 KiB', parseVmStat('Pages free: 10.\n') === 10 * 4096);
ok('/proc/meminfo: MemAvailable, not MemFree', parseMemAvailable('MemTotal: 16000000 kB\nMemFree:  200000 kB\nMemAvailable: 9000000 kB\n') === 9000000 * 1024);
ok('/proc/meminfo with no MemAvailable reads as unknown', parseMemAvailable('MemFree: 1 kB\n') === null);

const live = readAvailableMemBytes();
console.log(`     this host: os.freemem ${Math.round(os.freemem() / MB)} MB, available ${Math.round(live / MB)} MB`);
if (process.platform === 'darwin') ok('darwin: available counts reclaimable pages, so it is above os.freemem', live > os.freemem());
else ok('available memory reads as a positive number', live > 0);

const probe = hostProbe({ cacheMs: 60000 });
const cs = new ComputeSlots({ slotMemMb: 2048, reserveMemMb: 1024, host: probe, sweepMs: 0 });
const cap = cs.capacity();
const expect = Math.max(0, Math.min(cap.totalSlots, Math.floor((live / MB - 1024) / 2048)));
ok(`the shipped 2048/1024 shape offers floor((available − reserve) / slot) = ${expect} free slots (got ${cap.freeSlots})`, Math.abs(cap.freeSlots - expect) <= 1);
if (process.platform === 'darwin' && live / MB >= 3072) ok('darwin with ≥ 3 GB reclaimable offers at least one 2 GB slot', cap.freeSlots >= 1);
cs.close?.();

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
