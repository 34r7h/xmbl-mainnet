// MEMORY A HOST CAN GIVE A NEW WORKLOAD NOW. os.freemem() is the wrong number on both platforms a slot host runs:
//   · darwin: it is the kernel's FREE page count only. macOS keeps almost no page free and holds reclaimable memory as
//     inactive/purgeable/speculative pages, so an 18 GB Mac read 80 MB free (5.7 GB reclaimable) and offered 0 slots of 2 GB.
//   · linux in a container: it ignores the cgroup limit, so a 4 GB container on a 64 GB box reads the box's memory.
// availableMemBytes() reads what the kernel would hand over without swapping:
//   · darwin: (free + inactive + purgeable + speculative) pages × page size, from vm_stat;
//   · linux: MemAvailable from /proc/meminfo, capped by the cgroup v2 headroom (memory.max − memory.current);
//   · anything else, or a read that fails: os.freemem().
// totalMemBytes() is os.totalmem() capped by os.constrainedMemory() (the cgroup limit) when there is one.
// Both cache for `cacheMs` (default 1000) so a capacity() per request does not fork vm_stat per request.
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

export function parseVmStat(text) {
  const page = Number((/page size of (\d+) bytes/.exec(text) || [])[1]) || 4096;
  const pages = (name) => Number((new RegExp(`^Pages ${name}:\\s+(\\d+)`, 'm').exec(text) || [])[1]) || 0;
  return (pages('free') + pages('inactive') + pages('purgeable') + pages('speculative')) * page;
}

export function parseMemAvailable(text) {
  const m = /^MemAvailable:\s+(\d+)\s*kB/m.exec(text);
  return m ? Number(m[1]) * 1024 : null;
}

function cgroupHeadroom() {
  try {
    const max = readFileSync('/sys/fs/cgroup/memory.max', 'utf8').trim();
    if (max === 'max') return null;
    const cur = Number(readFileSync('/sys/fs/cgroup/memory.current', 'utf8').trim());
    return Math.max(0, Number(max) - cur);
  } catch { return null; }
}

export function readAvailableMemBytes(platform = process.platform) {
  try {
    if (platform === 'darwin') {
      const v = parseVmStat(execFileSync('/usr/bin/vm_stat', { encoding: 'utf8', timeout: 2000 }));
      if (v > 0) return v;
    } else if (platform === 'linux') {
      const avail = parseMemAvailable(readFileSync('/proc/meminfo', 'utf8'));
      if (avail != null) { const cg = cgroupHeadroom(); return cg == null ? avail : Math.min(avail, cg); }
    }
  } catch { /* fall through */ }
  return os.freemem();
}

export function totalMemBytes() {
  const total = os.totalmem();
  const c = typeof os.constrainedMemory === 'function' ? os.constrainedMemory() : 0;
  return c > 0 && c < total ? c : total;
}

export function hostProbe({ cacheMs = 1000 } = {}) {
  let at = -Infinity, val = 0;
  return {
    totalmem: totalMemBytes,
    freemem: () => { const now = Date.now(); if (now - at >= cacheMs) { val = readAvailableMemBytes(); at = now; } return val; },
    cpus: () => os.availableParallelism?.() ?? os.cpus().length,
  };
}
