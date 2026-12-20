#!/usr/bin/env node
// xmbl-node daemon — the runnable form of @xmbl/core. `npx xmbl-node start --config <path>` boots XMBLCore
// with every protocol module wired (identity, networking, cubic-ledger, state-machine, consensus,
// storage-compute) and exposes the control socket + metrics endpoint a supervisor talks to.
//
// This is the SAME daemon the handoff coordinators supervise; it ships here so a deployment can depend
// on the published package instead of vendoring a copy of core/ that drifts from it.
//
// Lifecycle around XMBLCore (core/index.js), driven by the node config
// (core/node-config.js, A5a):
//   node node.js start  --config <path>   boot XMBLCore, write pidfile + status
//   node node.js stop   --config <path>   SIGTERM the running node, wait for exit 0
//   node node.js status --config <path>   report liveness + peer id from disk
//
// `start` runs the node in the FOREGROUND: the process it launches IS the node a
// coordinator supervises. `stop`/`status` are separate short-lived invocations
// that act on the running node via its pidfile.
//
// Scope (A5b): lifecycle only. Role flags are passed through and recorded, not
// used to gate subsystems (that is group-E).
//
// Identity (A5e): the node loads a STABLE identity from the C1 keystore at
// `config.identity_path` on start (create-once if absent, 0600) and hands it to
// XMBLCore BEFORE boot, so restarts keep the same xmbl `address` instead of
// minting a fresh XMBLCore identity each time. D3 (submit_tx from the node wallet)
// and E1 (validation tasks assigned to the submitting identity) require this
// stability. NOTE: this binds the xmbl `address` (the wallet/signing identity);
// the libp2p `peer_id` is xn's own key and is NOT persisted here — see
// scripts/node-identity-check.mjs and the A5e submission note.
import fs from 'fs';
import path from 'path';
import { spawn } from 'child_process';
import net from 'net';
import { fileURLToPath } from 'url';
import { loadConfig } from '../node-config.js';
import { modulesCommand } from '../modules.js';
import { STORE_FAULT_EXIT_CODE } from '@xmbl/cubic-ledger';
import { fetchLatestVersion, otaDecision, installRootOf, updateCommand, otaRestartMode, respawnArgv, respawnEnv, OTA_EXIT_CODE, DEFAULT_RELEASE_URL,
  PeerReleaseTrigger, installedVersions, acquireInstallLock, installPreflight, guardFloodsub, XMBL_PACKAGES } from '../release.js';
import { ensureIdentityAtPath, loadIdentityAtPath } from '@xmbl/identity';
import { loadOrCreatePeerKey } from '@xmbl/networking';
import { installTimestampedLogging, installExitMarkers } from '../lifecycle-log.js';   // B5: every line stamped, every exit marked
// NOTE: XMBLCore is imported lazily inside `start` only. Importing core/index.js
// pulls in xvsm/xpc/xsc, which print startup banners at module-load time — that
// would pollute the machine-readable stdout of `status`/`stop`, which are pure
// filesystem operations and must not boot the core stack.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const CORE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CORE_VERSION = JSON.parse(fs.readFileSync(path.join(CORE_DIR, 'package.json'), 'utf8')).version;

// ─── OVER-THE-AIR UPDATE + SUSPENSION (operator, 2026-09-16; 2026-10-11) ────────────────────────────────────
// Every change rolls out to every node; a node must PROVE it runs the latest version or be SUSPENDED until it
// is updated; updates happen automatically, and they are NOT OPT-IN: a running node is updated, full stop.
//
// WHEN A NODE LOOKS. Two triggers, one check:
//   - its own poll, every XMBL_OTA_CHECK_MS (default 2 min, at least 1 min, ±20% so a fleet does not ask in
//     step; first look 5 s after boot) — so no other node, coordinator or broker is needed for it to update;
//   - GOSSIP: every presence carries the sender's version (core/index.js), and a peer on a newer one makes this
//     node look NOW (PeerReleaseTrigger, release.js: at once, then backing off while the claim goes unconfirmed).
//     The first node to see a release tells the mesh, and the mesh updates in seconds, not on N separate polls.
// WHAT IT BELIEVES. Only the release source (XMBL_RELEASE_URL, default the npm dist-tags of @xmbl/core): a
// peer's claim is a reason to look, never the version installed. Off the 0.1.x track, or unreachable, is unknown,
// and unknown is never behind — a node is not suspended for the network's fault.
// WHAT IT DOES WHEN BEHIND. SUSPEND first (no submits, anchors, validations or seals on stale code; reads and
// the control socket stay up), then install — the coordinator's exact command, all eight packages pinned
// (updateCommand) — in the install that owns this core (XMBL_INSTALL_DIR overrides), holding the install lock,
// verifies the tree, applies the floodsub cleanup guard the coordinator would (release.js guardFloodsub), then
// RESTART onto the new code: exit OTA_EXIT_CODE (75) to a supervisor that still owns this node, or respawn.
// A node a handoff coordinator owns shares its install root with that coordinator, which runs the same install
// when the broker declares the release; the node gives it XMBL_OTA_GRACE_MS (default 2 min) from the moment it
// knew, and then does it itself — on-disk tree already current means restart only — so a dead coordinator or
// broker delays an update by the grace and never stops it.
// XMBL_OTA=0 is honoured only in a source checkout, which has no install root and only suspends (git updates
// it). The version proof (`status.build`, the signed `chain` claim) is reported regardless.
const jitter = (ms) => Math.round(ms * (0.8 + 0.4 * Math.random()));
const floodsubGuard = (root) => {
  try {
    const g = guardFloodsub(root);
    if (g.sites) console.log(`xmbl-node: floodsub cleanup guard applied — ${g.sites} abort site(s) wrapped in ${root}`);
    else if (g.files && !g.already) console.warn(`xmbl-node: floodsub abort pattern not found in ${root} — NOT guarded; peer churn may end the process`);
  } catch (e) { console.warn(`xmbl-node: floodsub guard not applied (${e.message})`); }
};
function startOta({ core, flags, shutdown }) {
  const installRoot = process.env.XMBL_INSTALL_DIR || installRootOf(CORE_DIR);
  if (process.env.XMBL_OTA === '0') {
    if (!installRoot) { core.ota = { enabled: false, running: CORE_VERSION }; return null; }
    console.warn(`xmbl-node: XMBL_OTA=0 ignored — an installed node is always updated over the air (install root ${installRoot})`);
  }
  const url = process.env.XMBL_RELEASE_URL || DEFAULT_RELEASE_URL;
  const every = Math.max(60_000, Number(process.env.XMBL_OTA_CHECK_MS) || 120_000);
  const graceMs = Math.max(0, Number(process.env.XMBL_OTA_GRACE_MS ?? 120_000) || 0);
  const coordinatorOwned = () => !!flags.ppid && restartMode(flags) === 'exit';
  if (installRoot) floodsubGuard(installRoot);   // a tree some earlier install left unguarded
  const trigger = new PeerReleaseTrigger({ running: CORE_VERSION, minMs: 15_000, maxMs: every });
  core.ota = { enabled: true, url, every_ms: every, grace_ms: graceMs, running: CORE_VERSION, latest: null, checked_at: null, behind: false,
               install_root: installRoot, updating: false, waiting: null, peer_release: null, last_error: null,
               get supervised() { return restartMode(flags) === 'exit'; } };   // as of now — a detach changes it
  let behindSince = 0;
  // One look at the release source; returns how soon to look again when that should be sooner than the poll.
  const check = async () => {
    let latest = null;
    try { latest = await fetchLatestVersion(url); core.ota.last_error = null; }
    catch (e) { core.ota.last_error = e.message; }
    trigger.settle(latest);
    core.ota.checked_at = new Date().toISOString();
    const d = otaDecision({ running: CORE_VERSION, latest });
    core.ota.latest = d.latest;
    core.ota.behind = d.behind;
    if (!d.behind) {
      behindSince = 0; core.ota.waiting = null;
      if (core.suspended && core.suspended.reason === 'version_behind') { core.resume(); console.log(`xmbl-node: RESUMED — ${d.reason}`); }
      return null;
    }
    latest = d.latest;
    if (!core.suspended || core.suspended.reason !== 'version_behind') {
      core.suspend({ reason: 'version_behind', detail: d.reason, running: CORE_VERSION, latest });
      console.warn(`xmbl-node: SUSPENDED — ${d.reason}; updating over the air`);
    }
    if (!installRoot) {
      core.ota.last_error = 'source checkout: no install root — update it with git and restart';
      console.warn(`xmbl-node: ${core.ota.last_error}`);
      return null;
    }
    if (!behindSince) behindSince = Date.now();
    const onDisk = () => { const have = installedVersions(installRoot); return XMBL_PACKAGES.every((n) => have[n] === latest); };
    if (coordinatorOwned() && !onDisk()) {
      const left = graceMs - (Date.now() - behindSince);
      if (left > 0) {
        core.ota.waiting = `coordinator install of ${latest}, ${Math.ceil(left / 1000)} s left`;
        console.log(`xmbl-node: ${latest} is out — leaving the install to the coordinator for ${Math.ceil(left / 1000)} s, then doing it here`);
        return Math.min(left + 1000, 15_000);
      }
    }
    core.ota.waiting = null; core.ota.updating = true;
    try {
      if (!onDisk()) {
        // Room first (installPreflight): a full disk is refused here with its numbers, and looked at again in 60 s.
        const room = installPreflight(installRoot);
        core.ota.preflight = room;
        if (!room.ok) {
          core.ota.last_error = `not installing ${latest}: ${room.reason}`;
          console.error(`xmbl-node: ${core.ota.last_error} — still suspended, looking again in 60 s`);
          return 60_000;
        }
        const lock = acquireInstallLock(installRoot, { version: latest });
        if (!lock) {
          core.ota.waiting = `another install holds ${installRoot}`;
          console.log(`xmbl-node: another install holds ${installRoot} — looking again in 15 s`);
          return 15_000;
        }
        try {
          const { cmd, args } = updateCommand(latest);
          console.log(`xmbl-node: ${cmd} ${args.join(' ')} (in ${installRoot}; ${room.free_mb ?? '?'} MB free, ${room.mem_available_mb ?? '?'} MB memory available)`);
          const r = await new Promise((resolve) => {
            const p = spawn(cmd, args, { cwd: installRoot, stdio: 'inherit' });
            p.on('error', (e) => resolve({ error: e.message }));
            p.on('exit', (code, signal) => resolve({ code, signal }));
          });
          if (r.error || r.code !== 0) {
            core.ota.last_error = `${cmd} ${args.join(' ')}: ${r.error || `exit ${r.code ?? r.signal}`}`;
            console.error(`xmbl-node: OTA update FAILED — ${core.ota.last_error}; still suspended, retrying in 60 s`);
            return 60_000;
          }
        } finally { lock.release(); }
        // The tree, not the exit code: npm exits 0 on an install that nested a package instead of replacing it.
        if (!onDisk()) {
          const have = installedVersions(installRoot);
          core.ota.last_error = `install did not land ${latest}: ${XMBL_PACKAGES.filter((n) => have[n] !== latest).map((n) => `${n} ${have[n] || 'absent'}`).join(', ')}`;
          console.error(`xmbl-node: ${core.ota.last_error} — still suspended, retrying in 60 s`);
          return 60_000;
        }
      } else console.log(`xmbl-node: @xmbl/*@${latest} is already on disk in ${installRoot} — restarting onto it`);
      floodsubGuard(installRoot);
      // Decided NOW, not at boot: a coordinator that spawned this node may have detached it and gone since.
      const mode = restartMode(flags);
      console.log(`xmbl-node: updated to @xmbl/core@${latest} — restarting onto it (${mode === 'exit' ? `exit ${OTA_EXIT_CODE}` : `respawn — no supervisor owns this node (ppid ${process.ppid}${flags.ppid ? `, launcher ${flags.ppid}${detached ? ', detached' : ''}` : ''})`})`);
      await shutdown('ota-update', { exitCode: mode === 'exit' ? OTA_EXIT_CODE : 0, respawn: mode === 'respawn' });
      return null;
    } finally { core.ota.updating = false; }
  };
  let timer = null, inFlight = false;
  const schedule = (ms) => { clearTimeout(timer); timer = setTimeout(() => { run(); }, ms); timer.unref?.(); };
  const run = async () => {
    if (inFlight) return;
    inFlight = true;
    let next = jitter(every);
    try { const soon = await check(); if (soon) next = Math.min(next, soon); }
    catch (e) { core.ota.last_error = e.message; }
    finally { inFlight = false; }
    schedule(next);
  };
  // A peer runs, or has seen, a newer version: look now (bounded by the trigger), whatever the poll says.
  core.onPeerRelease = (v, from) => {
    if (!trigger.offer(v)) return;
    core.ota.peer_release = { version: v, from, at: new Date().toISOString() };
    console.log(`xmbl-node: peer ${String(from).slice(0, 16)} is on ${v} — checking the release source now`);
    run();
  };
  schedule(5000);
  return { check: run, trigger };
}

// ─── THE UPDATER MUST NOT LIVE BEHIND THE THING THAT BREAKS ─────────────────────────────────────────────────
//
// ⛔ A NODE THAT CANNOT BOOT COULD NOT UPDATE ITSELF OUT OF IT, AND THAT IS HOW BOXES DIE PERMANENTLY.
//
// startOta above is the whole update mechanism, and it is called at the END of cmdStart — after the config is
// read, after XMBLCore.start(), after the control socket is bound. Everything it rescues a node from, it can
// only rescue AFTER the node has successfully started. So the one failure it cannot cover is the one that
// matters most: a bad install that stops the node from starting at all. There the updater never runs, the
// supervisor crash-loops a few times and gives up, and the box is stranded on the broken version forever with
// no path back. Nothing on the box is wrong except the code, and the code is exactly what cannot be replaced.
//
// THIS IS NOT HYPOTHETICAL — it is what 0.1.18 shipped. @xmbl/core@0.1.18 declared "@xmbl/identity":"^0.1.12"
// while control-socket.js imported sealChainKey and SUPPORTED_CHAINS, which exist only from identity 0.1.18:
//
//   npm i @xmbl/core@0.1.18 @xmbl/identity@0.1.17
//   -> SyntaxError: does not provide an export named 'SUPPORTED_CHAINS'
//
// and control-socket.js was a STATIC import at the top of this file, so that error fired while this module was
// being LINKED. Not one statement of this daemon ran. No try/catch here could have caught it, because there
// was no execution to catch it in — which is why both servers are now imported lazily inside cmdStart, where a
// link error is an ordinary rejected promise. 0.1.19 fixed the ranges, but a fixed range is not a fix for the
// class: the next unbootable install would strand a box exactly the same way.
//
// So a boot failure now ASKS THE RELEASE SOURCE whether a newer version exists, and if one does, installs it
// and restarts onto it. The bet is narrow and correct: the most likely reason a node that worked yesterday
// will not boot today is the code it was last handed, and the fix for that is the next version. When there is
// no newer version the boot failure is real and is re-thrown unchanged — this never hides a genuine crash.
async function selfHealFromBadInstall(err, flags = {}) {
  const url = process.env.XMBL_RELEASE_URL || DEFAULT_RELEASE_URL;
  const installRoot = process.env.XMBL_INSTALL_DIR || installRootOf(CORE_DIR);
  console.error(`xmbl-node: BOOT FAILED on @xmbl/core@${CORE_VERSION} — ${err?.message || err}`);
  if (!installRoot) {
    console.error('xmbl-node: source checkout (no install root) — cannot self-update; fix it with git');
    return false;
  }
  let latest = null;
  try { latest = await fetchLatestVersion(url); }
  catch (e) { console.error(`xmbl-node: cannot reach the release source (${e.message}) — not self-healing`); return false; }
  const d = otaDecision({ running: CORE_VERSION, latest });
  if (!d.behind) {
    // The LATEST version is the one that will not boot. Updating would reinstall the same broken code, so say
    // what is actually wrong and let the failure stand — a crash-loop that reinstalls itself is worse than one
    // that stops and reports.
    console.error(`xmbl-node: already on the latest published version (${latest}) — this is a real boot failure, not a stale install`);
    return false;
  }
  const { cmd, args } = updateCommand(latest);
  const room = installPreflight(installRoot);
  if (!room.ok) { console.error(`xmbl-node: not self-healing to ${latest}: ${room.reason} — the next start looks again`); return false; }
  const lock = acquireInstallLock(installRoot, { version: latest });
  if (!lock) { console.error(`xmbl-node: another install holds ${installRoot} — not self-healing now; the next start looks again`); return false; }
  console.error(`xmbl-node: a newer version exists (${CORE_VERSION} -> ${latest}) — self-healing: ${cmd} ${args.join(' ')} (in ${installRoot})`);
  const r = await new Promise((resolve) => {
    const p = spawn(cmd, args, { cwd: installRoot, stdio: 'inherit' });
    p.on('error', (e) => resolve({ error: e.message }));
    p.on('exit', (code, signal) => resolve({ code, signal }));
  }).finally(() => lock.release());
  floodsubGuard(installRoot);
  if (r.error || r.code !== 0) {
    console.error(`xmbl-node: self-heal install FAILED — ${r.error || `exit ${r.code ?? r.signal}`}`);
    return false;
  }
  // Nothing was constructed, so there is nothing to release: no pidfile, no socket, no machine lock, no open
  // store. A plain exit is the clean handoff back to the supervisor.
  const mode = restartMode(flags);
  console.error(`xmbl-node: installed @xmbl/core@${latest} — restarting onto it (${mode === 'exit' ? `exit ${OTA_EXIT_CODE}` : 'respawn'})`);
  if (mode === 'exit') process.exit(OTA_EXIT_CODE);
  const child = spawn(process.execPath, respawnArgv(process.argv.slice(1)), { detached: true, stdio: 'inherit', env: respawnEnv(process.env) });
  child.unref();
  console.error(`xmbl-node: respawned as pid ${child.pid} on the updated code`);
  process.exit(0);
}

function parseArgs(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const name = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) flags[name] = argv[++i];
      else flags[name] = true;
    } else pos.push(a);
  }
  return { command: pos[0], flags };
}

const pidFile = (dataDir) => path.join(dataDir, 'node.pid');
const statusFile = (dataDir) => path.join(dataDir, 'node.status.json');
const sockFile = (dataDir) => path.join(dataDir, 'node.sock');

// One request/reply over the running node's control socket (newline-delimited JSON).
function controlRequest(sockPath, req, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const c = net.connect(sockPath);
    let buf = '';
    const t = setTimeout(() => { c.destroy(); reject(new Error(`no answer from ${sockPath} in ${timeoutMs} ms`)); }, timeoutMs);
    c.on('connect', () => c.write(JSON.stringify(req) + '\n'));
    c.on('data', (d) => {
      buf += d;
      const i = buf.indexOf('\n');
      if (i >= 0) { clearTimeout(t); c.end(); try { resolve(JSON.parse(buf.slice(0, i))); } catch (e) { reject(e); } }
    });
    c.on('error', (e) => { clearTimeout(t); reject(new Error(`node not reachable at ${sockPath}: ${e.code || e.message}`)); });
  });
}

function readPid(dataDir) {
  try {
    const pid = parseInt(fs.readFileSync(pidFile(dataDir), 'utf8').trim(), 10);
    return Number.isInteger(pid) ? pid : null;
  } catch {
    return null;
  }
}

// process.kill(pid, 0) throws ESRCH if the process is gone, EPERM if it exists
// but we can't signal it (still "alive").
function isAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

// Map the node config (A5a shape) onto the XMBLCore/app config shape.
function toCoreConfig(cfg, dataDir) {
  return {
    // peerCache: the peers this node has connected to, kept in its own data_dir and dialled on boot alongside the
    // bootstrap_peers addresses, none of them first (@xmbl/networking discovery.js join) — so after its first join
    // no single box, and no broker, is load-bearing for this node again.
    network: { addresses: cfg.listen_addrs, bootstrap: cfg.bootstrap_peers, announce: cfg.announce_addrs || [], peerCache: path.join(dataDir, 'known-peers.json'),
      ...(cfg.dial_timeout_ms > 0 ? { dialTimeoutMs: cfg.dial_timeout_ms } : {}) },
    ledger: { dbPath: path.join(dataDir, 'ledger') },
    stateMachine: { dbPath: path.join(dataDir, 'xvsm'), totalShards: 4 },
    consensus: { dbPath: path.join(dataDir, 'xpc') },
    // roles.storage → StorageNode.acceptPeerPuts (XMBLCore); failure_domain → shard placement spread.
    storage: { dbPath: path.join(dataDir, 'storage'), capacity: cfg.resource_caps.disk_mb * 1024 * 1024, failureDomain: cfg.failure_domain || undefined,
      ...(cfg.storage_writers?.length ? { writers: cfg.storage_writers } : {}) },
    // E3: this node's own compute-job caps (A5a resource_caps), read by
    // XMBLCore.start() when constructing the opt-in ComputeNode.
    compute: { cpuMs: cfg.resource_caps.compute_cpu_ms, memMb: cfg.resource_caps.compute_mem_mb,
      ...(cfg.compute_slots?.slot_mem_mb > 0 ? { slots: {
        slotMemMb: cfg.compute_slots.slot_mem_mb, slotCpus: cfg.compute_slots.slot_cpus, reserveMemMb: cfg.compute_slots.reserve_mem_mb,
        reserveCpus: cfg.compute_slots.reserve_cpus, maxSlots: cfg.compute_slots.max_slots > 0 ? cfg.compute_slots.max_slots : Infinity,
        maxTtlMs: cfg.compute_slots.max_ttl_ms, failureDomain: cfg.failure_domain || null,
        ...(cfg.compute_lessees?.length ? { lessees: cfg.compute_lessees } : {}) } } : {}) },
    logging: { level: 'info' },
    // group-E role opt-ins (E1's validate worker reads roles.validate, E3's
    // compute worker reads roles.compute; see XMBLCore.start()). A5b left these
    // passed-through/recorded only — this is group-E actually gating subsystems
    // on them.
    roles: cfg.roles,
  };
}

// Set by the `--ppid` watch below when one is armed; called by the control socket's `detach` op. Null
// when no watch exists (a pm2/systemd-managed node), which the op reports accurately rather than faking.
let detachPpidWatch = null;
let detached = false;
const restartMode = (flags) => otaRestartMode({ watchPpid: flags.ppid ? Number(flags.ppid) : 0, ppid: process.ppid, detached, envSupervised: process.env.XMBL_SUPERVISED === '1' });

async function cmdStart(cfgPath, flags = {}) {
  // B5 — installed FIRST, before anything can log or die, so a node that fails during boot still says so.
  // Only on the start path: `xmbl-node status` prints JSON the coordinator parses and must stay unprefixed.
  installTimestampedLogging(console);
  installExitMarkers();
  const startTime = Date.now(); // for the metrics uptime counter
  const cfg = loadConfig(cfgPath);
  const dataDir = path.resolve(cfg.data_dir);
  fs.mkdirSync(dataDir, { recursive: true });

  const existing = readPid(dataDir);
  if (existing && isAlive(existing)) {
    console.error(`xmbl-node already running (pid ${existing})`);
    process.exit(1);
  }
  if (existing) fs.rmSync(pidFile(dataDir), { force: true }); // stale pidfile

  // ONE NODE PER MACHINE. The guard above is per-DATA_DIR, so two nodes with different data dirs both passed
  // it and both ran on the same box. That is not a supported topology and it does not fail cleanly: the second
  // node's WebTorrent conn-pool binds the same fixed UTP port and, before that transport learned to degrade,
  // took the whole daemon down with an unhandled EADDRINUSE mid-boot; two nodes also share one machine's
  // libp2p mDNS view and mint two identities that look like a mesh while sharing one failure domain.
  // A TESTNET WANTS REAL NODES ON REAL ADDRESSES: run each one in its own container (Apple `container`, one
  // IP per node on 192.168.64.0/24 — see scripts/xmbl-mesh/container-testnet.mjs). A container is a separate
  // machine for this purpose and gets its own lock, so the rule and the testnet do not conflict.
  // Set XMBL_ALLOW_COLOCATED_NODES=1 only to deliberately reproduce the co-location failure.
  const MACHINE_LOCK = process.env.XMBL_MACHINE_LOCK || '/var/tmp/xmbl-node.machine.lock';
  let machineLockHeld = false;
  if (process.env.XMBL_ALLOW_COLOCATED_NODES !== '1') {
    for (let attempt = 0; attempt < 2 && !machineLockHeld; attempt++) {
      try {
        // wx is an ATOMIC create-or-fail — two racing starts cannot both win it.
        fs.writeFileSync(MACHINE_LOCK, JSON.stringify({ pid: process.pid, data_dir: dataDir, at: new Date().toISOString() }), { flag: 'wx' });
        machineLockHeld = true;
      } catch (e) {
        if (e.code !== 'EEXIST') { console.warn(`xmbl-node: could not take the machine lock at ${MACHINE_LOCK} (${e.code}) — continuing`); break; }
        let held = null;
        try { held = JSON.parse(fs.readFileSync(MACHINE_LOCK, 'utf8')); } catch { /* unreadable ⇒ treat as stale */ }
        if (held && held.pid && isAlive(held.pid)) {
          console.error(`xmbl-node: another node is ALREADY RUNNING ON THIS MACHINE (pid ${held.pid}, data_dir ${held.data_dir}).`);
          console.error('One node per machine. For a multi-node testnet give each node its own container/IP:');
          console.error('  node scripts/xmbl-mesh/container-testnet.mjs up --nodes 3');
          process.exit(1);
        }
        fs.rmSync(MACHINE_LOCK, { force: true });   // the holder is gone — its lock is stale
      }
    }
  }
  const releaseMachineLock = () => {
    if (!machineLockHeld) return;
    // Only remove a lock that is still OURS — never another node's, if ours was reaped and replaced.
    try { const h = JSON.parse(fs.readFileSync(MACHINE_LOCK, 'utf8')); if (h.pid !== process.pid) return; } catch { return; }
    try { fs.rmSync(MACHINE_LOCK, { force: true }); } catch { /* best effort */ }
  };
  process.on('exit', releaseMachineLock);

  const { XMBLCore } = await import('../index.js'); // lazy: see top-of-file note
  const coreCfg = toCoreConfig(cfg, dataDir);

  // A5f: persist xn's libp2p key next to the C1 keystore (0600) so the node's
  // peer_id is STABLE across restarts — the libp2p analog of A5e's stable address.
  // Create-once if absent, load if present, then hand it to XNNode via
  // config.network BEFORE core.start() constructs libp2p (else it mints a fresh
  // peer_id each boot). D3/E1 (validation tasks keyed to a stable node) and a
  // published multiaddr (which embeds its peer_id) in other nodes' bootstrap_peers require this.
  const peerKeyPath = path.join(path.dirname(cfg.identity_path), 'libp2p-peer.key');
  const peerKeyInfo = await loadOrCreatePeerKey(peerKeyPath);
  coreCfg.network.privateKey = peerKeyInfo.privateKey;
  const core = new XMBLCore(coreCfg);

  // A5e: bind a STABLE node identity from the C1 keystore at cfg.identity_path
  // BEFORE start(). loadConfig has already rejected a missing/empty identity_path,
  // so there is no silent-mint fallback: create-once (0600) if the keystore file is
  // absent, load it if present, then hand it to XMBLCore (which skips its own
  // fresh-mint because xid is now set).
  const idInfo = await ensureIdentityAtPath(cfg.identity_path);
  const identity = await loadIdentityAtPath(cfg.identity_path);
  core.setIdentity(identity);

  await core.start();

  // start() opens no LevelDB (level is lazy). Open the ledger and write a boot
  // marker so the database is genuinely exercised — otherwise a stop/restart
  // cycle would flush and reopen nothing and prove nothing about integrity.
  await core.xclt.db.open();
  const peerId = core.xn.getPeerId() ? core.xn.getPeerId().toString() : null;
  await core.xclt.db.put(
    'node:boot',
    JSON.stringify({ peer_id: peerId, at: new Date().toISOString() }),
  );

  // Health + metrics endpoint (A5d): loopback-only HTTP, OS-assigned port. The
  // port is published in node.status.json + the control-socket status so the
  // coordinator can discover it without a fixed port or a config change.
  // LAZY, like XMBLCore above and for a HARDER reason than banner noise: a STATIC import of these two is
  // resolved when this file is linked, so a broken export in either one kills the daemon before its first
  // statement runs — including the self-heal in main(). See the note on selfHealFromBadInstall.
  const { createMetricsServer } = await import('../metrics-server.js');
  const { createControlServer } = await import('../control-socket.js');
  const metrics = await createMetricsServer({ core, port: 0, startTime });
  const metricsUrl = `http://127.0.0.1:${metrics.port}/`;

  fs.writeFileSync(pidFile(dataDir), String(process.pid), { mode: 0o644 });
  const status = {
    pid: process.pid,
    peer_id: peerId,
    address: core.xid ? core.xid.address : null,
    roles: cfg.roles,
    listen_addrs: cfg.listen_addrs,
    metrics_url: metricsUrl,
    started_at: new Date().toISOString(),
  };
  fs.writeFileSync(statusFile(dataDir), JSON.stringify(status, null, 2), { mode: 0o644 });

  // Local control socket (A5c): how the coordinator talks to this running node.
  const sockPath = sockFile(dataDir);
  const server = await createControlServer({
    core,
    config: cfg,
    sockPath,
    statusSnapshot: () => ({
      pid: process.pid,
      peer_id: peerId,
      address: core.xid ? core.xid.address : null,
      roles: cfg.roles,
      listen_addrs: cfg.listen_addrs,
      metrics_url: metricsUrl,
      started_at: status.started_at,
      // Rides the ALREADY-POLLED status op (broker calls nodeStatus() on every /xmbl/status; no new
      // round-trip, not gated behind the slower `chain` O(blocks) scan) — same in-memory ring the
      // dedicated `validations` op also serves, just cheaply duplicated onto the hot path too.
      validations: (core.recentValidations || []).slice().reverse(),
    }),
    // `detach` op plumbing — see the ppid watch in this file. Returns a truthful shape in all three
    // states so a coordinator can decide whether restarting is safe: watch armed (detaches), no watch
    // armed (nothing to do — pm2/systemd owns this node), already detached (idempotent).
    detachPpidWatch: () => {
      if (detached) return { ok: true, already: true };
      if (!detachPpidWatch) return { ok: true, armed: false };
      return { ok: true, armed: true, ...detachPpidWatch() };
    },
  });
  console.log(
    `xmbl-node started pid=${process.pid} address=${core.xid ? core.xid.address : null}` +
      ` (identity ${idInfo.created ? 'created' : 'loaded'} at ${idInfo.path}) peer=${peerId} sock=${sockPath} metrics=${metricsUrl}`,
  );

  // Keep the process alive even if no networking role holds the loop open, and
  // shut down cleanly on signal: close the control socket, flush every LevelDB
  // (core.stop), then remove the pidfile/status/sock and exit 0.
  const keepAlive = setInterval(() => {}, 1 << 30);
  let shuttingDown = false;
  const shutdown = async (sig, opts = {}) => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(keepAlive);
    try {
      // server.close() only calls back once EVERY connection has ended, and the `subscribe` op holds its
      // connection open forever by design. So one attached subscriber — e.g. the coordinator's message relay,
      // still attached when the coordinator itself died — made SIGTERM hang here indefinitely: the node stopped
      // shutting down and had to be SIGKILLed, which is how a node ends up orphaned with a stale pidfile.
      // Drop the connections first, then close. (closeAllConnections: Node >=18.2; optional-called for older.)
      server.closeAllConnections?.();
      await Promise.race([
        new Promise((r) => server.close(r)),
        new Promise((r) => setTimeout(r, 5000).unref?.()),
      ]);
    } catch { /* already closed */ }
    try {
      await new Promise((r) => metrics.server.close(r));
    } catch { /* already closed */ }
    try {
      await core.stop();
    } catch (e) {
      console.error(`xmbl-node shutdown error: ${e.message}`);
    }
    fs.rmSync(pidFile(dataDir), { force: true });
    fs.rmSync(statusFile(dataDir), { force: true });
    fs.rmSync(sockPath, { force: true });
    releaseMachineLock();
    console.log(`xmbl-node stopped (${sig})`);
    // OTA restart without a supervisor: everything above has been released (pidfile, socket, machine lock,
    // stores flushed), so the replacement boots onto the updated install without a race.
    if (opts.respawn) {
      const child = spawn(process.execPath, respawnArgv(process.argv.slice(1)), { detached: true, stdio: 'inherit', env: respawnEnv(process.env) });
      child.unref();
      console.log(`xmbl-node: respawned as pid ${child.pid} on the updated code`);
    }
    process.exit(opts.exitCode ?? 0);
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  // A LEDGER STORE FAULT STOPS THE PROCESS (0.1.31). LevelDB refuses every later write once it has hit an IO
  // error (a full disk, a failed fsync), and every ledger call site catches that as "in-memory fallback": the node
  // kept answering and persisted nothing (MEASURED 2026-11-13, operator's MacBook, 11 GB ledger, full disk).
  // Exit EX_IOERR so the supervisor reopens the store; the reopen clears the error and deletes orphaned files.
  core.xclt?.on?.('store:fault', (f) => {
    console.error(`xmbl-node: ledger store fault (${f.code || 'no code'}: ${f.message}) — exiting ${STORE_FAULT_EXIT_CODE} so the supervisor reopens the store`);
    shutdown('store-fault', { exitCode: STORE_FAULT_EXIT_CODE });
  });

  // Version proof + suspension + OTA — see startOta above.
  startOta({ core, flags, shutdown });

  // A node nobody hands the canonical set to fetches it and rebuilds itself — see canonical-feed.js.
  try {
    const { startCanonicalSelfFeed } = await import('../canonical-feed.js');
    startCanonicalSelfFeed({ core, callOp: server.localOp });
  } catch (e) { console.warn(`xmbl-node: canonical self-feed not started (${e.message})`); }

  // B2b: LIFECYCLE COUPLING — no orphans. A coordinator spawns this node as a plain
  // (non-detached) child, but an ungraceful coordinator death (SIGKILL, crash) does NOT
  // propagate to a non-detached child on POSIX — the node would keep running with no
  // supervisor left to talk to it. `--ppid <pid>` (same shape as client/tunnel_agent.mjs's
  // WATCH_PPID) has this node poll its launcher's pid and self-shutdown the moment it's
  // gone, instead of relying on the coordinator to always exit cleanly.
  //
  // advisor finding (PID-REUSE hole, folded per handoff-claude's fold-now decision): isAlive(pid)
  // is process.kill(pid,0), which only asks "does SOME process have this pid" — if the coordinator
  // dies and the OS reuses its pid for an unrelated process before the next 3s poll, isAlive stays
  // true FOREVER and this node never notices — a permanent orphan, exactly what B2b exists to
  // prevent. process.ppid is reuse-safe: this node is a DIRECT child (spawn detached:false), so
  // process.ppid === watchPpid at start; the moment the real parent dies the OS reparents this
  // process (process.ppid becomes 1 or a subreaper), which is instant and cannot be faked by pid
  // reuse — it reflects who ACTUALLY owns this process right now, not "does a pid exist". Checked
  // first (belt-and-suspenders): isAlive stays as the fallback for platforms/cases where reparenting
  // doesn't apply.
  const watchPpid = flags.ppid ? Number(flags.ppid) : 0;
  if (watchPpid) {
    const ppidCheck = setInterval(() => {
      if (process.ppid !== watchPpid || !isAlive(watchPpid)) {
        clearInterval(ppidCheck);
        console.log(`xmbl-node: launcher pid ${watchPpid} is gone — shutting down (no orphan)`);
        shutdown('parent-death');
      }
    }, 3000);
    ppidCheck.unref?.(); // never itself the reason the process stays alive
    // DETACH (control socket `detach` op) — how a coordinator RELOADS without forking the chain.
    //
    // The watch above is correct for a coordinator that DIES, and fatal for one that RESTARTS: this node
    // is a lead in the sealing mesh, seal_quorum derives from live_lead_count, and a lead that vanishes
    // mid-round is the self-sealing divergence in docs/xmbl-node-hotreload-design.md. Reparenting fires
    // instantly and cannot be re-pointed after the fact, so a coordinator that re-execs kills its own
    // node every time — which would make auto-update strictly worse than updating by hand.
    //
    // So the coordinator announces the restart FIRST: `detach` cancels the watch, the coordinator exits,
    // this node keeps running and holding its quorum position, and the replacement coordinator ADOPTS it
    // (startXmblNode's `status` probe already returns 'already running' and declines to spawn a second).
    // Deliberately one-way and un-armable: a node told to survive one restart must never silently
    // re-arm against a pid that no longer means anything.
    detachPpidWatch = () => {
      clearInterval(ppidCheck);
      detached = true;
      console.log(`xmbl-node: ppid watch DETACHED (was pid ${watchPpid}) — surviving a coordinator restart`);
      return { was: watchPpid };
    };
  }
}

async function cmdStop(cfgPath) {
  const cfg = loadConfig(cfgPath);
  const dataDir = path.resolve(cfg.data_dir);
  const pid = readPid(dataDir);
  if (!pid || !isAlive(pid)) {
    if (pid) fs.rmSync(pidFile(dataDir), { force: true }); // clear stale pidfile
    console.error('xmbl-node not running');
    process.exit(1);
  }
  process.kill(pid, 'SIGTERM');
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline && isAlive(pid)) await sleep(100);
  if (isAlive(pid)) {
    console.error(`xmbl-node (pid ${pid}) did not stop within 15s`);
    process.exit(1);
  }
  console.log(`xmbl-node stopped (pid ${pid})`);
}

function cmdStatus(cfgPath) {
  const cfg = loadConfig(cfgPath);
  const dataDir = path.resolve(cfg.data_dir);
  const pid = readPid(dataDir);
  if (!pid) {
    console.log(JSON.stringify({ running: false, reason: 'no pidfile' }));
    return;
  }
  if (!isAlive(pid)) {
    console.log(JSON.stringify({ running: false, reason: 'stale pidfile', pid }));
    return;
  }
  let status = {};
  try {
    status = JSON.parse(fs.readFileSync(statusFile(dataDir), 'utf8'));
  } catch {
    /* status file may lag pidfile by a moment */
  }
  console.log(JSON.stringify({ running: true, ...status }, null, 2));
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  const cfgPath = flags.config || './config.node.json';
  switch (command) {
    case 'start':
      // The boot is the only path with a self-heal, because it is the only one whose failure strands the box:
      // `stop` and `status` are filesystem reads that a supervisor repeats harmlessly. selfHealFromBadInstall
      // either exits the process onto a newer version or returns false, in which case the original error is
      // re-thrown untouched and main()'s handler reports it exactly as before.
      try {
        await cmdStart(cfgPath, flags);
      } catch (e) {
        await selfHealFromBadInstall(e, flags);
        throw e;
      }
      break;
    case 'stop':
      await cmdStop(cfgPath);
      break;
    case 'status':
      cmdStatus(cfgPath);
      break;
    case 'modules': {
      // Which xmbl modules this node enables (core/modules.js). status asks the RUNNING node over its socket.
      const args = process.argv.slice(3).filter((a, i, all) => a !== '--config' && all[i - 1] !== '--config');
      const callOp = async (req) => {
        const cfg = loadConfig(cfgPath);
        return controlRequest(sockFile(path.resolve(cfg.data_dir)), req);
      };
      const { code, out } = await modulesCommand(args, { configPath: cfgPath, callOp });
      (code ? console.error : console.log)(out);
      process.exit(code);
    }
    default:
      console.error('usage: xmbl-node <start|stop|status|modules> [--config <path>]');
      process.exit(1);
  }
}

main().catch((e) => {
  console.error(`xmbl-node: ${e.message}`);
  process.exit(1);
});
