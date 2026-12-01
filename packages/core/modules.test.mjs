// MODULE MANAGER, BY OUTCOME. Every claim is checked on what exists afterwards: the config file on disk after an
// `xmbl-node modules` edit, and the runtime objects of a REAL XMBLCore booted from that file's roles — never the
// manager's own return value alone. Then `xmbl-node modules status` asks a running node over its control socket.
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { XMBLCore } from './index.js';
import { createControlServer } from './control-socket.js';
import { XMBL_MODULES, listModules, enableModule, disableModule, checkModules, moduleStatus } from './modules.js';
import { loadConfig } from './node-config.js';

process.env.XMBL_MDNS = '0';
process.env.XMBL_RELAY_SERVER = '';   // neither forced on nor off: roles.relay decides
const HERE = dirname(fileURLToPath(import.meta.url));
const BIN = join(HERE, 'bin', 'xmbl-node.js');
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n); } };
const throws = (f, re) => { try { f(); return false; } catch (e) { return re.test(e.message); } };
const dir = mkdtempSync(join(tmpdir(), 'xmbl-modules-'));
const cfgPath = join(dir, 'config.node.json');
const cli = (...args) => {
  const r = spawnSync(process.execPath, [BIN, 'modules', ...args, '--config', cfgPath], { encoding: 'utf8', env: { ...process.env } });
  return { code: r.status, out: (r.stdout + r.stderr).trim() };
};
const disk = () => JSON.parse(readFileSync(cfgPath, 'utf8'));

// ── 1. the manifest ──
const names = XMBL_MODULES.map((m) => m.name);
ok('manifest: one entry per node-config role, each optional module names its role',
  ['validate', 'storage', 'compute', 'relay', 'lead', 'contracts'].every((r) => XMBL_MODULES.some((m) => m.role === r)));
ok('manifest: base modules are the five protocol modules', XMBL_MODULES.filter((m) => m.kind === 'base').map((m) => m.name).join() === 'identity,networking,cubic-ledger,state-machine,consensus');
ok('manifest: module names are unique', new Set(names).size === names.length);

// ── 2. pure config edits ──
ok('list: a default config has every optional module off', listModules({}).filter((m) => m.kind === 'optional').every((m) => !m.enabled));
ok('enable contracts without compute is refused by name', throws(() => enableModule({}, 'contracts'), /requires compute/));
const both = enableModule({}, 'contracts', { withRequired: true });
ok('enable contracts --with-required turns on compute and contracts', both.config.roles.compute && both.config.roles.contracts && both.changed.join() === 'compute,contracts');
ok('disable compute while contracts is on is refused by name', throws(() => disableModule(both.config, 'compute'), /contracts requires it/));
ok('disabling a base module is refused', throws(() => disableModule({}, 'networking'), /base module/));
ok('an unknown module is refused with the known list', throws(() => enableModule({}, 'storag'), /unknown module "storag".*storage/));
ok('check: contracts without compute is reported', checkModules({ roles: { contracts: true } }).some((p) => /contracts requires compute/.test(p)));

// ── 3. the CLI edits the FILE, keeping the operator's other keys ──
writeFileSync(cfgPath, JSON.stringify({ identity_path: join(dir, 'id.json'), data_dir: join(dir, 'data'), listen_addrs: ['/ip4/127.0.0.1/tcp/0'], failure_domain: 'rack-a1', roles: { validate: false } }, null, 2));
let r = cli('enable', 'contracts');
ok('cli: enable contracts refused (exit 1), file untouched', r.code === 1 && /requires compute/.test(r.out) && disk().roles.contracts === undefined);
r = cli('enable', 'contracts', '--with-required');
ok('cli: enable contracts --with-required → file has compute+contracts on', r.code === 0 && disk().roles.compute === true && disk().roles.contracts === true);
ok('cli: the edit kept failure_domain, listen_addrs and data_dir as written', disk().failure_domain === 'rack-a1' && disk().listen_addrs[0] === '/ip4/127.0.0.1/tcp/0' && disk().data_dir === join(dir, 'data'));
r = cli('disable', 'compute');
ok('cli: disable compute refused while contracts on, file unchanged', r.code === 1 && disk().roles.compute === true);
r = cli('enable', 'storage');
ok('cli: enable storage', r.code === 0 && disk().roles.storage === true);
r = cli('list', '--json');
const listed = JSON.parse(r.out);
ok('cli: list --json reflects the file', listed.find((m) => m.name === 'storage').enabled && listed.find((m) => m.name === 'contracts').enabled && !listed.find((m) => m.name === 'lead').enabled);
ok('cli: the edited file still loads through loadConfig', (() => { try { return loadConfig(cfgPath).roles.contracts === true; } catch { return false; } })());

// ── 4. OUTCOME: a real XMBLCore booted from each module set has exactly those modules live ──
const boot = async (tag, roles, extra = {}) => {
  const d = join(dir, tag);
  const core = new XMBLCore({
    network: { addresses: ['/ip4/127.0.0.1/tcp/0'], mdns: false },
    ledger: { dbPath: join(d, 'ledger') }, stateMachine: { dbPath: join(d, 'vsm') },
    storage: { dbPath: join(d, 'xsc'), capacity: 16 * 1024 * 1024 }, consensus: { dbPath: join(d, 'xpc') },
    roles, ...extra,
  });
  await core.start();
  return core;
};
const liveSet = (core) => moduleStatus(core).filter((m) => m.kind === 'optional' && m.live).map((m) => m.name).sort().join(',');

const fromFile = loadConfig(cfgPath).roles;   // what the CLI wrote: storage, compute, contracts
const c1 = await boot('file', fromFile);
ok(`boot from the CLI-written file: live optional modules = storage,compute,contracts (got ${liveSet(c1)})`, liveSet(c1) === 'compute,contracts,storage');
ok('  storage module live = this node accepts peer shards', c1.xsc.acceptPeerPuts === true);
ok('  every module agrees with its config (no mismatch)', moduleStatus(c1).every((m) => m.ok));

const c0 = await boot('none', {});
ok(`boot with no roles: no optional module live (got "${liveSet(c0)}")`, liveSet(c0) === '');
ok('  no roles: refuses peer shards, no ComputeNode, no ContractHost', c0.xsc.acceptPeerPuts === false && !c0.computeNode && !c0.contractHost);
ok('  base modules are all live', moduleStatus(c0).filter((m) => m.kind === 'base').every((m) => m.live));

const c2 = await boot('relay', { relay: true });
ok('boot with roles.relay: the circuit-relay server is running', c2.xn.relayServer === true && liveSet(c2) === 'relay');

let refused = false;
try { await boot('bad', { contracts: true }); } catch (e) { refused = /requires roles.compute/.test(e.message); }
ok('boot with contracts but not compute: refused at start, not half-on', refused);

// ── 5. status from a RUNNING node over its control socket ──
const dataDir = join(dir, 'data');
const { mkdirSync } = await import('node:fs');
mkdirSync(dataDir, { recursive: true });
const server = await createControlServer({ core: c1, config: { roles: fromFile }, sockPath: join(dataDir, 'node.sock'), statusSnapshot: () => ({ pid: process.pid }) });
const status = await new Promise((res) => {
  const p = spawn(process.execPath, [BIN, 'modules', 'status', '--json', '--config', cfgPath], { env: { ...process.env } });
  let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
  p.on('close', (code) => res({ code, out }));
});
let reported = [];
try { reported = JSON.parse(status.out.slice(status.out.indexOf('\n[') + 1)); } catch { /* reported stays empty */ }
ok(`cli status: exit 0 and the running node reports storage,compute,contracts live (exit ${status.code})`,
  status.code === 0 && ['storage', 'compute', 'contracts'].every((n) => reported.find((m) => m.name === n)?.live === true));
ok('cli status: lead and validate reported not live', reported.find((m) => m.name === 'lead')?.live === false && reported.find((m) => m.name === 'validate')?.live === false);
await new Promise((r2) => server.close(() => r2()));

for (const c of [c0, c1, c2]) { try { await c.stop(); } catch { /* best effort */ } }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
