// XMBL MODULE MANAGER — which xmbl modules a node enables, as ONE manifest that the config editor, the daemon's
// loader and the runtime report all read. A module here is a unit an operator turns on or off; each optional one
// is a `roles.<flag>` in the node config (node-config.js) and has a runtime object that exists only when it is on.
//
// Base modules (identity, networking, cubic-ledger, state-machine, consensus) are the node itself: every node runs
// them, so they cannot be disabled. Optional modules gate something real — a module whose flag changes nothing is
// the dead-seam pattern this codebase refuses, so every entry names the runtime object (`probe`) that proves it
// is on, and the runtime report reads that object rather than echoing the config back.
//
// Loading: an optional module whose code lives in its own package (`pkg`) is dynamic-imported only when enabled
// (loadModule), so a node that never executes contracts never loads @xmbl/contracts.
import fs from 'fs';
import path from 'path';
import { normalizeConfig, validateConfig } from './node-config.js';

/**
 * @typedef {object} XmblModule
 * @property {string} name
 * @property {'base'|'optional'} kind
 * @property {string} pkg              the package that implements it
 * @property {string} [role]           the roles.<flag> that enables it (optional modules)
 * @property {string[]} [requires]     optional modules that must also be enabled
 * @property {string} summary
 * @property {(core: any) => boolean} probe   true when the module is live in a running XMBLCore
 */

/** @type {XmblModule[]} */
export const XMBL_MODULES = [
  { name: 'identity', kind: 'base', pkg: '@xmbl/identity', summary: 'MAYO identity, signing, delegation', probe: (c) => !!c.xid },
  { name: 'networking', kind: 'base', pkg: '@xmbl/networking', summary: 'libp2p mesh, pubsub, direct streams', probe: (c) => !!c.xn?.started },
  { name: 'cubic-ledger', kind: 'base', pkg: '@xmbl/cubic-ledger', summary: 'cubic ledger', probe: (c) => !!c.xclt },
  { name: 'state-machine', kind: 'base', pkg: '@xmbl/state-machine', summary: 'Verkle state machine', probe: (c) => !!c.xvsm },
  { name: 'consensus', kind: 'base', pkg: '@xmbl/consensus', summary: 'transaction workflow and gossip', probe: (c) => !!c.xpc },
  {
    name: 'storage', kind: 'optional', role: 'storage', pkg: '@xmbl/storage-compute',
    summary: "hold other nodes' shards (StorageNode acceptPeerPuts); off = this node stores only its own data",
    probe: (c) => c.xsc?.acceptPeerPuts === true,
  },
  {
    name: 'compute', kind: 'optional', role: 'compute', pkg: '@xmbl/storage-compute',
    summary: 'sell sandboxed WASM compute jobs (ComputeNode)', probe: (c) => !!c.computeNode,
  },
  {
    name: 'contracts', kind: 'optional', role: 'contracts', requires: ['compute'], pkg: '@xmbl/contracts',
    summary: 'execute XCL contracts against this node\'s Verkle state (ContractHost)', probe: (c) => !!c.contractHost,
  },
  {
    name: 'validate', kind: 'optional', role: 'validate', pkg: '@xmbl/consensus',
    summary: 'claim and complete validation tasks (ValidationWorker)', probe: (c) => !!c.validationWorker,
  },
  {
    name: 'lead', kind: 'optional', role: 'lead', pkg: '@xmbl/core',
    summary: 'finalize transactions and seal batches (LeadWorker)', probe: (c) => !!c.leadWorker,
  },
  {
    name: 'relay', kind: 'optional', role: 'relay', pkg: '@xmbl/networking',
    summary: 'run the circuit-relay server for NAT\'d peers; off = self-elect only when this box has a public address',
    probe: (c) => c.xn?.relayServer === true,
  },
];

const BY_NAME = new Map(XMBL_MODULES.map((m) => [m.name, m]));

export function getModule(name) {
  const m = BY_NAME.get(name);
  if (!m) throw new Error(`unknown module "${name}" (known: ${XMBL_MODULES.map((x) => x.name).join(', ')})`);
  return m;
}

/** Is a module enabled by this (normalized) config. Base modules always are. */
export function isEnabled(cfg, name) {
  const m = getModule(name);
  return m.kind === 'base' || cfg?.roles?.[m.role] === true;
}

/** The optional modules that require `name`. */
export function dependentsOf(name) {
  return XMBL_MODULES.filter((m) => (m.requires || []).includes(name)).map((m) => m.name);
}

/** Every module with its configured state. */
export function listModules(cfg) {
  const c = normalizeConfig(cfg || {});
  return XMBL_MODULES.map((m) => ({
    name: m.name, kind: m.kind, pkg: m.pkg, role: m.role || null, requires: m.requires || [],
    enabled: isEnabled(c, m.name), summary: m.summary,
  }));
}

/**
 * Enable a module in a config object (returns a NEW normalized config). Refuses when a required module is off,
 * unless `withRequired` is set, in which case those are enabled too. Base modules are always on.
 */
export function enableModule(cfg, name, { withRequired = false } = {}) {
  const m = getModule(name);
  const out = normalizeConfig(structuredClone(cfg || {}));
  if (m.kind === 'base') return { config: out, changed: [], note: `${name} is a base module and always enabled` };
  const changed = [];
  for (const r of m.requires || []) {
    if (isEnabled(out, r)) continue;
    if (!withRequired) throw new Error(`${name} requires ${r}, which is disabled — enable ${r} first (or pass --with-required)`);
    out.roles[getModule(r).role] = true; changed.push(r);
  }
  if (!out.roles[m.role]) { out.roles[m.role] = true; changed.push(name); }
  return { config: out, changed };
}

/** Disable a module (returns a NEW normalized config). Refuses base modules and modules an enabled one requires. */
export function disableModule(cfg, name) {
  const m = getModule(name);
  if (m.kind === 'base') throw new Error(`${name} is a base module; every node runs it and it cannot be disabled`);
  const out = normalizeConfig(structuredClone(cfg || {}));
  const live = dependentsOf(name).filter((d) => isEnabled(out, d));
  if (live.length) throw new Error(`cannot disable ${name}: ${live.join(', ')} require${live.length === 1 ? 's' : ''} it — disable ${live.join(', ')} first`);
  const changed = out.roles[m.role] ? [name] : [];
  out.roles[m.role] = false;
  return { config: out, changed };
}

/** Problems with the module set a config asks for (empty = consistent). */
export function checkModules(cfg) {
  const c = normalizeConfig(cfg || {});
  const problems = [];
  for (const m of XMBL_MODULES) {
    if (!isEnabled(c, m.name)) continue;
    for (const r of m.requires || []) if (!isEnabled(c, r)) problems.push(`${m.name} requires ${r}, which is disabled`);
  }
  return problems;
}

/**
 * What a RUNNING XMBLCore actually has live, module by module, next to what its config asked for. `live` comes
 * from each module's runtime object, never from the config, so a flag that failed to take shows as a mismatch.
 */
export function moduleStatus(core) {
  const cfg = normalizeConfig(core?.config || {});
  return XMBL_MODULES.map((m) => {
    const enabled = isEnabled(cfg, m.name);
    let live = false;
    try { live = !!m.probe(core); } catch { live = false; }
    return { name: m.name, kind: m.kind, enabled, live, ok: m.name === 'relay' ? (!enabled || live) : enabled === live };
  });
}

/** Dynamic-import an optional module's package. Throws if the module is not enabled in `cfg`. */
export async function loadModule(cfg, name) {
  const m = getModule(name);
  if (!isEnabled(normalizeConfig(cfg || {}), name)) throw new Error(`module ${name} is not enabled`);
  return import(m.pkg);
}

// ── config FILE editing (what `xmbl-node modules enable|disable` does) ──

/** Read a node config file as raw JSON (keeps the operator's own keys and order). */
export function readConfigFile(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/**
 * Write a module change back to a config file: only `roles` is rewritten, every other key is kept as the
 * operator wrote it. The result is validated BEFORE writing; the write is atomic (tmp + rename).
 */
export function writeRolesToFile(file, normalized) {
  const raw = readConfigFile(file);
  raw.roles = { ...(raw.roles || {}), ...normalized.roles };
  const { valid, errors } = validateConfig(normalizeConfig(raw));
  // identity_path is required for a bootable node, but a module edit must not be refused for an unrelated field
  const relevant = errors.filter((e) => !/identity_path/.test(e));
  if (!valid && relevant.length) throw new Error(`refusing to write ${file}: ${relevant.join('; ')}`);
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(raw, null, 2) + '\n');
  fs.renameSync(tmp, file);
  return raw;
}

/**
 * The `modules` subcommand. Returns { code, out } instead of printing, so tests drive it directly.
 *   list                       every module, enabled or not, from the config file
 *   enable <name> [--with-required]
 *   disable <name>
 *   check                      inconsistencies in the config file's module set
 *   status                     what the RUNNING node has live (via its control socket `modules` op)
 */
export async function modulesCommand(argv, { configPath, callOp } = {}) {
  const [sub, name, ...rest] = argv;
  const flags = new Set(rest.concat(name && name.startsWith('--') ? [name] : []));
  const json = flags.has('--json');
  const cfgRaw = () => readConfigFile(configPath);
  const table = (rows) => rows.map((r) => `${r.enabled ? 'on ' : 'off'}  ${r.name.padEnd(14)} ${r.kind === 'base' ? '(base)'.padEnd(15) : `roles.${r.role}`.padEnd(15)} ${r.summary}`).join('\n');
  try {
    switch (sub) {
      case 'list': case undefined: {
        const rows = listModules(cfgRaw());
        return { code: 0, out: json ? JSON.stringify(rows, null, 2) : table(rows) };
      }
      case 'enable': {
        if (!name || name.startsWith('--')) return { code: 2, out: 'usage: xmbl-node modules enable <module> [--with-required] [--config <path>]' };
        const { config, changed, note } = enableModule(cfgRaw(), name, { withRequired: flags.has('--with-required') });
        if (changed.length) writeRolesToFile(configPath, config);
        return { code: 0, out: note || (changed.length ? `enabled: ${changed.join(', ')} (restart the node to apply)` : `${name} already enabled`) };
      }
      case 'disable': {
        if (!name || name.startsWith('--')) return { code: 2, out: 'usage: xmbl-node modules disable <module> [--config <path>]' };
        const { config, changed } = disableModule(cfgRaw(), name);
        if (changed.length) writeRolesToFile(configPath, config);
        return { code: 0, out: changed.length ? `disabled: ${name} (restart the node to apply)` : `${name} already disabled` };
      }
      case 'check': {
        const problems = checkModules(cfgRaw());
        return { code: problems.length ? 1 : 0, out: problems.length ? problems.join('\n') : 'module set is consistent' };
      }
      case 'status': {
        if (!callOp) return { code: 1, out: 'status needs a running node (control socket)' };
        const res = await callOp({ op: 'modules' });
        if (!res?.ok) return { code: 1, out: `node answered: ${res?.error || 'no answer'}` };
        const bad = res.modules.filter((m) => !m.ok);
        const lines = res.modules.map((m) => `${m.live ? 'live' : '----'}  ${m.name.padEnd(14)} configured ${m.enabled ? 'on ' : 'off'}${m.ok ? '' : '  ← MISMATCH'}`);
        return { code: bad.length ? 1 : 0, out: json ? JSON.stringify(res.modules, null, 2) : lines.join('\n') };
      }
      default:
        return { code: 2, out: 'usage: xmbl-node modules <list|enable|disable|check|status> [module] [--config <path>] [--json]' };
    }
  } catch (e) {
    return { code: 1, out: e.message };
  }
}
