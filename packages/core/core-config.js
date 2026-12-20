import path from 'node:path';

// Map the node config (A5a shape) onto the XMBLCore/app config shape.
export function toCoreConfig(cfg, dataDir) {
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
