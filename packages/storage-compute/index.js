export { StorageShard } from './src/sharding.js';
export { StorageNode, computeProbeProof, SHARD_PROTOCOL, PeerDownError, ShardCallTimeoutError } from './src/storage-node.js';
export { ReedSolomon, rsEncode, rsDecode } from './src/reed-solomon.js';
export { PlacementService } from './src/placement.js';
export { EncryptedChunkStore, ManifestIndex, StorageNodeBackend, chunkCDC, chunkCDCStream, identitySigner, verifyManifest, canonicalJSON, mapLimit } from './src/chunk-store.js';
export { ComputeRuntime } from './src/compute.js';
export { ComputeNode } from './src/compute-node.js';
export { ComputeSlots, COMPUTE_PROTOCOL } from './src/compute-slots.js';
export { MarketPricing } from './src/pricing.js';
export { AvailabilityTester } from './src/availability.js';


// THE VERSION OF THE CODE THIS PROCESS LOADED. Read once at import time from this package's own manifest, so a
// running node can report what it is actually executing — an install that lands on disk after this module was
// loaded changes the file, not this constant. Consumed by @xmbl/core's control socket (`status`.versions).
import { readFileSync as __readPkg } from 'node:fs';
export const VERSION = JSON.parse(__readPkg(new URL('./package.json', import.meta.url), 'utf8')).version;
