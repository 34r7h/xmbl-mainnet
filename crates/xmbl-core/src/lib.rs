//! ⚠ NON-PRODUCTION (pre-mainnet stub) — this crate has NOT reached parity with its JS reference
//! in `packages/`; crates.io consumers must not rely on it. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL node runtime.
//!
//! Orchestrates the protocol crates — identity, networking, cubic ledger, state machine,
//! consensus, storage/compute (and, when wired, zero-knowledge) — into one supervised node.
//! Rust port target of `packages/core`.
//!
//! PORTED against JS-emitted vectors (`tests/vectors/`): [`node_config`] (defaults, normalize, validate,
//! `to_core_config` — the storage writer and compute slot settings a node hands its runtime —
//! same error strings) and [`modules`] (the module manager: which xmbl modules a node enables, with the same
//! refusals `xmbl-node modules enable|disable|check` gives).
//!
//! With feature `net` (unix, Rust 1.88+): [`daemon`] and the `xmbl-node` binary — the storage and compute node.
//! It serves `/xmbl/shard/1.0.0` and `/xmbl/compute/1.0.0` (wire-compatible with JS nodes, tested both ways), keeps
//! the JS pidfile, status file and machine lock, and answers the JS control-socket ops `status`, `roles`, `peers`,
//! `addrs`, `connect`, `compute_capacity` (slots and live leases), `xsc` and `store_shard`, the ledger ops, and
//! with a keystore record the validate and lead roles ([`consensus_ops`]: `submit_tx`, `submit_batch`,
//! `validations`), and the contracts role ([`contract_ops`]: `contract_deploy`, `contract_call`, `contracts`,
//! `settlement_seal`, anchored as ledger txs and replayed at boot). A face the ledger seals is applied to the
//! state machine (the JS `block:added`). NOT ported: the zk / he / fhe / air contract host ABIs.

#[cfg(all(feature = "net", unix))]
pub mod compute_ops;
#[cfg(all(feature = "net", unix))]
pub mod consensus_ops;
#[cfg(all(feature = "net", unix))]
pub mod contract_ops;
/// Cube sync between peers: a node catches up on the cubes it missed from the nodes that sealed them.
#[cfg(all(feature = "net", unix))]
pub mod cube_sync_ops;
#[cfg(all(feature = "net", unix))]
pub mod daemon;
#[cfg(all(feature = "net", unix))]
pub mod ledger_ops;
#[cfg(all(feature = "net", unix))]
pub mod lite_state;
pub mod modules;
pub mod node_config;
#[cfg(all(feature = "net", unix))]
pub mod probe;
#[cfg(all(feature = "net", unix))]
pub mod repair;
#[cfg(all(feature = "net", unix))]
pub mod service;
#[cfg(all(feature = "net", unix))]
pub mod zk_commit;

pub use xmbl_consensus as consensus;
pub use xmbl_cubic_ledger as cubic_ledger;
pub use xmbl_identity as identity;
pub use xmbl_networking as networking;
pub use xmbl_state_machine as state_machine;
pub use xmbl_storage_compute as storage_compute;
pub use xmbl_zero_knowledge as zero_knowledge;

/// Node lifecycle states, mirroring `node.js start|stop|status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Stopped,
    Running,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_crates_reexported() {
        // geometry constant reachable through the re-export proves the graph links
        assert_eq!(cubic_ledger::FACE_SIZE, 9);
        assert_eq!(consensus::MempoolStage::pipeline().len(), 5);
    }
    #[test]
    fn node_states() {
        assert_ne!(NodeState::Stopped, NodeState::Running);
    }
}
