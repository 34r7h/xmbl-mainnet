//! ⚠ NON-PRODUCTION (pre-mainnet stub) — this crate has NOT reached parity with its JS reference
//! in `packages/`; crates.io consumers must not rely on it. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL peer consensus — user-as-validator.
//!
//! The user of a transaction validates their own transaction: no miners, no staking
//! validator cartel. Transactions advance through a five-stage mempool. A transaction
//! whose user cannot be resolved can never advance.
//! Rust port target of `packages/consensus`.
//!
//! PORTED against JS-emitted vectors (`tests/js_parity.rs`): [`seal_agreement`] (candidate prefix, set hash,
//! quorum decision), [`seal_round`] (the stateful round orchestrator, driven over a scripted bus) and
//! [`leader_election`] (explicit clock). [`gossip`] (the wire format and presence registry; the transport is
//! xmbl-networking). [`workflow`] and [`node`] (the transaction workflow, validation worker and lead finalize and
//! seal) replayed against the JS pipeline; [`signer_keys`]. See `crates/PORTING.md`.

pub mod gossip;
pub mod js;
pub mod leader_election;
pub mod mempool;
pub mod node;
pub mod seal_agreement;
pub mod seal_round;
pub mod signer_keys;
pub mod validate;
pub mod validation_tasks;
pub mod workflow;

/// The five mempool stages a transaction advances through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolStage {
    Raw,
    ValidationTasks,
    LockedUtxo,
    Processing,
    Finalized,
}

impl MempoolStage {
    /// The ordered pipeline.
    pub fn pipeline() -> [MempoolStage; 5] {
        use MempoolStage::*;
        [Raw, ValidationTasks, LockedUtxo, Processing, Finalized]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pipeline_has_five_stages() {
        assert_eq!(MempoolStage::pipeline().len(), 5);
        assert_eq!(MempoolStage::pipeline()[0], MempoolStage::Raw);
    }
}
