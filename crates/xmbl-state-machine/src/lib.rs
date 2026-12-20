//! ⚠ NON-PRODUCTION (pre-mainnet stub) — [`verkle_tree`] and the in-memory [`state_machine`] core
//! (`StateMachine`: block → changes, diffs and their identity index, canonical rebuild / append, forget, cube
//! commit, assembly, sharding) have reached parity with their JS reference (`packages/state-machine/src`, checked
//! against JS vectors in `tests/js_parity.rs` and `tests/state_machine.rs`), and so has its LevelDB persistence
//! ([`persist`]: the `state:`, `diff:`, `canon:` and `transactionLog` rows, the boot sweep and replay, read and
//! written in the JS node's store format, `tests/state_persist.rs`). The ledger event wiring is not ported. Tracked in MAINNET-GATES.md
//! (Cross-cutting: "eight Rust crates"). Version `0.x` until parity or an external audit.
//!
//! XMBL virtual state machine.
//!
//! A sparsely populated Verkle tree of state diffs that requesting nodes assemble into full
//! state. A moving `state_root` is a chain applying transactions — health, not drift.
//! Rust port target of `packages/state-machine`.

pub mod persist;
pub mod state_machine;
pub mod verkle_tree;

/// A state root: hex digest committing the current Verkle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateRoot(pub String);

/// A single key/value state diff applied to the tree.
#[derive(Debug, Clone)]
pub struct StateDiff {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diff_holds_kv() {
        let d = StateDiff {
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        };
        assert_eq!(d.key, b"k");
    }
}
