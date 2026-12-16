//! Owned-output rows with reserved reorg schema (D5): every row carries
//! `(txid, vout, block_hash, block_height, state)` and a purge/invalidation
//! path is defined before data accumulates.
//!
//! # Reorg-below / across-checkpoint semantics
//!
//! * **Reorg strictly above the checkpoint** (`fork_height > checkpoint
//!   height`): rows at heights `>= fork_height` are purged; the checkpoint
//!   stands; scanning resumes from the checkpoint. Exactly-once dedupe stays
//!   intact: purging only *removes* rows, and the re-scan of the purged
//!   region re-observes the same `(txid, vout)` keys, so nothing is
//!   double-counted — dedupe identity is `(txid, vout)` and lives with the
//!   consumer's storage.
//! * **Reorg at or below the checkpoint** (`fork_height <= checkpoint
//!   height`): the checkpoint itself is on the dead fork
//!   ([`ChainIntegrityError::ReorgAcrossCheckpoint`]). This is a loud typed
//!   error: the consumer must invalidate the checkpoint and follow its own
//!   recovery policy — never a silent rescan from 0 (D4).

use bitcoin::{BlockHash, Txid};
use serde::{Deserialize, Serialize};

use crate::checkpoint::ChainCheckpoint;
use crate::error::ChainIntegrityError;

/// State of an owned output row (D5 reserved schema).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputState {
    /// Seen in the backend's data path, not yet `CONFIRMATION_DEPTH` deep.
    Candidate,
    /// Graduated through the depth-buffer confirm rule.
    Confirmed,
    /// Spent in a later observed block.
    Spent,
}

/// One owned output as observed on chain, with its reorg-anchoring fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedOutputRow {
    /// Transaction id containing the owned output.
    pub txid: Txid,
    /// Output index within the transaction.
    pub vout: u32,
    /// Hash of the block the output was confirmed in (reorg anchor).
    pub block_hash: BlockHash,
    /// Height of that block (reorg anchor).
    pub block_height: u32,
    /// Current lifecycle state.
    pub state: OutputState,
}

/// Outcome of a successful reorg-invalidation pass above the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgePlan {
    /// Rows at heights `>= purge_from_height` must be purged; the checkpoint
    /// survives and scanning resumes from it.
    PurgeAboveCheckpoint {
        /// First height to purge (the fork height of the reorg).
        purge_from_height: u32,
        /// The surviving checkpoint.
        checkpoint: ChainCheckpoint,
    },
}

/// D5: compute the purge/invalidation path for a reorg that forked at
/// `fork_height`, relative to the committed checkpoint.
///
/// Returns the purge plan for a reorg strictly above the checkpoint, or a
/// loud [`ChainIntegrityError::ReorgAcrossCheckpoint`] when the reorg crossed
/// the checkpoint (the checkpoint is itself invalid).
pub const fn plan_reorg_invalidation(
    checkpoint: &ChainCheckpoint,
    fork_height: u32,
) -> Result<PurgePlan, ChainIntegrityError> {
    if fork_height <= checkpoint.height {
        return Err(ChainIntegrityError::ReorgAcrossCheckpoint {
            checkpoint_height: checkpoint.height,
            fork_height,
        });
    }
    Ok(PurgePlan::PurgeAboveCheckpoint {
        purge_from_height: fork_height,
        checkpoint: *checkpoint,
    })
}

/// D5: partition rows for a purge. Rows at heights `>= purge_from_height`
/// are purged; the rest survive. Purging only removes rows, so exactly-once
/// dedupe on `(txid, vout)` stays intact.
///
/// Returns `(kept, purged)` in input order.
#[must_use]
pub fn partition_for_purge(
    rows: &[OwnedOutputRow],
    purge_from_height: u32,
) -> (Vec<&OwnedOutputRow>, Vec<&OwnedOutputRow>) {
    let mut kept = Vec::new();
    let mut purged = Vec::new();
    for row in rows {
        if row.block_height >= purge_from_height {
            purged.push(row);
        } else {
            kept.push(row);
        }
    }
    (kept, purged)
}

#[cfg(test)]
mod tests {
    use bitcoin::{BlockHash, Txid};

    use super::{OwnedOutputRow, OutputState, partition_for_purge, plan_reorg_invalidation};
    use crate::checkpoint::ChainCheckpoint;
    use crate::error::ChainIntegrityError;

    fn hash(byte: u8) -> BlockHash {
        format!("{byte:02x}")
            .repeat(32)
            .parse::<BlockHash>()
            .expect("valid hex")
    }

    fn row(height: u32, vout: u32) -> OwnedOutputRow {
        OwnedOutputRow {
            txid: format!("{height:08x}")
                .repeat(8)
                .parse::<Txid>()
                .expect("valid hex"),
            vout,
            block_hash: hash(1),
            block_height: height,
            state: OutputState::Candidate,
        }
    }

    #[test]
    fn reorg_above_checkpoint_purges_from_fork_height() {
        let cp = ChainCheckpoint {
            height: 1000,
            block_hash: hash(1),
        };
        let plan = plan_reorg_invalidation(&cp, 1005).expect("above checkpoint");
        assert_eq!(
            plan,
            super::PurgePlan::PurgeAboveCheckpoint {
                purge_from_height: 1005,
                checkpoint: cp,
            }
        );
    }

    #[test]
    fn reorg_across_checkpoint_is_loud_typed_error() {
        let cp = ChainCheckpoint {
            height: 1000,
            block_hash: hash(1),
        };
        // Fork exactly at the checkpoint: checkpoint is on the dead fork.
        assert_eq!(
            plan_reorg_invalidation(&cp, 1000),
            Err(ChainIntegrityError::ReorgAcrossCheckpoint {
                checkpoint_height: 1000,
                fork_height: 1000,
            })
        );
        // Fork below the checkpoint: same.
        assert!(matches!(
            plan_reorg_invalidation(&cp, 900),
            Err(ChainIntegrityError::ReorgAcrossCheckpoint { .. })
        ));
    }

    #[test]
    fn purge_partition_keeps_rows_below_fork_and_dedupe_identity() {
        let rows = vec![row(1003, 0), row(1005, 1), row(1006, 0), row(1002, 2)];
        let (kept, purged) = partition_for_purge(&rows, 1005);
        // Kept rows are strictly below the fork height, in order.
        let kept_heights: Vec<u32> = kept.iter().map(|r| r.block_height).collect();
        assert_eq!(kept_heights, vec![1003, 1002]);
        // Purged rows are at or above the fork height; (txid, vout) keys are
        // preserved so a re-scan re-observes the same identities exactly once.
        let purged_keys: Vec<(u32, u32)> = purged.iter().map(|r| (r.block_height, r.vout)).collect();
        assert_eq!(purged_keys, vec![(1005, 1), (1006, 0)]);
    }
}
