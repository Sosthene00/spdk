//! Hash checkpoints (D3+D4): commit only on a hash seen in the backend's own
//! data path; hash verification is the mandatory first step of every resume.
//!
//! D3: a checkpoint may never be committed from a bare height taken from an
//! external URL — the hash must have been observed in the active backend's
//! own data path. D4: on resume the checkpoint's hash is verified first;
//! a mismatch is a loud abort, never a silent rescan from 0.

use bitcoin::BlockHash;
use serde::{Deserialize, Serialize};

use crate::error::ChainIntegrityError;

/// A block observation taken directly from a backend's own data path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedBlock {
    /// Height the backend reported for this block.
    pub height: u32,
    /// Hash the backend reported for this block.
    pub hash: BlockHash,
}

/// Committed scan position: `(height, block_hash)`.
///
/// A `ChainCheckpoint` is only ever produced by [`commit_checkpoint`], which
/// refuses heights that were not backed by an observed block hash (D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainCheckpoint {
    /// Height of the checkpointed block.
    pub height: u32,
    /// Hash of the checkpointed block, as seen in the backend's data path.
    pub block_hash: BlockHash,
}

/// D3: commit a checkpoint only on a hash observed in the backend's own data
/// path.
///
/// `offered` is the checkpoint the caller wants to record; `observed` is the
/// block the backend itself delivered at that height. They must agree exactly
/// (height and hash), otherwise the offered checkpoint is a bare height from
/// an external source and is refused with a typed error.
pub fn commit_checkpoint(
    offered_height: u32,
    offered_hash: BlockHash,
    observed: &ObservedBlock,
) -> Result<ChainCheckpoint, ChainIntegrityError> {
    if observed.height != offered_height || observed.hash != offered_hash {
        return Err(ChainIntegrityError::CheckpointNotHashBacked {
            height: offered_height,
            offered_hash,
        });
    }
    Ok(ChainCheckpoint {
        height: offered_height,
        block_hash: offered_hash,
    })
}

/// D4: hash verification is the MANDATORY first step of every resume.
///
/// Compare the checkpoint against a block observed in the backend's own data
/// path at resume time. Mismatch is a loud [`ChainIntegrityError::
/// CheckpointMismatch`]; the consumer must abort (or follow its own recovery
/// policy) — it must never silently fall back to a rescan from 0.
pub fn verify_resume(
    checkpoint: &ChainCheckpoint,
    observed: &ObservedBlock,
) -> Result<(), ChainIntegrityError> {
    if observed.hash != checkpoint.block_hash {
        return Err(ChainIntegrityError::CheckpointMismatch {
            checkpoint_height: checkpoint.height,
            checkpoint_hash: checkpoint.block_hash,
            observed_hash: observed.hash,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::BlockHash;

    use super::{ChainCheckpoint, ObservedBlock, commit_checkpoint, verify_resume};
    use crate::error::ChainIntegrityError;

    fn hash(hex: &str) -> BlockHash {
        hex.parse::<BlockHash>().expect("valid hex")
    }

    #[test]
    fn commit_only_on_hash_seen_in_data_path() {
        let observed = ObservedBlock {
            height: 850,
            hash: hash(&"aa".repeat(32)),
        };
        let cp = commit_checkpoint(850, observed.hash, &observed).expect("hash-backed");
        assert_eq!(cp.height, 850);
        assert_eq!(cp.block_hash, observed.hash);
    }

    #[test]
    fn commit_refuses_bare_height_from_external_url() {
        // A height+hash pair that the backend never delivered in its own
        // data path (e.g. scraped from an external tip URL): refused.
        let observed = ObservedBlock {
            height: 850,
            hash: hash(&"aa".repeat(32)),
        };
        assert_eq!(
            commit_checkpoint(850, hash(&"bb".repeat(32)), &observed),
            Err(ChainIntegrityError::CheckpointNotHashBacked {
                height: 850,
                offered_hash: hash(&"bb".repeat(32)),
            })
        );
        // Height mismatch is equally hash-unbacked.
        assert!(matches!(
            commit_checkpoint(851, observed.hash, &observed),
            Err(ChainIntegrityError::CheckpointNotHashBacked { .. })
        ));
    }

    #[test]
    fn resume_verification_passes_on_agreement() {
        let cp = ChainCheckpoint {
            height: 900,
            block_hash: hash(&"cc".repeat(32)),
        };
        let observed = ObservedBlock {
            height: 900,
            hash: cp.block_hash,
        };
        assert_eq!(verify_resume(&cp, &observed), Ok(()));
    }

    #[test]
    fn resume_hash_mismatch_is_loud_abort_not_rescan() {
        let cp = ChainCheckpoint {
            height: 900,
            block_hash: hash(&"cc".repeat(32)),
        };
        let observed = ObservedBlock {
            height: 900,
            hash: hash(&"dd".repeat(32)),
        };
        assert_eq!(
            verify_resume(&cp, &observed),
            Err(ChainIntegrityError::CheckpointMismatch {
                checkpoint_height: 900,
                checkpoint_hash: hash(&"cc".repeat(32)),
                observed_hash: hash(&"dd".repeat(32)),
            })
        );
    }
}
