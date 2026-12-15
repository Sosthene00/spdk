//! Closed error enum for every chain-correctness primitive (D6: facts, not policy).

use std::fmt;

use bitcoin::BlockHash;

/// Every failure mode of the chain-correctness primitives, as a typed fact.
///
/// Terminality (retry, rescan, recovery) is consumer policy; these variants
/// never prescribe it, they only report what was observed (D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainIntegrityError {
    /// D4: the backend self-reported a network other than the configured one.
    IdentityMismatch {
        /// Network the consumer configured.
        expected_network: String,
        /// Network the backend self-reported at connect time.
        observed_network: String,
    },
    /// D4: the probe cannot prove chain identity (regtest without a
    /// hash-at-height-1 attestation; genesis comparison proves nothing there).
    IdentityUnprovable {
        /// Why identity could not be established.
        reason: String,
    },
    /// D4: the sanctioned bitcoind cross-check disagrees with the backend's
    /// own attestation, fail-fast.
    IdentityCrossCheckMismatch {
        /// Height the attestation refers to.
        at_height: u32,
        /// Hash attested by the backend.
        backend_hash: BlockHash,
        /// Hash attested by the sanctioned cross-check (bitcoind).
        cross_check_hash: BlockHash,
    },
    /// D4: genesis hash of a public network does not match the known constant.
    GenesisMismatch {
        /// Network whose genesis was checked.
        network: String,
        /// Known genesis hash for that network.
        expected: BlockHash,
        /// Genesis hash the backend self-reported.
        observed: BlockHash,
    },
    /// D3: a checkpoint was offered whose hash was never seen in the
    /// backend's own data path (a bare height from an external URL).
    CheckpointNotHashBacked {
        /// Height offered for the checkpoint.
        height: u32,
        /// Hash offered for the checkpoint.
        offered_hash: BlockHash,
    },
    /// D3+D4: mandatory resume-time hash verification failed. Loud abort;
    /// the consumer must not silently fall back to a rescan from 0.
    CheckpointMismatch {
        /// Height recorded in the checkpoint.
        checkpoint_height: u32,
        /// Hash recorded in the checkpoint.
        checkpoint_hash: BlockHash,
        /// Hash observed in the backend's data path at resume time.
        observed_hash: BlockHash,
    },
    /// D5: consecutive blocks failed to link parent -> hash.
    HashContinuityBreak {
        /// Height of the block whose parent link broke.
        at_height: u32,
        /// Hash the parent link should have pointed at.
        expected_parent: BlockHash,
        /// Parent hash the block actually reported.
        observed_parent: BlockHash,
    },
    /// D5: block heights were not consecutive across a scan.
    NonConsecutiveHeights {
        /// Height expected after the previous block.
        expected: u32,
        /// Height actually observed.
        observed: u32,
    },
    /// D5: a reorg forked at or below the committed checkpoint
    /// (reorg-across-checkpoint); the checkpoint itself is invalidated.
    ReorgAcrossCheckpoint {
        /// Height of the surviving checkpoint.
        checkpoint_height: u32,
        /// Height at which the reorg forked.
        fork_height: u32,
    },
    /// D6: consecutive empty ranges covered more tip movement than
    /// [`crate::zero_match::ZERO_MATCH_TIP_DELTA_LIMIT`] allows.
    ZeroMatchHardFail {
        /// How many ranges in a row came back empty.
        consecutive_empty_ranges: u32,
        /// Cumulative tip movement covered by those empty ranges.
        tip_delta: u32,
    },
}

impl fmt::Display for ChainIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentityMismatch {
                expected_network,
                observed_network,
            } => {
                write!(
                    f,
                    "chain identity mismatch: configured {expected_network}, backend self-reported {observed_network}; refusing to scan"
                )
            }
            Self::IdentityUnprovable { reason } => {
                write!(f, "chain identity unprovable: {reason}; refusing to scan")
            }
            Self::IdentityCrossCheckMismatch {
                at_height,
                backend_hash,
                cross_check_hash,
            } => {
                write!(
                    f,
                    "chain identity cross-check mismatch at height {at_height}: backend attests {backend_hash}, sanctioned cross-check attests {cross_check_hash}; refusing to scan"
                )
            }
            Self::GenesisMismatch {
                network,
                expected,
                observed,
            } => {
                write!(
                    f,
                    "genesis mismatch on {network}: expected {expected}, backend self-reported {observed}; refusing to scan"
                )
            }
            Self::CheckpointNotHashBacked { height, offered_hash } => {
                write!(
                    f,
                    "checkpoint at height {height} ({offered_hash}) is not backed by a hash seen in the backend's own data path; refusing to commit"
                )
            }
            Self::CheckpointMismatch {
                checkpoint_height,
                checkpoint_hash,
                observed_hash,
            } => {
                write!(
                    f,
                    "checkpoint mismatch at height {checkpoint_height}: checkpoint {checkpoint_hash}, backend data path observed {observed_hash}; aborting resume"
                )
            }
            Self::HashContinuityBreak {
                at_height,
                expected_parent,
                observed_parent,
            } => {
                write!(
                    f,
                    "hash continuity break at height {at_height}: expected parent {expected_parent}, observed parent {observed_parent}"
                )
            }
            Self::NonConsecutiveHeights { expected, observed } => {
                write!(
                    f,
                    "non-consecutive block heights: expected {expected}, observed {observed}"
                )
            }
            Self::ReorgAcrossCheckpoint {
                checkpoint_height,
                fork_height,
            } => {
                write!(
                    f,
                    "reorg across checkpoint: fork at height {fork_height} is at or below checkpoint height {checkpoint_height}; checkpoint invalidated, aborting"
                )
            }
            Self::ZeroMatchHardFail {
                consecutive_empty_ranges,
                tip_delta,
            } => {
                write!(
                    f,
                    "zero-match hard fail: {consecutive_empty_ranges} consecutive empty ranges covered tip delta {tip_delta}"
                )
            }
        }
    }
}

impl std::error::Error for ChainIntegrityError {}
