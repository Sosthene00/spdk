//! Glue: chain-correctness primitives (card B1) adopted by the unified
//! monitor layer (card G1). Where the B1 APIs align with the G1 contract,
//! the layer routes through them so both backends share exactly one rule:
//!
//! - **D3/D4 checkpoints**: [`VerifiedCheckpoint`] is only ever produced by
//!   [`commit_on_observed`] (hash observed in the backend's own data path)
//!   and [`VerifiedCheckpoint::verify_resume`] is the mandatory first step
//!   of every resume. Failures map onto the closed [`ChainError`] enum as
//!   `Consistency` facts.
//! - **D5 depth buffer**: [`DepthBuffer`] applies the shared pure confirm
//!   rule (`chain_correctness::depth`) — nothing confirms until 6 deep and
//!   height-0 (mempool sentinel) never confirms.
//! - **D4 identity probe**: [`probe_chain_identity`] fails fast on network /
//!   genesis / hash@1 mismatch, refusing to scan.
//! - **D6 zero-match grading**: [`ZeroMatchGate`] grades empty ranges
//!   (warn → hard-fail above the tip-delta limit).
//!
//! Where an API *conflicts* rather than aligns, no forcing happens here —
//! conflicts are recorded as findings on the integration card.

use bitcoin::BlockHash;
use chain_correctness::checkpoint::{ChainCheckpoint, ObservedBlock};
use chain_correctness::depth;
use chain_correctness::error::ChainIntegrityError;
use chain_correctness::identity::{probe_identity, ObservedChainIdentity};
use chain_correctness::zero_match::{ZeroMatchGrade, ZeroMatchTracker};

use crate::monitor::error::ChainError;

/// Map a loud chain-integrity fact onto the unified closed error enum
/// (D6: facts only — the detail text carries the exact primitive failure).
#[must_use]
pub fn integrity_fact(err: &ChainIntegrityError) -> ChainError {
    ChainError::Consistency {
        detail: err.to_string(),
    }
}

/// A checkpoint that is *known* to be hash-backed: produced only through
/// [`commit_on_observed`] (D3) and re-verified on resume via
/// [`VerifiedCheckpoint::verify_resume`] (D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCheckpoint(ChainCheckpoint);

impl VerifiedCheckpoint {
    /// Raw `(height, block_hash)` view for the
    /// [`crate::monitor::core::MonitorSession::checkpoint`] surface.
    #[must_use]
    pub const fn as_tuple(&self) -> (u32, BlockHash) {
        (self.0.height, self.0.block_hash)
    }

    /// The underlying [`ChainCheckpoint`].
    #[must_use]
    pub const fn as_chain_checkpoint(&self) -> &ChainCheckpoint {
        &self.0
    }
}

/// D3: commit a checkpoint only on a hash the backend itself delivered.
///
/// `offered` is what the caller wants to record; `observed` is the block the
/// backend's own data path delivered at that height. Any disagreement is a
/// bare-height/foreign-tip checkpoint and is refused (D3), surfaced as a
/// `Consistency` fact on the unified error enum.
///
/// # Errors
/// [`ChainError::Consistency`] when the offered checkpoint is not hash-backed.
pub fn commit_on_observed(
    offered_height: u32,
    offered_hash: BlockHash,
    observed: &ObservedBlock,
) -> Result<VerifiedCheckpoint, ChainError> {
    chain_correctness::checkpoint::commit_checkpoint(offered_height, offered_hash, observed)
        .map(VerifiedCheckpoint)
        .map_err(|e| integrity_fact(&e))
}

/// D4 (owner unpark 2026-12-30): verify a CONSUMER-supplied resume
/// checkpoint `(height, block_hash)` against a block observed in the
/// backend's own data path at that height. This is the free-function
/// counterpart of [`VerifiedCheckpoint::verify_resume`] for checkpoints the
/// caller persisted as a bare `(height, hash)` pair. Mismatch is a loud
/// [`ChainError::Consistency`] — the resume must abort, never silently fall
/// back to a rescan from 0.
///
/// # Errors
/// [`ChainError::Consistency`] when the observed hash disagrees with the
/// supplied checkpoint hash.
pub fn verify_resume(
    offered_height: u32,
    offered_hash: BlockHash,
    observed: &ObservedBlock,
) -> Result<(), ChainError> {
    chain_correctness::checkpoint::verify_resume(
        &ChainCheckpoint {
            height: offered_height,
            block_hash: offered_hash,
        },
        observed,
    )
    .map_err(|e| integrity_fact(&e))
}

impl VerifiedCheckpoint {
    /// D4: mandatory first step of every resume — verify this checkpoint's
    /// hash against a block observed in the backend's own data path right
    /// now. Mismatch is a loud `Consistency` fact; consumers must never
    /// silently fall back to a rescan from 0.
    ///
    /// # Errors
    /// [`ChainError::Consistency`] on hash mismatch.
    pub fn verify_resume(&self, observed: &ObservedBlock) -> Result<(), ChainError> {
        chain_correctness::checkpoint::verify_resume(&self.0, observed).map_err(|e| integrity_fact(&e))
    }
}

/// D5 depth-buffer confirm gate over the shared pure rule. One instance per
/// monitor session; `tip` tracks the verified tip height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepthBuffer {
    tip_height: u32,
    depth: u32,
}

impl DepthBuffer {
    /// A gate at the default D5 depth (6).
    #[must_use]
    pub const fn new(tip_height: u32) -> Self {
        Self {
            tip_height,
            depth: depth::CONFIRMATION_DEPTH,
        }
    }

    /// A gate at an explicit depth (regtest scenarios may use a smaller one).
    #[must_use]
    pub const fn with_depth(tip_height: u32, depth: u32) -> Self {
        Self { tip_height, depth }
    }

    /// Advance the verified tip (bitcoind RPC is the only tip authority).
    pub const fn set_tip(&mut self, tip_height: u32) {
        self.tip_height = tip_height;
    }

    /// Current verified tip height.
    #[must_use]
    pub const fn tip(&self) -> u32 {
        self.tip_height
    }

    /// D5 rule: does the block at `block_height` confirm under the depth
    /// buffer? Height 0 (mempool sentinel) never confirms.
    #[must_use]
    pub const fn confirms(&self, block_height: u32) -> bool {
        depth::is_confirmed(self.tip_height, block_height, self.depth)
    }

    /// Saturating confirmation count for `block_height` at the current tip.
    #[must_use]
    pub const fn confirmations(&self, block_height: u32) -> u32 {
        depth::confirmations(self.tip_height, block_height)
    }
}

/// D4: trait-level chain-identity probe at connect, refusing to scan on
/// mismatch. Regtest requires a hash-at-height-1 attestation from the
/// backend's own data path; a bitcoind cross-check (when supplied) must
/// agree, fail-fast.
///
/// # Errors
/// [`ChainError::Consistency`] on any identity mismatch or unprovable
/// identity — the caller refuses to scan.
pub fn probe_chain_identity(
    expected: bitcoin::Network,
    observed: &ObservedChainIdentity,
    cross_check_hash_at_height_1: Option<BlockHash>,
) -> Result<(), ChainError> {
    probe_identity(expected, observed, cross_check_hash_at_height_1)
        .map_err(|e| integrity_fact(&e))
}

/// D6 graded zero-match signal: `warn` → hard-fail once consecutive empty
/// ranges cover more than the tip-delta limit (144 by default).
///
/// The gate can be **suspended** (CM-FIX, birth sweeps): a session bound at
/// a birth checkpoint (`BindPoint::Birth` — genesis or wallet birthday)
/// legitimately traverses long empty stretches (most history holds no
/// payment for the wallet), so the cumulative gate would false-trip long
/// before the sweep reaches the tip. A suspended gate records nothing and
/// never hard-fails; the backend's per-block capability cross-check still
/// refuses a lying backend. Resume sessions keep the gate armed. The
/// suspension is SCOPED to the birth sweep (CM-FIX, grok fix-series review
/// 2026-12-27 minors): the session re-arms the gate when a pull sweep
/// reports `CaughtUp` — see [`ZeroMatchGate::rearm`].
#[derive(Debug)]
pub struct ZeroMatchGate {
    tracker: ZeroMatchTracker,
    suspended: bool,
}

impl Default for ZeroMatchGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroMatchGate {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tracker: ZeroMatchTracker::new(),
            suspended: false,
        }
    }

    /// Suspend the graded signal: `record_empty` records nothing and never
    /// hard-fails (birth sweeps — see the type docs).
    pub const fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Whether the graded signal is suspended.
    #[must_use]
    pub const fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// CM-FIX (grok fix-series review 2026-12-27, minors): re-arm the graded
    /// signal — a birth sweep's suspension ends when the sweep reaches the
    /// tip (the session re-arms the gate when a pull sweep reports
    /// `CaughtUp`), so later FIRST-OBSERVED empty growth is graded again.
    /// The tracker records nothing while suspended, so the graded signal
    /// restarts clean.
    pub const fn rearm(&mut self) {
        self.suspended = false;
    }

    /// Record an empty range; `Ok(Warn)` while inside the limit,
    /// `Err(Consistency)` once the graded signal hard-fails. A suspended
    /// gate records nothing and stays at `Ok(Warn)`.
    ///
    /// # Errors
    /// [`ChainError::Consistency`] when the graded signal hard-fails (D6).
    pub fn record_empty(
        &mut self,
        range_len: u32,
        tip_delta: u32,
    ) -> Result<ZeroMatchGrade, ChainError> {
        if self.suspended {
            return Ok(ZeroMatchGrade::Warn);
        }
        self.tracker
            .record_empty(range_len, tip_delta)
            .map_err(|e| integrity_fact(&e))
    }

    /// Record a range with at least one match (resets the graded signal).
    pub const fn record_match(&mut self) {
        self.tracker.record_match();
    }

    /// Current grade without recording anything.
    #[must_use]
    pub const fn grade(&self) -> ZeroMatchGrade {
        self.tracker.grade()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;

    use super::*;



    #[test]
    fn commit_refuses_unobserved_hash() {
        let h1 = BlockHash::from_byte_array([1u8; 32]);
        let observed = ObservedBlock {
            height: 100,
            hash: h1,
        };
        let other = BlockHash::from_byte_array([2u8; 32]);
        let err = commit_on_observed(100, other, &observed).unwrap_err();
        assert!(matches!(err, ChainError::Consistency { .. }));
    }

    #[test]
    fn commit_accepts_hash_backed_and_resume_verifies() {
        let h1 = BlockHash::from_byte_array([1u8; 32]);
        let observed = ObservedBlock {
            height: 100,
            hash: h1,
        };
        let cp = commit_on_observed(100, h1, &observed).expect("hash-backed");
        assert_eq!(cp.as_tuple(), (100, h1));
        cp.verify_resume(&observed).expect("same chain");
        let reorged = ObservedBlock {
            height: 100,
            hash: BlockHash::from_byte_array([3u8; 32]),
        };
        let err = cp.verify_resume(&reorged).unwrap_err();
        assert!(matches!(err, ChainError::Consistency { .. }));
    }

    #[test]
    fn depth_buffer_never_confirms_mempool() {
        let gate = DepthBuffer::with_depth(100, 3);
        assert!(!gate.confirms(0), "height-0 mempool sentinel never confirms");
        assert!(!gate.confirms(99), "2 deep < 3");
        assert!(gate.confirms(98), "3 deep");
        assert_eq!(gate.confirmations(98), 3);
    }

    #[test]
    fn depth_buffer_default_is_six() {
        let gate = DepthBuffer::new(10);
        assert!(!gate.confirms(6), "10-6+1 = 5 deep < 6");
        assert!(gate.confirms(5), "10-5+1 = 6 deep");
    }

    #[test]
    fn zero_match_gate_grades_then_hard_fails() {
        let mut gate = ZeroMatchGate::new();
        for _ in 0..10 {
            gate.record_empty(10, 5).expect("warn range");
        }
        assert!(matches!(gate.grade(), ZeroMatchGrade::Warn));
        let mut gate = ZeroMatchGate::new();
        let err = gate.record_empty(200, 0).unwrap_err();
        assert!(matches!(
            err,
            ChainError::Consistency { .. }
        ));
    }
}
