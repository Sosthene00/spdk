//! Graded zero-match signal (D6): distinguish genuine no-payments from
//! empty-but-valid data. Warn at first; hard-fail once consecutive empty
//! ranges have covered more tip movement than
//! [`ZERO_MATCH_TIP_DELTA_LIMIT`] allows.

use crate::error::ChainIntegrityError;

/// How much tip movement (in blocks, cumulative over consecutive empty
/// ranges) may pass with zero matches before the signal escalates from warn
/// to hard-fail. Default: 144 blocks, i.e. roughly one day of mainnet blocks.
pub const ZERO_MATCH_TIP_DELTA_LIMIT: u32 = 144;

/// Graded zero-match signal (D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroMatchGrade {
    /// Empty range over valid data: warn, keep scanning.
    Warn,
    /// Consecutive empty ranges covered more tip movement than the limit:
    /// escalate. Surfaced as
    /// [`ChainIntegrityError::ZeroMatchHardFail`].
    HardFail,
}

/// Tracks consecutive empty scan ranges and the tip movement they covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroMatchTracker {
    consecutive_empty_ranges: u32,
    cumulative_tip_delta: u32,
}

impl ZeroMatchTracker {
    /// A tracker with no empty ranges observed yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            consecutive_empty_ranges: 0,
            cumulative_tip_delta: 0,
        }
    }

    /// Record one empty scan range: `range_len` blocks were scanned and the
    /// tip advanced by `tip_delta` blocks since the last range. The larger of
    /// the two is credited as covered tip movement, so both long static-range
    /// scans and many small ranges against a fast tip escalate.
    ///
    /// Returns [`ZeroMatchGrade::Warn`] while the covered movement is within
    /// [`ZERO_MATCH_TIP_DELTA_LIMIT`], and a loud
    /// [`ChainIntegrityError::ZeroMatchHardFail`] once it is exceeded (D6).
    pub fn record_empty(
        &mut self,
        range_len: u32,
        tip_delta: u32,
    ) -> Result<ZeroMatchGrade, ChainIntegrityError> {
        self.consecutive_empty_ranges = self.consecutive_empty_ranges.saturating_add(1);
        self.cumulative_tip_delta = self
            .cumulative_tip_delta
            .saturating_add(range_len.max(tip_delta));
        match self.grade() {
            ZeroMatchGrade::Warn => Ok(ZeroMatchGrade::Warn),
            ZeroMatchGrade::HardFail => Err(ChainIntegrityError::ZeroMatchHardFail {
                consecutive_empty_ranges: self.consecutive_empty_ranges,
                tip_delta: self.cumulative_tip_delta,
            }),
        }
    }

    /// Record a range with at least one match: the graded signal resets.
    pub const fn record_match(&mut self) {
        self.consecutive_empty_ranges = 0;
        self.cumulative_tip_delta = 0;
    }

    /// Current grade without recording anything.
    #[must_use]
    pub const fn grade(&self) -> ZeroMatchGrade {
        if self.cumulative_tip_delta > ZERO_MATCH_TIP_DELTA_LIMIT {
            ZeroMatchGrade::HardFail
        } else {
            ZeroMatchGrade::Warn
        }
    }
}

impl Default for ZeroMatchTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{ZERO_MATCH_TIP_DELTA_LIMIT, ZeroMatchGrade, ZeroMatchTracker};
    use crate::error::ChainIntegrityError;

    #[test]
    fn first_empty_range_is_a_warn() {
        let mut t = ZeroMatchTracker::new();
        assert_eq!(t.record_empty(10, 10), Ok(ZeroMatchGrade::Warn));
    }

    #[test]
    fn empty_ranges_within_tip_delta_limit_stay_warn() {
        let mut t = ZeroMatchTracker::new();
        // Cumulative covered movement stays at or below the limit.
        let mut covered = 0;
        while covered + 20 <= ZERO_MATCH_TIP_DELTA_LIMIT {
            assert_eq!(t.record_empty(20, 20), Ok(ZeroMatchGrade::Warn));
            covered += 20;
        }
        assert_eq!(t.grade(), ZeroMatchGrade::Warn);
    }

    #[test]
    fn consecutive_empties_above_tip_delta_hard_fail() {
        let mut t = ZeroMatchTracker::new();
        let mut result = Ok(ZeroMatchGrade::Warn);
        let mut ranges = 0;
        while result.is_ok() {
            result = t.record_empty(50, 50);
            ranges += 1;
        }
        assert!(matches!(
            result,
            Err(ChainIntegrityError::ZeroMatchHardFail { .. })
        ));
        assert!(ranges >= 3, "should take more than two ranges at 50 each");
    }

    #[test]
    fn a_match_resets_the_signal() {
        let mut t = ZeroMatchTracker::new();
        for _ in 0..2 {
            let _ = t.record_empty(70, 70);
        }
        t.record_match();
        assert_eq!(t.grade(), ZeroMatchGrade::Warn);
        // And escalation starts over from the reset state.
        assert_eq!(t.record_empty(70, 70), Ok(ZeroMatchGrade::Warn));
    }

    #[test]
    fn grade_is_exactly_at_limit_warns_strictly_above_fails() {
        let mut t = ZeroMatchTracker::new();
        let _ = t.record_empty(ZERO_MATCH_TIP_DELTA_LIMIT, 0);
        assert_eq!(t.grade(), ZeroMatchGrade::Warn);
        let _ = t.record_empty(1, 0);
        assert_eq!(t.grade(), ZeroMatchGrade::HardFail);
    }
}
