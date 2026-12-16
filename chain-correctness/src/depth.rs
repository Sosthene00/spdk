//! Depth-buffer confirm rule (D5): nothing graduates to confirmed until it is
//! `CONFIRMATION_DEPTH` blocks deep. Exposed as pure functions so both
//! backends share exactly one rule.

/// Default confirmation depth (D5): nothing is confirmed until 6 deep.
pub const CONFIRMATION_DEPTH: u32 = 6;

/// Pure confirm rule: is the block at `block_height` confirmed, given a chain
/// tip at `tip_height` and a required depth of `depth` blocks?
///
/// A block is `depth` deep once `tip_height - block_height + 1 >= depth`.
///
/// Height 0 is the mempool sentinel (D2): mempool rows live in the candidates
/// table only and never graduate to confirmed, so this function returns
/// `false` for `block_height == 0` unconditionally.
#[must_use]
pub const fn is_confirmed(tip_height: u32, block_height: u32, depth: u32) -> bool {
    if block_height == 0 {
        return false;
    }
    match block_height.checked_add(depth) {
        Some(sum) => match sum.checked_sub(1) {
            Some(required_tip) => tip_height >= required_tip,
            None => false,
        },
        None => false,
    }
}

/// Confirm rule at the default depth ([`CONFIRMATION_DEPTH`], 6).
#[must_use]
pub const fn is_confirmed_at_default_depth(tip_height: u32, block_height: u32) -> bool {
    is_confirmed(tip_height, block_height, CONFIRMATION_DEPTH)
}

/// Number of confirmations a block has at the given tip (0 for the mempool
/// sentinel height 0). Saturating.
#[must_use]
pub const fn confirmations(tip_height: u32, block_height: u32) -> u32 {
    if block_height == 0 || tip_height < block_height {
        return 0;
    }
    tip_height.saturating_sub(block_height).saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::{CONFIRMATION_DEPTH, confirmations, is_confirmed, is_confirmed_at_default_depth};

    #[test]
    fn default_depth_is_six() {
        assert_eq!(CONFIRMATION_DEPTH, 6);
    }

    #[test]
    fn nothing_confirmed_until_six_deep() {
        let block = 1000;
        // 1 conf (block IS the tip): not confirmed.
        assert!(!is_confirmed_at_default_depth(1000, block));
        // 5 deep: still not confirmed.
        assert!(!is_confirmed_at_default_depth(1004, block));
        // 6 deep: confirmed.
        assert!(is_confirmed_at_default_depth(1005, block));
        // Deeper stays confirmed.
        assert!(is_confirmed_at_default_depth(2000, block));
    }

    #[test]
    fn depth_boundary_is_inclusive() {
        assert!(!is_confirmed(100, 100, 6));
        assert!(!is_confirmed(104, 100, 6));
        assert!(is_confirmed(105, 100, 6));
    }

    #[test]
    fn custom_depth_is_honored() {
        assert!(is_confirmed(100, 100, 1));
        assert!(!is_confirmed(100, 100, 2));
    }

    #[test]
    fn mempool_height_zero_never_confirms() {
        assert!(!is_confirmed_at_default_depth(1_000_000, 0));
        assert_eq!(confirmations(1_000_000, 0), 0);
    }

    #[test]
    fn confirmations_count_matches_rule() {
        assert_eq!(confirmations(1005, 1000), 6);
        assert_eq!(confirmations(999, 1000), 0);
    }
}
