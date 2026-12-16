//! Hash-continuity validator (D5): consecutive blocks in a scan must link
//! parent -> hash; a break is a typed error.

use bitcoin::BlockHash;

use crate::error::ChainIntegrityError;

/// One block's position in a scan: its height, its own hash and the parent
/// hash it claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLink {
    /// Height of this block.
    pub height: u32,
    /// Hash of this block.
    pub hash: BlockHash,
    /// Parent hash this block claims.
    pub parent_hash: BlockHash,
}

/// Validate that `next` directly follows `prev` on the same chain.
///
/// Two checks, both typed failures on violation:
/// * heights are consecutive (`next.height == prev.height + 1`);
/// * the parent link holds (`next.parent_hash == prev.hash`).
pub fn validate_continuity(prev: &BlockLink, next: &BlockLink) -> Result<(), ChainIntegrityError> {
    if next.height != prev.height.saturating_add(1) {
        return Err(ChainIntegrityError::NonConsecutiveHeights {
            expected: prev.height.saturating_add(1),
            observed: next.height,
        });
    }
    if next.parent_hash != prev.hash {
        return Err(ChainIntegrityError::HashContinuityBreak {
            at_height: next.height,
            expected_parent: prev.hash,
            observed_parent: next.parent_hash,
        });
    }
    Ok(())
}

/// Validate a whole run of consecutive blocks in scan order.
pub fn validate_chain(links: &[BlockLink]) -> Result<(), ChainIntegrityError> {
    for pair in links.windows(2) {
        validate_continuity(&pair[0], &pair[1])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::BlockHash;

    use super::{BlockLink, validate_chain, validate_continuity};
    use crate::error::ChainIntegrityError;

    fn hash(byte: u8) -> BlockHash {
        format!("{byte:02x}")
            .repeat(32)
            .parse::<BlockHash>()
            .expect("valid hex")
    }

    fn link(height: u32, own: u8, parent: u8) -> BlockLink {
        BlockLink {
            height,
            hash: hash(own),
            parent_hash: hash(parent),
        }
    }

    #[test]
    fn consecutive_linked_blocks_pass() {
        let prev = link(100, 1, 0);
        let next = link(101, 2, 1);
        assert_eq!(validate_continuity(&prev, &next), Ok(()));
    }

    #[test]
    fn parent_break_is_typed_error() {
        let prev = link(100, 1, 0);
        let next = link(101, 2, 9); // claims a parent that is not prev's hash
        assert_eq!(
            validate_continuity(&prev, &next),
            Err(ChainIntegrityError::HashContinuityBreak {
                at_height: 101,
                expected_parent: hash(1),
                observed_parent: hash(9),
            })
        );
    }

    #[test]
    fn height_gap_is_typed_error() {
        let prev = link(100, 1, 0);
        let next = link(102, 2, 1);
        assert_eq!(
            validate_continuity(&prev, &next),
            Err(ChainIntegrityError::NonConsecutiveHeights {
                expected: 101,
                observed: 102,
            })
        );
    }

    #[test]
    fn chain_validation_finds_first_break() {
        let chain = vec![link(100, 1, 0), link(101, 2, 1), link(102, 3, 8), link(103, 4, 3)];
        assert!(matches!(
            validate_chain(&chain),
            Err(ChainIntegrityError::HashContinuityBreak { at_height: 102, .. })
        ));
    }

    #[test]
    fn clean_chain_passes() {
        let chain = vec![link(100, 1, 0), link(101, 2, 1), link(102, 3, 2)];
        assert_eq!(validate_chain(&chain), Ok(()));
    }
}
