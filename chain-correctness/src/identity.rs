//! Chain identity probe (D4): per-network connect-time identity check.
//!
//! Refuse-to-scan semantics: any mismatch is a loud typed error, never a
//! warning. On regtest the genesis comparison proves nothing (every regtest
//! chain shares the genesis), so identity is proven by the block hash at
//! height 1 as attested by the backend's own data path, cross-checked against
//! the configured bitcoind where available (the sanctioned cross-check per
//! D4, fail-fast on mismatch). On public networks the known genesis hash is
//! the proof.

use bitcoin::blockdata::constants::genesis_block;
use bitcoin::{BlockHash, Network};

use crate::error::ChainIntegrityError;

/// What a backend self-reports at connect time (D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedChainIdentity {
    /// Network the backend self-reports.
    pub network: Network,
    /// Genesis hash the backend self-reports.
    pub genesis_hash: BlockHash,
    /// Hash of the block at height 1 as seen in the backend's own data path.
    ///
    /// Required for regtest (genesis proves nothing there); ignored for
    /// public networks, where the genesis hash already proves identity.
    pub hash_at_height_1: Option<BlockHash>,
}

/// Known genesis hash for a network, taken from the `bitcoin` crate's own
/// built-in chain parameters.
#[must_use]
pub fn expected_genesis_hash(network: Network) -> BlockHash {
    genesis_block(network).block_hash()
}

/// Connect-time identity probe (D4).
///
/// * Public networks: self-reported network must match the configured one and
///   the self-reported genesis must equal the known genesis.
/// * Regtest: self-reported network must match, a hash-at-height-1
///   attestation from the backend's own data path is mandatory, and when a
///   `cross_check_hash_at_height_1` (from the configured bitcoind) is given
///   it must agree, fail-fast.
///
/// Any failure is a loud typed error: refuse to scan.
pub fn probe_identity(
    expected: Network,
    observed: &ObservedChainIdentity,
    cross_check_hash_at_height_1: Option<BlockHash>,
) -> Result<(), ChainIntegrityError> {
    if observed.network != expected {
        return Err(ChainIntegrityError::IdentityMismatch {
            expected_network: format!("{expected}"),
            observed_network: format!("{}", observed.network),
        });
    }
    match expected {
        Network::Regtest => probe_regtest_identity(observed, cross_check_hash_at_height_1),
        _ => probe_public_identity(expected, observed),
    }
}

fn probe_regtest_identity(
    observed: &ObservedChainIdentity,
    cross_check: Option<BlockHash>,
) -> Result<(), ChainIntegrityError> {
    let backend_hash = observed.hash_at_height_1.ok_or_else(|| {
        ChainIntegrityError::IdentityUnprovable {
            reason: String::from(
                "regtest genesis comparison proves nothing; a hash-at-height-1 \
                 attestation from the backend's own data path is required",
            ),
        }
    })?;
    if let Some(cross_check_hash) = cross_check {
        if cross_check_hash != backend_hash {
            return Err(ChainIntegrityError::IdentityCrossCheckMismatch {
                at_height: 1,
                backend_hash,
                cross_check_hash,
            });
        }
    }
    Ok(())
}

fn probe_public_identity(
    expected: Network,
    observed: &ObservedChainIdentity,
) -> Result<(), ChainIntegrityError> {
    let expected_genesis = expected_genesis_hash(expected);
    if observed.genesis_hash != expected_genesis {
        return Err(ChainIntegrityError::GenesisMismatch {
            network: format!("{expected}"),
            expected: expected_genesis,
            observed: observed.genesis_hash,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{BlockHash, Network};

    use super::{ObservedChainIdentity, expected_genesis_hash, probe_identity};
    use crate::error::ChainIntegrityError;

    fn observed(network: Network, genesis: BlockHash, hash_at_1: Option<BlockHash>) -> ObservedChainIdentity {
        ObservedChainIdentity {
            network,
            genesis_hash: genesis,
            hash_at_height_1: hash_at_1,
        }
    }

    fn hash(hex: &str) -> BlockHash {
        hex.parse::<BlockHash>().expect("valid hex")
    }

    #[test]
    fn public_network_matching_genesis_passes() {
        let net = Network::Bitcoin;
        let obs = observed(net, expected_genesis_hash(net), None);
        assert_eq!(probe_identity(net, &obs, None), Ok(()));
    }

    #[test]
    fn public_network_wrong_genesis_is_a_typed_refusal() {
        let net = Network::Bitcoin;
        let obs = observed(net, hash(&"00".repeat(32)), None);
        assert_eq!(
            probe_identity(net, &obs, None),
            Err(ChainIntegrityError::GenesisMismatch {
                network: String::from("bitcoin"),
                expected: expected_genesis_hash(net),
                observed: hash(&"00".repeat(32)),
            })
        );
    }

    #[test]
    fn self_reported_network_mismatch_refuses_to_scan() {
        let obs = observed(Network::Testnet, expected_genesis_hash(Network::Testnet), None);
        assert!(matches!(
            probe_identity(Network::Bitcoin, &obs, None),
            Err(ChainIntegrityError::IdentityMismatch { .. })
        ));
    }

    #[test]
    fn regtest_without_height_1_attestation_is_unprovable() {
        let obs = observed(Network::Regtest, expected_genesis_hash(Network::Regtest), None);
        assert!(matches!(
            probe_identity(Network::Regtest, &obs, None),
            Err(ChainIntegrityError::IdentityUnprovable { .. })
        ));
    }

    #[test]
    fn regtest_with_height_1_attestation_passes_without_cross_check() {
        let h1 = hash(&"11".repeat(32));
        let obs = observed(Network::Regtest, expected_genesis_hash(Network::Regtest), Some(h1));
        assert_eq!(probe_identity(Network::Regtest, &obs, None), Ok(()));
    }

    #[test]
    fn regtest_cross_check_agreement_passes() {
        let h1 = hash(&"22".repeat(32));
        let obs = observed(Network::Regtest, expected_genesis_hash(Network::Regtest), Some(h1));
        assert_eq!(probe_identity(Network::Regtest, &obs, Some(h1)), Ok(()));
    }

    #[test]
    fn regtest_cross_check_disagreement_is_loud_fail_fast() {
        let h1 = hash(&"33".repeat(32));
        let other = hash(&"44".repeat(32));
        let obs = observed(Network::Regtest, expected_genesis_hash(Network::Regtest), Some(h1));
        assert_eq!(
            probe_identity(Network::Regtest, &obs, Some(other)),
            Err(ChainIntegrityError::IdentityCrossCheckMismatch {
                at_height: 1,
                backend_hash: h1,
                cross_check_hash: other,
            })
        );
    }
}
