//! Per-backend explicit capability flags (ruling D2).
//!
//! Consumers branch on **capability**, never on backend identity. A backend
//! declares what it truly supports; a capability is never faked — requesting
//! an un-declared capability returns [`ChainError::CapabilityRefused`].

use crate::monitor::error::ChainError;

/// A single queryable capability of a chain monitor backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    /// The backend can report unconfirmed (mempool, height-0) discoveries.
    /// Per the shared contract these are candidates only: never checkpoints,
    /// never confirmations. Backends without this flag simply never emit
    /// [`crate::monitor::events::MonitorEvent::Unconfirmed`].
    MempoolLeg,
    /// The backend can self-attest its tip as `(height, block_hash)` (D3/D4).
    /// Backends without this flag cannot be trusted for checkpoint commits
    /// on their own and require the sanctioned bitcoind cross-check.
    VerifiedTipWithHash,
    /// The backend offers an adapted push stream. Push is an optimization,
    /// pull is truth: absence of this flag means pull-only operation.
    PushStream,
}

impl Capability {
    /// Stable machine-readable name (used in errors and over FRB).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MempoolLeg => "mempool_leg",
            Self::VerifiedTipWithHash => "verified_tip_with_hash",
            Self::PushStream => "push_stream",
        }
    }
}

/// The explicit capability set declared by a backend.
///
/// Construct with [`CapabilitySet::none`] and enable exactly what the backend
/// truly supports (`..`-update or the `with_*` builders). Never default a flag
/// to `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitySet {
    /// See [`Capability::MempoolLeg`].
    pub mempool_leg: bool,
    /// See [`Capability::VerifiedTipWithHash`].
    pub verified_tip_with_hash: bool,
    /// See [`Capability::PushStream`].
    pub push_stream: bool,
}

impl CapabilitySet {
    /// A backend that declares nothing. Start here and enable deliberately.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            mempool_leg: false,
            verified_tip_with_hash: false,
            push_stream: false,
        }
    }

    /// Builder: enable [`Capability::MempoolLeg`].
    #[must_use]
    pub const fn with_mempool_leg(mut self) -> Self {
        self.mempool_leg = true;
        self
    }

    /// Builder: enable [`Capability::VerifiedTipWithHash`].
    #[must_use]
    pub const fn with_verified_tip_with_hash(mut self) -> Self {
        self.verified_tip_with_hash = true;
        self
    }

    /// Builder: enable [`Capability::PushStream`].
    #[must_use]
    pub const fn with_push_stream(mut self) -> Self {
        self.push_stream = true;
        self
    }

    /// Whether `capability` is declared.
    pub const fn has(self, capability: Capability) -> bool {
        match capability {
            Capability::MempoolLeg => self.mempool_leg,
            Capability::VerifiedTipWithHash => self.verified_tip_with_hash,
            Capability::PushStream => self.push_stream,
        }
    }

    /// Fact-check a consumer request: `Ok(())` only if the backend declared
    /// `capability`, otherwise `Err(ChainError::CapabilityRefused)`.
    pub fn requires(self, capability: Capability) -> Result<(), ChainError> {
        if self.has(capability) {
            Ok(())
        } else {
            Err(ChainError::CapabilityRefused {
                capability: capability.name().to_owned(),
            })
        }
    }
}
