//! Closed error enum for the unified chain-monitor layer.
//!
//! Facts only (ruling D6): every variant reports **what happened**, never what
//! the consumer should do about it. Terminality (e.g. treating
//! [`ChainError::ConnectionLost`] as fatal) is **consumer policy** — the
//! monitor trait never decides recovery, retry, or shutdown.

use std::fmt;

/// A fact reported by a chain monitor backend. Closed set: match exhaustively,
/// new facts are added only by versioning this enum (one FRB surface, D1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ChainError {
    /// Fetching block data (pull leg) failed for the stated reason.
    FetchFailed { detail: String },
    /// Data from the backend failed a consistency check (hash mismatch,
    /// gap in range, checkpoint confusion, ...).
    Consistency { detail: String },
    /// The consumer requested a capability the backend did not declare.
    CapabilityRefused { capability: String },
    /// The connection to the backend was lost.
    ConnectionLost { detail: String },
    /// Subscribing to a push stream failed.
    SubscribeFailed { detail: String },
    /// A startup or history sweep failed.
    SweepFailed { detail: String },
    /// The shared event contract (see `CONTRACT.md`) was violated by the
    /// request itself, e.g. consuming live events before the mandatory
    /// one-shot startup sweep, or an unparsable backend URL in the
    /// consumer's config (CM-R3: a config typo is a request-side violation —
    /// backend-data checks are [`ChainError::Consistency`]).
    ContractViolation { detail: String },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FetchFailed { detail } => write!(f, "fetch failed: {detail}"),
            Self::Consistency { detail } => write!(f, "consistency: {detail}"),
            Self::CapabilityRefused { capability } => {
                write!(f, "capability refused: {capability}")
            }
            Self::ConnectionLost { detail } => write!(f, "connection lost: {detail}"),
            Self::SubscribeFailed { detail } => write!(f, "subscribe failed: {detail}"),
            Self::SweepFailed { detail } => write!(f, "sweep failed: {detail}"),
            Self::ContractViolation { detail } => {
                write!(f, "contract violation: {detail}")
            }
        }
    }
}

impl std::error::Error for ChainError {}
