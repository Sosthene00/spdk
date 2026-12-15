//! Chain-correctness primitives for silent-payment scanning backends.
//!
//! Self-contained by design: this crate depends only on `bitcoin` + `serde`
//! and has **zero** dependency on `scanners/`, `backends/`, `spdk-core` or any
//! unified trait layer. The unified chain-monitor trait layer (lane G1) can
//! adopt these primitives by calling them from its trait default methods.
//!
//! # Deliverable mapping (frigate-restart card `t_a2556249`, rulings D3-D5)
//!
//! | Deliverable | Ruling | Where |
//! |---|---|---|
//! | Chain identity probe, refuse-to-scan on mismatch | D4 | [`identity`] |
//! | `Checkpoint{height, block_hash}` committed only on a hash seen in the backend's own data path; hash verification is the mandatory first step of every resume | D3+D4 | [`checkpoint`] |
//! | Hash-continuity validator (parent -> hash linking) | D5 | [`continuity`] |
//! | Depth-buffer confirm rule (default 6, pure function) | D5 | [`depth`] |
//! | `OwnedOutputRow` + reorg purge/invalidation path | D5 | [`owned`] |
//! | Graded zero-match signal (warn -> hard-fail) | D6 | [`zero_match`] |
//!
//! All failures are loud typed errors ([`error::ChainIntegrityError`]); the
//! trait reports facts, terminality is consumer policy (D6).

pub mod checkpoint;
pub mod continuity;
pub mod depth;
pub mod error;
pub mod identity;
pub mod owned;
pub mod zero_match;

pub use checkpoint::{ChainCheckpoint, ObservedBlock};
pub use continuity::BlockLink;
pub use error::ChainIntegrityError;
pub use identity::{probe_identity, ObservedChainIdentity};
pub use owned::{OwnedOutputRow, OutputState, PurgePlan};
pub use zero_match::{ZeroMatchGrade, ZeroMatchTracker};
