//! Unified chain-monitor engine layer (grill rulings D1/D2, card G1).
//!
//! One pull-shaped block-data core ([`ChainMonitorCore`]), one unified event
//! surface (inherent methods on [`MonitorSession`] and `FrigateMonitor` +
//! [`MonitorEvent`]; DEGEN-3 deleted the `ChainMonitor` trait), explicit
//! capabilities ([`CapabilitySet`]), and a closed facts-only error enum
//! ([`ChainError`]). The binding event contract lives in `CONTRACT.md` next
//! to this module and is mirrored as doc comments on the inherent engine
//! surfaces. Terminality and recovery
//! are consumer policy (D6); reorg handling is deferred with schema reserved
//! on every event (D5). Backends conform in later cards (G2/G3).

pub mod capability;
pub mod core;
pub mod error;
pub mod fold;
pub mod events;
pub mod integrity;
pub mod local;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod spend_material_pin;

pub use capability::{Capability, CapabilitySet};
pub use core::{
    BlockDataBundle, ChainMonitorCore, LiveEventSource, LiveTick, MatchedInput, MatchedOutput,
    MonitorSession, RefreshTipFuture,
};
pub use error::ChainError;
pub use local::{LocalScanCore, spender_unattested};
pub use fold::{DeliveryLeg, MonitorFold, SweepDiscovery};
pub use events::{
    BackendExtension, MonitorEvent, OutputEvent, SpendEvent, events_for_block,
    validate_confirmed_spend_material,
};
pub use chain_correctness::checkpoint::ObservedBlock;
pub use integrity::{
    DepthBuffer, VerifiedCheckpoint, ZeroMatchGate, commit_on_observed, integrity_fact,
    probe_chain_identity, verify_resume,
};
