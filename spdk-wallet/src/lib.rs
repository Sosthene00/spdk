//! SPDK wallet: the high-level consumer surface of the Silent Payments Dev
//! Kit.
//!
//! # Monitoring the chain (WI-11)
//!
//! The unified chain-monitor surface is re-exported as
//! [`spdk_wallet::monitor`] (see `MIGRATION.md` at the repository root for
//! the path from the deprecated `FrigateScanner` API). Consumers build a
//! monitor end to end through this crate only — the downstream-style
//! compile test below imports no other spdk crate.
//!
//! Compile-checked, not run (`no_run`: it would need a live blindbit
//! server).
//!
//! ```
//! use futures::StreamExt as _;
//! use spdk_wallet::{
//!     backend_blindbit_v1::{BindPoint, BlindbitClient, BlindbitMonitor},
//!     bitcoin::{Amount, Network, secp256k1::SecretKey},
//!     client::{SpClient, SpendKey},
//!     monitor::{ChainMonitor, MonitorEvent},
//! };
//! # use std::collections::HashSet;
//!
//! # async fn build_a_monitor() -> Result<(), spdk_wallet::monitor::ChainError> {
//! let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
//! let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
//! let sp_client =
//!     SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Signet).unwrap();
//!
//! // Probe the server's capability + chain identity, verify the tip, bind
//! // the session as a BIRTH wallet (live leg folded in — one matching
//! // instance behind it): the sweep covers the FULL history from genesis,
//! // or from the wallet birthday via `BindPoint::Birth(Some(birthday))`.
//! // A tip-bind never scans history; an already-caught-up wallet binds
//! // with `BindPoint::CaughtUp` or resumes via `connect_and_resume*`.
//! let mut session = BlindbitMonitor::connect_and_bind_with_live(
//!     BlindbitClient::new("127.0.0.1:8080").unwrap(),
//!     Amount::from_sat(546),
//!     Network::Signet,
//!     scan_sk,
//!     sp_client.receiver(),
//!     HashSet::new(),
//!     BindPoint::Birth(None),
//! )
//! .await?;
//!
//! // One-shot startup sweep gate (contract rule 3), then the unified
//! // event stream: the sweep is its first leg.
//! session.startup_sweep()?;
//! let mut events = session.events()?;
//! while let Some(event) = events.next().await {
//!     match event {
//!         MonitorEvent::Confirmed(output) => {
//!             // Persist the outpoint; `output.spend` carries the spendable
//!             // material (TxOut + tweak scalar + optional label).
//!         }
//!         MonitorEvent::Unconfirmed(_) | MonitorEvent::Spent(_) => {}
//!         MonitorEvent::Tip { .. } | MonitorEvent::CaughtUp => {}
//!         MonitorEvent::Checkpoint { height, block_hash } => {
//!             // Persist the committed resume point; pass the pair back
//!             // on reconnect (connect_and_resume*).
//!             let _ = (height, block_hash);
//!         }
//!         MonitorEvent::Extension(_) => {}
//!         MonitorEvent::Capabilities(_) => {} // facade streams open with it
//!         MonitorEvent::Disconnected(_) => break, // reconnect is consumer policy
//!     }
//! }
//! # Ok(())
//! # }
//! ```

mod bip321_parsing;
pub mod client;

// re-export traits for consumers who need to provide valid implementors
// re-export blindbit backend if enabled
#[cfg(feature = "backend-blindbit-v1")]
pub use backend_blindbit_v1;
// re-export libraries for consumers
pub use bip321;
pub use bip321_parsing::{SpUriExtension, SpUriParseError, parse_sp, parse_tsp};
// re-export local scanner if enabled
#[cfg(feature = "bip392")]
pub use bip392;
pub use bitcoin;
// re-export the frigate remote-scanner backend if enabled (WI-11): its
// unified front end is `frigate::FrigateMonitor`
#[cfg(feature = "frigate")]
pub use frigate;
#[cfg(feature = "local-scanner")]
pub use local_scanner::SpScanner;
pub use silentpayments;
// WI-11: the unified chain-monitor surface (D-A: `chain` is the INTERNAL
// data-source trait, not the consumer API — it stays re-exported only until
// Dana stops using it; build monitors through `monitor` instead).
pub use spdk_core::{chain, monitor, scanner};

// Consumer redesign: the concrete consumer facade — one `ChainMonitor`
// constructed from a `BackendConfig` enum, wrapping the existing engines
// (blindbit resume session / frigate monitor). The concrete type is
// re-exported at the crate ROOT: the `monitor::ChainMonitor` name stays
// the spdk-core trait.
mod chain_monitor;
#[cfg(feature = "backend-blindbit-v1")]
pub use chain_monitor::BlindbitConfig;
#[cfg(feature = "frigate")]
pub use chain_monitor::FrigateConfig;
pub use chain_monitor::{BackendConfig, ChainMonitor};
