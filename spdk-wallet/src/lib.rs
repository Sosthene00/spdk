//! SPDK wallet: the high-level consumer surface of the Silent Payments Dev
//! Kit.
//!
//! # Monitoring the chain (WI-11)
//!
//! The concrete consumer chain-monitor facade is re-exported at the crate
//! root: ONE [`ChainMonitor`] constructed from a [`BackendConfig`] enum,
//! wrapping the existing per-backend engines. After construction the
//! consumer ONLY reads the ONE long-lived event stream — no
//! `startup_sweep` gate, no `capabilities()`/`checkpoint()` getters, no
//! `events()` re-open (the deprecated `FrigateScanner` API is mapped in
//! `MIGRATION.md` at the repository root). Consumers build a monitor end
//! to end through this crate only — the downstream-style compile test
//! below imports no other spdk crate.
//!
//! Compile-checked, not run (`no_run`: it would need a live blindbit
//! server).
//!
//! ```
//! use futures::StreamExt as _;
//! use spdk_wallet::{
//!     backend_blindbit_v1::BlindbitClient,
//!     bitcoin::{Amount, Network, absolute::Height, blockdata::constants::genesis_block,
//!               secp256k1::SecretKey},
//!     client::{SpClient, SpendKey},
//!     monitor::MonitorEvent,
//!     {BackendConfig, BlindbitConfig, ChainMonitor},
//! };
//! # use std::collections::HashSet;
//!
//! # async fn build_a_monitor() -> Result<(), spdk_wallet::monitor::ChainError> {
//! let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
//! let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
//! let sp_client =
//!     SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Signet).unwrap();
//!
//! // ONE start point: the hash-backed checkpoint `(height, block_hash)` —
//! // no genesis, no birthday, no bind point. A first-run wallet converts
//! // its birthday into `(birthday - 1, hash)` (the hash is a wallet-side
//! // lookup — blindbit attests it through its own filter endpoints) so the
//! // sweep includes the birthday block; the genesis pair stands in here.
//! // A resume passes the last persisted `Checkpoint` event's payload.
//! let checkpoint = (
//!     Height::from_consensus(0).unwrap(),
//!     genesis_block(Network::Signet).block_hash(),
//! );
//!
//! // Construct the concrete consumer facade from the backend config, then
//! // open the ONE long-lived stream: opening it STARTS the catch-up (the
//! // sweep is the stream's first leg) — there is no `startup_sweep` call,
//! // no capabilities/checkpoint getters, and no `events()` re-open
//! // (blindbit tip polling lives INSIDE the monitor, driven by this loop's
//! // pending poll; the poll interval defaults to 10 s on the config).
//! let mut monitor = ChainMonitor::connect(
//!     scan_sk,
//!     sp_client.receiver(),
//!     Network::Signet,
//!     checkpoint,
//!     HashSet::new(),
//!     BackendConfig::Blindbit(BlindbitConfig::new(
//!         BlindbitClient::new("127.0.0.1:8080").unwrap(),
//!         Amount::from_sat(546),
//!     )),
//! )
//! .await?;
//! let mut events = monitor.events()?;
//! while let Some(event) = events.next().await {
//!     match event {
//!         // The stream is self-describing: the FIRST fact carries the
//!         // backend's real declared capability set.
//!         MonitorEvent::Capabilities(_) => {}
//!         MonitorEvent::Confirmed(output) => {
//!             // Persist the outpoint; `output.spend` carries the spendable
//!             // material (TxOut + tweak scalar + optional label).
//!         }
//!         MonitorEvent::Unconfirmed(_) | MonitorEvent::Spent(_) => {}
//!         MonitorEvent::Tip { .. } | MonitorEvent::CaughtUp | MonitorEvent::Extension(_) => {}
//!         MonitorEvent::Checkpoint { height, block_hash } => {
//!             // Persist the committed resume pair; pass the pair back into
//!             // `ChainMonitor::connect` on reconnect.
//!             let _ = (height, block_hash);
//!         }
//!         MonitorEvent::Disconnected(_) => break, // recovery: a NEW ChainMonitor from the last persisted pair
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
