//! The concrete consumer chain-monitor facade (consumer redesign): ONE
//! concrete [`ChainMonitor`] type constructed from a [`BackendConfig`]
//! enum, wrapping the existing per-backend engines. After construction the
//! consumer talks to this one type; it never touches `BlindbitMonitor` /
//! `FrigateMonitor` / `MonitorSession` again.
//!
//! # Start point
//!
//! The constructor takes exactly ONE start point: the hash-backed
//! checkpoint `(height, block_hash)`. Genesis and birthday are NOT monitor
//! arguments — a first-run wallet converts its birthday into the
//! checkpoint `(birthday - 1, hash)` itself and passes that pair (the hash
//! source is wallet-side, e.g. the backend's own attestation or bitcoind).
//! A resume passes the last persisted checkpoint. Construction does NOT
//! verify the supplied hash against the backend data path (the parked
//! `VerifiedCheckpoint::verify_resume` wiring — not presented as
//! implemented anywhere).
//!
//! # Backend configs
//!
//! Construction still names the backend through [`BackendConfig`]:
//!
//! - [`BackendConfig::Blindbit`]: client, `dust_limit` and a
//!   `poll_interval` (default 10 s; zero is refused at construction — a
//!   zero interval busy-loops the server).
//! - [`BackendConfig::Frigate`] (feature `"frigate"`): URL, `labels`,
//!   `tracked_outputs` (kept for now — the Confirmed-only rebuild is
//!   parked) and an optional [`frigate::BitcoindRpc`] cross-check.
//!
//! The facade WRAPS the existing engines (blindbit via a live-folded
//! resume session, frigate via [`frigate::FrigateMonitor`]); it does not
//! merge catch-up, D5 depth, reorg facts or live delivery into one
//! internal driver.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::time::Duration;

use bitcoin::absolute::Height;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf};
use futures::Stream;

use spdk_core::monitor::{CapabilitySet, ChainError, ChainMonitor as BackendSurface, MonitorEvent};

use silentpayments::receiving::Receiver as SpReceiver;

#[cfg(feature = "backend-blindbit-v1")]
use backend_blindbit_v1::{BlindbitClient, BlindbitMonitor};
#[cfg(feature = "frigate")]
use frigate::{BitcoindRpc, FrigateMonitor};
#[cfg(feature = "backend-blindbit-v1")]
use spdk_core::monitor::MonitorSession;

/// Blindbit backend configuration (consumer redesign): the client, the
/// dust limit and the live poll cadence.
///
/// The `poll_interval` defaults to 10 s; it cannot be constructed as zero
/// ([`BlindbitConfig::with_poll_interval`] refuses it) — a zero interval
/// busy-loops the server. The facade stores the interval for the live
/// wait; changing it requires a new [`ChainMonitor`].
#[cfg(feature = "backend-blindbit-v1")]
pub struct BlindbitConfig {
    /// The blindbit oracle client (probe + data path).
    pub client: BlindbitClient,
    /// Dust threshold for the dust-filtered endpoints (D6).
    pub dust_limit: Amount,
    poll_interval: Duration,
}

#[cfg(feature = "backend-blindbit-v1")]
impl BlindbitConfig {
    /// A config with the 10 s default `poll_interval`.
    pub const fn new(client: BlindbitClient, dust_limit: Amount) -> Self {
        Self {
            client,
            dust_limit,
            poll_interval: Duration::from_secs(10),
        }
    }

    /// Override the live poll interval. Zero is refused at construction: a
    /// zero interval busy-loops the server.
    ///
    /// # Errors
    ///
    /// [`ChainError::Consistency`] when `poll_interval` is zero.
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Result<Self, ChainError> {
        if poll_interval.is_zero() {
            return Err(ChainError::Consistency {
                detail: "blindbit poll_interval must be non-zero (a zero interval busy-loops \
                         the server)"
                    .to_owned(),
            });
        }
        self.poll_interval = poll_interval;
        Ok(self)
    }

    /// The live poll interval (10 s unless overridden).
    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }
}

/// Frigate backend configuration (consumer redesign): the electrum/friglet
/// endpoint, the labels, the tracked outputs of earlier runs of this
/// wallet and the optional bitcoind cross-check.
#[cfg(feature = "frigate")]
pub struct FrigateConfig {
    /// The frigate electrum endpoint (`host:port`).
    pub url: String,
    /// Label derivations to scan for (`None` = unlabeled only).
    pub labels: Option<Vec<u32>>,
    /// Outputs (script → outpoints) of earlier runs of this wallet:
    /// re-subscribed at stream start and history-swept once, so offline
    /// spends surface as `Spent` after a reconnect (WI-4/N4). KEPT for now —
    /// the Confirmed-only rebuild that would drop it is parked.
    pub tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
    /// Optional bitcoind cross-check for the connect-time chain-identity
    /// probe (D4 — without it the `VerifiedTipWithHash` capability stays
    /// undeclared).
    pub bitcoind_rpc: Option<BitcoindRpc>,
}

/// The backend configuration the facade is constructed from: the consumer
/// is backend-agnostic only AFTER the [`ChainMonitor`] exists.
pub enum BackendConfig {
    /// The blindbit oracle backend (feature `backend-blindbit-v1`, on by
    /// default).
    #[cfg(feature = "backend-blindbit-v1")]
    Blindbit(BlindbitConfig),
    /// The frigate remote-scanner backend (feature `"frigate"`).
    #[cfg(feature = "frigate")]
    Frigate(FrigateConfig),
}

/// The wrapped engine: the existing per-backend machinery, untouched — the
/// facade owns exactly one of these after construction.
enum Engine {
    /// The blindbit live-folded resume session
    /// (`connect_and_resume_with_live`-equivalent binding).
    #[cfg(feature = "backend-blindbit-v1")]
    Blindbit(Box<MonitorSession<BlindbitMonitor>>),
    /// The frigate monitor (`FrigateMonitor::connect`).
    #[cfg(feature = "frigate")]
    Frigate(Box<FrigateMonitor>),
}

/// The concrete consumer chain monitor: constructed once from wallet keys,
/// a network, a hash-backed checkpoint and a [`BackendConfig`]; after
/// construction the consumer talks to this one type through the
/// [`spdk_core::monitor::ChainMonitor`] surface it implements.
pub struct ChainMonitor {
    engine: Engine,
}

impl ChainMonitor {
    /// Probe/connect the configured backend and bind the wrapped engine to
    /// the supplied hash-backed checkpoint `(height, block_hash)`.
    ///
    /// The pair is the ONLY start point: no genesis, no birthday, no
    /// `BindPoint`. A first-run wallet passes `(birthday - 1, hash)`; a
    /// resume passes the last persisted checkpoint. The supplied hash is
    /// NOT verified against the backend data path here (the parked
    /// `verify_resume` wiring — re-verifying it remains the consumer's
    /// resume step, D4).
    ///
    /// `owned_outpoints` are the wallet's owned outputs, needed by the
    /// blindbit engine on reconnect (the frigate engine carries its own
    /// `tracked_outputs` on its config and ignores this argument).
    ///
    /// # Errors
    ///
    /// Backend connect/identity failures surface as [`ChainError`] facts —
    /// the monitor never scans on a mis-attested chain.
    pub async fn connect(
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        expected_network: Network,
        checkpoint: (Height, BlockHash),
        owned_outpoints: HashSet<OutPoint>,
        config: BackendConfig,
    ) -> Result<Self, ChainError> {
        let engine = match config {
            #[cfg(feature = "backend-blindbit-v1")]
            BackendConfig::Blindbit(cfg) => Engine::Blindbit(Box::new(
                BlindbitMonitor::connect_and_resume_with_live(
                    cfg.client,
                    cfg.dust_limit,
                    expected_network,
                    b_scan,
                    sp_receiver,
                    owned_outpoints,
                    checkpoint,
                )
                .await?,
            )),
            #[cfg(feature = "frigate")]
            BackendConfig::Frigate(cfg) => Engine::Frigate(Box::new(
                FrigateMonitor::connect(
                    cfg.url,
                    b_scan,
                    sp_receiver,
                    cfg.labels,
                    cfg.tracked_outputs,
                    checkpoint,
                    expected_network,
                    cfg.bitcoind_rpc.as_ref(),
                )
                .await?,
            )),
        };
        Ok(Self { engine })
    }
}

impl BackendSurface for ChainMonitor {
    fn capabilities(&self) -> &CapabilitySet {
        match &self.engine {
            #[cfg(feature = "backend-blindbit-v1")]
            Engine::Blindbit(session) => BackendSurface::capabilities(&**session),
            #[cfg(feature = "frigate")]
            Engine::Frigate(monitor) => BackendSurface::capabilities(&**monitor),
        }
    }

    fn checkpoint(&self) -> (Height, BlockHash) {
        match &self.engine {
            #[cfg(feature = "backend-blindbit-v1")]
            Engine::Blindbit(session) => BackendSurface::checkpoint(&**session),
            #[cfg(feature = "frigate")]
            Engine::Frigate(monitor) => BackendSurface::checkpoint(&**monitor),
        }
    }

    fn startup_sweep(&mut self) -> Result<(), ChainError> {
        match &mut self.engine {
            #[cfg(feature = "backend-blindbit-v1")]
            Engine::Blindbit(session) => (**session).startup_sweep(),
            #[cfg(feature = "frigate")]
            Engine::Frigate(monitor) => (**monitor).startup_sweep(),
        }
    }

    fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        match &mut self.engine {
            #[cfg(feature = "backend-blindbit-v1")]
            Engine::Blindbit(session) => (**session).events(),
            #[cfg(feature = "frigate")]
            Engine::Frigate(monitor) => (**monitor).events(),
        }
    }
}
