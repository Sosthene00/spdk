//! WI-7 (plan PR7): the first real [`LiveEventSource`] — the blindbit live
//! leg.
//!
//! D-H ruling, as superseded at the consumer layer (consumer redesign):
//! at THIS layer (session/source) the live leg is still a **consumer-driven
//! tick with NO internal timer** — one tick = one
//! [`BlindbitLiveSource::live_tick`] call through the session's `events()`,
//! the source polls the backend-verified tip once per tick, and a quiet
//! tick simply yields no facts. The consumer-facing facade
//! (`spdk_wallet::ChainMonitor`) drives the ticks back to back itself: it
//! waits `BackendConfig::Blindbit.poll_interval` INSIDE its long-lived
//! stream between ticks (the wait is part of the driven stream — drop
//! cancels it; see CONTRACT rule 8). The monitor never retries — a failed
//! poll is a `Disconnected` fact that ends the facade stream.
//!
//! Per tick:
//!
//! - first observation: the connect-time tip as [`LiveTick::tip`] (CONTRACT
//!   rule 11) with no bundles;
//! - tip unchanged: a quiet tick — no tip, no bundles;
//! - tip advanced: the tip as [`LiveTick::tip`] plus the raw
//!   [`BlockDataBundle`]s of the newly observed blocks
//!   ([`BlindbitMonitor::live_delta_stream`] — cut-through `/tweaks`, the
//!   shared contract reserves cut-through for live deltas);
//! - same height, different hash (or a backwards tip): a reorg of the
//!   observed view — a terminal [`ChainError::Consistency`] fact (rule 11);
//!   the consumer re-sweeps from the checkpoint (rule 5, pull is truth).
//!
//! The source carries NO event state of its own (CM-FIX, grok review
//! 2026-12-25 finding 2): the SESSION folds every bundle through the shared
//! [`MonitorFold`] (D-I) — one depth gate, one dedupe by `(txid, vout)`, one
//! checkpoint. The old live-local pending queue, depth gate and
//! Confirmed/Spent mapping were a second state machine and are gone; a held
//! pull tail is drained by the session's per-tick re-sweep on the same fold
//! the live deltas fold into.

use std::future::Future;
use std::pin::Pin;

use bitcoin::absolute::Height;
use bitcoin::BlockHash;
use futures::StreamExt as _;
use spdk_core::monitor::{BlockDataBundle, ChainError, LiveEventSource, LiveTick};

use crate::monitor::BlindbitMonitor;

/// The blindbit live leg (WI-7): a [`LiveEventSource`] that polls the
/// backend-verified tip per consumer tick (D-H — no internal timer) and
/// serves the raw bundles of newly observed blocks. The session folds them
/// through the shared [`spdk_core::monitor::MonitorFold`] and tags the leg
/// `Blindbit { cut_through: true }` with its opening `Extension` fact (D1).
///
/// The source shares the monitor's `Arc`'d matcher (WI-6/WI-7): a live
/// delta can spend what the pull sweep discovered, with ONE rolling
/// owned-outpoint state.
#[derive(Debug)]
pub struct BlindbitLiveSource {
    monitor: BlindbitMonitor,
    /// Last tip observed in the backend's own data path (rule 11).
    observed: Option<(Height, BlockHash)>,
}

impl BlindbitLiveSource {
    /// Bind the live source to a monitor (a clone sharing the matcher).
    #[must_use]
    pub const fn new(monitor: BlindbitMonitor) -> Self {
        Self {
            monitor,
            observed: None,
        }
    }

    /// One consumer tick (D-H): poll the verified tip once, report what the
    /// poll observed. A quiet tick yields an empty [`LiveTick`]. `Err` is a
    /// terminal fact (D6).
    ///
    /// # Errors
    /// The tip poll itself failed ([`ChainError::FetchFailed`] propagated
    /// from [`BlindbitMonitor::verified_tip`]), or the observation is a
    /// reorg of the observed view ([`ChainError::Consistency`]) — never
    /// swallowed, never silently resolved (rule 11).
    async fn tick(&mut self) -> Result<LiveTick, ChainError> {
        let (tip_height, tip_hash) = self.monitor.verified_tip().await?;
        let Some((observed_height, observed_hash)) = self.observed else {
            // First observation: the connect-time tip report (rule 11), no
            // bundles — the session's pull leg re-sweeps everything below it.
            self.observed = Some((tip_height, tip_hash));
            return Ok(LiveTick {
                tip: Some((tip_height, tip_hash)),
                bundles: Vec::new(),
            });
        };
        if tip_height == observed_height {
            if tip_hash == observed_hash {
                // Quiet tick: no facts — the stream ends (D-H — the consumer
                // drives the next tick).
                return Ok(LiveTick {
                    tip: None,
                    bundles: Vec::new(),
                });
            }
            return Err(ChainError::Consistency {
                detail: format!(
                    "reorg of the observed view: height {} re-observed with {tip_hash} (was {observed_hash})",
                    observed_height.to_consensus_u32()
                ),
            });
        }
        if tip_height < observed_height {
            return Err(ChainError::Consistency {
                detail: format!(
                    "observed tip went backwards: {} -> {}",
                    observed_height.to_consensus_u32(),
                    tip_height.to_consensus_u32()
                ),
            });
        }

        // Advance (rule 11): serve the newly observed blocks as raw bundles.
        // Depth gating, dedupe against the pull leg and the checkpoint
        // commit happen in the SESSION's shared fold (D-I), not here.
        let start_u32 = observed_height
            .to_consensus_u32()
            .checked_add(1)
            .ok_or_else(|| ChainError::Consistency {
                detail: "observed tip height overflow".to_owned(),
            })?;
        let start = Height::from_consensus(start_u32).map_err(|e| ChainError::Consistency {
            detail: format!("invalid height {start_u32}: {e}"),
        })?;
        let mut bundles = Vec::new();
        let mut deltas = self.monitor.live_delta_stream(start..=tip_height);
        while let Some(item) = deltas.next().await {
            let bundle: BlockDataBundle = item?;
            bundles.push(bundle);
        }
        self.observed = Some((tip_height, tip_hash));
        Ok(LiveTick {
            tip: Some((tip_height, tip_hash)),
            bundles,
        })
    }
}

impl LiveEventSource for BlindbitLiveSource {
    fn live_tick(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<LiveTick, ChainError>> + Send + '_>> {
        Box::pin(self.tick())
    }
}
