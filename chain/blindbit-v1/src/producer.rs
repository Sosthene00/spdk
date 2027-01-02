//! CM-N3: the blindbit Observation **PRODUCER** beside the engine.
//!
//! The engine ([`BlindbitMonitor`] + `MonitorSession` + [`crate::live::
//! BlindbitLiveSource`]) is untouched — this module adds a parallel surface
//! that emits [`Observation`]s, the shared ingest alphabet of the unified
//! monitor (`spdk_core::monitor::observation`): a consumer folds them
//! through [`spdk_core::monitor::MonitorFold::observe`] and gets the unified
//! event stream with ONE depth gate, ONE dedupe and ONE checkpoint commit
//! owner (CM-N2). No deletions, facade untouched (D1).
//!
//! # Legs (grok M3)
//!
//! Same [`Observation`] TYPE on both legs, different [`DeliveryLeg`]
//! discriminator, same scan split as the engine:
//!
//! - **Catch-up (Pull leg)** — [`BlindbitObservationProducer::catch_up`]:
//!   the FULL tweak index (`/tweak-index`, no cut-through) over
//!   `checkpoint+1..=verified_tip`, exactly the engine's truth leg
//!   (`ChainMonitorCore::block_data_stream`). Cut-through `/tweaks` silently
//!   misses spent silent-payment outputs and full-index tweaks, so history
//!   NEVER touches it. The emitted sequence per the N2 table:
//!   [`Observation::Tip`] (the backend-verified tip, the connect tip the
//!   fold's `CatchUpComplete` settles) → one [`Observation::ConfirmedBlock`]
//!   with `DeliveryLeg::Pull` per swept block → [`Observation::CatchUpComplete`]
//!   (readiness fact). A per-block pull failure surfaces as
//!   [`Observation::Failed`] (rule 4: never swallowed) and the stream ends —
//!   `CatchUpComplete` never follows a failure.
//! - **Live (Live leg)** — [`BlindbitObservationProducer::live_tick`]:
//!   consumer-driven ticks (D-H — no internal timer), one verified-tip poll
//!   per tick, cut-through `/tweaks` deltas for the newly observed blocks as
//!   [`Observation::ConfirmedBlock`] with `DeliveryLeg::Live`. Cut-through
//!   misses spent outputs: the leg is an accelerator — a PULL re-delivery of
//!   a held height may grow the canonical holder (T9/T10), a LIVE delivery
//!   never does. A quiet tick yields no facts; a same-height re-observation
//!   with a different hash (or a backwards tip) is a terminal
//!   [`Observation::Failed`] reorg-of-view fact (rule 11); a failed poll is
//!   a [`Observation::Failed`] fact — the monitor never retries (D6).
//!
//! # `spent_by` zero marker (AMENDED D2)
//!
//! Blindbit's spent index attests THAT an owned outpoint was consumed, not
//! which transaction spent it: every spend fact this producer derives from a
//! block's matched inputs carries [`crate::monitor::spender_unattested()`]
//! (the all-zeros txid) as its `spent_by`. Per the AMENDED D2 owner ruling
//! the unknown spender is a degraded-UX fact that is DELIVERED — the marker
//! passes through verbatim, the spend is never silently dropped — and the
//! server-side fix is deferred. See the spent_by-erasure cells
//! (`docs/monitor-streamline/SCENARIO-MATRIX.md` §5, cell W2) for the
//! wallet-side contract: the spend applies against the unspent set exactly
//! as a fully attributed one; only the `spent_by` bytes differ.
//!
//! # Construction (grok M10)
//!
//! Keyed construction ([`BlindbitObservationProducer::connect`], which takes
//! the scan secret and silent-payments receiver) is the ONLY public route on
//! the producer type. The keyless [`crate::BlindbitBackend`] stays a keyless
//! `spdk_core::chain::ChainBackend` — untouched, still used by scanners,
//! local and the data-path tests; the compile-error target of this card is
//! THIS constructor, never `ChainBackend`.

use std::collections::HashSet;
use std::pin::Pin;

use bitcoin::absolute::Height;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint};
use futures::{Stream, StreamExt as _, stream};
use silentpayments::receiving::Receiver as SpReceiver;

use spdk_core::monitor::{
    BlockDataBundle, ChainError, ChainMonitorCore as _, DeliveryLeg, Observation, SpendEvent,
};

use crate::monitor::BlindbitMonitor;
use crate::BlindbitClient;

/// The blindbit Observation producer (CM-N3): wraps the existing
/// [`BlindbitMonitor`] flow and emits [`Observation`] streams — catch-up via
/// the full tweak index (Pull leg), live via consumer-driven cut-through
/// polling (Live leg). Shares ONE matcher state with every clone of the
/// wrapped monitor (the rolling owned-outpoint set), so a live delta can
/// spend what the pull sweep discovered.
///
/// See the module docs for the legs, the `spent_by` zero marker (AMENDED D2)
/// and the keyed-only construction rule (grok M10).
#[derive(Debug, Clone)]
pub struct BlindbitObservationProducer {
    monitor: BlindbitMonitor,
    /// Last tip observed in the backend's own data path (rule 11), carried
    /// across live ticks.
    observed: Option<(Height, BlockHash)>,
}

impl BlindbitObservationProducer {
    /// Probe the server's capability and chain identity, then connect
    /// (see [`BlindbitMonitor::connect`]).
    ///
    /// This is the producer's ONLY public route: it is keyed by
    /// construction — the scan secret and receiver are required parameters
    /// (grok M10). The keyless `BlindbitBackend` remains the keyless
    /// `ChainBackend` and is untouched by this card.
    ///
    /// # Errors
    /// The capability probe, the chain-identity check or the genesis
    /// attestation refused ([`ChainError`]).
    pub async fn connect(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<Self, ChainError> {
        Ok(Self {
            monitor: BlindbitMonitor::connect(
                client,
                dust_limit,
                expected_network,
                b_scan,
                sp_receiver,
                owned_outpoints,
            )
            .await?,
            observed: None,
        })
    }

    /// Backend-verified tip `(height, block_hash)` (D4) — see
    /// [`BlindbitMonitor::verified_tip`]. Consumers persist the checkpoint
    /// the fold commits; this re-attests the tip for the next
    /// [`Self::catch_up`].
    ///
    /// # Errors
    /// The tip fetch or its data-path hash attestation failed.
    pub async fn verified_tip(&self) -> Result<(Height, BlockHash), ChainError> {
        self.monitor.verified_tip().await
    }

    /// The catch-up leg (Pull): the FULL tweak index over
    /// `checkpoint+1..=verified_tip`, emitted as an [`Observation`] stream —
    /// [`Observation::Tip`], one [`Observation::ConfirmedBlock`] with
    /// `DeliveryLeg::Pull` per swept block (each carrying the spend facts
    /// derived from its matched inputs), then [`Observation::CatchUpComplete`].
    ///
    /// A per-block pull failure surfaces as [`Observation::Failed`] and the
    /// stream ends (rule 4); `CatchUpComplete` never follows a failure.
    /// History never touches cut-through `/tweaks` (module docs, grok M3).
    ///
    /// # Errors
    /// The backend-verified tip could not be attested — returned before any
    /// observation flows ([`ChainError`]).
    pub async fn catch_up(
        &self,
        checkpoint: Height,
    ) -> Result<Pin<Box<dyn Stream<Item = Observation> + Send + '_>>, ChainError> {
        let (tip_height, tip_hash) = self.monitor.verified_tip().await?;
        let start_u32 = checkpoint
            .to_consensus_u32()
            .checked_add(1)
            .ok_or_else(|| ChainError::Consistency {
                detail: "checkpoint height overflow".to_owned(),
            })?;
        let start = Height::from_consensus(start_u32).map_err(|e| ChainError::Consistency {
            detail: format!("invalid height {start_u32}: {e}"),
        })?;
        let blocks = self.monitor.block_data_stream(start..=tip_height);
        Ok(Box::pin(catch_up_stream(
            blocks,
            (tip_height.to_consensus_u32(), tip_hash),
        )))
    }

    /// One consumer-driven live tick (D-H — no internal timer): poll the
    /// backend-verified tip once and report what the poll observed as
    /// [`Observation`]s.
    ///
    /// - first tick: the connect-time tip as [`Observation::Tip`], no
    ///   bundles (the consumer's catch-up leg re-sweeps everything below it);
    /// - tip unchanged: a quiet tick — an empty `Vec`, no facts;
    /// - tip advanced: the new tip as [`Observation::Tip`] plus the
    ///   cut-through deltas of the newly observed blocks as
    ///   [`Observation::ConfirmedBlock`] with `DeliveryLeg::Live` (same TYPE,
    ///   different leg — grok M3);
    /// - same height, different hash, or a backwards tip: a terminal
    ///   [`Observation::Failed`] reorg-of-view fact (rule 11) — the consumer
    ///   re-sweeps from its checkpoint (pull is truth);
    /// - a failed poll: a terminal [`Observation::Failed`] fact — the
    ///   monitor never retries (D6).
    pub async fn live_tick(&mut self) -> Vec<Observation> {
        let (tip_height, tip_hash) = match self.monitor.verified_tip().await {
            Ok(pair) => pair,
            Err(fact) => return vec![Observation::Failed { fact }],
        };
        let Some((observed_height, observed_hash)) = self.observed else {
            self.observed = Some((tip_height, tip_hash));
            return vec![Observation::Tip {
                height: tip_height.to_consensus_u32(),
                hash: tip_hash,
            }];
        };
        if tip_height == observed_height {
            if tip_hash == observed_hash {
                // Quiet tick: no facts — the consumer drives the next tick.
                return Vec::new();
            }
            return vec![Observation::Failed {
                fact: ChainError::Consistency {
                    detail: format!(
                        "reorg of the observed view: height {} re-observed with {tip_hash} (was {observed_hash})",
                        observed_height.to_consensus_u32()
                    ),
                },
            }];
        }
        if tip_height < observed_height {
            return vec![Observation::Failed {
                fact: ChainError::Consistency {
                    detail: format!(
                        "observed tip went backwards: {} -> {}",
                        observed_height.to_consensus_u32(),
                        tip_height.to_consensus_u32()
                    ),
                },
            }];
        }

        // Advance (rule 11): serve the newly observed blocks as cut-through
        // deltas under the LIVE leg. Depth gating, dedupe against the pull
        // leg and the checkpoint commit happen in the consumer's shared
        // fold (CM-N2), not here.
        let start_u32 = observed_height
            .to_consensus_u32()
            .checked_add(1)
            .expect("observed tip below Height::MAX cannot overflow");
        let start = Height::from_consensus(start_u32)
            .expect("observed tip + 1 is a valid height until Height::MAX");
        let mut observations = vec![Observation::Tip {
            height: tip_height.to_consensus_u32(),
            hash: tip_hash,
        }];
        let mut deltas = self.monitor.live_delta_stream(start..=tip_height);
        while let Some(item) = deltas.next().await {
            match item {
                Ok(bundle) => observations.push(confirmed_block(DeliveryLeg::Live, bundle)),
                Err(fact) => {
                    // The fact is terminal; the observed view is left at the
                    // last GOOD tip (the consumer re-observes on reconnect).
                    observations.push(Observation::Failed { fact });
                    return observations;
                }
            }
        }
        self.observed = Some((tip_height, tip_hash));
        observations
    }
}

/// One [`Observation::ConfirmedBlock`]: the bundle plus the spend facts
/// derived from its matched inputs. The spend's `spent_by` is whatever the
/// backend attested — for blindbit's spent index that is the all-zeros
/// [`spender_unattested()`] marker, passed through VERBATIM (AMENDED D2:
/// delivered degraded-UX fact, never dropped; see the module docs and the
/// N1 erasure cells in `docs/monitor-streamline/SCENARIO-MATRIX.md` §5).
fn confirmed_block(leg: DeliveryLeg, bundle: BlockDataBundle) -> Observation {
    let spends = bundle
        .matched_inputs
        .iter()
        .map(|input| SpendEvent {
            spent_outpoint: input.outpoint,
            spent_by: input.spent_by,
            block_hash: Some(bundle.block_hash),
            confirmation_depth: bundle.confirmation_depth,
        })
        .collect();
    Observation::ConfirmedBlock {
        leg,
        block: bundle,
        spends,
    }
}

/// The catch-up [`Observation`] sequence: tip, one PULL bundle per block,
/// readiness — with a pull failure ending the stream as a [`Observation::
/// Failed`] fact (never followed by `CatchUpComplete`, rule 4).
fn catch_up_stream(
    blocks: Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>>,
    tip: (u32, BlockHash),
) -> impl Stream<Item = Observation> + '_ {
    #[derive(Debug)]
    enum Phase {
        Tip,
        Blocks,
        Done,
    }
    stream::unfold(
        (Phase::Tip, Some(blocks), tip),
        |(phase, blocks, tip)| async move {
            match phase {
                Phase::Tip => Some((
                    Observation::Tip {
                        height: tip.0,
                        hash: tip.1,
                    },
                    (Phase::Blocks, blocks, tip),
                )),
                Phase::Blocks => {
                    let mut blocks = blocks.expect("the Blocks phase always carries the stream");
                    match blocks.next().await {
                        Some(Ok(bundle)) => Some((
                            confirmed_block(DeliveryLeg::Pull, bundle),
                            (Phase::Blocks, Some(blocks), tip),
                        )),
                        Some(Err(fact)) => {
                            Some((Observation::Failed { fact }, (Phase::Done, Some(blocks), tip)))
                        }
                        None => Some((
                            Observation::CatchUpComplete,
                            (Phase::Done, Some(blocks), tip),
                        )),
                    }
                }
                Phase::Done => None,
            }
        },
    )
}
