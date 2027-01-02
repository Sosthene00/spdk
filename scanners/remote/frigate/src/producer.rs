//! CM-N4: the frigate Observation **PRODUCER** beside the engine.
//!
//! The engine ([`crate::FrigateMonitor`] + `FrigateAdapter`) is untouched —
//! this module adds a parallel surface that emits [`Observation`]s, the
//! shared ingest alphabet of the unified monitor
//! (`spdk_core::monitor::observation`): a consumer folds them through
//! [`spdk_core::monitor::MonitorFold::observe`] and gets the unified event
//! stream with ONE depth gate, ONE dedupe and ONE checkpoint commit owner
//! (CM-N2). No deletions, facade untouched (D1); `adapter.rs` keeps
//! [`crate::FrigateMonitor`] until the facade card (grok B5).
//!
//! # Legs (grok M3)
//!
//! Same [`Observation`] TYPE on both legs, per the N2 table
//! (`docs/monitor-streamline/OBSERVATION-TRANSITIONS.md`):
//!
//! - **Pull sweep** — [`FrigateObservationProducer::events`] opens every
//!   stream with the pull re-sweep from the consumer-passed checkpoint
//!   (push is an optimization, pull is truth — CONTRACT rule 5): the
//!   connect tip as [`Observation::Tip`], one
//!   [`Observation::SweepDiscoveries`] per history entry (the ONLY surface
//!   a candidate converts on, rule 2), the end-of-sweep spend inspections
//!   as [`Observation::CandidateConfirmation`] (T14) and
//!   [`Observation::Spend`] with `Origin::Mined` (T15), then — only when
//!   the withhold queues have drained — [`Observation::CatchUpComplete`]
//!   (readiness, rule 11).
//! - **Push leg** — the adapted electrum push stream: silent-payments
//!   history deltas fold through the same history surface
//!   ([`Observation::SweepDiscoveries`]); header notifications are
//!   data-path observations (rule 11) emitted as the sequence
//!   [`Observation::BlockHeader`] (T19: continuity fork-check, depth-tip
//!   candidate) → [`Observation::ConnectTipSettle`] (T16: the drain path
//!   after a header tip advance) → [`Observation::CheckpointCap`] (T22: the
//!   N7/D-K header-leg commit request, capped by the withhold queues) →
//!   [`Observation::Tip`] (T20); script-hash notifications surface as
//!   `CandidateConfirmation`/`Spend` observations.
//!
//! A terminal failure (`Observation::Failed` — a backend-operation fact) or
//! a lost connection (`Observation::Disconnected`) ends the stream
//! (rule 4); readiness NEVER follows a terminal fact. Terminality and
//! recovery stay consumer policy (D6).
//!
//! # S11 — mempool spends are never confirmed `Spend`s
//!
//! A height-0 script-history entry (a mempool spender) is SKIPPED by the
//! spend inspection: it is never emitted as an [`Observation::Spend`] of
//! any origin (CONTRACT rule 2 — a mempool spend never converts anything;
//! the fact surfaces when the spend's own block is observed mined).
//!
//! # Backend-private withhold machinery (grok M5)
//!
//! The N5 failure machinery is the ENGINE's, kept inside the producer:
//! `retry_fetches` / `deferred_spends` (skipped transaction fetches and
//! spend-path inspections below the cumulative budget) never cross the
//! seam as state — their EFFECTS are consumer-visible only through the
//! readiness gate and the cap: `CatchUpComplete` is emitted only when the
//! queues drain (F6 latch preserved), racing header FACTS stay deferred
//! while readiness is withheld, and every commit request the producer
//! emits while a fetch is queued carries
//! `Observation::CheckpointCap { min_queued }` so the fold's capped commit
//! never moves the checkpoint past a height whose delivery is still
//! queued. A queue that cannot drain trips the cumulative budget and ends
//! the stream at its terminal fact.
//!
//! # Transport naming decision (card item 3 — recorded HERE)
//!
//! The plan's `transport.rs` is **NOT built**: `client.rs` already owns the
//! electrum transport surface (connect + version negotiation, per-request
//! retries, `get_transaction` / `get_history` / header fetches) and is the
//! only wire layer the engine and this producer speak through. Decision:
//! **keep `client.rs` under its existing name, no rename, no wrapper** — a
//! `transport.rs` module would be a second name for the same surface. The
//! producer adds no wire code of its own: every request goes through
//! [`FrigateClient`], and the socket-driver polling goes through the
//! engine's `drive` helper.
//!
//! # Cross-check and construction
//!
//! The bitcoind cross-check (`attest.rs`) stays internal: the producer is
//! built FROM an already-connected [`crate::FrigateMonitor`]
//! ([`FrigateObservationProducer::from_monitor`]), so the attested connect
//! (chain-identity probe, checkpoint-hash verification, capability
//! declaration) runs exactly once, in the engine's connect. Like the
//! engine, the producer is keyed by construction (grok M10): a
//! `FrigateMonitor` cannot exist without the scan secret and receiver.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;

use crate::adapter::{
    MAX_TX_FETCH_FAILURES, PendingFetch, commit_ceiling, connection_lost, drive, subscribe_outputs,
};
use crate::client::{FrigateClient, FrigateWorker};
use crate::scanner::process_outputs;
use bitcoin::absolute::Height;
use bitcoin::block::Header;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Txid};
use electrum_streaming_client::notification::Notification;
use electrum_streaming_client::response::TxTweak;
use electrum_streaming_client::{ElectrumScriptHash, Event, request};
use futures::StreamExt as _;
use futures::lock::Mutex as AsyncMutex;
use futures::stream::{Stream, unfold};
use log::{info, warn};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::monitor::{ChainError, Observation, Origin, SweepDiscovery};
use spdk_core::scanner::DiscoveredOutput;

/// The frigate Observation producer (CM-N4): wraps the existing
/// [`crate::FrigateMonitor`] flow and emits [`Observation`] streams — the
/// pull re-sweep from the consumer's checkpoint, then the adapted push leg.
/// Owns the monitor's transport pieces (client, socket driver, scan keys,
/// labels) and the persistent tracked-output set; the fold lives on the
/// CONSUMER side.
///
/// See the module docs for the legs, the S11 mempool-spend rule, the
/// backend-private withhold machinery (grok M5), the transport naming
/// decision and the internal cross-check.
pub struct FrigateObservationProducer {
    client: FrigateClient,
    /// Electrum socket future — polled alongside every request
    /// (the engine's split client/drive model, unchanged).
    driver: AsyncMutex<FrigateWorker>,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    /// Outputs of earlier runs of this wallet (script → outpoints): grown by
    /// every stream's discoveries, re-subscribed and re-swept at stream
    /// start (N4 — the counterpart of the scanner's `previous_outputs`).
    tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
}

impl FrigateObservationProducer {
    /// Wrap an already-connected [`crate::FrigateMonitor`]: the attested
    /// connect (chain-identity probe, checkpoint-hash verification, the
    /// bitcoind cross-check) ran in the monitor's connect and stays there.
    /// This is the producer's ONLY public route (keyed by construction,
    /// grok M10 — a `FrigateMonitor` cannot exist without the scan secret
    /// and receiver).
    #[must_use]
    pub fn from_monitor(monitor: crate::FrigateMonitor) -> Self {
        let (client, driver, b_scan, sp_receiver, labels, tracked_outputs) =
            monitor.into_transport();
        Self {
            client,
            driver,
            b_scan,
            sp_receiver,
            labels,
            tracked_outputs,
        }
    }

    /// The unified Observation stream: the pull re-sweep from
    /// `checkpoint` first (pull is truth — this holds on startup AND on
    /// every reconnect), then the adapted push leg. `checkpoint` is the
    /// consumer's persisted `(height, block_hash)` pair (events-only
    /// consumer redesign — there is no checkpoint getter); the fold's
    /// `Checkpoint` events refresh it between streams.
    ///
    /// Failures surface as terminal `Observation::Failed` /
    /// `Observation::Disconnected` facts and end the stream; recovery is
    /// consumer policy (D6).
    ///
    /// # Errors
    /// The stream handle itself is infallible once the transport pieces are
    /// in hand; this signature mirrors the engine's `events()` and the
    /// blindbit producer's leg openers.
    pub fn events(
        &mut self,
        checkpoint: (Height, BlockHash),
    ) -> Result<Pin<Box<dyn Stream<Item = Observation> + Send + '_>>, ChainError> {
        let state = ObservationStream {
            client: &mut self.client,
            driver: &self.driver,
            b_scan: self.b_scan,
            sp_receiver: self.sp_receiver.clone(),
            labels: self.labels.clone(),
            tracked_scripts: HashMap::new(),
            tracked_outputs: &mut self.tracked_outputs,
            inspected_txids: HashMap::new(),
            deferred_spends: HashMap::new(),
            retry_fetches: HashMap::new(),
            deferred_headers: Vec::new(),
            progress_complete: false,
            mempool_candidates: HashSet::new(),
            checkpoint,
            pending: VecDeque::new(),
            phase: Phase::Sweep,
        };
        Ok(Box::pin(unfold(state, |mut state| async move {
            // Copy the mutex reference out before locking so the guard does
            // not borrow `state` for the rest of the step.
            let driver = state.driver;
            let mut driver = driver.lock().await;
            let item = next_observation(&mut state, &mut driver).await;
            item.map(|observation| (observation, state))
        })))
    }
}

/// The producer's per-stream state: the engine's `EventStream` shape with
/// the fold replaced by the observation sink. The withhold queues
/// (`retry_fetches`, `deferred_spends`) are BACKEND-PRIVATE (grok M5) — no
/// observation carries them.
struct ObservationStream<'a> {
    client: &'a mut FrigateClient,
    driver: &'a AsyncMutex<FrigateWorker>,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    tracked_scripts: HashMap<ElectrumScriptHash, HashSet<OutPoint>>,
    /// The producer-owned persistent tracked set (script → outpoints),
    /// shared `&mut` with the stream: grown by every stream's discoveries
    /// so the next stream re-subscribes and re-sweeps them (N4).
    tracked_outputs: &'a mut HashMap<ScriptBuf, HashSet<OutPoint>>,
    /// Fresh per stream BY DESIGN (CONTRACT rule 5): every reconnect
    /// re-sweep re-derives spend facts from pull. The value is the
    /// confirmation height the txid was inspected AT (D5 reorg anchor): a
    /// re-inspection that observes the same txid at a DIFFERENT height
    /// re-derives, never memo-skips.
    inspected_txids: HashMap<ElectrumScriptHash, HashMap<Txid, u32>>,
    /// Spend-path history inspections whose `get_transaction` was skipped
    /// below the failure budget (N5, CM-FIX grok F10) — the SAME policy as
    /// the history fold's `retry_fetches`, for the SAME wire call.
    /// Backend-private (grok M5); `CaughtUpComplete` is withheld while the
    /// queue is non-empty (readiness, F6).
    deferred_spends: HashMap<ElectrumScriptHash, Vec<(Txid, u32)>>,
    /// Transactions whose fetch was skipped below the failure budget (N5),
    /// queued for in-run re-request. Backend-private (grok M5).
    retry_fetches: HashMap<Txid, PendingFetch>,
    /// Header notifications that raced the pull sweep, deferred to after
    /// the readiness release (WI-3): the sweep's facts and
    /// `CatchUpComplete` precede every header fact, and the sweep's folds
    /// are not interleaved with tip advances it re-derives.
    deferred_headers: Vec<(u32, Header)>,
    /// The pull sweep's history fold reached progress 1.0; from here on the
    /// sweep steps drain the withhold instead of re-subscribing.
    progress_complete: bool,
    /// Producer-side record of the height-0 (mempool) discovery txids this
    /// stream emitted, so the script-history inspection knows which entries
    /// are candidate confirmations (T14) without consulting the consumer's
    /// fold. Candidates only originate from the history-sweep surface, so
    /// this mirrors the fold's candidate set for gating purposes; the FOLD
    /// stays the authority — a `CandidateConfirmation` for a txid the
    /// consumer's fold does not hold is a harmless no-op (T14).
    mempool_candidates: HashSet<Txid>,
    /// The consumer's persisted checkpoint: the subscribe start point and
    /// the sweep's origin (rule 5).
    checkpoint: (Height, BlockHash),
    pending: VecDeque<Observation>,
    phase: Phase,
}

enum Phase {
    /// Pull re-sweep from the checkpoint (startup sweep / reconnect
    /// re-sweep).
    Sweep,
    /// Adapted push leg (the optimization).
    Live,
    /// A terminal fact was reported; the stream ends after draining
    /// `pending`.
    Done,
}

/// The terminal observation for a reported fact (D6): a backend-operation
/// failure is `Observation::Failed`; a lost connection is
/// `Observation::Disconnected`. Both end the stream.
const fn terminal_observation(fact: ChainError) -> Observation {
    match fact {
        ChainError::ConnectionLost { .. } => Observation::Disconnected { err: fact },
        _ => Observation::Failed { fact },
    }
}

/// Drive the stream one step. Returns `None` once a terminal fact was
/// reported and drained — the consumer then reconnects and re-sweeps from
/// its persisted checkpoint (its policy, D6).
async fn next_observation(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Option<Observation> {
    loop {
        if let Some(observation) = state.pending.pop_front() {
            return Some(observation);
        }
        match state.phase {
            Phase::Done => return None,
            Phase::Sweep => match run_sweep(state, driver).await {
                Ok(SweepOutcome::Released) => {
                    // WI-3: headers that raced the sweep fold now, after the
                    // readiness release — the stream's facts open with the
                    // sweep, then the live header leg takes over.
                    let raced = std::mem::take(&mut state.deferred_headers);
                    fold_live_headers(state, raced);
                    state.phase = Phase::Live;
                }
                Ok(SweepOutcome::Withheld) => {
                    // Readiness is withheld — the sweep phase STAYS open.
                    // The facts folded so far flush to the consumer; the
                    // next sweep step drains the withhold instead of
                    // re-subscribing. The live leg does not open before
                    // readiness (CONTRACT rule 11).
                }
                Err(fact) => {
                    state.pending.push_back(terminal_observation(fact));
                    state.phase = Phase::Done;
                }
            },
            Phase::Live => match live_step(state, driver).await {
                Ok(()) => {}
                Err(fact) => {
                    state.pending.push_back(terminal_observation(fact));
                    state.phase = Phase::Done;
                }
            },
        }
    }
}

/// Fold one silent-payments history notification: group by height, fetch
/// headers from the backend's own data path, and emit one
/// [`Observation::SweepDiscoveries`] per entry (the batch's hash attestation
/// and forking are the FOLD's job — T1-T7). Fetches skipped below the
/// failure budget are re-requested at the end of the fold (N5, in-run
/// retry).
async fn fold_history(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    history: &[TxTweak],
) -> Result<(), ChainError> {
    let mut by_height: BTreeMap<u32, Vec<&TxTweak>> = BTreeMap::new();
    for entry in history {
        by_height.entry(entry.height).or_default().push(entry);
    }
    info!("history fold: {} height bucket(s)", by_height.len());

    for (height, entries) in by_height {
        let block_hash = if height == 0 {
            None
        } else {
            Some(history_block_hash(state, driver, height).await?)
        };

        for entry in entries {
            fold_single_history_entry(
                state,
                driver,
                height,
                block_hash,
                entry.tx_hash,
                entry.tweak_key,
            )
            .await?;
        }
    }

    // N5: re-request fetches skipped earlier in the run so a recovered
    // historical output is never silently dropped (see the engine's
    // history fold — the same policy, an observation sink instead of a
    // fold).
    retry_pending_fetches(state, driver).await?;
    Ok(())
}

/// The backend-attested block hash for a confirmed history height: the
/// header fetch is a D3 data-path observation. A failed header fetch fails
/// the sweep as a fact (D6): a confirmed height without an attested hash
/// can never confirm.
async fn history_block_hash(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    height: u32,
) -> Result<BlockHash, ChainError> {
    let header = match drive(driver, state.client.get_block_header(height)).await {
        Err(e) => return Err(connection_lost(&e)),
        Ok(Err(e)) => {
            return Err(ChainError::SweepFailed {
                detail: format!("block header fetch at height {height} failed: {e}"),
            });
        }
        Ok(Ok(header)) => header,
    };
    Ok(header.header.block_hash())
}

/// Fold one silent-payments history entry (an entry of a history
/// notification or a queued re-fetch): fetch the transaction, derive this
/// wallet's outputs, subscribe their scripts, and emit the discovery batch
/// as an [`Observation::SweepDiscoveries`].
///
/// N5 failure policy (mirrors the engine's history fold and
/// [`crate::scanner::FrigateScanner`]): a transaction fetch that exhausts
/// the client's retries is skipped and queued for in-run re-request —
/// unless the cumulative-failure budget ([`MAX_TX_FETCH_FAILURES`]) is
/// exceeded, in which case the stream reports its fact and ends. A
/// transaction that cannot be processed is an immediate fact (CONTRACT
/// rule 4).
async fn fold_single_history_entry(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    height: u32,
    block_hash: Option<BlockHash>,
    tx_hash: Txid,
    tweak_key: PublicKey,
) -> Result<(), ChainError> {
    let full_tx = match drive(driver, state.client.get_transaction(tx_hash)).await {
        Err(e) => return Err(connection_lost(&e)),
        Ok(Ok(full_tx)) => {
            // A queued re-fetch for this txid is now resolved: drop it so a
            // stale entry cannot hold the checkpoint below its height after
            // the tx itself folded (engine parity, CM-FIX grok F6).
            state.retry_fetches.remove(&tx_hash);
            full_tx
        }
        Ok(Err(e)) => {
            let failures = state.client.total_tx_fetch_failures();
            if failures > MAX_TX_FETCH_FAILURES {
                return Err(ChainError::SweepFailed {
                    detail: format!(
                        "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                    ),
                });
            }
            warn!("Skipping transaction {tx_hash} after fetch failure: {e}");
            state
                .retry_fetches
                .insert(tx_hash, PendingFetch { tweak_key, height });
            return Ok(());
        }
    };
    let discovered =
        match process_outputs(&full_tx.tx, &state.b_scan, &state.sp_receiver, &tweak_key) {
            Ok(discovered) => discovered,
            Err(e) => {
                return Err(ChainError::SweepFailed {
                    detail: format!("transaction {tx_hash} could not be processed: {e}"),
                });
            }
        };

    // Subscribe the discovered scripts (confirmed AND mempool candidates —
    // WI-4/t2 parity: only the script history surface can convert a
    // candidate that confirmed between the subscribe response and the
    // inspection).
    subscribe_outputs(
        state.client,
        driver,
        &mut state.tracked_scripts,
        state.tracked_outputs,
        &discovered,
    )
    .await?;

    if height == 0 {
        // Candidates only (rule 6): record the txid so the script-history
        // inspection can recognize the candidate confirmation (T14).
        state.mempool_candidates.insert(tx_hash);
    }
    let outputs: Vec<(Txid, u32, DiscoveredOutput)> = discovered
        .into_iter()
        .map(|(outpoint, output)| (outpoint.txid, outpoint.vout, output))
        .collect();
    state.pending.push_back(Observation::SweepDiscoveries {
        batch: SweepDiscovery {
            height,
            block_hash,
            outputs,
        },
    });
    Ok(())
}

/// Re-request every transaction fetch skipped below the failure budget (see
/// [`fold_single_history_entry`]), grouped by confirming height so each
/// height's header is fetched once. Called at the end of every history
/// fold, so a skipped fetch is retried within the run — before the sweep
/// completes, and on later live notifications.
async fn retry_pending_fetches(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), ChainError> {
    let pending: Vec<(Txid, PendingFetch)> = std::mem::take(&mut state.retry_fetches)
        .into_iter()
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let mut by_height: BTreeMap<u32, Vec<(Txid, PublicKey)>> = BTreeMap::new();
    for (txid, fetch) in pending {
        by_height
            .entry(fetch.height)
            .or_default()
            .push((txid, fetch.tweak_key));
    }
    for (height, entries) in by_height {
        let block_hash = if height == 0 {
            None
        } else {
            match history_block_hash(state, driver, height).await {
                Ok(hash) => Some(hash),
                Err(e) => {
                    warn!("header fetch still failing at {height} (retry fold): {e}");
                    // Header still failing: keep the entries queued; the
                    // next history notification retries them. The retry
                    // path never aborts the stream — the main paths own
                    // that policy (engine parity).
                    for (txid, tweak_key) in entries {
                        state
                            .retry_fetches
                            .insert(txid, PendingFetch { tweak_key, height });
                    }
                    continue;
                }
            }
        };
        for (txid, tweak_key) in entries {
            fold_single_history_entry(state, driver, height, block_hash, txid, tweak_key).await?;
        }
    }
    Ok(())
}

/// CM-FIX grok F6 readiness gate for the end of the pull sweep:
/// `CatchUpComplete` is a readiness FACT, and a sweep with queued re-fetches
/// or deferred spend inspections is not ready — emitting it would license
/// the consumer to persist a checkpoint that header progress can then move
/// past the tx's height, so a reconnect re-subscribes past it and the sweep
/// never re-delivers the tx. Withhold readiness while the queues drain
/// (`false` = withhold — the sweep phase STAYS OPEN); a budget-exhausted
/// queue is not readiness either — it is a broken connection (N5's terminal
/// semantics, `Err`).
fn caught_up_gate(state: &ObservationStream<'_>) -> Result<bool, ChainError> {
    if state.retry_fetches.is_empty() && state.deferred_spends.is_empty() {
        return Ok(true);
    }
    let failures = state.client.total_tx_fetch_failures();
    if failures > MAX_TX_FETCH_FAILURES {
        return Err(ChainError::SweepFailed {
            detail: format!(
                "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
            ),
        });
    }
    warn!(
        "pull sweep complete with {} queued re-fetch(es) and {} deferred spend inspection(s) — readiness withheld; the sweep phase stays open until they drain",
        state.retry_fetches.len(),
        state.deferred_spends.values().map(Vec::len).sum::<usize>(),
    );
    Ok(false)
}

/// Subscribe from the consumer's checkpoint and fold history notifications
/// until the backend reports progress `1.0`. Runs on startup AND on every
/// reconnect (push is an optimization, pull is truth).
async fn run_sweep(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<SweepOutcome, ChainError> {
    if state.progress_complete {
        return drain_withhold_step(state, driver).await;
    }

    connect_and_subscribe(state, driver).await?;

    // The sweep phase stays OPEN while readiness is withheld (CM-FIX grok
    // F6 residual — engine parity): the loop keeps folding notifications
    // after progress 1.0 — a header notification triggers the queued
    // re-fetches and a script-hash notification re-inspects the script's
    // deferred spends, so the queues drain without a reconnect; once they
    // drain, the held-open sweep releases readiness and only then opens
    // the live leg. A queue that cannot drain trips the N5 budget and
    // surfaces as the terminal fact (rule 4).
    loop {
        let notification = match drive(driver, state.client.events.next())
            .await
            .map_err(|e| connection_lost(&e))?
        {
            Some(Event::Notification(notification)) => notification,
            Some(_) => continue,
            None => {
                return Err(ChainError::ConnectionLost {
                    detail: "event stream closed during the pull sweep".to_owned(),
                });
            }
        };
        match notification {
            Notification::SpSubscribe(notification) => {
                fold_history(state, driver, &notification.history).await?;
                if notification.progress >= 1.0 {
                    state.progress_complete = true;
                    // Pull-is-truth (CONTRACT rule 5): the sweep inspects the
                    // script-history pull surface itself instead of waiting
                    // for a script-hash push to trigger the inspection.
                    // Spends are emitted AFTER the discoveries so
                    // Confirmed-before-Spent ordering holds (CONTRACT
                    // rule 1) once the consumer folds them.
                    for script_hash in state.tracked_scripts.keys().copied().collect::<Vec<_>>() {
                        let observations = confirmed_spends(state, driver, script_hash).await?;
                        state.pending.extend(observations);
                    }
                    info!("pull sweep from checkpoint complete");
                    return release_or_withhold(state);
                }
            }
            Notification::Header(header) => {
                state
                    .deferred_headers
                    .push((header.height(), *header.header()));
            }
            Notification::ScriptHash(_) | Notification::Unknown(_) => {}
        }
    }
}

/// Outcome of one [`run_sweep`] step: [`SweepOutcome::Released`] emitted
/// `CatchUpComplete` (the caller opens the live leg); [`SweepOutcome::Withheld`]
/// leaves readiness withheld — the caller stays in the sweep phase, flushes
/// `pending`, and the next step drains the withhold.
enum SweepOutcome {
    Released,
    Withheld,
}

/// CM-FIX grok F6 release point: check [`caught_up_gate`] once the sweep's
/// history fold is done. On a drained queue, emit
/// [`Observation::CatchUpComplete`] — the FOLD settles the connect tip
/// (draining what it made deep) and commits the checkpoint (T21); on a
/// withhold, report [`SweepOutcome::Withheld`] so the sweep phase stays
/// open; a budget-exhausted queue returns the terminal fact.
fn release_or_withhold(state: &mut ObservationStream<'_>) -> Result<SweepOutcome, ChainError> {
    match caught_up_gate(state) {
        Ok(true) => {
            state.pending.push_back(Observation::CatchUpComplete);
            Ok(SweepOutcome::Released)
        }
        Ok(false) => Ok(SweepOutcome::Withheld),
        Err(fact) => Err(fact),
    }
}

/// The connect-time subscriptions of the pull sweep (engine parity): the
/// tip report is a D3 data-path observation — its hash anchors the fold's
/// later checkpoint commits — and the [`Observation::Tip`] fact (D-E) opens
/// the stream's facts. The reported tip does NOT advance the depth tip: the
/// fold's `CatchUpComplete` settle drains (D5).
async fn connect_and_subscribe(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), ChainError> {
    let tip = drive(driver, state.client.subscribe_header())
        .await
        .map_err(|e| connection_lost(&e))?
        .map_err(|e| ChainError::SubscribeFailed {
            detail: format!("headers subscribe failed: {e}"),
        })?;
    state.pending.push_back(Observation::Tip {
        height: tip.height,
        hash: tip.header.block_hash(),
    });

    let subscribe_params = request::SpSubscribe {
        scan_priv_key: state.b_scan,
        spend_pub_key: state.sp_receiver.receiving_code().m_pubkey(),
        start: Some(request::SpSubscribeStart::Point(
            state.checkpoint.0.to_consensus_u32().into(),
        )),
        labels: state.labels.clone(),
    };
    if let Err(e) = drive(driver, state.client.subscribe(subscribe_params))
        .await
        .map_err(|e| connection_lost(&e))?
    {
        return Err(ChainError::SubscribeFailed {
            detail: format!("silent-payments subscribe failed: {e}"),
        });
    }

    // Re-subscribe the outputs rebuilt from the persisted still-unspent
    // `Confirmed` material (and grown by this producer's earlier streams)
    // right after the silent-payments subscribe (the scanner's
    // `previous_outputs` contract): they join `tracked_scripts`, so the
    // end-of-sweep history inspection sweeps their history — the only
    // chance to detect spends that happened while the wallet was offline
    // (N4). A refused subscription is terminal (t4 parity).
    for (script, outpoints) in state.tracked_outputs.iter() {
        let script_hash = ElectrumScriptHash::from(script.as_script());
        state
            .tracked_scripts
            .entry(script_hash)
            .or_default()
            .extend(outpoints.iter().copied());
        let subscribe_request = request::ScriptHashSubscribe { script_hash };
        match drive(driver, state.client.scripthash_subscribe(subscribe_request)).await {
            Err(err) => return Err(connection_lost(&err)),
            Ok(Err(err)) => {
                return Err(ChainError::SubscribeFailed {
                    detail: format!("scripthash.subscribe for {script_hash} refused: {err}"),
                });
            }
            Ok(Ok(_)) => {}
        }
    }
    Ok(())
}

/// One step of the held-open sweep while readiness is withheld (CM-FIX grok
/// fix-series review 2026-12-27, Major 1 — F6 residual; engine parity): fold
/// ONE notification and re-check the gate, so the withhold cannot latch for
/// the stream's life. The gate's release is the ONLY exit that opens the
/// live leg. Header FACTS stay deferred (WI-3); headers are still the retry
/// trigger (scanner.rs `on_header` parity).
async fn drain_withhold_step(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<SweepOutcome, ChainError> {
    if !state.deferred_headers.is_empty() && !state.retry_fetches.is_empty() {
        retry_pending_fetches(state, driver).await?;
        return release_or_withhold(state);
    }
    let notification = match drive(driver, state.client.events.next())
        .await
        .map_err(|e| connection_lost(&e))?
    {
        Some(Event::Notification(notification)) => notification,
        Some(_) => return release_or_withhold(state),
        None => {
            return Err(ChainError::ConnectionLost {
                detail: "event stream closed during the pull sweep".to_owned(),
            });
        }
    };
    match notification {
        Notification::SpSubscribe(notification) => {
            fold_history(state, driver, &notification.history).await?;
        }
        Notification::Header(header) => {
            // Periodic retry trigger (scanner.rs on_header parity): the
            // queued re-fetches are re-requested without waiting for the
            // next silent-payment event.
            retry_pending_fetches(state, driver).await?;
            state
                .deferred_headers
                .push((header.height(), *header.header()));
        }
        Notification::ScriptHash(sh) => {
            // The inspection drains this script's deferred spend-path
            // entries (N5), mirroring the live leg's handling.
            let observations = confirmed_spends(state, driver, sh.script_hash()).await?;
            state.pending.extend(observations);
        }
        Notification::Unknown(_) => {}
    }
    release_or_withhold(state)
}

/// One step of the live push leg (the optimization; engine parity): map
/// silent-payments history deltas through the same history-sweep fold
/// (candidates convert only here, CONTRACT rule 2) and script-hash
/// notifications into `CandidateConfirmation`/`Spend` observations (never
/// conversions). Header notifications fold as the live-leg observation
/// sequence (see [`fold_live_headers`]).
async fn live_step(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), ChainError> {
    loop {
        let Some(event) = drive(driver, state.client.events.next())
            .await
            .map_err(|e| connection_lost(&e))?
        else {
            return Err(ChainError::ConnectionLost {
                detail: "event stream closed on the live push leg".to_owned(),
            });
        };
        let Event::Notification(notification) = event else {
            continue;
        };

        match notification {
            Notification::SpSubscribe(sp) => {
                fold_history(state, driver, &sp.history).await?;
                if !state.pending.is_empty() {
                    return Ok(());
                }
            }
            Notification::Header(header) => {
                fold_live_headers(state, vec![(header.height(), *header.header())]);
                if !state.pending.is_empty() {
                    return Ok(());
                }
            }
            Notification::ScriptHash(sh) => {
                let observations = confirmed_spends(state, driver, sh.script_hash()).await?;
                if !observations.is_empty() {
                    state.pending.extend(observations);
                    return Ok(());
                }
            }
            Notification::Unknown(_) => {}
        }
    }
}

/// Fold header notifications (the live header leg): each header is a D3
/// data-path observation emitted as the N2-table sequence
/// [`Observation::BlockHeader`] (T19: the fold continuity fork-checks,
/// purges on a reorg and advances the depth-tip candidate) →
/// [`Observation::ConnectTipSettle`] (T16: the drain path after a header
/// tip advance — held discoveries confirm under their OWN hashes and held
/// spends release after their `Confirmed`) → [`Observation::CheckpointCap`]
/// (T22: the N7/D-K header-leg commit request, CAPPED at the lowest
/// confirming height still queued — grok F6; the cap logic stays observable
/// through the seam) → [`Observation::Tip`] (T20, after the drain it
/// caused). The engine's identical sequence lives in `fold_headers`
/// (`adapter.rs`); here it is pure emission — the fold owns every effect.
fn fold_live_headers(state: &mut ObservationStream<'_>, headers: Vec<(u32, Header)>) {
    for (height, header) in headers {
        let hash = header.block_hash();
        state.pending.push_back(Observation::BlockHeader {
            height,
            hash,
            parent_hash: header.prev_blockhash,
        });
        state.pending.push_back(Observation::ConnectTipSettle { height, hash });
        state
            .pending
            .push_back(Observation::CheckpointCap {
                min_queued: commit_ceiling(&state.retry_fetches, &state.deferred_spends),
            });
        state.pending.push_back(Observation::Tip { height, hash });
    }
}

/// Confirmed spend-path observations for the tracked outpoints of one
/// script hash: the script's history is inspected, every confirmed entry
/// carrying a tracked input or a candidate confirmation emits
/// [`Observation::CandidateConfirmation`] (T14 — conversions precede the
/// spends, Confirmed-before-Spent across the D-G gate) and
/// [`Observation::Spend`] with `Origin::Mined` (T15 — the spend's own block
/// is the data-path attestation; the fold computes the depth and runs the
/// D-G/F5 fail-closed gates). Height-0 (mempool) history entries are
/// SKIPPED: a live spend never converts a candidate (CONTRACT rule 2, S11).
///
/// N5 failure policy (CM-FIX grok F10 — the SAME wire call as
/// [`fold_single_history_entry`], so the SAME policy): a `get_transaction`
/// that exhausts the client's request retries is DEFERRED for in-run
/// re-inspection instead of ending the stream, unless the cumulative budget
/// ([`MAX_TX_FETCH_FAILURES`]) is exceeded. A deferred entry carries no
/// inspected-txid memo, so every later history leg for the script
/// re-inspects it, and readiness stays withheld while the deferral queue is
/// non-empty ([`caught_up_gate`]). A transaction that IS fetched but cannot
/// be inspected is an immediate fact (CONTRACT rule 4) — handled by the
/// caller via the candidate-confirmation/derive path.
async fn confirmed_spends(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    script_hash: ElectrumScriptHash,
) -> Result<Vec<Observation>, ChainError> {
    // Cloned (small outpoint sets) so the helper calls below can take the
    // whole `state` while the filter closures run.
    let Some(tracked) = state.tracked_scripts.get(&script_hash).cloned() else {
        return Ok(Vec::new());
    };

    let mut observations = Vec::new();
    let history = drive(driver, state.client.get_history(script_hash))
        .await
        .map_err(|e| connection_lost(&e))?
        .map_err(|e| {
            ChainError::FetchFailed {
                detail: format!("script history for {script_hash} failed: {e}"),
            }
        })?;

    for entry in history {
        let Some(confirmation_height) = entry.confirmation_height() else {
            // S11 (CONTRACT rule 2): a height-0 script-history spender is
            // NOT emitted as a confirmed Spend — the fact surfaces when the
            // spend's own block is observed mined.
            continue;
        };
        let txid = entry.txid();
        let confirmed_at = confirmation_height.to_consensus_u32();
        if let Some(&recorded_at) = state
            .inspected_txids
            .get(&script_hash)
            .and_then(|memo| memo.get(&txid))
        {
            if recorded_at == confirmed_at {
                continue;
            }
            // D5: the txid re-landed in a DIFFERENT block (a reorg moved
            // it). The memo must not freeze the pre-reorg view: purge the
            // memo entries from the stale anchor and re-inspect this txid
            // below. The owned-row purge is the FOLD's job: the re-derived
            // facts re-attest the new `(height, hash)` and the fold's
            // fork-check purges the dead rows (T23) — the producer keeps no
            // fold state of its own.
            let fork = recorded_at.min(confirmed_at);
            for memo in state.inspected_txids.values_mut() {
                memo.retain(|_, recorded| *recorded < fork);
            }
        }

        let full_tx = match drive(driver, state.client.get_transaction(txid)).await {
            Err(err) => return Err(connection_lost(&err)),
            Ok(Ok(full_tx)) => full_tx,
            Ok(Err(e)) => {
                let failures = state.client.total_tx_fetch_failures();
                if failures > MAX_TX_FETCH_FAILURES {
                    return Err(ChainError::SweepFailed {
                        detail: format!(
                            "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                        ),
                    });
                }
                warn!("Deferring spend inspection of {txid} after fetch failure: {e}");
                state
                    .deferred_spends
                    .entry(script_hash)
                    .or_default()
                    .push((txid, confirmed_at));
                continue;
            }
        };

        observations.extend(
            inspect_confirmed_entry(
                state,
                driver,
                &tracked,
                script_hash,
                txid,
                confirmed_at,
                full_tx,
            )
            .await?,
        );
    }

    // One in-run re-inspection pass over the entries deferred above (N5,
    // mirroring [`retry_pending_fetches`]): see [`inspect_deferred_spends`].
    let observations = inspect_deferred_spends(state, driver, &tracked, script_hash, observations).await?;
    Ok(observations)
}

/// One in-run re-inspection pass over the entries deferred by
/// [`confirmed_spends`] (N5, engine parity): a skipped inspection must not
/// be final. An entry that fails again goes back to the queue — its memo
/// was never recorded, so later history legs keep re-inspecting it — and
/// readiness stays withheld while the queue is non-empty.
async fn inspect_deferred_spends(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    tracked: &HashSet<OutPoint>,
    script_hash: ElectrumScriptHash,
    mut observations: Vec<Observation>,
) -> Result<Vec<Observation>, ChainError> {
    let deferred = state
        .deferred_spends
        .remove(&script_hash)
        .unwrap_or_default();
    for (txid, confirmed_at) in deferred {
        match drive(driver, state.client.get_transaction(txid)).await {
            Err(err) => return Err(connection_lost(&err)),
            Ok(Ok(full_tx)) => {
                observations.extend(
                    inspect_confirmed_entry(
                        state,
                        driver,
                        tracked,
                        script_hash,
                        txid,
                        confirmed_at,
                        full_tx,
                    )
                    .await?,
                );
            }
            Ok(Err(e)) => {
                let failures = state.client.total_tx_fetch_failures();
                if failures > MAX_TX_FETCH_FAILURES {
                    return Err(ChainError::SweepFailed {
                        detail: format!(
                            "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                        ),
                    });
                }
                warn!(
                    "Spend inspection of {txid} still failing; left for the next history leg: {e}"
                );
                state
                    .deferred_spends
                    .entry(script_hash)
                    .or_default()
                    .push((txid, confirmed_at));
            }
        }
    }

    Ok(observations)
}

/// Inspect one confirmed script-history entry whose transaction is in hand:
/// derive the spends of tracked outpoints, fetch the entry's confirming
/// block hash (D3), emit the candidate conversion (T14) BEFORE the spend
/// facts (T15), and record the inspected-txid memo. Shared by
/// [`confirmed_spends`] and its in-run re-inspection pass.
async fn inspect_confirmed_entry(
    state: &mut ObservationStream<'_>,
    driver: &mut FrigateWorker,
    tracked: &HashSet<OutPoint>,
    script_hash: ElectrumScriptHash,
    txid: Txid,
    confirmed_at: u32,
    full_tx: electrum_streaming_client::response::FullTx,
) -> Result<Vec<Observation>, ChainError> {
    // WI-4 (t2 parity): a history entry for an OWNED mempool candidate
    // whose tx confirmed between the subscribe response and this
    // inspection converts the candidate — the same history-sweep
    // conversion surface as the discovery fold (CONTRACT rule 2).
    let is_candidate = state.mempool_candidates.contains(&txid);
    let spend_inputs: Vec<OutPoint> = full_tx
        .tx
        .input
        .iter()
        .map(|input| input.previous_output)
        .filter(|previous_output| tracked.contains(previous_output))
        .collect();

    if spend_inputs.is_empty() && !is_candidate {
        state
            .inspected_txids
            .entry(script_hash)
            .or_default()
            .insert(txid, confirmed_at);
        return Ok(Vec::new());
    }

    let block_hash = history_block_hash(state, driver, confirmed_at).await?;

    let mut observations = Vec::new();
    // WI-4 (t2 parity): the candidate conversion precedes the spend facts —
    // Confirmed-before-Spent across the fold's D-G gate.
    if is_candidate {
        observations.push(Observation::CandidateConfirmation {
            txid,
            height: confirmed_at,
            hash: block_hash,
        });
    }
    for previous_output in spend_inputs {
        observations.push(Observation::Spend {
            outpoint: previous_output,
            spent_by: txid,
            origin: Origin::Mined {
                height: confirmed_at,
                hash: block_hash,
            },
        });
    }

    state
        .inspected_txids
        .entry(script_hash)
        .or_default()
        .insert(txid, confirmed_at);
    Ok(observations)
}
