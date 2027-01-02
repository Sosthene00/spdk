//! Adapter from the push-shaped [`crate::scanner::FrigateScanner`]
//! to the unified event stream of `spdk_core::monitor` (card G3, rulings
//! D1–D3).
//!
//! Layout:
//!
//! - [`FrigateAdapter`] is a thin wrapper (WI-5a) over the shared fold
//!   [`spdk_core::monitor::fold::MonitorFold`], which folds sweep discoveries
//!   and spend facts into [`MonitorEvent`]s while enforcing the shared
//!   contract (`spdk-core/src/monitor/CONTRACT.md`).
//! - [`FrigateMonitor`] implements [`ChainMonitor`] over a live
//!   [`FrigateClient`]. Its event stream is *driven*: the pull sweep and the
//!   push leg execute only while the consumer polls, no task is spawned, and
//!   dropping the stream cancels all I/O (D1 execution-model ruling — the
//!   lifecycle of the existing scanner is preserved, not its `tokio::spawn`).
//! - There is no separate pull-shaped `FrigateCore` (WI-8, D-I): the second
//!   engine had already drifted from the monitor (hardcoded depth, no
//!   continuity check, faked capabilities) and had no callers, so it was
//!   deleted; the monitor is the ONE frigate engine on the unified surface.
//!   Frigate declares no `VerifiedTipWithHash` pull core of its own — its
//!   truth leg is the monitor's own pull re-sweep (CONTRACT rule 5).
//!
//! Semantics (D2): push is an optimization, pull is truth — every stream
//! starts with the pull re-sweep from the checkpoint; height-0 (mempool)
//! discoveries are candidates only and never move the checkpoint; the
//! unconfirmed→confirmed conversion happens exclusively while folding
//! frigate's silent-payments *history* notifications (the history-sweep
//! surface of this backend); sweep/subscribe failures are reported as
//! [`MonitorEvent::Disconnected`] facts and terminality is consumer policy
//! (D6). Confirmed-before-Spent ordering is delegated to
//! [`spdk_core::monitor::events_for_block`] so the existing fixture semantics
//! are preserved verbatim.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;

use crate::client::{FrigateClient, FrigateWorker};
use bitcoin::absolute::Height;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Txid};
use electrum_streaming_client::notification::Notification;
use electrum_streaming_client::response::{FullTx, TxTweak};
use electrum_streaming_client::{ElectrumScriptHash, Event, request};
use futures::StreamExt as _;
use futures::lock::Mutex as AsyncMutex;
use futures::stream::{Stream, unfold};
use log::{info, warn};
use silentpayments::receiving::Receiver as SpReceiver;
#[cfg(test)]
use spdk_core::monitor::BlockDataBundle;
pub use spdk_core::monitor::fold::SweepDiscovery;
use spdk_core::monitor::{
    BackendExtension, CapabilitySet, ChainError, ChainMonitor, MonitorEvent, MonitorFold,
    OutputEvent, SpendEvent, probe_chain_identity, validate_confirmed_spend_material,
};
use spdk_core::scanner::DiscoveredOutput;

use chain_correctness::checkpoint::ObservedBlock;
use chain_correctness::continuity::BlockLink;
#[cfg(test)]
use chain_correctness::error::ChainIntegrityError;
use chain_correctness::identity::ObservedChainIdentity;
#[cfg(test)]
use chain_correctness::owned::OutputState;

use crate::attest::BitcoindRpc;
use crate::scanner::process_outputs;

/// Capabilities declared by the frigate backend (D2): the mempool leg is real
/// (height-0 discoveries exist and are emitted as candidates only) and the
/// electrum push stream is adapted down as an accelerator. Consumers branch on
/// these flags, never on backend identity. `verified_tip_with_hash` is NOT in
/// the base set: the electrum/friglet wire cannot self-attest a block hash
/// for a height, so [`FrigateMonitor::connect`] only adds it when a bitcoind
/// cross-check ([`crate::attest::BitcoindRpc`]) is supplied and agrees (D4).
#[must_use]
pub const fn frigate_capabilities() -> CapabilitySet {
    CapabilitySet::none().with_mempool_leg().with_push_stream()
}

/// Cumulative transaction-fetch failures (counted after each call's request
/// retries were exhausted; NOT reset by successful fetches) tolerated in the
/// monitor's history fold before the connection is treated as broken and the
/// stream reports its fact. Total rather than consecutive: a server that
/// fails intermittently would otherwise never cross the budget while
/// silently dropping outputs (F-rev1214, N5 — same budget as
/// [`crate::scanner::FrigateScanner`]).
pub(crate) const MAX_TX_FETCH_FAILURES: u32 = 10;

/// A queued re-fetch: a `get_transaction` skipped below the failure budget
/// (N5), kept so the fetch is retried in-run instead of dropping the
/// transaction silently. `height` is the entry's confirming block height
/// (`0` = mempool candidate leg).
pub(crate) struct PendingFetch {
    pub(crate) tweak_key: PublicKey,
    pub(crate) height: u32,
}

/// Thin frigate wrapper over the shared monitor fold (WI-5a): the whole
/// backend-neutral mapping state — D5 depth buffer, continuity, owned rows,
/// purge, checkpoint commit, Confirmed-before-Spent ordering — lives in
/// [`spdk_core::monitor::fold::MonitorFold`]; the adapter adds nothing but
/// its frigate-facing identity. Method and field access deref to the fold,
/// so the type keeps its pre-extraction surface verbatim.
#[derive(Debug, Clone)]
pub struct FrigateAdapter {
    fold: MonitorFold,
}

impl FrigateAdapter {
    /// Bind the adapter to a checkpoint `(height, block_hash)` whose hash was
    /// seen in the backend's own data path (D3/D4). The D5 confirm rule runs
    /// at the default depth (6) over the observed tip.
    #[must_use]
    pub fn new(checkpoint: (Height, BlockHash)) -> Self {
        Self {
            fold: MonitorFold::new(checkpoint),
        }
    }

    /// Override the D5 confirm depth (regtest/fixtures). Depth 1 restores the
    /// pre-D5 fold semantics (a hash-attested batch confirms on fold);
    /// production paths keep the default of 6.
    #[must_use]
    pub fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.fold = self.fold.with_confirm_depth(depth);
        self
    }

    /// Fact factory (D6): a reported failure. Terminality is consumer policy —
    /// the adapter never retries and never decides recovery.
    #[must_use]
    pub const fn disconnected(err: ChainError) -> MonitorEvent {
        MonitorFold::disconnected(err)
    }
}

impl std::ops::Deref for FrigateAdapter {
    type Target = MonitorFold;

    fn deref(&self) -> &Self::Target {
        &self.fold
    }
}

impl std::ops::DerefMut for FrigateAdapter {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.fold
    }
}

/// The backend-tagged extension fact of every item this adapter serves (D1):
/// frigate items come via the push stream only when the push leg delivered
/// them; the pull sweep always reports `via_push_stream = false` (pull is
/// truth). Kept as a helper so callers can tag items without rebuilding the
/// variant.
#[must_use]
pub const fn frigate_extension(via_push_stream: bool) -> BackendExtension {
    BackendExtension::Frigate { via_push_stream }
}

/// The extension fact opening each leg of the frigate event stream (D1
/// stream-integration point): the pull sweep serves items with
/// `via_push_stream = false` (pull is truth); the adapted push leg serves
/// them with `via_push_stream = true`. Emitted on the unified surface so
/// one FRB surface carries the provenance — no second event vocabulary.
#[must_use]
pub const fn leg_opening_fact(live_push_leg: bool) -> MonitorEvent {
    MonitorEvent::Extension(frigate_extension(live_push_leg))
}

/// Unified-monitor front end over the frigate electrum backend (D1): ONE
/// stream, adapted down from the push scanner. The electrum client is reused
/// as-is; no task is spawned; cancellation is dropping the stream; no retry
/// state machine lives here (recovery is consumer policy, D6).
pub struct FrigateMonitor {
    client: FrigateClient,
    /// Electrum socket future. The backend client does not spawn it; requests
    /// and notifications make progress only while this is polled alongside them.
    /// `AsyncMutex` keeps the monitor `Sync` (`ChainMonitor` requires it): the
    /// worker future itself is not `Sync`.
    driver: AsyncMutex<FrigateWorker>,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    caps: CapabilitySet,
    /// Outputs of earlier runs of this wallet (script → outpoints): the
    /// counterpart of the scanner's `previous_outputs`. Rebuilt at
    /// [`FrigateMonitor::connect`] from the consumer's persisted
    /// still-unspent `Confirmed` material (each script recovered from the
    /// event's spend material — production `Confirmed` paths are pinned to
    /// carry `spend: Some`); grown by every stream's discoveries. Its
    /// scripts are re-subscribed at stream start and their history re-swept,
    /// so their offline spends surface as `Spent` after the reconnect (N4).
    tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
    adapter: FrigateAdapter,
    swept: bool,
}

/// The transport pieces [`FrigateMonitor::into_transport`] hands to the
/// CM-N4 Observation producer: client + socket driver, the scan keys, the
/// labels and the persistent tracked-output set.
pub(crate) type FrigateTransport = (
    FrigateClient,
    AsyncMutex<FrigateWorker>,
    SecretKey,
    SpReceiver,
    Option<Vec<u32>>,
    HashMap<ScriptBuf, HashSet<OutPoint>>,
);

impl FrigateMonitor {
    /// Connect to the frigate electrum backend and bind the adapter to
    /// `checkpoint (height, block_hash)`.
    ///
    /// D4 hash attestation: the electrum/friglet wire cannot self-attest a
    /// block hash for a height, so the sanctioned cross-check is the
    /// configured bitcoind. When `cross_check` is supplied, connect runs the
    /// chain-identity probe: the wire's own data path attests the
    /// hash-at-height-1 (`get_block_header(1)`), the bitcoind attests the
    /// genesis and the height-1 hash, and any disagreement (or an attesting
    /// surface that cannot produce its hash) is a loud [`ChainError`] --
    /// refuse to scan, never scan on a mis-attested chain. Only a passed
    /// probe declares
    /// [`spdk_core::monitor::Capability::VerifiedTipWithHash`]; without a
    /// cross-check the capability stays undeclared. With the cross-check,
    /// connect also verifies the SUPPLIED checkpoint hash: bitcoind attests
    /// the hash at the checkpoint height and
    /// [`spdk_core::monitor::verify_resume`] refuses a mismatch as a loud
    /// `Consistency` fact (D4, owner unpark 2026-12-30). WITHOUT a
    /// cross-check the supplied checkpoint hash is NOT verified — the wire
    /// cannot self-attest an arbitrary height's hash — and that gap stays
    /// the documented D4 limitation (never a silent skip documented as
    /// verification). A resume from a committed checkpoint is this same
    /// connect path (the consumer re-connects and re-sweeps from
    /// [`ChainMonitor::checkpoint`], D6).
    ///
    /// `confirmed_outputs` is the consumer's persisted still-unspent
    /// `Confirmed` material — the [`OutputEvent`]s of earlier runs whose
    /// outpoints no later persisted `Spent` has consumed (the consumer
    /// applies `Spent` against the persisted set before reconnecting). The
    /// subscription rebuild derives each script from the event's spend
    /// material; production `Confirmed` paths are pinned to carry
    /// `spend: Some`, and an event without it is refused loudly (it cannot
    /// be re-subscribed; failures are never swallowed). The rebuilt scripts
    /// are re-subscribed at stream start and their history swept once —
    /// frigate reports a script's pre-existing history only in the subscribe
    /// response and does not re-notify it, so this is the only chance to
    /// detect spends that happened while the wallet was offline (N4).
    /// PROVISIONAL (consumer redesign): the Confirmed-only rebuild replaced
    /// the WI-4 `tracked_outputs` argument; the Unconfirmed reconnect gap is
    /// recorded in MIGRATION.md.
    #[expect(clippy::too_many_arguments)]
    pub async fn connect(
        host_url: String,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        labels: Option<Vec<u32>>,
        confirmed_outputs: Vec<OutputEvent>,
        checkpoint: (Height, BlockHash),
        expected_network: Network,
        cross_check: Option<&BitcoindRpc>,
    ) -> Result<Self, ChainError> {
        // Confirmed-only subscription rebuild (PROVISIONAL, consumer
        // redesign): the persisted still-unspent `Confirmed` events replace
        // the WI-4 `tracked_outputs` argument. The script comes from the
        // event's spend material; a Confirmed event without it cannot be
        // re-subscribed and is a loud refusal, never a silent skip.
        // CM-R6: the refusal is shared with the facade's config-time
        // validation (`FrigateConfig::validated`) — one message, one fact.
        validate_confirmed_spend_material(&confirmed_outputs)?;
        let mut tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>> = HashMap::new();
        for event in &confirmed_outputs {
            let spend = event
                .spend
                .as_ref()
                .expect("validated above: every Confirmed output carries spend material");
            tracked_outputs
                .entry(spend.txout.script_pubkey.clone())
                .or_default()
                .insert(OutPoint {
                    txid: event.txid,
                    vout: event.vout,
                });
        }
        let (client, mut driver) = connect_client(&host_url).await?;
        let caps = match cross_check {
            Some(rpc) => {
                let bitcoind_genesis = rpc.block_hash(0).await?;
                let bitcoind_hash_at_1 = rpc.block_hash(1).await?;
                // The split client/drive model (phase-1 reconciliation):
                // the socket is idle unless the driver is polled, so the
                // attestation request is driven like every other request.
                let attest = |detail: String| ChainError::Consistency { detail };
                let wire_hash_at_1 = drive(&mut driver, client.get_block_header(1))
                    .await
                    .map_err(|e| {
                        attest(format!(
                            "frigate wire cannot attest hash-at-height-1 (attested connect): {e}"
                        ))
                    })?
                    .map_err(|e| {
                        attest(format!(
                            "frigate wire cannot attest hash-at-height-1 (attested connect): {e}"
                        ))
                    })?
                    .header
                    .block_hash();
                // The probe cross-checks the two attestation surfaces only
                // on regtest (public networks prove identity via the
                // genesis); enforce the wire-vs-bitcoind hash agreement
                // directly so the attested connect is fail-fast on EVERY
                // network, not just regtest (dsh N1).
                if wire_hash_at_1 != bitcoind_hash_at_1 {
                    return Err(ChainError::Consistency {
                        detail: format!(
                            "chain identity cross-check mismatch at height 1: wire attests {wire_hash_at_1}, bitcoind attests {bitcoind_hash_at_1}"
                        ),
                    });
                }
                // `network` is the CALLER-DECLARED expected network (the
                // friglet wire has no network self-report). On public
                // networks the probe proves identity by genesis only —
                // caller-declared network vs the bitcoind-attested genesis —
                // so hash@1 agreement here is belt-and-braces, not the
                // identity proof (dsh N3 + dsh review N2); on regtest the
                // hash@1 attestation is the mandatory surface.
                let observed = ObservedChainIdentity {
                    network: expected_network,
                    genesis_hash: bitcoind_genesis,
                    hash_at_height_1: Some(wire_hash_at_1),
                };
                probe_chain_identity(expected_network, &observed, Some(bitcoind_hash_at_1))?;
                // D4 (owner unpark 2026-12-30): the SUPPLIED checkpoint hash
                // is verified against the bitcoind attestation at the
                // checkpoint height (the sanctioned cross-check — the wire
                // cannot self-attest an arbitrary height). A mismatch is a
                // loud `Consistency` fact and connect refuses: no monitor,
                // no sweep armed from a wrong checkpoint, no forced rescan
                // from 0.
                spdk_core::monitor::verify_resume(
                    checkpoint.0.to_consensus_u32(),
                    checkpoint.1,
                    &ObservedBlock {
                        height: checkpoint.0.to_consensus_u32(),
                        hash: rpc.block_hash(checkpoint.0.to_consensus_u32()).await?,
                    },
                )?;
                frigate_capabilities().with_verified_tip_with_hash()
            }
            None => frigate_capabilities(),
        };
        Ok(Self {
            client,
            driver: AsyncMutex::new(driver),
            b_scan,
            sp_receiver,
            labels,
            caps,
            tracked_outputs,
            adapter: FrigateAdapter::new(checkpoint),
            swept: false,
        })
    }

    /// Override the adapter's D5 confirm depth (regtest/fixtures). Depth 1
    /// restores the pre-D5 fold semantics; production paths keep the default
    /// of 6.
    #[must_use]
    pub fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.adapter = self.adapter.with_confirm_depth(depth);
        self
    }

    /// CM-N4: hand the connected transport pieces to the Observation
    /// producer ([`crate::producer::FrigateObservationProducer::from_monitor`]
    /// wraps THIS monitor's flow). Crate-private: the producer surface shares
    /// the attested connect (the bitcoind cross-check stays internal) and the
    /// persistent tracked-output set; the engine itself is untouched.
    pub(crate) fn into_transport(self) -> FrigateTransport {
        (
            self.client,
            self.driver,
            self.b_scan,
            self.sp_receiver,
            self.labels,
            self.tracked_outputs,
        )
    }

}

impl ChainMonitor for FrigateMonitor {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn checkpoint(&self) -> (Height, BlockHash) {
        self.adapter.checkpoint()
    }

    /// One-shot mandatory startup sweep gate (CONTRACT rule 3). The sweep I/O
    /// itself runs driven, as the first leg of the [`Self::events`] stream —
    /// pull-side I/O executes when the consumer polls (D1 execution-model
    /// ruling); no live event can flow before it because the stream sweeps
    /// first.
    fn startup_sweep(&mut self) -> Result<(), ChainError> {
        if self.swept {
            return Err(ChainError::Consistency {
                detail: "startup sweep is one-shot and already ran".to_owned(),
            });
        }
        self.swept = true;
        Ok(())
    }

    /// The unified event stream: pull re-sweep from the checkpoint first (push
    /// is an optimization, pull is truth — this holds on startup AND on every
    /// reconnect, because a reconnect is a fresh [`Self::events`] stream from
    /// the same checkpoint), then the adapted push leg. Failures surface as
    /// [`MonitorEvent::Disconnected`] facts and end the stream; recovery is
    /// consumer policy (D6).
    fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        if !self.swept {
            return Err(ChainError::ContractViolation {
                detail: "startup sweep is mandatory before live events".to_owned(),
            });
        }
        let state = EventStream {
            client: &mut self.client,
            driver: &self.driver,
            adapter: &mut self.adapter,
            b_scan: self.b_scan,
            sp_receiver: self.sp_receiver.clone(),
            labels: self.labels.clone(),
            tracked_scripts: HashMap::new(),
            tracked_outputs: &mut self.tracked_outputs,
            inspected_txids: HashMap::new(),
            deferred_spends: HashMap::new(),
            retry_fetches: HashMap::new(),
            deferred_headers: Vec::new(),
            connect_tip: None,
            progress_complete: false,
            // D1 provenance: the stream opens on the pull sweep, so the
            // first item is the extension fact with `via_push_stream = false`
            // (pull is truth); the leg switch to the push stream re-tags.
            pending: VecDeque::from([leg_opening_fact(false)]),
            phase: Phase::Sweep,
        };
        Ok(Box::pin(unfold(state, |mut state| async move {
            // Copy the mutex reference out before locking so the guard does
            // not borrow `state` for the rest of the step.
            let driver = state.driver;
            let mut driver = driver.lock().await;
            let item = next_event(&mut state, &mut driver).await;
            item.map(|event| (event, state))
        })))
    }
}

struct EventStream<'a> {
    client: &'a mut FrigateClient,
    driver: &'a AsyncMutex<FrigateWorker>,
    adapter: &'a mut FrigateAdapter,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    tracked_scripts: HashMap<ElectrumScriptHash, HashSet<OutPoint>>,
    /// The monitor-owned tracked set (script → outpoints), shared `&mut`
    /// with the stream: rebuilt at connect from the persisted still-unspent
    /// `Confirmed` material and grown by every stream's discoveries, so the
    /// next stream re-subscribes and re-sweeps them.
    tracked_outputs: &'a mut HashMap<ScriptBuf, HashSet<OutPoint>>,
    /// Fresh per stream BY DESIGN (CONTRACT rule 5): every reconnect re-sweep
    /// re-derives spend facts from pull; cross-stream dedup is consumer
    /// policy (rule 8). Do not hoist this into the monitor. The value is the
    /// confirmation height the txid was inspected AT (D5 reorg anchor): a
    /// re-inspection that observes the same txid at a DIFFERENT height is a
    /// reorg and must re-derive, never memo-skip.
    inspected_txids: HashMap<ElectrumScriptHash, HashMap<Txid, u32>>,
    /// CM-FIX grok F10: spend-path history inspections (`confirmed_spends`)
    /// whose `get_transaction` was skipped below the failure budget (N5) —
    /// the SAME policy as the discovery fold's `retry_fetches`, for the SAME
    /// wire call. Keyed by script hash; the value is `(txid, confirming
    /// height)`. A deferred entry carries no inspected-txid memo, so every
    /// later history leg for the script re-inspects it; `CaughtUp` is
    /// withheld while the queue is non-empty (readiness, F6).
    deferred_spends: HashMap<ElectrumScriptHash, Vec<(Txid, u32)>>,
    /// Transactions whose fetch was skipped below the failure budget (N5),
    /// queued for in-run re-request: a skip must not be final. Keyed by
    /// txid; `PendingFetch::height` is the entry's confirming block (0 =
    /// mempool leg).
    retry_fetches: HashMap<Txid, PendingFetch>,
    /// WI-3: header notifications that raced the pull sweep, deferred to the
    /// live leg — the sweep's facts (and `CaughtUp`) precede them, and the
    /// sweep's folds are not interleaved with tip advances it re-derives.
    deferred_headers: Vec<(u32, bitcoin::block::Header)>,
    /// CM-FIX grok fix-series review 2026-12-27 (Major 1): the connect-time
    /// tip report, kept for the F3 settle when the withheld readiness
    /// releases ([`release_or_withhold`]) — possibly many notifications later.
    connect_tip: Option<(u32, BlockHash)>,
    /// The pull sweep's history fold reached progress 1.0; from here on
    /// [`run_sweep`] steps drain the withhold instead of re-subscribing.
    progress_complete: bool,
    pending: VecDeque<MonitorEvent>,
    phase: Phase,
}

enum Phase {
    /// Pull re-sweep from the checkpoint (startup sweep / reconnect re-sweep).
    Sweep,
    /// Adapted push leg (the optimization).
    Live,
    /// A terminal fact was reported; the stream ends after draining `pending`.
    Done,
}

/// Drive the stream one step. Returns `None` once a terminal fact was reported
/// and drained — the consumer then reconnects and re-sweeps from
/// [`ChainMonitor::checkpoint`] (its policy, D6).
async fn next_event(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Option<MonitorEvent> {
    loop {
        if let Some(event) = state.pending.pop_front() {
            return Some(event);
        }
        match state.phase {
            Phase::Done => return None,
            Phase::Sweep => match run_sweep(state, driver).await {
                Ok(SweepOutcome::Released) => {
                    // Tag the leg switch on the unified surface (D1):
                    // everything from here on is served by the adapted push
                    // leg — `via_push_stream = true`.
                    state.pending.push_back(leg_opening_fact(true));
                    // WI-3: headers that raced the sweep fold now, after the
                    // leg-switch fact — the stream's facts open with the
                    // sweep, then the live header leg takes over.
                    let raced = std::mem::take(&mut state.deferred_headers);
                    if let Err(fact) = fold_headers(state, raced) {
                        state.pending.push_back(fact);
                        state.phase = Phase::Done;
                        continue;
                    }
                    state.phase = Phase::Live;
                }
                Ok(SweepOutcome::Withheld) => {
                    // CM-FIX grok fix-series review 2026-12-27 (Major 1 — F6
                    // residual): readiness is withheld — the sweep phase
                    // STAYS open. The facts folded so far flush to the
                    // consumer; the next [`Phase::Sweep`] step drains the
                    // withhold ([`drain_withhold_step`]) instead of
                    // re-subscribing. The live leg does not open before
                    // `CaughtUp` (CONTRACT rule 11).
                }
                Err(fact) => {
                    state.pending.push_back(fact);
                    state.phase = Phase::Done;
                }
            },
            Phase::Live => match live_step(state, driver).await {
                Ok(()) => {}
                Err(fact) => {
                    state.pending.push_back(fact);
                    state.phase = Phase::Done;
                }
            },
        }
    }
}

/// Fold one silent-payments history notification: group by height, fetch
/// headers + transactions from the backend's own data path, and hand each
/// batch to [`FrigateAdapter::on_sweep_discovery`]. Fetches skipped below the
/// failure budget are re-requested at the end of the fold (N5, in-run retry).
async fn fold_history(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    history: &[TxTweak],
) -> Result<(), MonitorEvent> {
    let mut by_height: BTreeMap<u32, Vec<&TxTweak>> = BTreeMap::new();
    for entry in history {
        by_height.entry(entry.height).or_default().push(entry);
    }
    info!("history fold: {} height bucket(s)", by_height.len());

    for (height, entries) in by_height {
        let block_hash = if height == 0 {
            None
        } else {
            let header = match drive(driver, state.client.get_block_header(height)).await {
                Err(e) => return Err(io_lost(&e)),
                Ok(Err(e)) => {
                    // Fail the sweep as a fact (D6): a confirmed height without
                    // a backend-attested hash can never confirm.
                    return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
                        detail: format!("block header fetch at height {height} failed: {e}"),
                    }));
                }
                Ok(Ok(header)) => header,
            };
            // D5: parent-hash continuity check per history batch. A
            // discontinuity purges the owned rows above the fork (or fails
            // loudly when it crosses the checkpoint) BEFORE the batch folds,
            // so re-discoveries re-derive against the new chain.
            if let Err(e) = state.adapter.observe_block(BlockLink {
                height,
                hash: header.header.block_hash(),
                parent_hash: header.header.prev_blockhash,
            }) {
                return Err(FrigateAdapter::disconnected(ChainError::Consistency {
                    detail: format!("D5 chain-continuity check failed at height {height}: {e}"),
                }));
            }
            Some(header.header.block_hash())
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
    // historical output is never silently dropped — a retry that succeeds is
    // folded exactly like the original entry; one that fails again is
    // re-queued for the next notification.
    retry_pending_fetches(state, driver).await?;
    Ok(())
}

/// Fold one silent-payments history entry (an entry of a history
/// notification or a queued re-fetch): fetch the transaction, derive this
/// wallet's outputs, subscribe their scripts, and hand the discovery batch
/// to [`FrigateAdapter::on_sweep_discovery`].
///
/// N5 failure policy (mirrors [`crate::scanner::FrigateScanner`]): a
/// transaction fetch that exhausts the client's retries is skipped and
/// queued for in-run re-request — unless the cumulative-failure budget
/// ([`MAX_TX_FETCH_FAILURES`]) is exceeded, in which case the stream
/// reports its fact and ends. A transaction that cannot be processed is an
/// immediate fact: re-fetching the same bytes cannot help, and skipping it
/// silently would drop the output forever (CONTRACT rule 4).
async fn fold_single_history_entry(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    height: u32,
    block_hash: Option<BlockHash>,
    tx_hash: Txid,
    tweak_key: PublicKey,
) -> Result<(), MonitorEvent> {
    let full_tx = match drive(driver, state.client.get_transaction(tx_hash)).await {
        Err(e) => return Err(io_lost(&e)),
        Ok(Ok(full_tx)) => {
            // A queued re-fetch for this txid is now resolved: drop it so a
            // stale entry cannot hold the checkpoint below its height after
            // the tx itself folded (scanner.rs parity). CM-FIX grok F6: a
            // queued fetch freezes the header-leg checkpoint commit below
            // its confirming height, so a resolved entry must leave the
            // queue.
            state.retry_fetches.remove(&tx_hash);
            full_tx
        }
        Ok(Err(e)) => {
            let failures = state.client.total_tx_fetch_failures();
            if failures > MAX_TX_FETCH_FAILURES {
                return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
                    detail: format!(
                        "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                    ),
                }));
            }
            warn!("Skipping transaction {tx_hash} after fetch failure: {e}");
            // Queue for in-run retry (N5): a skipped fetch must not
            // silently drop the transaction. Re-requested on every later
            // history notification and before the sweep completes.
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
                return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
                    detail: format!("transaction {tx_hash} could not be processed: {e}"),
                }));
            }
        };

    // Subscribe the discovered scripts (confirmed AND mempool candidates —
    // WI-4/t2 parity: only the script history surface can convert a
    // candidate that confirmed between the subscribe response and the
    // inspection) so the push leg can report spends and the end-of-sweep
    // inspection covers them.
    subscribe_outputs(
        state.client,
        driver,
        &mut state.tracked_scripts,
        state.tracked_outputs,
        &discovered,
    )
    .await
    .map_err(FrigateAdapter::disconnected)?;

    let outputs: Vec<(Txid, u32, DiscoveredOutput)> = discovered
        .into_iter()
        .map(|(outpoint, output)| (outpoint.txid, outpoint.vout, output))
        .collect();
    for event in state.adapter.on_sweep_discovery(&SweepDiscovery {
        height,
        block_hash,
        outputs,
    }) {
        state.pending.push_back(event);
    }
    Ok(())
}

/// Re-request every transaction fetch skipped below the failure budget (see
/// [`fold_single_history_entry`]), grouped by confirming height so each
/// height's header is fetched once and its continuity observed once. Called
/// at the end of every history fold, so a skipped fetch is retried within
/// the run — before the sweep completes, and on later live notifications.
async fn retry_pending_fetches(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), MonitorEvent> {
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
            let header = match drive(driver, state.client.get_block_header(height)).await {
                Err(e) => return Err(io_lost(&e)),
                Ok(Err(e)) => {
                    warn!("header fetch still failing at {height} (retry fold): {e}");
                    // Header still failing: keep the entries queued; the
                    // next history notification retries them. The retry
                    // path never aborts the stream — the main paths own
                    // that policy.
                    for (txid, tweak_key) in entries {
                        state
                            .retry_fetches
                            .insert(txid, PendingFetch { tweak_key, height });
                    }
                    continue;
                }
                Ok(Ok(header)) => header,
            };
            if let Err(e) = state.adapter.observe_block(BlockLink {
                height,
                hash: header.header.block_hash(),
                parent_hash: header.header.prev_blockhash,
            }) {
                return Err(FrigateAdapter::disconnected(ChainError::Consistency {
                    detail: format!(
                        "D5 chain-continuity check failed at height {height} (retry fold): {e}"
                    ),
                }));
            }
            Some(header.header.block_hash())
        };
        for (txid, tweak_key) in entries {
            fold_single_history_entry(state, driver, height, block_hash, txid, tweak_key).await?;
        }
    }
    Ok(())
}

/// CM-FIX grok F6 readiness gate for the end of the pull sweep: `CaughtUp`
/// is a readiness FACT, and a sweep with queued re-fetches (N5) is not ready
/// — emitting it would license the consumer to persist a checkpoint that
/// header progress can then move past the tx's height, so a reconnect
/// re-subscribes past it and the sweep never re-delivers the tx (the legacy
/// scanner's retry-before-CaughtUp rule). Withhold `CaughtUp` while the
/// queue drains; a budget-exhausted queue is not readiness either — it is a
/// broken connection (N5's terminal semantics). `false` = withhold (the
/// sweep phase STAYS OPEN while the queues drain — the fetches retry on
/// later history, header and scripthash legs; see [`run_sweep`]), `Err` =
/// terminal fact.
fn caught_up_gate(state: &EventStream<'_>) -> Result<bool, MonitorEvent> {
    // CM-FIX grok F10: a deferred spend-path inspection is the SAME kind of
    // pending work as a queued re-fetch — its memo was never recorded, so
    // emitting readiness would license the consumer to persist a checkpoint
    // past the spend's height and a reconnect re-sweep would never
    // re-deliver the spend. Withhold `CaughtUp` until the deferral drains.
    if state.retry_fetches.is_empty() && state.deferred_spends.is_empty() {
        return Ok(true);
    }
    let failures = state.client.total_tx_fetch_failures();
    if failures > MAX_TX_FETCH_FAILURES {
        return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
            detail: format!(
                "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
            ),
        }));
    }
    warn!(
        "pull sweep complete with {} queued re-fetch(es) and {} deferred spend inspection(s) — `CaughtUp` withheld; the sweep phase stays open until they drain",
        state.retry_fetches.len(),
        state.deferred_spends.values().map(Vec::len).sum::<usize>(),
    );
    Ok(false)
}

/// Subscribe from `checkpoint().height` and fold history notifications
/// until the backend reports progress `1.0`. Runs on startup AND on every
/// reconnect (push is an optimization, pull is truth).
async fn run_sweep(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<SweepOutcome, MonitorEvent> {
    // WI-3 header leg: subscribe to headers at every stream open. The tip
    // report is a D3 data-path observation — its hash anchors later
    // header-leg checkpoint commits — and the `Tip` fact (D-E) opens the
    // stream's facts. The reported tip does NOT advance the depth tip: a
    // tip that jumps the observed view (the monitor was offline) is
    // re-derived by this very sweep, and advancing depth on the jump would
    // confirm un-re-derived heights prematurely (D5).
    // CM-FIX grok fix-series review 2026-12-27 (Major 1 — F6 residual): the
    // sweep phase stays OPEN while readiness is withheld. `CaughtUp` is a
    // readiness FACT (CONTRACT rule 11): a sweep that completes with queued
    // re-fetches or deferred spend inspections must not open the live leg,
    // or the withhold latches for the stream's life — nothing in Phase::Live
    // re-checks the gate, so `CaughtUp` never arrives and the F3 settle of
    // the connect tip never runs. The gate check below ends this function
    // either way: [`SweepOutcome::Released`] opens the live leg;
    // [`SweepOutcome::Withheld`] keeps the sweep phase open and flushes the
    // facts folded so far — the next step ([`drain_withhold_step`]) keeps
    // folding notifications and retrying the queues WITHOUT re-subscribing.
    if state.progress_complete {
        return drain_withhold_step(state, driver).await;
    }

    connect_and_subscribe(state, driver).await?;

    // CM-FIX grok fix-series review 2026-12-27 (Major 1 — F6 residual): the
    // sweep phase stays OPEN while readiness is withheld. `CaughtUp` is a
    // readiness FACT (CONTRACT rule 11): a sweep that completes with queued
    // re-fetches or deferred spend inspections must not open the live leg,
    // or the withhold latches for the stream's life — nothing in Phase::Live
    // re-checks the gate, so `CaughtUp` never arrives and the F3 settle of
    // the connect tip never runs. The loop keeps folding notifications after
    // progress 1.0: a header notification triggers the queued re-fetches
    // (scanner.rs header-retry parity — headers arrive on every new block
    // even with no wallet activity) and a script-hash notification
    // re-inspects the script's deferred spends, so the queues drain without
    // a reconnect; once they drain, the held-open sweep releases `CaughtUp`,
    // settles the connect tip, and only then returns (the live leg opens).
    // A queue that cannot drain trips the N5 budget and surfaces as the
    // terminal `Disconnected` fact (rule 4).
    loop {
        let notification = match drive(driver, state.client.events.next())
            .await
            .map_err(|err| io_lost(&err))?
        {
            Some(Event::Notification(notification)) => notification,
            Some(_) => continue,
            None => {
                return Err(FrigateAdapter::disconnected(ChainError::ConnectionLost {
                    detail: "event stream closed during the pull sweep".to_owned(),
                }));
            }
        };
        match notification {
            Notification::SpSubscribe(notification) => {
                fold_history(state, driver, &notification.history).await?;
                if notification.progress >= 1.0 {
                    state.progress_complete = true;
                    // Pull-is-truth (CONTRACT rule 5): the sweep inspects the
                    // script-history pull surface itself instead of waiting
                    // for a script-hash push to trigger the inspection — a
                    // dropped push can never leave the consumer stale across
                    // a re-sweep that completes (progress 1.0). A sweep that
                    // dies early reports its Disconnected fact (rule 4); the
                    // reconnect re-sweep re-derives everything. Spends are
                    // folded AFTER the discoveries so Confirmed-before-Spent
                    // ordering holds (CONTRACT rule 1).
                    for script_hash in state.tracked_scripts.keys().copied().collect::<Vec<_>>() {
                        let spends = confirmed_spends(state, driver, script_hash).await?;
                        let events = state.adapter.on_spends(spends);
                        state.pending.extend(events);
                    }
                    info!("pull sweep from checkpoint complete");
                    // D-E (WI-3): the history fold is done. `CaughtUp` is a
                    // readiness FACT after the last sweep-derived fact,
                    // before the live leg's opening `Extension` fact;
                    // terminality and recovery stay consumer policy (D6).
                    // CM-FIX grok F6: readiness is gated on the N5 re-fetch
                    // queue — see [`caught_up_gate`]. A withhold returns
                    // [`SweepOutcome::Withheld`] here: the sweep phase stays
                    // open and [`drain_withhold_step`] drains the queues.
                    return release_or_withhold(state);
                }
            }
            Notification::Header(header) => {
                // WI-3: a header notification that races the sweep is
                // deferred to the live leg — the sweep's own facts (and
                // `CaughtUp`) must precede every live-leg header fact, and
                // the sweep's folds must not be interleaved with tip
                // advances they are about to re-derive.
                state
                    .deferred_headers
                    .push((header.height(), *header.header()));
            }
            Notification::ScriptHash(_) | Notification::Unknown(_) => {}
        }
    }
}

/// Outcome of one [`run_sweep`] step: [`SweepOutcome::Released`] emitted
/// `CaughtUp` (the caller opens the live leg); [`SweepOutcome::Withheld`]
/// leaves readiness withheld — the caller stays in the sweep phase, flushes
/// `pending`, and the next step drains the withhold.
enum SweepOutcome {
    Released,
    Withheld,
}

/// CM-FIX grok F6 release point: check [`caught_up_gate`] once the sweep's
/// history fold is done. On a drained queue, emit `CaughtUp` and settle the
/// connect tip (the F3 settle — an already-deep held discovery confirms with
/// NO further header, and the drain releases its held spends); on a withhold,
/// report [`SweepOutcome::Withheld`] so the sweep phase stays open; a
/// budget-exhausted queue returns the terminal fact.
fn release_or_withhold(state: &mut EventStream<'_>) -> Result<SweepOutcome, MonitorEvent> {
    match caught_up_gate(state) {
        Ok(true) => {
            state.pending.push_back(MonitorEvent::CaughtUp);
            let (tip_height, tip_hash) = state
                .connect_tip
                .expect("connect tip observed before the readiness gate");
            // CM-FIX (grok review 2026-12-25 finding 3): the
            // sweep is complete — the observed connect tip is
            // now a data-path fact and settles the depth
            // buffer from the connect tip alone: an
            // already-deep held discovery confirms with NO
            // further header (the quiet-chain case), and the
            // drain releases its held spends (finding 4).
            let drained = state.adapter.settle_connect_tip(tip_height, tip_hash);
            state.pending.extend(drained);
            Ok(SweepOutcome::Released)
        }
        Ok(false) => Ok(SweepOutcome::Withheld),
        Err(fact) => Err(fact),
    }
}

/// CM-FIX grok fix-series review 2026-12-27 (Major 1 — F6 residual): the
/// connect-time subscriptions of the pull sweep, extracted from
/// [`run_sweep`]. The tip report is a D3 data-path observation — its hash
/// anchors later header-leg checkpoint commits — and the `Tip` fact (D-E)
/// opens the stream's facts. The reported tip does NOT advance the depth
/// tip: a tip that jumps the observed view (the monitor was offline) is
/// re-derived by this very sweep, and advancing depth on the jump would
/// confirm un-re-derived heights prematurely (D5). The connect tip is kept
/// on the stream for the F3 settle when the withheld readiness releases
/// ([`release_or_withhold`]) — possibly many notifications later.
async fn connect_and_subscribe(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), MonitorEvent> {
    let tip = drive(driver, state.client.subscribe_header())
        .await
        .map_err(|err| io_lost(&err))?
        .map_err(|e| {
            FrigateAdapter::disconnected(ChainError::SubscribeFailed {
                detail: format!("headers subscribe failed: {e}"),
            })
        })?;
    let tip_height = Height::from_consensus(tip.height).map_err(|e| {
        FrigateAdapter::disconnected(ChainError::Consistency {
            detail: format!("invalid connect-tip height {}: {e}", tip.height),
        })
    })?;
    let tip_hash = tip.header.block_hash();
    if let Err(e) = state.adapter.observe_tip(tip.height, tip_hash) {
        return Err(FrigateAdapter::disconnected(ChainError::Consistency {
            detail: format!(
                "connect-tip continuity check failed at height {}: {e}",
                tip.height
            ),
        }));
    }
    state.pending.push_back(MonitorEvent::Tip {
        height: tip_height,
        block_hash: tip_hash,
    });
    // CM-FIX grok fix-series review 2026-12-27 (Major 1): the connect tip is
    // kept on the stream for the F3 settle when the withheld readiness
    // releases ([`release_or_withhold`]) — possibly many notifications later.
    state.connect_tip = Some((tip.height, tip_hash));

    let subscribe_params = request::SpSubscribe {
        scan_priv_key: state.b_scan,
        spend_pub_key: state.sp_receiver.receiving_code().m_pubkey(),
        start: Some(request::SpSubscribeStart::Point(
            state.adapter.checkpoint().0.to_consensus_u32().into(),
        )),
        labels: state.labels.clone(),
    };
    if let Err(e) = drive(driver, state.client.subscribe(subscribe_params))
        .await
        .map_err(|err| io_lost(&err))?
    {
        return Err(FrigateAdapter::disconnected(ChainError::SubscribeFailed {
            detail: format!("silent-payments subscribe failed: {e}"),
        }));
    }

    // Re-subscribe the outputs rebuilt from the persisted still-unspent
    // `Confirmed` material (and grown by this monitor's earlier streams)
    // right after the silent-payments subscribe (the scanner's
    // `previous_outputs` contract): they join `tracked_scripts`, so the
    // end-of-sweep history
    // inspection below sweeps their history — the subscribe response is the
    // only surface reporting a script's pre-existing history, so this is the
    // only chance to detect spends that happened while the wallet was offline
    // (N4) — and the live leg keeps receiving their spend notifications. A
    // refused subscription is terminal (t4 parity): the script is
    // unrecoverable on this stream.
    for (script, outpoints) in state.tracked_outputs.iter() {
        let script_hash = ElectrumScriptHash::from(script.as_script());
        state
            .tracked_scripts
            .entry(script_hash)
            .or_default()
            .extend(outpoints.iter().copied());
        let subscribe_request = request::ScriptHashSubscribe { script_hash };
        match drive(driver, state.client.scripthash_subscribe(subscribe_request)).await {
            Err(err) => return Err(io_lost(&err)),
            Ok(Err(err)) => {
                return Err(FrigateAdapter::disconnected(ChainError::SubscribeFailed {
                    detail: format!("scripthash.subscribe for {script_hash} refused: {err}"),
                }));
            }
            Ok(Ok(_)) => {}
        }
    }
    Ok(())

}

/// One step of the held-open sweep while readiness is withheld (CM-FIX grok
/// fix-series review 2026-12-27, Major 1 — F6 residual): fold ONE
/// notification and re-check the gate, so the withhold cannot latch for the
/// stream's life. A header notification triggers the queued re-fetches
/// (`scanner.rs` `on_header` parity — headers arrive on every new block even
/// with no wallet activity); a script-hash notification re-inspects the
/// script's deferred spends (N5); a silent-payments history delta re-runs the
/// history fold (whose tail re-requests queued fetches). Header FACTS stay
/// deferred (WI-3): the sweep's facts and `CaughtUp` precede every live-leg
/// header fact. The gate's release is the ONLY exit that opens the live leg.
/// The header-commit ceiling: the lowest confirming height still queued for
/// in-run delivery. CM-FIX grok F6: never header-commit the checkpoint PAST
/// a height that still has a queued re-fetch. CM-FIX (grok fix-series
/// review 2026-12-27, minors): the cap ALSO covers deferred spend
/// inspections (F10) — `CaughtUp` withholds on both queues, and a
/// checkpoint committed past a still-deferred spend's height lets a
/// reconnect re-subscribe past the spend forever. Mempool legs (height 0)
/// have no confirming block to be jumped past, so they do not cap the
/// commit.
pub(crate) fn commit_ceiling(
    retry_fetches: &HashMap<Txid, PendingFetch>,
    deferred_spends: &HashMap<ElectrumScriptHash, Vec<(Txid, u32)>>,
) -> Option<u32> {
    retry_fetches
        .values()
        .map(|fetch| fetch.height)
        .filter(|height| *height > 0)
        .chain(
            deferred_spends
                .values()
                .flatten()
                .map(|&(_, height)| height)
                .filter(|height| *height > 0),
        )
        .min()
}

async fn drain_withhold_step(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<SweepOutcome, MonitorEvent> {
    // CM-FIX grok fix-series review 2026-12-27 (Major 1 — F6 residual): the
    // racing headers the sweep already consumed sit in `deferred_headers` —
    // their FACTS stay deferred to the live leg (WI-3), but they are still
    // the retry trigger (scanner.rs on_header parity): step the withhold
    // drain on them WITHOUT waiting for a new notification, so a withhold
    // entered with no further wire traffic still drains (a backend pushes
    // headers alongside the subscribe response and per block — the drain
    // must not depend on a push arriving after the withhold began). Each
    // step performs one real re-request pass: failed entries re-queue and
    // the failure budget grows toward its terminal trip, succeeded entries
    // drain the queue toward the release — no spin without progress. A
    // withhold that rests only on `deferred_spends` still waits for a real
    // script-hash notification (only that leg can drain it).
    if !state.deferred_headers.is_empty() && !state.retry_fetches.is_empty() {
        retry_pending_fetches(state, driver).await?;
        return release_or_withhold(state);
    }
    let notification = match drive(driver, state.client.events.next())
        .await
        .map_err(|err| io_lost(&err))?
    {
        Some(Event::Notification(notification)) => notification,
        Some(_) => return release_or_withhold(state),
        None => {
            return Err(FrigateAdapter::disconnected(ChainError::ConnectionLost {
                detail: "event stream closed during the pull sweep".to_owned(),
            }));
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
            let spends = confirmed_spends(state, driver, sh.script_hash()).await?;
            let events = state.adapter.on_spends(spends);
            state.pending.extend(events);
        }
        Notification::Unknown(_) => {}
    }
    release_or_withhold(state)
}

/// One step of the live push leg (the optimization): map silent-payments
/// history deltas through the same history-sweep fold (candidates convert only
/// here, CONTRACT rule 2) and script-hash notifications into confirmed
/// [`SpendEvent`] facts (never conversions).
async fn live_step(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), MonitorEvent> {
    loop {
        let Some(event) = drive(driver, state.client.events.next())
            .await
            .map_err(|err| io_lost(&err))?
        else {
            return Err(FrigateAdapter::disconnected(ChainError::ConnectionLost {
                detail: "event stream closed on the live push leg".to_owned(),
            }));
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
                // WI-3 header leg (N3 fixed): header notifications are no
                // longer dropped — each one is a D3 data-path observation
                // that advances the depth tip, drains what it makes deep,
                // and commits the checkpoint on deep observed heights (N7).
                fold_headers(state, vec![(header.height(), *header.header())])?;
                if !state.pending.is_empty() {
                    return Ok(());
                }
            }
            Notification::ScriptHash(sh) => {
                let spends = confirmed_spends(state, driver, sh.script_hash()).await?;
                if !spends.is_empty() {
                    let events = state.adapter.on_spends(spends);
                    state.pending.extend(events);
                    return Ok(());
                }
            }
            Notification::Unknown(_) => {}
        }
    }
}

/// Fold WI-3 header notifications (the header leg): each header is a D3
/// data-path observation — continuity-checked via
/// [`FrigateAdapter::observe_block`] (a same-height different-hash header
/// invalidates the observed view from there, D5), it advances the depth tip
/// and drains what it makes deep, and the checkpoint commits onto the
/// deepest OBSERVED height the new tip makes deep (N7; empty heights commit
/// per D-K). Each header reports its [`MonitorEvent::Tip`] fact (D-E) after
/// the drain it caused. A continuity failure is a terminal `Disconnected`
/// fact (D6) — never swallowed.
fn fold_headers(
    state: &mut EventStream<'_>,
    headers: Vec<(u32, bitcoin::block::Header)>,
) -> Result<(), MonitorEvent> {
    for (height, header) in headers {
        let hash = header.block_hash();
        if let Err(e) = state.adapter.observe_block(BlockLink {
            height,
            hash,
            parent_hash: header.prev_blockhash,
        }) {
            return Err(FrigateAdapter::disconnected(ChainError::Consistency {
                detail: format!("header-continuity check failed at height {height}: {e}"),
            }));
        }
        let mut drained = state.adapter.drain_deep();
        // CM-FIX (grok review 2026-12-25 finding 4): the header leg's drain
        // can confirm a previously HELD output — its held spend releases in
        // the SAME drain (Confirmed-before-Spent), with no re-sweep, no
        // history re-injection and no scripthash notification.
        state.adapter.release_held_spends(&mut drained);
        state.pending.extend(drained);
        // CM-FIX grok F6: never header-commit the checkpoint PAST a height
        // that still has a queued fetch. A checkpoint at or above the queued
        // tx's confirming height means a reconnect re-subscribes from there
        // and the sweep never re-delivers the tx (the legacy scanner's
        // retry-before-CaughtUp rule, scanner.rs:381-384). The commit is
        // deferred, not dropped: once the queued fetch drains (its entry
        // leaves `retry_fetches`), later header folds resume committing and
        // the fold's commit never regresses. Mempool legs (height 0) have no
        // confirming block to be jumped past, so they do not cap the commit.
        // Implementation: temporarily clamp the depth-buffer tip to the
        // highest commitable candidate — `queued_height - 1 + (depth - 1)` —
        // so the fold's own commit logic scans only heights strictly below
        // the queued one; the true tip is restored immediately after (the
        // drain above already ran on it).
        // CM-FIX grok F6 (cap logic moved into the fold, CM-FIX F13: the
        // fold fields are no longer `pub`): never header-commit the
        // checkpoint PAST a height that still has a queued fetch — see
        // [`MonitorFold::commit_deep_observed_capped`].
        let queued_ceiling = commit_ceiling(&state.retry_fetches, &state.deferred_spends);
        for event in state.adapter.commit_deep_observed_capped(queued_ceiling) {
            state.pending.push_back(event);
        }
        state.pending.push_back(MonitorEvent::Tip {
            height: Height::from_consensus(height).map_err(|e| {
                FrigateAdapter::disconnected(ChainError::Consistency {
                    detail: format!("invalid header height {height}: {e}"),
                })
            })?,
            block_hash: hash,
        });
    }
    Ok(())
}

/// Fetch the backend-attested header for a history entry's confirming block
/// and observe it (D5): the entry's own block is a backend data-path
/// observation — it advances the depth tip and is continuity-checked, so the
/// spend's confirmation depth (and a WI-4 candidate conversion's) is measured
/// truthfully against the observed chain. Shared by the spend path and the
/// candidate-conversion path of [`confirmed_spends`].
async fn observe_history_block(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    confirmed_at: u32,
) -> Result<BlockHash, MonitorEvent> {
    let header = match drive(driver, state.client.get_block_header(confirmed_at))
        .await
        .map_err(|err| io_lost(&err))?
    {
        Ok(header) => header,
        Err(e) => {
            return Err(FrigateAdapter::disconnected(ChainError::FetchFailed {
                detail: format!("block header at height {confirmed_at} failed: {e}"),
            }));
        }
    };
    if let Err(e) = state.adapter.observe_block(BlockLink {
        height: confirmed_at,
        hash: header.header.block_hash(),
        parent_hash: header.header.prev_blockhash,
    }) {
        return Err(FrigateAdapter::disconnected(ChainError::Consistency {
            detail: format!("D5 chain-continuity check failed at spend height {confirmed_at}: {e}"),
        }));
    }
    Ok(header.header.block_hash())
}

/// Confirmed spends of the tracked outpoints for one script hash. Checks the
/// COMPLETE tracked outpoint set for the script (fixture semantics) and
/// reports the spending txid and the backend-attested block hash of each
/// spend. Mempool history entries are skipped: a live spend never converts a
/// candidate (CONTRACT rule 2).
///
/// N5 failure policy (CM-FIX grok F10 — the SAME wire call as
/// [`fold_single_history_entry`], so the SAME policy): a `get_transaction`
/// that exhausts the client's request retries is DEFERRED for in-run
/// re-inspection instead of ending the stream as an immediate `FetchFailed`,
/// unless the cumulative budget ([`MAX_TX_FETCH_FAILURES`]) is exceeded, in
/// which case the stream reports its terminal fact. A deferred entry carries
/// no inspected-txid memo, so every later history leg for the script
/// re-inspects it (pull is truth), and `CaughtUp` stays withheld while the
/// deferral queue is non-empty (readiness, see [`caught_up_gate`]). A
/// transaction that IS fetched but cannot be inspected remains an immediate
/// fact: re-fetching the same bytes cannot help (CONTRACT rule 4).
async fn confirmed_spends(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    script_hash: ElectrumScriptHash,
) -> Result<Vec<SpendEvent>, MonitorEvent> {
    // Cloned (small outpoint sets) so the helper calls below can take the
    // whole `state` while the filter closures run.
    let Some(tracked) = state.tracked_scripts.get(&script_hash).cloned() else {
        return Ok(Vec::new());
    };

    let mut spends = Vec::new();
    let history = drive(driver, state.client.get_history(script_hash))
        .await
        .map_err(|err| io_lost(&err))?
        .map_err(|e| {
            FrigateAdapter::disconnected(ChainError::FetchFailed {
                detail: format!("script history for {script_hash} failed: {e}"),
            })
        })?;

    for entry in history {
        let Some(confirmation_height) = entry.confirmation_height() else {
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
            // D5: the txid re-landed in a DIFFERENT block (a reorg moved it).
            // The memo must not freeze the pre-reorg view: purge the owned
            // rows from the stale anchor and re-inspect this txid below.
            let fork = recorded_at.min(confirmed_at);
            if let Err(e) = state.adapter.invalidate_from(fork) {
                return Err(FrigateAdapter::disconnected(ChainError::Consistency {
                    detail: format!("reorg invalidation from height {fork} failed: {e}"),
                }));
            }
            // D5 (dsh finding 2): the inspected-txid memo is purged
            // symmetrically with the owned rows — entries recorded at
            // heights >= fork were anchored on the dead fork, so a txid
            // re-landing at its OLD height (same height, new block)
            // re-inspects instead of memo-skipping.
            for memo in state.inspected_txids.values_mut() {
                memo.retain(|_, recorded| *recorded < fork);
            }
        }

        let full_tx = match drive(driver, state.client.get_transaction(txid)).await {
            Err(err) => return Err(io_lost(&err)),
            Ok(Ok(full_tx)) => full_tx,
            Ok(Err(e)) => {
                let failures = state.client.total_tx_fetch_failures();
                if failures > MAX_TX_FETCH_FAILURES {
                    return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
                        detail: format!(
                            "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                        ),
                    }));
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

        spends.extend(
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
    let spends = inspect_deferred_spends(state, driver, &tracked, script_hash, spends).await?;
    Ok(spends)
}

/// One in-run re-inspection pass over the entries deferred by
/// [`confirmed_spends`] (N5, mirroring [`retry_pending_fetches`]): a skipped
/// inspection must not be final. An entry that fails again goes back to the
/// queue — its memo was never recorded, so later history legs keep
/// re-inspecting it — and `CaughtUp` stays withheld while the queue is
/// non-empty.
async fn inspect_deferred_spends(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    tracked: &HashSet<OutPoint>,
    script_hash: ElectrumScriptHash,
    mut spends: Vec<SpendEvent>,
) -> Result<Vec<SpendEvent>, MonitorEvent> {
    let deferred = state
        .deferred_spends
        .remove(&script_hash)
        .unwrap_or_default();
    for (txid, confirmed_at) in deferred {
        match drive(driver, state.client.get_transaction(txid)).await {
            Err(err) => return Err(io_lost(&err)),
            Ok(Ok(full_tx)) => {
                spends.extend(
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
                    return Err(FrigateAdapter::disconnected(ChainError::SweepFailed {
                        detail: format!(
                            "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                        ),
                    }));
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

    Ok(spends)
}

/// Inspect one confirmed script-history entry whose transaction is in hand:
/// derive the spends of tracked outpoints, observe the entry's confirming
/// block (D5), anchor the spend rows, convert the WI-4 candidates, and
/// record the inspected-txid memo. Shared by [`confirmed_spends`] and its
/// in-run re-inspection pass.
async fn inspect_confirmed_entry(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
    tracked: &HashSet<OutPoint>,
    script_hash: ElectrumScriptHash,
    txid: Txid,
    confirmed_at: u32,
    full_tx: FullTx,
) -> Result<Vec<SpendEvent>, MonitorEvent> {
    // WI-4 (t2 parity): a history entry for an OWNED mempool candidate
    // whose tx confirmed between the subscribe response and this
    // inspection converts the candidate — the same history-sweep
    // conversion surface as the discovery fold (CONTRACT rule 2). The
    // header fetch below is shared with the spend path.
    let is_candidate = state.adapter.has_unconfirmed_candidate(txid);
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

    let block_hash = observe_history_block(state, driver, confirmed_at).await?;

    let mut spends = Vec::new();
    for previous_output in spend_inputs {
        let spend = SpendEvent {
            spent_outpoint: previous_output,
            spent_by: txid,
            block_hash: Some(block_hash),
            // Real depth (N2): the spend's block measured against the
            // observed tip — never a hardcoded 1.
            confirmation_depth: state.adapter.depth_of(confirmed_at),
        };
        // CM-FIX (grok fix-series review 2026-12-27, minors): the `Spent`
        // owned row is recorded by the fold when the event LEAVES it —
        // `on_spends` may still HOLD this spend (D-G/F5), and a row recorded
        // here would claim a spend the consumer has not seen. The fold
        // anchors the row at the spend's own observed block (D5).
        spends.push(spend);
    }

    // WI-4 (t2 parity): convert the confirmed candidate(s) of this tx.
    // Pushed straight onto the pending queue so they precede the spend
    // facts the caller folds via `on_spends` (Confirmed-before-Spent
    // across the D-G gate).
    if is_candidate {
        let conversions = state
            .adapter
            .on_candidate_confirmation(txid, confirmed_at, block_hash);
        state.pending.extend(conversions);
    }

    state
        .inspected_txids
        .entry(script_hash)
        .or_default()
        .insert(txid, confirmed_at);
    Ok(spends)
}

/// Connect and take the socket driver. [`FrigateClient::connect`] negotiates
/// the version with the driver, then puts it back; nothing else polls it.
async fn connect_client(host_url: &str) -> Result<(FrigateClient, FrigateWorker), ChainError> {
    let mut client =
        FrigateClient::connect(host_url, None)
            .await
            .map_err(|e| ChainError::ConnectionLost {
                detail: format!("connect to '{host_url}' failed: {e}"),
            })?;
    let driver = client
        .take_worker()
        .ok_or_else(|| ChainError::ConnectionLost {
            detail: "frigate client returned without its socket driver".to_owned(),
        })?;
    Ok((client, driver))
}

/// Poll `driver` until `fut` finishes. The socket is idle unless the driver is
/// polled, so every request and notification wait goes through here.
pub(crate) async fn drive<T>(driver: &mut FrigateWorker, fut: impl Future<Output = T>) -> std::io::Result<T> {
    FrigateClient::drive_worker(driver, fut).await
}

/// The connection-lost fact ([`ChainError`] shape) shared with the CM-N4
/// Observation producer; [`io_lost`] wraps it into the engine's
/// [`MonitorEvent`] surface.
pub(crate) fn connection_lost(err: &std::io::Error) -> ChainError {
    ChainError::ConnectionLost {
        detail: format!("electrum connection ended: {err}"),
    }
}

fn io_lost(err: &std::io::Error) -> MonitorEvent {
    FrigateAdapter::disconnected(connection_lost(err))
}

/// Track discovered outpoints and subscribe each new script once.
///
/// The scanner's `subscribe_outputs` also sweeps history into `FrigateEvent`s.
/// This monitor has its own tracking map and reports spends on the unified
/// stream, so it only needs the subscribe half of that function. The
/// outpoints accumulate into BOTH maps: the per-stream working set
/// (`tracked_scripts`, hash-keyed, what the spend/inspection paths consult)
/// and the monitor-owned persistent set (`tracked_outputs`, rebuilt from the
/// persisted still-unspent `Confirmed` material at connect) that survives
/// the stream.
///
/// Mempool candidates subscribe too (WI-4/t2 parity): frigate does not
/// re-notify a mempool tx at confirmation, so only the script's history
/// surface can convert the candidate later. A refused subscription is
/// terminal (t4 parity): the script's pre-existing history rides only the
/// subscribe response, so the script is unrecoverable on this stream.
pub(crate) async fn subscribe_outputs(
    client: &FrigateClient,
    driver: &mut FrigateWorker,
    tracked_scripts: &mut HashMap<ElectrumScriptHash, HashSet<OutPoint>>,
    tracked_outputs: &mut HashMap<ScriptBuf, HashSet<OutPoint>>,
    discovered_outputs: &HashMap<OutPoint, DiscoveredOutput>,
) -> Result<(), ChainError> {
    for (outpoint, output) in discovered_outputs {
        tracked_outputs
            .entry(output.txout.script_pubkey.clone())
            .or_default()
            .insert(*outpoint);
        let script_hash = ElectrumScriptHash::from(output.txout.script_pubkey.as_script());
        let first_output_for_script = !tracked_scripts.contains_key(&script_hash);
        tracked_scripts
            .entry(script_hash)
            .or_default()
            .insert(*outpoint);

        if !first_output_for_script {
            continue;
        }

        let request = request::ScriptHashSubscribe { script_hash };
        match drive(driver, client.scripthash_subscribe(request)).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use spdk_core::monitor::{
        Capability, DeliveryLeg, MatchedInput, MatchedOutput, MonitorEvent, OutputEvent,
    };

    fn hash(byte: u8) -> BlockHash {
        BlockHash::from_byte_array([byte; 32])
    }

    fn txid(byte: u8) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        Txid::from_byte_array(bytes)
    }

    fn h(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
    }

    fn pubkey(byte: u8) -> PublicKey {
        let sk = SecretKey::from_slice(&[byte; 32]).expect("valid secret key");
        PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::signing_only(), &sk)
    }

    fn discovery(
        height: u32,
        block_hash: Option<BlockHash>,
        outputs: Vec<(Txid, u32, DiscoveredOutput)>,
    ) -> SweepDiscovery {
        SweepDiscovery {
            height,
            block_hash,
            outputs,
        }
    }

    /// A `DiscoveredOutput` fixture carrying no real spend arithmetic.
    fn discovered() -> DiscoveredOutput {
        DiscoveredOutput {
            txout: bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            },
            tweak: bitcoin::secp256k1::Scalar::ONE,
            label: None,
        }
    }

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint::new(txid(byte), vout)
    }

    /// Consumer redesign: the sweep-discovery commit fires the
    /// `Checkpoint` fact when the committed pair moves — right after the
    /// `Confirmed` it drained with.
    #[test]
    fn sweep_commit_emits_checkpoint_when_the_pair_moves() {
        let mut adapter = FrigateAdapter::new((h(0), hash(0))).with_confirm_depth(2);
        adapter.on_sweep_discovery(&discovery(
            6,
            Some(hash(6)),
            vec![(txid(1), 0, discovered())],
        ));
        let events = adapter.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert_eq!(
            events,
            vec![
                MonitorEvent::Confirmed(OutputEvent {
                    txid: txid(1),
                    vout: 0,
                    block_hash: Some(hash(6)),
                    confirmation_depth: 2,
                    spend: Some(discovered()),
                }),
                MonitorEvent::Checkpoint {
                    height: h(6),
                    block_hash: hash(6),
                },
            ],
            "Confirmed then the Checkpoint fact for the moved pair, got {events:?}"
        );
        assert_eq!(adapter.checkpoint(), (h(6), hash(6)));
    }

    /// Consumer redesign: the frigate header leg's capped commit fires the
    /// `Checkpoint` fact when the committed pair moves (uncapped here —
    /// `None`): at tip 106 and the default depth 6 the committed height is
    /// 101 (`tip - 5`), never `tip - CONFIRMATION_DEPTH` (100) and never
    /// the shallow tip 106.
    #[test]
    fn header_commit_through_the_adapter_emits_checkpoint() {
        let mut adapter = FrigateAdapter::new((h(94), hash(94)));
        for height in 95..=106u32 {
            adapter
                .observe_block(BlockLink {
                    height,
                    hash: hash(u8::try_from(height).expect("fits u8")),
                    parent_hash: hash(u8::try_from(height - 1).expect("fits u8")),
                })
                .expect("fresh heights record cleanly");
        }
        let events = adapter.commit_deep_observed_capped(None);
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(101),
                block_hash: hash(101),
            }],
            "the header-leg commit fires Checkpoint at the deepest deep observed height, got {events:?}"
        );
        assert_eq!(adapter.checkpoint(), (h(101), hash(101)));
    }

    /// CM-FIX (grok fix-series review 2026-12-27, minors): the `Spent`
    /// owned row is recorded when the spend EVENT leaves the fold — never
    /// while the D-G/F5 gate still holds it (the consumer's owned set must
    /// not claim a spend it has not been told about). The row anchors at
    /// the spend's own block (D5) at release time.
    #[test]
    fn a_held_spend_records_its_spent_row_only_when_the_event_leaves_the_fold() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5))).with_confirm_depth(2);
        // The output is 1 deep at its own block — held; the next observation
        // confirms it, so the spend is gated on its OWN block only (F5).
        let held = adapter
            .on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 6),
            "held, but the mined fact surfaces (CM-R8), got {held:?}"
        );
        let confirmed = adapter.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert_eq!(
            confirmed.len(),
            2,
            "the discovery confirms at depth 2 and its commit fires the Checkpoint fact, got {confirmed:?}"
        );
        assert!(matches!(&confirmed[0], MonitorEvent::Confirmed(_)));
        assert_eq!(
            confirmed[1],
            MonitorEvent::Checkpoint {
                height: h(6),
                block_hash: hash(6),
            },
        );

        // The spend's own block (7) is 1 deep against tip 7 — held (F5).
        let events = adapter.on_spends(vec![spend(1, 0, 2, 7)]);
        assert!(
            events.is_empty(),
            "a shallow spend block holds the spend, got {events:?}"
        );
        assert!(
            adapter
                .owned_rows()
                .iter()
                .all(|row| row.state != OutputState::Spent),
            "a held spend must not surface a `Spent` owned row before its event leaves the fold, got {:?}",
            adapter.owned_rows()
        );

        // The tip advances past the spend block's depth: the release emits
        // the `Spent` event and records the row anchored at block 7 (D5).
        adapter
            .observe_block(BlockLink {
                height: 8,
                hash: hash(8),
                parent_hash: hash(7),
            })
            .expect("fresh height records");
        let mut events = Vec::new();
        adapter.release_held_spends(&mut events);
        assert!(
            matches!(events.last(), Some(MonitorEvent::Spent(_))),
            "the deep spend block releases the held spend, got {events:?}"
        );
        let row = adapter
            .owned_rows()
            .iter()
            .find(|row| row.state == OutputState::Spent && row.txid == txid(1))
            .expect("the released spend records its owned row");
        assert_eq!(row.block_height, 7, "the row anchors at the spend's own block (D5)");
        assert_eq!(row.vout, 0);
    }

    /// CM-FIX (grok fix-series review 2026-12-27, minors): the header-commit
    /// cap covers EVERY undelivered confirmed fact whose height a reconnect
    /// must re-sweep — queued re-fetches (F6) AND deferred spend inspections
    /// (F10). `CaughtUp` withholds on both queues; a checkpoint committed
    /// past a still-deferred spend's height lets the reconnect re-subscribe
    /// past the spend forever.
    #[test]
    fn the_header_commit_cap_covers_deferred_spend_heights() {
        let retry: HashMap<Txid, PendingFetch> = HashMap::new();
        // Deferred spends only: the cap is the deferred height.
        let mut deferred: HashMap<ElectrumScriptHash, Vec<(Txid, u32)>> = HashMap::new();
        deferred.insert(
            ElectrumScriptHash::from(bitcoin::ScriptBuf::new().as_script()),
            vec![(txid(3), 42)],
        );
        assert_eq!(
            commit_ceiling(&retry, &deferred),
            Some(42),
            "a deferred spend's confirming height caps the header commit"
        );

        // The lowest queued height across BOTH queues wins.
        let mut retry: HashMap<Txid, PendingFetch> = HashMap::new();
        let sk = SecretKey::from_slice(&[7u8; 32]).expect("valid sk");
        retry.insert(
            txid(4),
            PendingFetch {
                tweak_key: PublicKey::from_secret_key(
                    &bitcoin::secp256k1::Secp256k1::signing_only(),
                    &sk,
                ),
                height: 40,
            },
        );
        assert_eq!(
            commit_ceiling(&retry, &deferred),
            Some(40),
            "the minimum across queued fetches and deferred spends caps the commit"
        );

        // A mempool leg (height 0) has no confirming block — it never caps.
        let mut mempool_only: HashMap<ElectrumScriptHash, Vec<(Txid, u32)>> = HashMap::new();
        mempool_only.insert(
            ElectrumScriptHash::from(bitcoin::ScriptBuf::new().as_script()),
            vec![(txid(5), 0)],
        );
        assert_eq!(
            commit_ceiling(&HashMap::new(), &mempool_only),
            None,
            "mempool legs (height 0) do not cap the commit"
        );
    }

    fn spend(byte: u8, vout: u32, spent_by: u8, block: u8) -> SpendEvent {
        SpendEvent {
            spent_outpoint: outpoint(byte, vout),
            spent_by: txid(spent_by),
            block_hash: Some(hash(block)),
            confirmation_depth: 1,
        }
    }

    /// Adapter event mapping: sweep discoveries confirm with the
    /// backend-attested hash, the checkpoint advances only on a hash, never
    /// regresses below itself, and repeated history deliveries are idempotent.
    #[test]
    fn sweep_mapping_confirms_and_advances_checkpoint_on_hash() {
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);

        let events = adapter.on_sweep_discovery(&discovery(
            5,
            Some(hash(5)),
            vec![(txid(1), 0, discovered()), (txid(1), 1, discovered())],
        ));
        assert_eq!(
            events.len(),
            3,
            "one Confirmed per discovered outpoint + the commit's Checkpoint fact, got {events:?}"
        );
        assert_eq!(
            events[2],
            MonitorEvent::Checkpoint {
                height: h(5),
                block_hash: hash(5),
            },
            "the sweep commit fires its Checkpoint fact, got {events:?}"
        );
        for (idx, event) in events.iter().take(2).enumerate() {
            match event {
                MonitorEvent::Confirmed(output) => {
                    assert_eq!(output.vout, u32::try_from(idx).expect("fits"));
                    assert_eq!(output.block_hash, Some(hash(5)));
                    assert_eq!(output.confirmation_depth, 1);
                }
                other => panic!("expected Confirmed, got {other:?}"),
            }
        }
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)));

        // Below the checkpoint: already reflected in it, never re-emitted.
        assert_eq!(
            adapter.on_sweep_discovery(&discovery(
                4,
                Some(hash(4)),
                vec![(txid(2), 0, discovered())]
            )),
            []
        );
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)), "no regression");

        // Re-delivered history is idempotent (no duplicate Confirmed).
        assert_eq!(
            adapter.on_sweep_discovery(&discovery(
                5,
                Some(hash(5)),
                vec![(txid(1), 0, discovered())]
            )),
            []
        );

        // A confirmed height without a backend-attested hash reports a fact
        // and emits nothing (D3/D4).
        let events =
            adapter.on_sweep_discovery(&discovery(6, None, vec![(txid(3), 0, discovered())]));
        assert!(
            matches!(
                &events[0],
                MonitorEvent::Disconnected(ChainError::SweepFailed { .. })
            ),
            "got {:?}",
            events[0]
        );
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)));
    }

    /// Reconnect re-sweep (D2: push is an optimization, pull is truth): a
    /// fresh adapter bound to the checkpoint re-sweeps from it — pre-checkpoint
    /// confirmations are not re-emitted, the checkpoint height itself is
    /// re-delivered at-least-once, and later blocks advance the checkpoint on
    /// their hash.
    #[test]
    fn reconnect_resweep_from_checkpoint() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5))).with_confirm_depth(1);

        assert_eq!(
            adapter.on_sweep_discovery(&discovery(
                4,
                Some(hash(4)),
                vec![(txid(1), 0, discovered())]
            )),
            []
        );
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)));

        let events = adapter.on_sweep_discovery(&discovery(
            5,
            Some(hash(5)),
            vec![(txid(2), 0, discovered())],
        ));
        assert!(matches!(
            &events[0],
            MonitorEvent::Confirmed(output) if output.txid == txid(2) && output.block_hash == Some(hash(5))
        ));

        let events = adapter.on_sweep_discovery(&discovery(
            6,
            Some(hash(6)),
            vec![(txid(3), 0, discovered())],
        ));
        assert!(matches!(
            &events[0],
            MonitorEvent::Confirmed(output) if output.txid == txid(3) && output.block_hash == Some(hash(6))
        ));
        assert_eq!(adapter.checkpoint(), (h(6), hash(6)));
    }

    /// CM-R8: a shallow MINED discovery surfaces immediately as `Unconfirmed`
    /// carrying `(height, block_hash)` — a hash-attested mined fact, not yet
    /// spendable — and converts to `Confirmed` at depth through the fold's
    /// existing depth buffer. The height-0 mempool shape is unchanged.
    #[test]
    fn cm_r8_shallow_mined_discovery_surfaces_unconfirmed_then_confirmed() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5))).with_confirm_depth(2);
        let held = adapter
            .on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(
            held.len(), 1,
            "the shallow mined fact surfaces immediately, got {held:?}"
        );
        match &held[0] {
            MonitorEvent::Unconfirmed { output, height } => {
                assert_eq!(*height, 6, "the mined fact carries its confirming height");
                assert_eq!(output.txid, txid(1));
                assert_eq!(
                    output.block_hash,
                    Some(hash(6)),
                    "hash-attested, unlike the mempool case"
                );
                assert_eq!(output.confirmation_depth, 1, "truthful depth at fold time");
                assert_eq!(output.spend, Some(discovered()), "spend material rides along");
            }
            other => panic!("expected Unconfirmed, got {other:?}"),
        }
        assert_eq!(
            adapter.checkpoint(),
            (h(5), hash(5)),
            "a shallow height never commits"
        );

        // The next observed block makes it deep: the existing drain converts.
        let confirmed = adapter.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert!(
            matches!(
                &confirmed[0],
                MonitorEvent::Confirmed(output)
                    if output.txid == txid(1) && output.block_hash == Some(hash(6))
            ),
            "the held discovery converts to Confirmed at depth, got {confirmed:?}"
        );
    }

    /// Height-0 confinement (D2): mempool discoveries are candidates ONLY —
    /// Unconfirmed events, never checkpoints, never confirmations — and the
    /// unconfirmed→confirmed conversion happens exclusively in a history
    /// sweep, in that order.
    #[test]
    fn height0_discoveries_are_candidates_only() {
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);

        let events = adapter.on_sweep_discovery(&discovery(
            0,
            None,
            vec![(txid(1), 0, discovered()), (txid(1), 0, discovered())],
        ));
        assert_eq!(events.len(), 1, "duplicate candidate deduped");
        match &events[0] {
            MonitorEvent::Unconfirmed { output, height } => {
                assert_eq!(output.txid, txid(1));
                assert_eq!(output.block_hash, None);
                assert_eq!(output.confirmation_depth, 0);
                assert_eq!(*height, 0, "the mempool sentinel keeps height 0");
            }
            other => panic!("expected Unconfirmed, got {other:?}"),
        }
        assert_eq!(
            adapter.checkpoint(),
            (h(1), hash(1)),
            "candidates never checkpoint"
        );
        assert_eq!(adapter.unconfirmed(), &[(txid(1), 0)]);

        // Conversion only in a history sweep: the candidate confirms afterwards.
        let events = adapter.on_sweep_discovery(&discovery(
            2,
            Some(hash(2)),
            vec![(txid(1), 0, discovered())],
        ));
        match &events[0] {
            MonitorEvent::Confirmed(output) => {
                assert_eq!(output.block_hash, Some(hash(2)));
            }
            other => panic!("expected Confirmed, got {other:?}"),
        }
        assert!(
            adapter.unconfirmed().is_empty(),
            "candidate drained on conversion"
        );
        assert_eq!(adapter.checkpoint(), (h(2), hash(2)));
    }

    /// Confirmed-before-Spent through the adapter (fixture semantics): a
    /// same-block spend of a previously-unconfirmed output confirms first.
    #[test]
    fn confirmed_before_spent_on_same_block_spend() {
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);
        adapter.on_sweep_discovery(&discovery(0, None, vec![(txid(1), 0, discovered())]));

        let blk = BlockDataBundle {
            height: h(2),
            block_hash: hash(2),
            tweaks: vec![pubkey(9)],
            matched_outputs: vec![MatchedOutput {
                txid: txid(1),
                vout: 0,
                spend: None,
            }],
            matched_inputs: vec![MatchedInput {
                outpoint: outpoint(1, 0),
                spent_by: txid(2),
            }],
            confirmation_depth: 1,
        };
        let spends = vec![spend(1, 0, 2, 2)];

        let events = adapter.on_confirmed_block(&blk, &spends, DeliveryLeg::Pull);
        assert_eq!(events.len(), 3, "one Confirmed + one Spent + the commit's Checkpoint fact");
        assert!(
            matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == txid(1) && o.block_hash == Some(hash(2))),
            "first event must be Confirmed, got {:?}",
            events[0]
        );
        assert!(
            matches!(&events[1], MonitorEvent::Spent(s) if s.spent_outpoint == outpoint(1, 0)),
            "second event must be Spent, got {:?}",
            events[1]
        );
        assert_eq!(
            events[2],
            MonitorEvent::Checkpoint {
                height: h(2),
                block_hash: hash(2),
            },
            "the deep fold's commit fires its Checkpoint fact, got {:?}",
            events[2]
        );
        assert_eq!(adapter.checkpoint(), (h(2), hash(2)));
        assert_eq!(adapter.unconfirmed(), []);
    }

    /// Dual-outpoint same-script sweep: the COMPLETE outpoint set is passed in
    /// one block, so every spend of the set is mapped.
    #[test]
    fn dual_outpoint_same_script_sweep_maps_complete_set() {
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);
        let blk = BlockDataBundle {
            height: h(2),
            block_hash: hash(2),
            tweaks: vec![],
            matched_outputs: vec![
                MatchedOutput {
                    txid: txid(1),
                    vout: 0,
                    spend: None,
                },
                MatchedOutput {
                    txid: txid(1),
                    vout: 1,
                    spend: None,
                },
            ],
            matched_inputs: vec![
                MatchedInput {
                    outpoint: outpoint(1, 0),
                    spent_by: txid(2),
                },
                MatchedInput {
                    outpoint: outpoint(1, 1),
                    spent_by: txid(2),
                },
            ],
            confirmation_depth: 1,
        };
        let spends = vec![spend(1, 0, 2, 2), spend(1, 1, 2, 2)];

        let events = adapter.on_confirmed_block(&blk, &spends, DeliveryLeg::Pull);
        assert_eq!(
            events.len(),
            5,
            "two Spent + two Confirmed + the commit's Checkpoint fact, got {events:?}"
        );
        assert_eq!(
            events[4],
            MonitorEvent::Checkpoint {
                height: h(2),
                block_hash: hash(2),
            },
            "the deep fold's commit fires its Checkpoint fact, got {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, MonitorEvent::Spent(_)))
                .count(),
            2,
            "both outpoints of the same-script set must be reported spent"
        );
    }

    /// Capability report (D2): `mempool_leg=true` and `push_stream=true` for
    /// frigate; `verified_tip_with_hash` stays undeclared until the D4 card;
    /// consumers branch on the capability, never on backend identity.
    #[test]
    fn frigate_declares_mempool_leg_and_push_stream() {
        let caps = frigate_capabilities();
        assert!(caps.mempool_leg, "frigate must declare mempool_leg=true");
        assert!(caps.push_stream);
        assert!(!caps.verified_tip_with_hash);
        assert!(caps.requires(Capability::MempoolLeg).is_ok());
        assert!(caps.requires(Capability::PushStream).is_ok());
        assert!(matches!(
            caps.requires(Capability::VerifiedTipWithHash),
            Err(ChainError::CapabilityRefused { capability }) if capability == "verified_tip_with_hash"
        ));
        assert_eq!(
            frigate_extension(true),
            BackendExtension::Frigate {
                via_push_stream: true
            }
        );
        assert!(matches!(
            frigate_extension(false),
            BackendExtension::Frigate {
                via_push_stream: false
            }
        ));
    }
    #[test]
    fn invalidate_from_purges_rows_above_fork_and_keeps_below() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5))).with_confirm_depth(1);
        // Confirmed discovery at 6 (advances the checkpoint) + a derived
        // spend anchored at 7.
        let events = adapter.on_sweep_discovery(&discovery(
            6,
            Some(hash(6)),
            vec![(txid(1), 0, discovered())],
        ));
        assert_eq!(events.len(), 2, "Confirmed + the commit's Checkpoint fact, got {events:?}");
        adapter.record_spend(&spend(1, 0, 2, 7), 7);
        assert_eq!(adapter.owned_rows().len(), 2);

        // Fork at 7: the spend row is purged, the confirmed row survives.
        adapter
            .invalidate_from(7)
            .expect("fork above checkpoint purges");
        assert_eq!(adapter.owned_rows().len(), 1);
        assert_eq!(adapter.owned_rows()[0].state, OutputState::Confirmed);
        assert!(adapter.has_confirmed(txid(1), 0));

        // Fork at the checkpoint itself: loud across-checkpoint error (D5).
        assert!(matches!(
            adapter.invalidate_from(6),
            Err(ChainIntegrityError::ReorgAcrossCheckpoint { .. })
        ));
    }

    #[test]
    fn observe_block_same_height_hash_change_purges_above_fork() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5))).with_confirm_depth(1);
        adapter
            .observe_block(BlockLink {
                height: 6,
                hash: hash(6),
                parent_hash: hash(5),
            })
            .expect("fresh height records");
        adapter.record_spend(&spend(1, 0, 2, 6), 6);
        adapter.record_spend(&spend(2, 0, 3, 7), 7);

        // Block 6 re-observed with a DIFFERENT hash: the reorg forked at 6.
        adapter
            .observe_block(BlockLink {
                height: 6,
                hash: hash(9),
                parent_hash: hash(5),
            })
            .expect("reorg above checkpoint purges");
        assert!(adapter.owned_rows().is_empty());
        assert_eq!(adapter.observed_block(6), Some(hash(9)));
        // The stale anchor above the fork is gone with the old chain.
        assert_eq!(adapter.observed_block(7), None);
    }

    /// D1 stream-integration point: each leg of the frigate event stream
    /// opens with a backend-tagged Extension fact — the pull sweep with
    /// `via_push_stream = false` (pull is truth), the adapted push leg with
    /// `via_push_stream = true` — so ONE unified surface carries the
    /// provenance (no second FRB event surface).
    #[test]
    fn stream_legs_open_with_extension_facts() {
        assert!(
            matches!(
                leg_opening_fact(false),
                MonitorEvent::Extension(BackendExtension::Frigate {
                    via_push_stream: false
                })
            ),
            "the pull leg must open with via_push_stream=false"
        );
        assert!(matches!(
            leg_opening_fact(true),
            MonitorEvent::Extension(BackendExtension::Frigate {
                via_push_stream: true
            })
        ));
    }

    // ---- D5 depth-buffer confirm rule (t_be59f872) ----

    /// D5: a hash-attested discovery inside the depth buffer of the observed
    /// tip is HELD — no Confirmed, no checkpoint, no owned row — until the
    /// observed tip makes it N deep (default 6); it then confirms under its
    /// OWN block hash with the truthful confirmation count.
    #[test]
    fn depth_gate_holds_shallow_batch_until_deep() {
        let mut adapter = FrigateAdapter::new((h(0), hash(0)));

        // Block 100 folds with the observed tip at 100: 1 conf < 6 → held.
        let events = adapter.on_sweep_discovery(&discovery(
            100,
            Some(hash(100)),
            vec![(txid(1), 0, discovered())],
        ));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 100),
            "held, but the mined fact surfaces (CM-R8), got {events:?}"
        );
        assert_eq!(
            adapter.checkpoint(),
            (h(0), hash(0)),
            "the checkpoint never commits onto a shallow height"
        );
        assert!(
            adapter.owned_rows().is_empty(),
            "no owned row is anchored for a held discovery"
        );

        // Four more observed blocks: 5 deep — still held.
        for height in 101..=104u32 {
            let events = adapter.on_sweep_discovery(&discovery(
                height,
                Some(hash(u8::try_from(height).expect("fits"))),
                vec![],
            ));
            assert!(
                events.is_empty(),
                "tip {height}: still held, got {events:?}"
            );
        }

        // The fifth subsequent block (tip 105) makes block 100 exactly 6
        // deep: the held discovery confirms under its own hash.
        let events = adapter.on_sweep_discovery(&discovery(
            105,
            Some(hash(105)),
            vec![(txid(2), 0, discovered())],
        ));
        assert_eq!(
            events.len(),
            3,
            "the now-deep discovery confirms + its commit Checkpoint + the shallow tip-block's mined fact (CM-R8), got {events:?}"
        );
        match &events[0] {
            MonitorEvent::Confirmed(output) => {
                assert_eq!(output.txid, txid(1));
                assert_eq!(
                    output.block_hash,
                    Some(hash(100)),
                    "confirms under its own hash"
                );
                assert_eq!(output.confirmation_depth, 6, "truthful D5 depth");
            }
            other => panic!("expected Confirmed, got {other:?}"),
        }
        assert!(
            matches!(&events[2], MonitorEvent::Unconfirmed { height, .. } if *height == 105),
            "the shallow tip-block discovery surfaces its mined fact (CM-R8), got {events:?}"
        );
        assert_eq!(
            adapter.checkpoint(),
            (h(100), hash(100)),
            "checkpoint = deepest deep block, never the shallow tip"
        );

        // The tip-block discovery is itself shallow: held (dedup of the
        // already-confirmed key is separate from the hold queue).
        let events = adapter.on_sweep_discovery(&discovery(
            105,
            Some(hash(105)),
            vec![(txid(2), 0, discovered())],
        ));
        assert!(
            events.is_empty(),
            "the re-delivered shallow tip-block discovery dedupes away (its Unconfirmed already surfaced), got {events:?}"
        );
    }

    /// D5 on the block-bundle fold: a shallow bundle is held WHOLE (its
    /// Confirmed and Spent facts together, so Confirmed-before-Spent
    /// survives the deferral) and drains in ascending height order once the
    /// observed tip makes it deep.
    #[test]
    fn depth_gate_holds_block_bundle_and_drains_in_order() {
        let mut adapter = FrigateAdapter::new((h(0), hash(0)));

        let blk100 = BlockDataBundle {
            height: h(100),
            block_hash: hash(100),
            tweaks: vec![pubkey(9)],
            matched_outputs: vec![MatchedOutput {
                txid: txid(1),
                vout: 0,
                spend: None,
            }],
            matched_inputs: vec![MatchedInput {
                outpoint: outpoint(1, 0),
                spent_by: txid(2),
            }],
            confirmation_depth: 1,
        };
        let held_bundle = adapter.on_confirmed_block(&blk100, &[], DeliveryLeg::Pull);
        assert!(
            matches!(&held_bundle[0], MonitorEvent::Unconfirmed { height, .. } if *height == 100),
            "the shallow bundle is held whole, but its mined fact surfaces (CM-R8), got {held_bundle:?}"
        );
        assert!(
            adapter.owned_rows().is_empty(),
            "no rows anchored for a held block"
        );

        let blk105 = BlockDataBundle {
            height: h(105),
            block_hash: hash(105),
            tweaks: vec![],
            matched_outputs: vec![],
            matched_inputs: vec![],
            confirmation_depth: 1,
        };
        let events = adapter.on_confirmed_block(&blk105, &[], DeliveryLeg::Pull);
        assert_eq!(
            events.len(),
            2,
            "held bundle drains at the depth boundary + the commit's Checkpoint fact, got {events:?}"
        );
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(100),
                block_hash: hash(100),
            },
            "the drained bundle's commit fires its Checkpoint fact, got {events:?}"
        );
        assert!(
            matches!(
                &events[0],
                MonitorEvent::Confirmed(o)
                    if o.txid == txid(1)
                        && o.block_hash == Some(hash(100))
                        && o.confirmation_depth == 6
            ),
            "drained in order with truthful depth, got {:?}",
            events[0]
        );
        assert_eq!(adapter.checkpoint(), (h(100), hash(100)));
    }

    /// A reorg above the checkpoint also drops HELD (shallow) discoveries:
    /// they re-derive from the new chain on a later fold and can only ever
    /// confirm under the POST-reorg hash — never the stale pre-fork one.
    #[test]
    fn reorg_drops_held_shallow_discoveries() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5)));

        // Shallow at tip 6: held — the mined fact surfaces (CM-R8).
        let held = adapter
            .on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 6),
            "held, but the mined fact surfaces (CM-R8), got {held:?}"
        );

        // Same height, different hash: the reorg forked at 6 — the held
        // pre-fork discovery is dropped with the old chain.
        adapter
            .observe_block(BlockLink {
                height: 6,
                hash: hash(9),
                parent_hash: hash(5),
            })
            .expect("reorg above checkpoint purges");

        // The observed tip advances to 11...
        assert!(
            adapter
                .on_sweep_discovery(&discovery(11, Some(hash(11)), vec![]))
                .is_empty()
        );

        // ...and the re-delivered height-6 discovery (new chain's hash) is
        // now 6 deep: it confirms under the POST-reorg hash only.
        let events = adapter.on_sweep_discovery(&discovery(
            6,
            Some(hash(9)),
            vec![(txid(1), 0, discovered())],
        ));
        assert_eq!(
            events.len(),
            2,
            "re-derived on the new chain + the commit's Checkpoint fact, got {events:?}"
        );
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(6),
                block_hash: hash(9),
            },
            "the commit fires onto the POST-reorg hash, got {events:?}"
        );
        assert!(
            matches!(
                &events[0],
                MonitorEvent::Confirmed(o) if o.block_hash == Some(hash(9))
            ),
            "confirms under the post-reorg hash, got {:?}",
            events[0]
        );
    }

    /// D5 (dsh review finding): a reorg must roll the depth-buffer tip back
    /// to the surviving chain — depth is never measured against the dead
    /// chain's tip, or a shallow post-fork discovery confirms prematurely
    /// under the new hash.
    #[test]
    fn reorg_rolls_back_the_depth_tip_no_confirms_against_a_dead_tip() {
        let mut adapter = FrigateAdapter::new((h(5), hash(5)));
        // Held at the live tip (1 conf < 6); the mined fact surfaces (CM-R8).
        let held = adapter
            .on_sweep_discovery(&discovery(11, Some(hash(11)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 11),
            "held, but the mined fact surfaces (CM-R8), got {held:?}"
        );
        // Tip candidates record the observed chain (12 becomes the fork anchor).
        assert!(
            adapter
                .on_sweep_discovery(&discovery(12, Some(hash(12)), vec![]))
                .is_empty()
        );
        // Tip 17: the held discovery drains deep and commits its checkpoint.
        let events = adapter.on_sweep_discovery(&discovery(17, Some(hash(17)), vec![]));
        assert_eq!(
            events.len(),
            2,
            "held discovery drains at 6+ deep + the commit's Checkpoint fact, got {events:?}"
        );
        assert!(matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == txid(1)));
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(11),
                block_hash: hash(11),
            },
            "the drain's commit fires its Checkpoint fact, got {events:?}"
        );
        assert_eq!(adapter.checkpoint().0, h(11));
        // Tip 18, still the old chain.
        assert!(
            adapter
                .on_sweep_discovery(&discovery(18, Some(hash(18)), vec![]))
                .is_empty()
        );
        // FORK: height 12 re-delivered under a different hash. The dead tip
        // (18) must die with the chain: against the surviving chain (<= 11)
        // the re-delivered discovery at 12 is only 2 deep — HELD, never
        // confirmed against the dead tip's 7.
        let events = adapter.on_sweep_discovery(&discovery(
            12,
            Some(hash(52)),
            vec![(txid(2), 0, discovered())],
        ));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 12),
            "post-fork discovery is held against the surviving chain, but its mined fact surfaces (CM-R8), got {events:?}"
        );
        // It confirms only once the NEW chain makes it deep.
        let events = adapter.on_sweep_discovery(&discovery(17, Some(hash(57)), vec![]));
        assert_eq!(
            events.len(),
            2,
            "held post-fork discovery drains on the new chain + the commit's Checkpoint fact, got {events:?}"
        );
        assert!(matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == txid(2)));
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(12),
                block_hash: hash(52),
            },
            "the commit fires onto the NEW chain's hash only, got {events:?}"
        );
    }

    /// D-G depth-gated spends (N2): a spend of an output whose confirmation
    /// is still held inside the depth buffer is held WITH the output — no
    /// `Spent` may precede its `Confirmed`. The output confirms at tip-1
    /// (height 9, tip 10) and is spent at the tip (height 10): both facts
    /// shallow, both held. When the tip advances so the output is 6 deep,
    /// the `Confirmed` drains first (under its own hash, truthful depth);
    /// the F5 gate (grok finding 5) holds the `Spent` one block longer —
    /// its OWN block (10) is only 5 deep at tip 14 — and releases it with
    /// truthful depth once the tip makes that block 6 deep.
    #[test]
    fn shallow_output_spend_never_precedes_its_confirmed() {
        let mut adapter = FrigateAdapter::new((h(0), hash(0)));

        // Tip observed at 10; the output confirms at tip-1 (height 9).
        adapter
            .observe_block(BlockLink {
                height: 10,
                hash: hash(10),
                parent_hash: hash(9),
            })
            .expect("honest tip observation");
        let held = adapter
            .on_sweep_discovery(&discovery(9, Some(hash(9)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 9),
            "a 2-conf discovery is held inside the depth buffer, but its mined fact surfaces (CM-R8), got {held:?}"
        );

        // The spend is confirmed at the tip (height 10, 1 conf). The OUTPUT
        // is still held, so the spend must be held with it.
        let events = adapter.on_spends(vec![SpendEvent {
            spent_outpoint: outpoint(1, 0),
            spent_by: txid(2),
            block_hash: Some(hash(10)),
            confirmation_depth: 1,
        }]);
        assert!(
            events.is_empty(),
            "N2: no Spent may precede the still-held output's Confirmed, got {events:?}"
        );

        // The tip advances to 14: height 9 is 6 deep — the `Confirmed`
        // drains. F5: the SPEND's own block (10) is only 5 deep, so the
        // held `Spent` stays gated one more block.
        adapter
            .observe_block(BlockLink {
                height: 14,
                hash: hash(14),
                parent_hash: hash(13),
            })
            .expect("honest tip observation");
        let events = adapter.on_sweep_discovery(&discovery(14, Some(hash(14)), vec![]));
        assert_eq!(
            events.len(),
            2,
            "the Confirmed drains plus its commit's Checkpoint fact: the spend block 10 is 5 deep at tip 14"
        );
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(9),
                block_hash: hash(9),
            },
            "the drain's commit fires its Checkpoint fact, got {events:?}"
        );
        assert!(
            matches!(&events[0], MonitorEvent::Confirmed(o)
                if o.txid == txid(1) && o.block_hash == Some(hash(9)) && o.confirmation_depth == 6),
            "first event must be the deep Confirmed, got {:?}",
            events[0]
        );

        // The tip advances to 15: block 10 is exactly 6 deep — the held
        // `Spent` releases with truthful depth re-measured against that tip.
        adapter
            .observe_block(BlockLink {
                height: 15,
                hash: hash(15),
                parent_hash: hash(14),
            })
            .expect("honest tip observation");
        let events = adapter.on_sweep_discovery(&discovery(15, Some(hash(15)), vec![]));
        assert_eq!(events.len(), 1, "the gated Spent releases");
        assert!(
            matches!(&events[0], MonitorEvent::Spent(s)
                if s.spent_outpoint == outpoint(1, 0) && s.confirmation_depth == 6),
            "the held Spent releases once its OWN block is 6 deep, got {:?}",
            events[0]
        );
    }

    // ---- WI-1 / D-C (CM2): the Confirmed payload is spendable material ----

    /// WI-1/D-C acceptance: a fabricated payment round-trips through the
    /// adapter's history-sweep fold and the emitted `Confirmed` carries the
    /// spend material — the tweak `Scalar`, the `TxOut` and the optional
    /// `Label` — from which the wallet alone derives a spending key matching
    /// the output script.
    #[test]
    fn confirmed_event_carries_spendable_output_material() {
        use bitcoin::absolute::LockTime;
        use bitcoin::secp256k1::Secp256k1;
        use bitcoin::transaction::{TxIn, Version};
        use bitcoin::{Amount, ScriptBuf, Sequence, TxOut, Witness};
        use silentpayments::receiving::Label;
        use silentpayments::utils::sending::PartialSecret;
        use silentpayments::{SilentPaymentKeyMaterial, SpVersion};

        let secp = Secp256k1::new();
        let b_scan = SecretKey::from_slice(&[7u8; 32]).expect("sk");
        let b_spend = SecretKey::from_slice(&[9u8; 32]).expect("sk");
        let sp_receiver = SpReceiver::new(
            SpVersion::ZERO,
            b_scan.public_key(&secp),
            b_spend.public_key(&secp),
            Label::new(b_scan, 0),
            silentpayments::Network::Regtest,
        )
        .expect("receiver");

        // Sender side: one silent payment to the wallet (the scenario
        // matrix's `fabricate_payment` recipe).
        let tweak = SecretKey::from_slice(&[11u8; 32]).expect("sk");
        let partial = PartialSecret::from_slice(&tweak.secret_bytes()).expect("partial");
        let material = SilentPaymentKeyMaterial::new(
            SpVersion::ZERO,
            b_scan.public_key(&secp),
            b_spend.public_key(&secp),
        );
        let mut outputs = silentpayments::sending::generate_recipient_pubkeys([material], partial)
            .expect("outputs");
        let out_key = outputs.remove(&material).expect("output").remove(0);
        // Raw P2TR-looking script: OP_1 <32-byte output key> (no BIP-86
        // tweak — the silent-payment output key itself).
        let mut script_bytes = vec![0x51u8, 0x20];
        script_bytes.extend_from_slice(&out_key.serialize());
        let script = ScriptBuf::from_bytes(script_bytes);
        let payment = bitcoin::Transaction {
            version: Version::non_standard(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: script.clone(),
            }],
        };
        let payment_txid = payment.compute_txid();

        // Receiver side (the real scanner path): derive the
        // `DiscoveredOutput` the network glue hands the adapter.
        let mut discovered =
            process_outputs(&payment, &b_scan, &sp_receiver, &tweak.public_key(&secp))
                .expect("scan");
        assert_eq!(discovered.len(), 1, "the fabricated payment is ours");
        let outpoint = OutPoint::new(payment_txid, 0);
        let discovered = discovered.remove(&outpoint).expect("discovered output");

        // Round-trip through the adapter's history-sweep fold.
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);
        let events = adapter.on_sweep_discovery(&SweepDiscovery {
            height: 5,
            block_hash: Some(hash(5)),
            outputs: vec![(payment_txid, 0, discovered)],
        });

        let confirmed = events
            .iter()
            .find_map(|event| match event {
                MonitorEvent::Confirmed(output) if output.txid == payment_txid => Some(output),
                _ => None,
            })
            .expect("the payment confirms");
        let spend = confirmed
            .spend
            .as_ref()
            .expect("Confirmed carries the spendable output material (WI-1/D-C)");
        assert_eq!(
            spend.txout, payment.output[0],
            "the TxOut round-trips through the event payload"
        );
        assert!(spend.label.is_none(), "no label on this payment");

        // The wallet derives the spending key from the event payload alone:
        // spend_sk = b_spend + tweak, and its x-only key must equal the
        // output key embedded in the script.
        let spend_sk = b_spend.add_tweak(&spend.tweak).expect("spend key");
        assert_eq!(
            spend_sk.public_key(&secp).x_only_public_key().0,
            out_key,
            "the emitted tweak scalar derives the output script key"
        );
        assert_eq!(
            spend_sk.public_key(&secp).x_only_public_key().0.serialize(),
            script.as_bytes()[2..],
            "the derived key matches the output script"
        );
    }
}
