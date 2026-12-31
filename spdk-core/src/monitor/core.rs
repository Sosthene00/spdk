//! Pull-shaped core traits for the unified chain-monitor layer.
//!
//! Ruling D1: the pull-shaped block-data core is the native shape (blindbit);
//! frigate's push stream is adapted *down* to it in a later card. Ruling D2:
//! push is an optimization, pull is truth — every reconnect re-sweeps from
//! the last checkpoint. Consumers branch on capability, never backend identity.

use std::collections::VecDeque;
use std::future::Future;
use std::ops::RangeInclusive;
use std::pin::Pin;

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, OutPoint, Txid};
use futures::{Stream, StreamExt as _};

use crate::monitor::capability::CapabilitySet;
use crate::monitor::error::ChainError;
use crate::monitor::events::{BackendExtension, MonitorEvent, SpendEvent};
use crate::monitor::fold::{DeliveryLeg, MonitorFold};
use crate::monitor::integrity::{ZeroMatchGate, commit_on_observed, integrity_fact};
use chain_correctness::checkpoint::ObservedBlock;

/// The boxed tip re-attestation future a [`ChainMonitorCore`] data path
/// returns: `Ok(Some((height, hash)))` re-arms the tick's pull range,
/// `Ok(None)` runs no pull leg, `Err` is a fact (D6).
pub type RefreshTipFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<(Height, BlockHash)>, ChainError>> + Send + 'a>>;

/// Evidence of a silent-payment output matched in a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedOutput {
    /// Transaction containing the matched output.
    pub txid: Txid,
    /// Output index within `txid`.
    pub vout: u32,
    /// Spend material (WI-1/D-C): the `TxOut`, the tweak `Scalar` and the
    /// optional `Label` the wallet needs to spend this output. `None` when
    /// the backend attests only the match itself — blindbit's `/utxos`
    /// mapping proves the output key but cannot attest the tweak arithmetic
    /// (the old `PublicKey` tweak, whose meaning differed per backend, is
    /// gone); the shared matcher (WI-6) restores real material here.
    pub spend: Option<crate::scanner::DiscoveredOutput>,
}

/// Evidence of a tracked input spent in a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedInput {
    /// The outpoint consumed.
    pub outpoint: OutPoint,
    /// Transaction doing the spending.
    pub spent_by: Txid,
}

/// Pull-shaped block data over one block. Generalizes the existing
/// `chain::ChainBackend` shape; every item carries the block hash and a
/// confirmation depth (D5 schema reservation — reorg handling is deferred,
/// the fields are informational in this layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDataBundle {
    /// Height of the block.
    pub height: Height,
    /// Hash of the block (checkpoint commits only on this hash, never a
    /// bare height from an external URL).
    pub block_hash: BlockHash,
    /// Tweak set of the block.
    pub tweaks: Vec<bitcoin::secp256k1::PublicKey>,
    /// Silent-payment outputs matched in this block.
    pub matched_outputs: Vec<MatchedOutput>,
    /// Tracked inputs spent in this block.
    pub matched_inputs: Vec<MatchedInput>,
    /// Confirmation depth of this block (informational; D5 reservation).
    pub confirmation_depth: u32,
}

/// Pull-shaped block-data core: the unified "truth" leg every backend
/// implements (blindbit natively; frigate adapted down in a later card).
pub trait ChainMonitorCore: Send + Sync {
    /// The capability set this backend declares. Never faked (D2).
    fn capabilities(&self) -> &CapabilitySet;

    /// Pull-shaped stream of block data for the closed height range. Items
    /// are ordered by ascending height. Failures are reported as facts
    /// ([`ChainError`]) on the stream itself — never swallowed.
    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>>;

    /// Verified tip (D-F): the backend's tip `(height, block_hash)` attested
    /// in its own data path. The session's startup sweep (CONTRACT rule 3,
    /// D-D) pulls `checkpoint+1..=verified_tip` through the shared fold, so a
    /// backend that cannot attest a tip synchronously returns `None` and the
    /// session runs no pull leg (its sweep wiring stays in the backend until
    /// it can attest). A backend returning `Some` MUST declare
    /// [`Capability::VerifiedTipWithHash`].
    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        None
    }

    /// Re-attest the verified tip in the backend's own data path (D4) and
    /// re-arm the pull range for this tick. Called at the start of EVERY
    /// [`MonitorSession::events`] tick (CM-FIX, grok review 2026-12-25
    /// finding 2: a tip armed once at bind never re-attests, so the D5-held
    /// tail was never re-served and never confirmed). The default returns
    /// the armed sync tip unchanged; a backend that can re-attest over its
    /// own data path overrides this. `Ok(None)` runs no pull leg this tick;
    /// `Err` is a fact (D6) — the tick reports it and ends.
    fn refresh_verified_tip(&mut self) -> RefreshTipFuture<'_> {
        Box::pin(std::future::ready(Ok(self.verified_tip())))
    }
}

/// Unified consumer surface over FRB (D1: one surface, no second event
/// vocabulary). Semantics are pinned by `CONTRACT.md`:
///
/// - **Confirmed-before-Spent**: a same-block spend of a previously-
///   unconfirmed output emits [`MonitorEvent::Confirmed`] before
///   [`MonitorEvent::Spent`].
/// - **The startup sweep is a gate; the sweep is the first leg of
///   [`ChainMonitor::events`]** (D-D): [`ChainMonitor::startup_sweep`]
///   performs no I/O — it arms the one-shot gate; consuming events earlier
///   is refused with [`ChainError::ContractViolation`], a second sweep with
///   [`ChainError::Consistency`]. The sweep itself is the first leg of every
///   `events` stream: a pull leg over `checkpoint+1..=verified_tip`
///   ([`ChainMonitorCore::verified_tip`]) through the shared fold before any
///   live source; checkpoints commit only through
///   [`crate::monitor::integrity::commit_on_observed`].
/// - **Failures are facts**: sweep/subscribe failures surface as
///   [`MonitorEvent::Disconnected`] or errors — never swallowed, never
///   silently retried inside the monitor.
/// - **Push is an optimization, pull is truth**: every reconnect re-sweeps
///   from [`ChainMonitor::checkpoint`].
/// - **Mempool candidates only**: height-0 discoveries never move the
///   checkpoint and never confirm.
/// - **Terminality is consumer policy** (D6): the monitor reports facts and
///   never decides recovery.
pub trait ChainMonitor: Send + Sync {
    /// The capability set this backend declares (D2).
    fn capabilities(&self) -> &CapabilitySet;

    /// Last committed checkpoint `(height, block_hash)`. Commits happen only
    /// on a hash seen in the active backend's own data path (D3/D4); mempool
    /// candidates never move it.
    fn checkpoint(&self) -> (Height, BlockHash);

    /// One-shot mandatory startup sweep (from the last checkpoint, synthesized
    /// from the full tweak index on pull-shaped backends). A second call is
    /// refused with [`ChainError::Consistency`] (the sweep already ran).
    fn startup_sweep(&mut self) -> Result<(), ChainError>;

    /// Live event stream. Refused with [`ChainError::ContractViolation`]
    /// until [`ChainMonitor::startup_sweep`] has completed.
    fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError>;
}

/// What one live tick observed (D-H, superseded at the consumer layer —
/// the consumer facade drives these ticks back to back on its long-lived
/// stream, waiting `poll_interval` between them; CONTRACT rule 8): the raw
/// [`BlockDataBundle`]s of the
/// blocks newly observed since the previous tick, plus the observed tip when
/// it advanced (the first observation or an advance — a quiet tick reports
/// neither). The SESSION folds the bundles through the shared
/// [`MonitorFold`] — the live leg is NOT a second state machine (D-I): one
/// depth gate, one dedupe, one checkpoint, shared with the pull leg.
#[derive(Debug, Clone)]
pub struct LiveTick {
    /// The newly observed tip `(height, block_hash)`, when the observed tip
    /// advanced this tick (first observation or advance; `None` on a quiet
    /// tick).
    pub tip: Option<(Height, BlockHash)>,
    /// The newly observed blocks, ascending height. Empty on a quiet tick.
    pub bundles: Vec<BlockDataBundle>,
}

/// Push-shaped live-data source folded into the unified surface by
/// [`MonitorSession`] — the D1 fold point. The source owns only its
/// transport and tip observation; the session owns the fold: every bundle a
/// tick serves goes through the session's [`MonitorFold`] (D-I), so live
/// deltas and pull re-serves dedupe on the same state and the session
/// checkpoint commits from that fold alone. Failures are reported as
/// [`ChainError`] facts — never swallowed (D6). The source owns its own
/// shared-contract leg semantics (a frigate-style source re-sweeps from the
/// checkpoint before its push leg; push is an optimization, pull is truth).
pub trait LiveEventSource: Send + Sync {
    /// One consumer tick (D-H, superseded at the consumer layer — the
    /// consumer facade drives these ticks back to back on its long-lived
    /// stream, waiting `poll_interval` between them; CONTRACT rule 8): poll
    /// the backend once, report what the poll observed. A quiet tick
    /// returns an empty [`LiveTick`] — the session's stream ends without
    /// facts and the tick is re-issued for the next poll. `Err` is a
    /// terminal fact (D6).
    fn live_tick(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<LiveTick, ChainError>> + Send + '_>>;
}

/// Reference front-end wiring a [`ChainMonitorCore`] to the unified
/// [`ChainMonitor`] surface, enforcing the shared contract. Backends conform
/// via this type in later cards (G2/G3); it exists so the contract is
/// testable at the trait layer itself.
///
/// WI-5b (D-D): the startup sweep is a gate, and the sweep is the FIRST LEG
/// of every [`ChainMonitor::events`] stream — a pull leg over
/// `checkpoint+1..=verified_tip` through the shared [`MonitorFold`] before
/// any live source is folded (pull is truth, CONTRACT rule 5). The session's
/// checkpoints commit only through [`commit_on_observed`] (rule 7), and the
/// pull leg grades empty stretches through [`ZeroMatchGate`] (D-J).
pub struct MonitorSession<C: ChainMonitorCore> {
    core: C,
    checkpoint: (Height, BlockHash),
    swept: bool,
    live: Option<(Box<dyn LiveEventSource>, BackendExtension)>,
    /// The shared fold (WI-5a) the session's pull leg sweeps through:
    /// exactly-once dedupe, the D5 depth buffer, owned rows and the
    /// checkpoint evidence (WI-5b/D-D).
    fold: MonitorFold,
    /// D-J graded zero-match signal over the session's pull legs.
    zero_match: ZeroMatchGate,
}

impl<C: ChainMonitorCore> MonitorSession<C> {
    /// Bind a backend core to a checkpoint `(height, block_hash)`.
    pub fn new(core: C, checkpoint: (Height, BlockHash)) -> Self {
        Self {
            fold: MonitorFold::new(checkpoint),
            core,
            checkpoint,
            swept: false,
            live: None,
            zero_match: ZeroMatchGate::new(),
        }
    }

    /// Override the D5 confirm depth of the session's fold (regtest
    /// fixtures). Production paths keep the default of 6.
    #[must_use]
    pub fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.fold = self.fold.with_confirm_depth(depth);
        self
    }

    /// Bind a live-event source (the backend's push leg) and declare the
    /// backend extension fact that tags the events it serves. This is the D1
    /// fold point: ONE unified surface, backend-tagged extension variants —
    /// no second FRB event surface.
    #[must_use]
    pub fn with_live_source(
        mut self,
        source: Box<dyn LiveEventSource>,
        extension: BackendExtension,
    ) -> Self {
        self.live = Some((source, extension));
        self
    }

    /// Suspend the D-J graded zero-match gate for this session's pull legs
    /// (CM-FIX, birth sweeps). A session bound at a BIRTH checkpoint —
    /// genesis or wallet birthday — legitimately traverses long empty
    /// stretches (most history holds no payment for the wallet), so the
    /// cumulative gate would false-trip into a `Disconnected` fact long
    /// before the sweep reaches the tip. A suspended gate records nothing
    /// and never hard-fails; empty-but-valid data is still refused by the
    /// backend's per-block capability cross-check. Resume sessions keep the
    /// gate armed (the default). The suspension is SCOPED to the birth
    /// sweep (CM-FIX, grok fix-series review 2026-12-27 minors): the
    /// session re-arms the gate when a pull sweep reports `CaughtUp`, so a
    /// long-lived birth session still grades first-observed empty growth
    /// after catch-up.
    #[must_use]
    pub const fn with_zero_match_suspended(mut self) -> Self {
        self.zero_match.suspend();
        self
    }
}

/// The session's unified-surface methods on the INHERENT impl (DEGEN-1): the
/// same signatures and bodies the [`ChainMonitor`] trait impl forwards to, so
/// later cards can delete the trait without changing call-site syntax
/// (`session.startup_sweep()` / `session.events()` / `session.checkpoint()` /
/// `session.capabilities()` keep compiling — inherent methods win over trait
/// methods of the same name). The contract semantics are unchanged and pinned
/// by `CONTRACT.md`:
///
/// - **The startup sweep is a gate; the sweep is the first leg of `events`**
///   (D-D): [`MonitorSession::startup_sweep`] performs no I/O — it arms the
///   one-shot gate; consuming events earlier is refused with
///   [`ChainError::ContractViolation`], a second sweep with
///   [`ChainError::Consistency`]. The sweep itself is the first leg of every
///   events stream: a pull leg over `checkpoint+1..=verified_tip` through the
///   shared fold before any live source (pull is truth, CONTRACT rule 5).
/// - **Failures are facts**: sweep/subscribe failures surface as
///   [`MonitorEvent::Disconnected`] or errors — never swallowed, never
///   silently retried inside the monitor.
/// - **Push is an optimization, pull is truth**: every reconnect re-sweeps
///   from [`MonitorSession::checkpoint`].
/// - **Mempool candidates only**: height-0 discoveries never move the
///   checkpoint and never confirm.
/// - **Terminality is consumer policy** (D6): the monitor reports facts and
///   never decides recovery.
impl<C: ChainMonitorCore> MonitorSession<C> {
    /// The capability set this backend declares (D2).
    pub fn capabilities(&self) -> &CapabilitySet {
        self.core.capabilities()
    }

    /// Last committed checkpoint `(height, block_hash)`. Commits happen only
    /// on a hash seen in the active backend's own data path (D3/D4); mempool
    /// candidates never move it.
    pub const fn checkpoint(&self) -> (Height, BlockHash) {
        self.checkpoint
    }

    /// One-shot mandatory startup sweep (from the last checkpoint, synthesized
    /// from the full tweak index on pull-shaped backends). A second call is
    /// refused with [`ChainError::Consistency`] (the sweep already ran).
    pub fn startup_sweep(&mut self) -> Result<(), ChainError> {
        if self.swept {
            return Err(ChainError::Consistency {
                detail: "startup sweep is one-shot and already ran".to_owned(),
            });
        }
        self.swept = true;
        Ok(())
    }

    /// Live event stream. Refused with [`ChainError::ContractViolation`]
    /// until [`MonitorSession::startup_sweep`] has completed.
    pub fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        if !self.swept {
            return Err(ChainError::ContractViolation {
                detail: "startup sweep is mandatory before live events".to_owned(),
            });
        }
        // CM-FIX (grok review 2026-12-25 finding 2): ONE tick = (a) re-attest
        // the tip in the backend's own data path and re-sweep the
        // uncommitted window `checkpoint+1..=tip` through the shared fold —
        // this is what drains the D5-held tail once the tip makes it deep;
        // (b) fold the live source's newly observed bundles through the SAME
        // fold (one state machine, D-I), deduplicated against the pull leg
        // by `(txid, vout)`; (c) commit the session checkpoint from that
        // fold only (D3, rule 7).
        let Self {
            core,
            checkpoint,
            fold,
            zero_match,
            live,
            ..
        } = self;
        let live = live.as_mut().map(|(source, extension)| {
            (&mut **source as &mut dyn LiveEventSource, extension.clone())
        });
        Ok(Box::pin(session_legs(
            core, fold, zero_match, checkpoint, live,
        )))
    }
}

impl<C: ChainMonitorCore> ChainMonitor for MonitorSession<C> {
    fn capabilities(&self) -> &CapabilitySet {
        Self::capabilities(self)
    }

    fn checkpoint(&self) -> (Height, BlockHash) {
        Self::checkpoint(self)
    }

    fn startup_sweep(&mut self) -> Result<(), ChainError> {
        Self::startup_sweep(self)
    }

    fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        Self::events(self)
    }
}

/// One session tick (WI-5b/D-D + CM-FIX): tip re-attestation → pull leg
/// over `checkpoint+1..=tip` through the shared fold → final drain → live
/// leg, whose bundles fold through the SAME fold. The session checkpoint
/// commits ONLY through [`commit_on_observed`] (D3, rule 7) — both legs sync
/// it via the fold's hash-backed advance against their own observations. A
/// height re-observed with a DIFFERENT hash forks the chain there (D5, the
/// discovery-fold rule). Empty stretches grade through the
/// [`ZeroMatchGate`] (D-J) on FIRST observation only — the per-tick
/// re-sweep re-serves already-observed heights, and re-grading them every
/// tick would false-trip the cumulative gate on a quiet chain. A reported
/// [`ChainError`] fact from either leg surfaces as a terminal
/// [`MonitorEvent::Disconnected`] and ends the stream (D6).
#[expect(
    clippy::too_many_lines,
    reason = "one coherent tick state machine — refresh, pull, drain, live fold, tip — whose leg ordering IS the contract; splitting the unfold state machine would obscure it"
)]
fn session_legs<'a, C: ChainMonitorCore>(
    core: &'a mut C,
    fold: &'a mut MonitorFold,
    zero_match: &'a mut ZeroMatchGate,
    checkpoint: &'a mut (Height, BlockHash),
    live: Option<(&'a mut dyn LiveEventSource, BackendExtension)>,
) -> Pin<Box<dyn Stream<Item = MonitorEvent> + Send + 'a>> {
    /// One tick's phase. The mutable core view is consumed by the tip
    /// re-attestation and downgraded to the pull leg's shared borrow; the
    /// pull stream keeps the core borrowed for the tick's lifetime.
    enum Leg<'a, C: ChainMonitorCore> {
        Refresh,
        Pull {
            /// Kept alive here: the pull stream borrows the core through it.
            core: &'a C,
            data: Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + 'a>>,
        },
        Drain,
        LiveOpen,
        LiveTick,
        LiveFold(VecDeque<BlockDataBundle>, Option<(Height, BlockHash)>),
        LiveTip(Option<(Height, BlockHash)>),
        /// CM-FIX (grok review 2026-12-25 finding 9 residual): the pull
        /// leg's D-E stream facts — the pull-observed `Tip`, then
        /// `CaughtUp` — after the last sweep-derived fact, before the live
        /// leg's opening `Extension` fact (CONTRACT rule 11).
        SweepReport(Option<(Height, BlockHash)>),
        Done,
    }

    Box::pin(
        futures::stream::unfold(
            (
                Some(core),
                fold,
                zero_match,
                checkpoint,
                live,
                None,
                false,
                Leg::<C>::Refresh,
            ),
            |(mut core_slot, fold, zero_match, checkpoint, mut live, mut sweep_tip, mut sweep_complete, mut leg)| async move {
                loop {
                    match leg {
                        Leg::Refresh => {
                            let refreshed = if let Some(core) = core_slot.as_mut() {
                                core.refresh_verified_tip().await
                            } else {
                                leg = Leg::Done;
                                continue;
                            };
                            match refreshed {
                                Ok(Some((tip_height, _tip_hash))) => {
                                    let start = checkpoint
                                        .0
                                        .to_consensus_u32()
                                        .checked_add(1)
                                        .and_then(|h| Height::from_consensus(h).ok());
                                    match start {
                                        Some(start_height) if start_height <= tip_height => {
                                            // The mutable core view is consumed
                                            // by the re-attestation; the pull
                                            // stream borrows the core
                                            // immutably for the tick.
                                            let core: &'a C =
                                                core_slot.take().expect("just checked");
                                            let data =
                                                core.block_data_stream(start_height..=tip_height);
                                            leg = Leg::Pull { core, data };
                                        }
                                        _ => {
                                            sweep_complete = true;
                                            leg = Leg::Drain;
                                        }
                                    }
                                }
                                Ok(None) => {
                                    sweep_complete = true;
                                    leg = Leg::Drain;
                                }
                                Err(fact) => {
                                    return Some((
                                        vec![MonitorEvent::Disconnected(fact)],
                                        (
                                            core_slot,
                                            fold,
                                            zero_match,
                                            checkpoint,
                                            live,
                                            sweep_tip,
                                            sweep_complete,
                                            Leg::Done,
                                        ),
                                    ));
                                }
                            }
                        }
                        Leg::Pull { core, mut data } => {
                            match data.next().await {
                                Some(Ok(bundle)) => {
                                    sweep_tip = Some((bundle.height, bundle.block_hash));
                                    let (events, stop) = fold_session_bundle(
                                        &bundle,
                                        fold,
                                        checkpoint,
                                        Some(&mut *zero_match),
                                        DeliveryLeg::Pull,
                                    );
                                    // CM-FIX (grok fix-series review 2026-12-27
                                    // Major 3): a graded fact from the fold
                                    // (D-J hard-fail, integrity, checkpoint
                                    // commit) ends the STREAM — Drain must not
                                    // re-open the live leg after the
                                    // `Disconnected` fact (CONTRACT rule 4).
                                    let next = if stop {
                                        Leg::Done
                                    } else {
                                        Leg::Pull { core, data }
                                    };
                                    if !events.is_empty() || stop {
                                        return Some((
                                            events,
                                            (
                                                core_slot,
                                                fold,
                                                zero_match,
                                                checkpoint,
                                                live,
                                            sweep_tip,
                                            sweep_complete,
                                                next,
                                            ),
                                        ));
                                    }
                                    leg = next;
                                }
                                Some(Err(fact)) => {
                                    return Some((
                                        vec![MonitorEvent::Disconnected(fact)],
                                        (
                                            core_slot,
                                            fold,
                                            zero_match,
                                            checkpoint,
                                            live,
                                            sweep_tip,
                                            sweep_complete,
                                            Leg::Done,
                                        ),
                                    ));
                                }
                                None => {
                                    sweep_complete = true;
                                    leg = Leg::Drain;
                                }
                            }
                        }
                        Leg::Drain => {
                            // CM-FIX: drain everything the re-attested tip
                            // made deep — the D5-held tail confirms here (or
                            // through the re-served bundles above) on the
                            // SAME session.
                            let mut events = fold.drain_deep();
                            // CM-FIX (grok review 2026-12-25 finding 4):
                            // release after EVERY drain — this leg's drain
                            // can confirm a held output, and its held spend
                            // must release in the SAME drain.
                            fold.release_held_spends(&mut events);
                            // CM-FIX (grok F9 residual): a COMPLETED sweep
                            // reports its readiness facts; a graded stop
                            // never reaches this leg (it ends the stream on
                            // the fact — Major 3, a sweep that did not reach
                            // the backend's reported completion is not
                            // ready).
                            leg = if sweep_complete {
                                Leg::SweepReport(sweep_tip.take())
                            } else if live.is_some() {
                                Leg::LiveOpen
                            } else {
                                Leg::Done
                            };
                            if !events.is_empty() {
                                return Some((
                                    events,
                                    (core_slot, fold, zero_match, checkpoint, live, sweep_tip, sweep_complete, leg),
                                ));
                            }
                        }
                        Leg::LiveOpen => {
                            if let Some((_, extension)) = live.as_ref() {
                                let fact = MonitorEvent::Extension(extension.clone());
                                leg = Leg::LiveTick;
                                return Some((
                                    vec![fact],
                                    (core_slot, fold, zero_match, checkpoint, live, sweep_tip, sweep_complete, leg),
                                ));
                            }
                            leg = Leg::Done;
                        }
                        Leg::LiveTick => {
                            let ticked = if let Some((source, _)) = live.as_mut() {
                                source.live_tick().await
                            } else {
                                leg = Leg::Done;
                                continue;
                            };
                            match ticked {
                                Ok(tick) => {
                                    if tick.bundles.is_empty() {
                                        leg = Leg::LiveTip(tick.tip);
                                    } else {
                                        leg = Leg::LiveFold(
                                            VecDeque::from(tick.bundles),
                                            tick.tip,
                                        );
                                    }
                                }
                                Err(fact) => {
                                    return Some((
                                        vec![MonitorEvent::Disconnected(fact)],
                                        (
                                            core_slot,
                                            fold,
                                            zero_match,
                                            checkpoint,
                                            live,
                                            sweep_tip,
                                            sweep_complete,
                                            Leg::Done,
                                        ),
                                    ));
                                }
                            }
                        }
                        Leg::LiveFold(mut bundles, tip) => {
                            if let Some(bundle) = bundles.pop_front() {
                                // D-I: the live delta folds through the SAME
                                // session fold as the pull leg — one depth
                                // gate, one dedupe, one checkpoint. D2: it
                                // arrives as the LIVE leg — a held height's
                                // canonical holder is never overwritten by
                                // it (pull is truth).
                                let (events, stop) = fold_session_bundle(
                                    &bundle,
                                    fold,
                                    checkpoint,
                                    None,
                                    DeliveryLeg::Live,
                                );
                                // CM-FIX (grok fix-series review 2026-12-27
                                // Major 3): a graded fact from the live fold
                                // (integrity, checkpoint commit) ends the
                                // STREAM — the remaining tick bundles must not
                                // surface events after the `Disconnected` fact
                                // (CONTRACT rule 4).
                                let next = if stop {
                                    Leg::Done
                                } else {
                                    Leg::LiveFold(bundles, tip)
                                };
                                if !events.is_empty() || stop {
                                    return Some((
                                        events,
                                        (
                                            core_slot,
                                            fold,
                                            zero_match,
                                            checkpoint,
                                            live,
                                            sweep_tip,
                                            sweep_complete,
                                            next,
                                        ),
                                    ));
                                }
                                leg = next;
                            } else {
                                leg = Leg::LiveTip(tip);
                            }
                        }
                        Leg::LiveTip(tip) => {
                            match tip {
                                Some((height, block_hash)) => {
                                    return Some((
                                        vec![MonitorEvent::Tip { height, block_hash }],
                                        (
                                            core_slot,
                                            fold,
                                            zero_match,
                                            checkpoint,
                                            live,
                                            sweep_tip,
                                            sweep_complete,
                                            Leg::Done,
                                        ),
                                    ));
                                }
                                None => leg = Leg::Done,
                            }
                        }
                        Leg::SweepReport(tip) => {
                            // D-E (CONTRACT rule 11): the pull leg's stream
                            // facts — the tip observed in the pull's OWN data
                            // path (the last served bundle's `(height,
                            // hash)`), then `CaughtUp` once the sweep reached
                            // the backend's reported completion — after the
                            // last sweep-derived fact, BEFORE the live leg's
                            // opening `Extension` fact.
                            // CM-FIX (grok fix-series review 2026-12-27,
                            // minors): a birth sweep's D-J suspension ends
                            // HERE — the sweep reached the tip, so later
                            // ticks' first-observed empty growth is graded
                            // again (the tracker recorded nothing while
                            // suspended, so the signal restarts clean).
                            zero_match.rearm();
                            let mut events = Vec::new();
                            if let Some((height, block_hash)) = tip {
                                events.push(MonitorEvent::Tip { height, block_hash });
                            }
                            events.push(MonitorEvent::CaughtUp);
                            leg = if live.is_some() {
                                Leg::LiveOpen
                            } else {
                                Leg::Done
                            };
                            return Some((
                                events,
                                (
                                    core_slot,
                                    fold,
                                    zero_match,
                                    checkpoint,
                                    live,
                                    sweep_tip,
                                    sweep_complete,
                                    leg,
                                ),
                            ));
                        }
                        Leg::Done => return None,
                    }
                }
            },
        )
        .flat_map(futures::stream::iter),
    )
}

/// Fold one session-leg bundle (a pull re-serve or a live delta) into the
/// shared fold and sync the session checkpoint. Returns the events to emit
/// and whether the tick must stop after them — a graded fact ends the
/// STREAM (`Leg::Done`, D6; grok fix-series review 2026-12-27 Major 3: the
/// pull leg must not fall through to Drain, which would re-open the live
/// leg, and the live fold must not serve its remaining bundles).
/// `zero_match` grades the PULL leg's empty blocks (D-J); the live leg
/// passes `None` — live emptiness is the backend's own graded signal.
fn fold_session_bundle(
    bundle: &BlockDataBundle,
    fold: &mut MonitorFold,
    checkpoint: &mut (Height, BlockHash),
    zero_match: Option<&mut ZeroMatchGate>,
    leg: DeliveryLeg,
) -> (Vec<MonitorEvent>, bool) {
    // D-J: grade the pull leg's empty blocks on FIRST observation only —
    // the per-tick re-sweep re-serves heights the fold already observed,
    // and re-grading them would false-trip the cumulative gate on a quiet
    // chain. One block per record; the tip advanced one block since the
    // last — a match resets the graded signal.
    if let Some(zero_match) = zero_match
        && !fold.observed_blocks.contains_key(&bundle.height.to_consensus_u32())
    {
        if bundle.matched_outputs.is_empty() && bundle.matched_inputs.is_empty() {
            if let Err(e) = zero_match.record_empty(1, 1) {
                return (vec![MonitorEvent::Disconnected(e)], true);
            }
        } else {
            zero_match.record_match();
        }
    }
    // D5: the bundle's own hash is a data-path observation; a height
    // re-observed with a DIFFERENT hash forks the chain there.
    let height_u32 = bundle.height.to_consensus_u32();
    if let Some(&seen) = fold.observed_blocks.get(&height_u32)
        && seen != bundle.block_hash
        && let Err(e) = fold.invalidate_from(height_u32)
    {
        return (vec![MonitorEvent::Disconnected(integrity_fact(&e))], true);
    }
    fold.observed_blocks.insert(height_u32, bundle.block_hash);
    let spends: Vec<SpendEvent> = bundle
        .matched_inputs
        .iter()
        .map(|input| SpendEvent {
            spent_outpoint: input.outpoint,
            spent_by: input.spent_by,
            block_hash: Some(bundle.block_hash),
            confirmation_depth: bundle.confirmation_depth,
        })
        .collect();
    let mut events = fold.on_confirmed_block(bundle, &spends, leg);
    // D3 (rule 7): the session checkpoint commits ONLY through
    // commit_on_observed, on the fold's hash-backed advance against this
    // leg's own observations.
    let (fold_height, fold_hash) = fold.checkpoint();
    if fold_height > checkpoint.0 {
        let fold_u32 = fold_height.to_consensus_u32();
        let observed = fold.observed_blocks.get(&fold_u32).copied();
        match observed {
            Some(hash) if hash == fold_hash => {
                let observed = ObservedBlock {
                    height: fold_u32,
                    hash,
                };
                match commit_on_observed(fold_u32, fold_hash, &observed) {
                    Ok(_verified) => {
                        *checkpoint = (fold_height, fold_hash);
                    }
                    Err(fact) => {
                        events.push(MonitorEvent::Disconnected(fact));
                        return (events, true);
                    }
                }
            }
            _ => {
                events.push(MonitorEvent::Disconnected(ChainError::Consistency {
                    detail: format!(
                        "pull-leg checkpoint advance to height {fold_u32} is not hash-backed by the session's own data path"
                    ),
                }));
                return (events, true);
            }
        }
    }
    (events, false)
}
