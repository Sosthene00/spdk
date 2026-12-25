//! Pull-shaped core traits for the unified chain-monitor layer.
//!
//! Ruling D1: the pull-shaped block-data core is the native shape (blindbit);
//! frigate's push stream is adapted *down* to it in a later card. Ruling D2:
//! push is an optimization, pull is truth — every reconnect re-sweeps from
//! the last checkpoint. Consumers branch on capability, never backend identity.

use std::ops::RangeInclusive;
use std::pin::Pin;

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, OutPoint, Txid};
use futures::{Stream, StreamExt as _};

use crate::monitor::capability::CapabilitySet;
use crate::monitor::error::ChainError;
use crate::monitor::events::{BackendExtension, MonitorEvent, SpendEvent};
use crate::monitor::fold::MonitorFold;
use crate::monitor::integrity::{ZeroMatchGate, commit_on_observed, integrity_fact};
use chain_correctness::checkpoint::ObservedBlock;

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

/// Push-shaped live-event source folded into the unified surface by
/// [`MonitorSession`] — the D1 fold point: a backend's push leg adapted down
/// to unified [`MonitorEvent`]s. When folded through
/// [`MonitorSession::with_live_source`], the session owns the stream's
/// opening [`MonitorEvent::Extension`] fact; the source only re-tags when
/// its provenance changes (never a duplicate opening fact). Failures are
/// reported as [`ChainError`] facts — never swallowed (D6). The source owns
/// its own shared-contract leg semantics (a frigate-style source re-sweeps
/// from the checkpoint before its push leg; push is an optimization, pull is
/// truth).
pub trait LiveEventSource: Send + Sync {
    /// Stream of live unified events. Ends after a terminal [`ChainError`]
    /// fact is reported (the consumer re-sweeps; terminality is consumer
    /// policy, D6).
    fn live_events(
        &mut self,
    ) -> Pin<Box<dyn Stream<Item = Result<MonitorEvent, ChainError>> + Send + '_>>;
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
    /// gate armed (the default).
    #[must_use]
    pub const fn with_zero_match_suspended(mut self) -> Self {
        self.zero_match.suspend();
        self
    }
}

impl<C: ChainMonitorCore> ChainMonitor for MonitorSession<C> {
    fn capabilities(&self) -> &CapabilitySet {
        self.core.capabilities()
    }

    fn checkpoint(&self) -> (Height, BlockHash) {
        self.checkpoint
    }

    fn startup_sweep(&mut self) -> Result<(), ChainError> {
        if self.swept {
            return Err(ChainError::Consistency {
                detail: "startup sweep is one-shot and already ran".to_owned(),
            });
        }
        self.swept = true;
        Ok(())
    }

    fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        if !self.swept {
            return Err(ChainError::ContractViolation {
                detail: "startup sweep is mandatory before live events".to_owned(),
            });
        }
        // D-D: the startup sweep is the FIRST LEG of events() — a pull leg
        // over checkpoint+1..=verified_tip through the shared fold (pull is
        // truth, CONTRACT rule 5) before any live source is folded.
        let Self {
            core,
            checkpoint,
            fold,
            zero_match,
            live,
            ..
        } = self;
        let mut stream: Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>> =
            Box::pin(futures::stream::empty());
        if let Some((tip_height, _tip_hash)) = core.verified_tip() {
            let start = checkpoint.0.to_consensus_u32().checked_add(1);
            if let Some(start_u32) = start
                && let Ok(start_height) = Height::from_consensus(start_u32)
                && start_u32 <= tip_height.to_consensus_u32()
            {
                stream = pull_leg_stream(
                    core,
                    fold,
                    zero_match,
                    checkpoint,
                    start_height..=tip_height,
                );
            }
        }
        if let Some((source, extension)) = live.as_mut() {
            let items = source.live_events();
            stream = Box::pin(stream.chain(live_stream(items, extension.clone())));
        }
        Ok(stream)
    }
}

/// The session's startup-sweep leg (WI-5b/D-D): stream the core's pull data
/// over `checkpoint+1..=verified_tip` through the shared fold, and commit the
/// session checkpoint ONLY through [`commit_on_observed`] (D3, CONTRACT rule
/// 7). Each bundle's hash is a data-path observation: a height re-observed
/// with a DIFFERENT hash forks the chain there (D5, the discovery-fold rule).
/// Empty stretches grade through the [`ZeroMatchGate`] (D-J): a hard-fail
/// surfaces as a terminal [`MonitorEvent::Disconnected`] fact, never
/// silently swallowed as "no payments" (D6). A reported [`ChainError`] fact
/// from the core ends the leg the same way.
fn pull_leg_stream<'a, C: ChainMonitorCore>(
    core: &'a C,
    fold: &'a mut MonitorFold,
    zero_match: &'a mut ZeroMatchGate,
    checkpoint: &'a mut (Height, BlockHash),
    range: RangeInclusive<Height>,
) -> Pin<Box<dyn Stream<Item = MonitorEvent> + Send + 'a>> {
    let data = core.block_data_stream(range);
    let steps = futures::stream::unfold(
        (data, fold, zero_match, checkpoint, false),
        |(mut data, fold, zero_match, checkpoint, done)| async move {
            loop {
                if done {
                    return None;
                }
                match data.next().await {
                    Some(Ok(bundle)) => {
                        let (events, stop) =
                            fold_pull_bundle(&bundle, fold, zero_match, checkpoint);
                        if stop {
                            return Some((events, (data, fold, zero_match, checkpoint, true)));
                        }
                        if !events.is_empty() {
                            return Some((events, (data, fold, zero_match, checkpoint, done)));
                        }
                        // No events this bundle: keep pulling.
                    }
                    Some(Err(fact)) => {
                        return Some((
                            vec![MonitorEvent::Disconnected(fact)],
                            (data, fold, zero_match, checkpoint, true),
                        ));
                    }
                    None => return None,
                }
            }
        },
    );
    Box::pin(steps.flat_map(futures::stream::iter))
}

/// Fold one pull-leg bundle into the shared fold and sync the session
/// checkpoint. Returns the events to emit and whether the leg must stop
/// after them (a graded fact ends the leg, D6).
fn fold_pull_bundle(
    bundle: &BlockDataBundle,
    fold: &mut MonitorFold,
    zero_match: &mut ZeroMatchGate,
    checkpoint: &mut (Height, BlockHash),
) -> (Vec<MonitorEvent>, bool) {
    // D-J: grade the pull leg's empty blocks. One block per record; the tip
    // advanced one block since the last — a match resets the graded signal.
    if bundle.matched_outputs.is_empty() && bundle.matched_inputs.is_empty() {
        if let Err(e) = zero_match.record_empty(1, 1) {
            return (vec![MonitorEvent::Disconnected(e)], true);
        }
    } else {
        zero_match.record_match();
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
    let mut events = fold.on_confirmed_block(bundle, &spends);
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

/// Fold a live-event source into the unified surface (the D1 fold point):
/// the stream opens with the session's backend-tagged
/// [`MonitorEvent::Extension`] fact, then forwards the source's events
/// verbatim; a reported [`ChainError`] fact surfaces as
/// [`MonitorEvent::Disconnected`] and ends the stream (D6 — terminality is
/// consumer policy, later source items are not delivered after it).
fn live_stream<'a>(
    items: Pin<Box<dyn Stream<Item = Result<MonitorEvent, ChainError>> + Send + 'a>>,
    extension: BackendExtension,
) -> impl Stream<Item = MonitorEvent> + Send + 'a {
    futures::stream::unfold(
        (items, Some(MonitorEvent::Extension(extension)), false),
        |(mut items, mut opening, mut done)| async move {
            if let Some(opening) = opening.take() {
                return Some((opening, (items, None, done)));
            }
            if done {
                return None;
            }
            match items.next().await {
                Some(Ok(event)) => Some((event, (items, None, done))),
                Some(Err(fact)) => {
                    done = true;
                    Some((MonitorEvent::Disconnected(fact), (items, None, done)))
                }
                None => None,
            }
        },
    )
}
