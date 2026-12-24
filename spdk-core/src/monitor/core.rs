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
use crate::monitor::events::{BackendExtension, MonitorEvent};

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
}

/// Unified consumer surface over FRB (D1: one surface, no second event
/// vocabulary). Semantics are pinned by `CONTRACT.md`:
///
/// - **Confirmed-before-Spent**: a same-block spend of a previously-
///   unconfirmed output emits [`MonitorEvent::Confirmed`] before
///   [`MonitorEvent::Spent`].
/// - **One-shot mandatory startup sweep**: [`ChainMonitor::startup_sweep`]
///   must complete before [`ChainMonitor::events`] yields live events;
///   consuming events earlier is refused with
///   [`ChainError::ContractViolation`].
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
pub struct MonitorSession<C: ChainMonitorCore> {
    core: C,
    checkpoint: (Height, BlockHash),
    swept: bool,
    live: Option<(Box<dyn LiveEventSource>, BackendExtension)>,
}

impl<C: ChainMonitorCore> MonitorSession<C> {
    /// Bind a backend core to a checkpoint `(height, block_hash)`.
    pub const fn new(core: C, checkpoint: (Height, BlockHash)) -> Self {
        Self {
            core,
            checkpoint,
            swept: false,
            live: None,
        }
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
        let Some((source, extension)) = self.live.as_mut() else {
            // No live leg bound: no live events (the pull-is-truth sweep
            // wiring over the core is a separate concern; D2).
            return Ok(Box::pin(futures::stream::empty()));
        };
        let items = source.live_events();
        let extension = extension.clone();
        Ok(Box::pin(live_stream(items, extension)))
    }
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
