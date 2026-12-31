//! Unified monitor event surface (ruling D1: ONE stream, backend-tagged
//! extension variants — no second FRB surface).

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, OutPoint, Txid};

use crate::monitor::capability::CapabilitySet;
use crate::monitor::error::ChainError;
use crate::scanner::DiscoveredOutput;

/// An owned silent-payment output discovery.
///
/// `block_hash` is `None` exactly for mempool (height-0) candidates on an
/// [`MonitorEvent::Unconfirmed`] event; such events are candidates only —
/// they never move the checkpoint and never count as confirmations (shared
/// contract). On an `Unconfirmed` event a shallow MINED discovery carries
/// `Some` (CM-R8: a hash-attested mined fact, not yet spendable).
///
/// D-C (WI-1): the event carries the SPENDABLE output — see [`OutputEvent::spend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputEvent {
    /// Discovered transaction id.
    pub txid: Txid,
    /// Output index within `txid`.
    pub vout: u32,
    /// Hash of the confirming block; `None` for mempool candidates.
    pub block_hash: Option<BlockHash>,
    /// Confirmation depth of the confirming block (informational; D5 schema
    /// reservation, reorg handling deferred). `0` for mempool candidates.
    pub confirmation_depth: u32,
    /// Spend material: the `TxOut`, the tweak `Scalar` and the optional
    /// `Label` a wallet needs to spend this output. `None` when the backend
    /// attests only the match itself (see
    /// [`crate::monitor::core::MatchedOutput::spend`]). The tweak scalar is
    /// sensitive spend material; it MAY cross the FRB (owner ruling D-C,
    /// same as `ScanResult` today).
    pub spend: Option<DiscoveredOutput>,
}

/// CM-R6 config/connect symmetry: every persisted still-unspent `Confirmed`
/// output must carry spend material — a spend-less event cannot be
/// re-subscribed on reconnect. The frigate adapter's subscription rebuild and
/// the facade's `FrigateConfig::validated` refuse with this SAME
/// `ChainError::Consistency` fact (one message, one fact).
///
/// # Errors
///
/// [`ChainError::Consistency`] naming the first spend-less output.
pub fn validate_confirmed_spend_material(events: &[OutputEvent]) -> Result<(), ChainError> {
    for event in events {
        if event.spend.is_none() {
            return Err(ChainError::Consistency {
                detail: format!(
                    "persisted Confirmed output {}:{} carries no spend material; it cannot be \
                     re-subscribed",
                    event.txid, event.vout
                ),
            });
        }
    }
    Ok(())
}

/// A spend of a tracked outpoint observed by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendEvent {
    /// The outpoint consumed.
    pub spent_outpoint: OutPoint,
    /// Transaction doing the spending.
    pub spent_by: Txid,
    /// Hash of the block containing the spend; `None` for mempool candidates.
    pub block_hash: Option<BlockHash>,
    /// Confirmation depth of the containing block (informational; D5).
    pub confirmation_depth: u32,
}

/// Backend-tagged extension variants riding on the unified surface (D1):
/// one FRB surface carries backend-specific payloads instead of one event
/// type per backend. Variants are facts about *how* data was obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendExtension {
    /// Native pull backend (blindbit). `cut_through` marks that this delta
    /// was served from a cut-through of the live tip rather than a full
    /// tweak-index scan (full index is reserved for birth/recovery sweeps).
    Blindbit { cut_through: bool },
    /// Push stream adapted down from the frigate scanner. `via_push_stream`
    /// is `false` when the item was served by the pull path (pull is truth).
    Frigate { via_push_stream: bool },
}

/// One event on the unified monitor stream. Ordering and semantics are pinned
/// by `spdk-core/src/monitor/CONTRACT.md` and mirrored as doc comments on the
/// inherent engine surfaces (DEGEN-3: [`crate::monitor::core::MonitorSession`]
/// and `FrigateMonitor` — there is no `ChainMonitor` trait).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorEvent {
    /// A discovery that is known but not yet confirmed (CM-R8 owner ruling
    /// 2026-12-31). Two shapes:
    ///
    /// - **Mempool (height-0) candidate**: `output.block_hash` is `None`,
    ///   `output.confirmation_depth == 0`, `height == 0`. Candidate only:
    ///   never a checkpoint, never a confirmation. Only emitted when the
    ///   backend declares
    ///   [`crate::monitor::capability::Capability::MempoolLeg`].
    /// - **Shallow mined discovery**: `output.block_hash` is `Some` and
    ///   `height` is the confirming height — a hash-attested MINED fact,
    ///   distinct from the mempool case, not yet spendable. It converts to
    ///   [`MonitorEvent::Confirmed`] at the confirmation depth through the
    ///   fold's existing depth buffer (`pending_confirms`/`drain_deep`).
    ///   Spendability is consumer policy (D6): this event is informational.
    Unconfirmed {
        /// The discovered output, spend material included (WI-1/D-C).
        output: OutputEvent,
        /// Height of the mined confirming block; `0` marks the mempool
        /// sentinel.
        height: u32,
    },
    /// An owned output reached confirmation depth in block `block_hash`.
    /// Emitted strictly before any [`MonitorEvent::Spent`] of the same
    /// output in the same block (Confirmed-before-Spent).
    Confirmed(OutputEvent),
    /// A tracked output was spent.
    Spent(SpendEvent),
    /// A reported fact of disconnection or terminal sweep/subscribe failure.
    /// Terminality is consumer policy (D6): the monitor never decides
    /// recovery; on reconnect the consumer re-sweeps from the checkpoint
    /// (push is an optimization, pull is truth).
    Disconnected(ChainError),
    /// Backend-tagged extension fact (D1 stream-integration point): the
    /// events that follow on the stream — until the next `Extension` fact —
    /// were obtained as described (push leg vs pull path, cut-through vs
    /// full index). One unified surface carries backend-specific payloads;
    /// no second FRB event surface exists.
    Extension(BackendExtension),
    /// The chain tip observed in the backend's own data path (D-E, WI-3
    /// header leg): emitted once with the connect-time tip observation and
    /// again on every later header notification. A same-height fact with a
    /// different hash is a reorg of the observed view — the backend's
    /// continuity check purges and re-derives (D5); the fact itself is
    /// reported, never silently resolved.
    Tip {
        /// Height of the observed best block.
        height: Height,
        /// Hash of the observed best block (D3 data-path observation).
        block_hash: BlockHash,
    },
    /// The fold committed a NEW resume point (consumer redesign): the deepest
    /// hash-observed height that is already `CONFIRMATION_DEPTH` deep — a
    /// block confirms when `tip - height + 1 >= CONFIRMATION_DEPTH`, so at
    /// the default depth of 6 and tip 906 the committed height is 901
    /// (`tip - 5`), never `tip - CONFIRMATION_DEPTH` (900, one block too far
    /// back) and never the shallow tip itself. The hash is the one attested
    /// in the backend's own data path for that height (D3). Fired exactly
    /// when the committed `(height, block_hash)` pair moves — during
    /// catch-up and live alike, capped behind a frigate queued-fetch height,
    /// and never on a regression. This — not [`MonitorEvent::Tip`] — is the
    /// fact the consumer persists and passes back on reconnect; `Tip` stays
    /// the observed best-block and reorg fact.
    Checkpoint {
        /// The committed height (deepest hash-observed height that is
        /// `CONFIRMATION_DEPTH` deep).
        height: Height,
        /// Hash observed in the backend's own data path at `height` (D3).
        block_hash: BlockHash,
    },
    /// The stream-opening capability declaration (consumer redesign): the
    /// consumer facade's ONE long-lived stream opens with this fact as its
    /// FIRST event, carrying the wrapped backend's REAL declared
    /// [`CapabilitySet`] (D2: capabilities are never faked). Backend and
    /// session streams are unchanged — the facade adds this fact at its
    /// stream boundary; the queryable `capabilities()` surface stays until
    /// the events-only API migration.
    Capabilities(CapabilitySet),
    /// The pull sweep reached the backend's reported completion (D-E, WI-3):
    /// the history fold is done and the stream is live. Emitted once per
    /// stream, after the last sweep-derived fact, before the live leg's
    /// opening `Extension` fact. A readiness FACT only — terminality and
    /// recovery stay consumer policy (D6).
    CaughtUp,
}

/// Emit the event sequence for one confirmed block, enforcing the
/// **Confirmed-before-Spent** rule of the shared contract.
///
/// `unconfirmed` lists the (txid, vout) pairs currently tracked as mempool
/// candidates. An output that is both confirmed and spent by `block` (a
/// same-block spend of a previously-unconfirmed output) yields its
/// `Confirmed` event immediately before its `Spent` event. Remaining
/// confirmed discoveries follow; spends of already-confirmed outputs emit
/// `Spent` only.
pub fn events_for_block(
    block: &crate::monitor::core::BlockDataBundle,
    unconfirmed: &[(Txid, u32)],
    spends_in_block: &[SpendEvent],
) -> Vec<MonitorEvent> {
    let mut events = Vec::new();
    let mut confirmed_emitted: Vec<(Txid, u32)> = Vec::new();

    for spend in spends_in_block {
        let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
        // Same-block spend of a previously-unconfirmed output: confirm first.
        if unconfirmed.contains(&key)
            && !confirmed_emitted.contains(&key)
            && block
                .matched_outputs
                .iter()
                .any(|m| (m.txid, m.vout) == key)
        {
            events.push(MonitorEvent::Confirmed(OutputEvent {
                txid: key.0,
                vout: key.1,
                block_hash: Some(block.block_hash),
                confirmation_depth: block.confirmation_depth,
                spend: block.matched_outputs.iter().find(|m| (m.txid, m.vout) == key).and_then(|m| m.spend.clone()),
            }));
            confirmed_emitted.push(key);
        }
        events.push(MonitorEvent::Spent(spend.clone()));
    }

    for matched in &block.matched_outputs {
        let key = (matched.txid, matched.vout);
        if !confirmed_emitted.contains(&key) {
            events.push(MonitorEvent::Confirmed(OutputEvent {
                txid: matched.txid,
                vout: matched.vout,
                block_hash: Some(block.block_hash),
                confirmation_depth: block.confirmation_depth,
                spend: matched.spend.clone(),
            }));
        }
    }

    events
}
