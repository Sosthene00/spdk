//! Adapter from the push-shaped [`crate::scanner::FrigateScanner`]
//! to the unified event stream of `spdk_core::monitor` (card G3, rulings
//! D1–D3).
//!
//! Layout:
//!
//! - [`FrigateAdapter`] is the pure, testable mapping core: it folds sweep
//!   discoveries and spend facts into [`MonitorEvent`]s while enforcing the
//!   shared contract (`spdk-core/src/monitor/CONTRACT.md`).
//! - [`FrigateMonitor`] implements [`ChainMonitor`] over a live
//!   [`FrigateClient`]. Its event stream is *driven*: the pull sweep and the
//!   push leg execute only while the consumer polls, no task is spawned, and
//!   dropping the stream cancels all I/O (D1 execution-model ruling — the
//!   lifecycle of the existing scanner is preserved, not its `tokio::spawn`).
//! - [`FrigateCore`] implements [`ChainMonitorCore`], the pull-shaped truth
//!   leg yielding [`BlockDataBundle`]s for a closed height range.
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
use std::ops::RangeInclusive;
use std::pin::Pin;

use crate::client::{FrigateClient, FrigateWorker};
use bitcoin::absolute::Height;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Txid};
use electrum_streaming_client::notification::{Notification, SpNotification};
use electrum_streaming_client::response::TxTweak;
use electrum_streaming_client::{ElectrumScriptHash, Event, request};
use futures::StreamExt as _;
use futures::lock::Mutex as AsyncMutex;
use futures::stream::{Stream, unfold};
use log::{info, warn};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::monitor::{
    BackendExtension, BlockDataBundle, CapabilitySet, ChainError, ChainMonitor, ChainMonitorCore,
    DepthBuffer, MatchedOutput, MonitorEvent, OutputEvent, SpendEvent, events_for_block,
    probe_chain_identity,
};
use spdk_core::scanner::DiscoveredOutput;

use chain_correctness::checkpoint::ChainCheckpoint;
use chain_correctness::continuity::{BlockLink, validate_continuity};
use chain_correctness::depth::CONFIRMATION_DEPTH;
use chain_correctness::error::ChainIntegrityError;
use chain_correctness::identity::ObservedChainIdentity;
use chain_correctness::owned::{
    OutputState, OwnedOutputRow, PurgePlan, partition_for_purge, plan_reorg_invalidation,
};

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
const MAX_TX_FETCH_FAILURES: u32 = 10;

/// A queued re-fetch: a `get_transaction` skipped below the failure budget
/// (N5), kept so the fetch is retried in-run instead of dropping the
/// transaction silently. `height` is the entry's confirming block height
/// (`0` = mempool candidate leg).
struct PendingFetch {
    tweak_key: PublicKey,
    height: u32,
}

/// One pull-sweep discovery batch handed to [`FrigateAdapter`] by the network
/// glue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepDiscovery {
    /// Block height; `0` marks a mempool (height-0) candidate batch.
    pub height: u32,
    /// Hash of the confirming block, fetched from the backend's own data path
    /// (never a bare external-URL height, D3/D4). `None` for mempool batches.
    pub block_hash: Option<BlockHash>,
    /// Discovered outputs with their spend material (WI-1/D-C): each entry
    /// is `(txid, vout, DiscoveredOutput)` — the spendable payload the
    /// emitted events carry.
    pub outputs: Vec<(Txid, u32, DiscoveredOutput)>,
}

/// A hash-attested discovery held inside the depth buffer (D5): it confirms
/// under its own hash once the observed tip makes it deep.
#[derive(Debug, Clone)]
struct PendingConfirm {
    txid: Txid,
    vout: u32,
    /// Spend material of the held discovery (WI-1/D-C); rides the buffer so
    /// the drained `Confirmed` is spendable.
    output: DiscoveredOutput,
    block_hash: BlockHash,
    height: u32,
}

/// Pure mapping core of the frigate adapter: folds backend facts into the
/// unified event stream while enforcing the shared contract. Holds no I/O.
#[derive(Debug, Clone)]
pub struct FrigateAdapter {
    checkpoint: (Height, BlockHash),
    /// Mempool candidates awaiting confirmation, in discovery order.
    unconfirmed: Vec<(Txid, u32)>,
    /// WI-4 (t2 parity): the spendable material of the mempool candidates in
    /// `unconfirmed`, so a history-inspection conversion can emit the
    /// candidate's payload without re-deriving it. Membership truth lives in
    /// `unconfirmed`; entries here are removed with it.
    unconfirmed_material: HashMap<(Txid, u32), DiscoveredOutput>,
    /// Already-confirmed discoveries (dedup across repeated history
    /// notifications: idempotent re-sweeps, no duplicate `Confirmed` events).
    confirmed_seen: HashSet<(Txid, u32)>,
    /// Block hashes observed per height from the backend's data path (D5):
    /// the continuity view every history batch is validated against.
    observed_blocks: BTreeMap<u32, BlockHash>,
    /// Owned output rows (D5 reserved schema): every confirmed discovery and
    /// derived spend with its `(block_hash, block_height)` anchor, so a hash
    /// discontinuity can purge exactly the dead rows.
    owned_rows: Vec<OwnedOutputRow>,
    /// D5 confirm rule: required depth (default
    /// `chain_correctness::depth::CONFIRMATION_DEPTH`, 6). Nothing confirms
    /// until it is this deep below the observed tip.
    depth: u32,
    /// D5 depth-buffer tip: the highest block height observed in the
    /// backend's own data path (history batches, headers, block bundles).
    depth_tip: u32,
    /// Hash-attested discoveries held inside the depth buffer, in discovery
    /// order. They confirm — under their own hash — on a later observed-tip
    /// advance or fold; nothing is committed for them while shallow.
    pending_confirms: Vec<PendingConfirm>,
    /// Shallow block bundles held whole (D5): their Confirmed and Spent
    /// facts drain together in ascending height order, so
    /// Confirmed-before-Spent survives the deferral.
    pending_blocks: Vec<(BlockDataBundle, Vec<SpendEvent>)>,
    /// D-G spend gate (N2): confirmed spends of outputs whose own
    /// confirmation is still held inside the depth buffer. They release —
    /// in hold order, appended after the output's `Confirmed` — on the
    /// fold that emits it; no `Spent` may precede its `Confirmed`.
    pending_spends: Vec<SpendEvent>,
}

impl FrigateAdapter {
    /// Bind the adapter to a checkpoint `(height, block_hash)` whose hash was
    /// seen in the backend's own data path (D3/D4). The D5 confirm rule runs
    /// at the default depth (6) over the observed tip.
    #[must_use]
    pub fn new(checkpoint: (Height, BlockHash)) -> Self {
        Self {
            checkpoint,
            unconfirmed: Vec::new(),
            unconfirmed_material: HashMap::new(),
            confirmed_seen: HashSet::new(),
            observed_blocks: BTreeMap::new(),
            owned_rows: Vec::new(),
            depth: CONFIRMATION_DEPTH,
            depth_tip: checkpoint.0.to_consensus_u32(),
            pending_confirms: Vec::new(),
            pending_blocks: Vec::new(),
            pending_spends: Vec::new(),
        }
    }

    /// Override the D5 confirm depth (regtest/fixtures). Depth 1 restores the
    /// pre-D5 fold semantics (a hash-attested batch confirms on fold);
    /// production paths keep the default of 6.
    #[must_use]
    pub const fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// D5 gate: does the block at `height` confirm under the depth buffer?
    /// Height 0 (mempool sentinel) never does.
    const fn confirms(&self, height: u32) -> bool {
        DepthBuffer::with_depth(self.depth_tip, self.depth).confirms(height)
    }

    /// Truthful confirmation count for a block at `height` against the
    /// observed tip (0 for the mempool sentinel).
    const fn depth_of(&self, height: u32) -> u32 {
        DepthBuffer::with_depth(self.depth_tip, self.depth).confirmations(height)
    }

    /// Observe a data-path height as the depth-buffer tip candidate (D5).
    /// Draining the held discoveries happens in the fold entry points, which
    /// surface the drained events.
    const fn note_height(&mut self, height: u32) {
        if height > self.depth_tip {
            self.depth_tip = height;
        }
    }

    /// Drain everything the observed tip has made deep: held block bundles
    /// first (ascending height), then held batch discoveries (ascending
    /// height, each confirming under its OWN hash with the truthful depth).
    fn drain_deep(&mut self) -> Vec<MonitorEvent> {
        let mut events = Vec::new();

        let mut drained_blocks = Vec::new();
        let mut still_shallow = Vec::new();
        for entry in std::mem::take(&mut self.pending_blocks) {
            if self.confirms(entry.0.height.to_consensus_u32()) {
                drained_blocks.push(entry);
            } else {
                still_shallow.push(entry);
            }
        }
        self.pending_blocks = still_shallow;
        drained_blocks.sort_by_key(|(block, _)| block.height);
        for (block, spends) in drained_blocks {
            events.extend(self.fold_block(&block, &spends));
        }

        let mut drained = std::mem::take(&mut self.pending_confirms);
        drained.sort_by_key(|pending| pending.height);
        for pending in drained {
            if !self.confirms(pending.height) {
                self.pending_confirms.push(pending);
                continue;
            }
            let key = (pending.txid, pending.vout);
            if !self.confirmed_seen.insert(key) {
                continue; // already confirmed via another delivery
            }
            if let Some(pos) = self.unconfirmed.iter().position(|&k| k == key) {
                self.unconfirmed.remove(pos);
                self.unconfirmed_material.remove(&key);
            }
            events.push(MonitorEvent::Confirmed(OutputEvent {
                txid: pending.txid,
                vout: pending.vout,
                block_hash: Some(pending.block_hash),
                confirmation_depth: self.depth_of(pending.height),
                spend: Some(pending.output),
            }));
            self.owned_rows.push(OwnedOutputRow {
                txid: pending.txid,
                vout: pending.vout,
                block_hash: pending.block_hash,
                block_height: pending.height,
                state: OutputState::Confirmed,
            });
            if let Ok(confirmed_height) = Height::from_consensus(pending.height)
                && confirmed_height > self.checkpoint.0
            {
                self.checkpoint = (confirmed_height, pending.block_hash);
            }
        }
        events
    }

    /// Last committed checkpoint. Only confirmed blocks with a backend-attested
    /// hash advance it; mempool candidates never do (D2/D3).
    #[must_use]
    pub const fn checkpoint(&self) -> (Height, BlockHash) {
        self.checkpoint
    }

    /// Fact factory (D6): a reported failure. Terminality is consumer policy —
    /// the adapter never retries and never decides recovery.
    #[must_use]
    pub const fn disconnected(err: ChainError) -> MonitorEvent {
        MonitorEvent::Disconnected(err)
    }

    /// Mempool candidates currently tracked (unconfirmed, awaiting a history
    /// sweep to confirm them).
    #[must_use]
    pub fn unconfirmed(&self) -> &[(Txid, u32)] {
        &self.unconfirmed
    }

    /// D5: validate one history batch's block against the observed chain and
    /// record it. The parent-hash continuity check runs per history batch
    /// ([`chain_correctness::continuity`]): a block whose parent is not the
    /// observed hash at `height - 1`, or a height re-observed with a
    /// DIFFERENT hash, forks the observed view there — the owned rows at and
    /// above the fork are purged ([`Self::invalidate_from`]) so the re-scan
    /// re-derives them. A fork at or below the checkpoint is a loud
    /// [`ChainIntegrityError::ReorgAcrossCheckpoint`] (the checkpoint itself
    /// is on the dead fork; recovery is consumer policy, never a silent
    /// rescan from 0 — D4).
    ///
    /// Scope limit: a height GAP between batches is not detectable from
    /// headers alone — the parent check runs only when `height - 1` was
    /// itself observed (a header at `h` honestly references a block the
    /// backend never surfaced); validation is exactly as strong as the
    /// backend's own data path allows.
    pub fn observe_block(&mut self, link: BlockLink) -> Result<(), ChainIntegrityError> {
        if let Some(&seen) = self.observed_blocks.get(&link.height) {
            if seen != link.hash {
                self.invalidate_from(link.height)?;
            }
        } else if link.height > 0
            && let Some(&prev_hash) = self.observed_blocks.get(&(link.height - 1))
        {
            let prev = BlockLink {
                height: link.height - 1,
                hash: prev_hash,
                parent_hash: prev_hash,
            };
            if validate_continuity(&prev, &link).is_err() {
                self.invalidate_from(link.height - 1)?;
            }
        }
        self.observed_blocks.insert(link.height, link.hash);
        // The header observation is also a depth-buffer tip candidate (D5):
        // heights without matching outputs still advance the observed tip.
        self.note_height(link.height);
        Ok(())
    }

    /// Record the backend's reported connect tip (WI-3 header leg): a D3
    /// data-path observation of `(height, hash)` that anchors later
    /// header-leg checkpoint commits. Unlike [`Self::observe_block`] it does
    /// NOT advance the depth tip: a tip that jumps the observed view (the
    /// monitor was offline) is re-derived by the sweep that follows it, and
    /// advancing depth on the jump would confirm un-re-derived heights
    /// prematurely (D5). A height re-reported with a DIFFERENT hash forks
    /// the observed view there ([`Self::invalidate_from`]).
    pub fn observe_tip(&mut self, height: u32, hash: BlockHash) -> Result<(), ChainIntegrityError> {
        if let Some(&seen) = self.observed_blocks.get(&height)
            && seen != hash
        {
            self.invalidate_from(height)?;
        }
        self.observed_blocks.insert(height, hash);
        Ok(())
    }

    /// N7/D-K header-leg checkpoint progress: commit the checkpoint onto the
    /// deepest OBSERVED height the current depth tip makes deep. The
    /// committed hash was observed in the backend's own data path (D3) — a
    /// header notification or the connect tip — and heights without this
    /// wallet's outputs commit too (D-K, the quiet-wallet case). Never
    /// regresses the checkpoint.
    fn commit_deep_observed(&mut self) {
        // confirms(h) ⟺ tip - h + 1 ≥ depth ⟺ h ≤ tip - (depth - 1): scan
        // the deep window downward for the deepest observed height that is
        // still ahead of the committed checkpoint.
        let Some(mut candidate) = self
            .depth_tip
            .checked_sub(self.depth.saturating_sub(1))
        else {
            return;
        };
        let committed = self.checkpoint.0.to_consensus_u32();
        while candidate > committed {
            if let Some(&hash) = self.observed_blocks.get(&candidate)
                && let Ok(height) = Height::from_consensus(candidate)
            {
                self.checkpoint = (height, hash);
                return;
            }
            candidate -= 1;
        }
    }

    /// D5: purge/invalidation pass over the owned-output rows from a fork
    /// height. Rows anchored at heights `>= fork_height` are purged
    /// ([`chain_correctness::owned::partition_for_purge`]) together with
    /// their stale block anchors (and the confirmed-seen memo entries of keys
    /// with no surviving row) so the re-scan re-derives them; the checkpoint
    /// survives
    /// ([`chain_correctness::owned::plan_reorg_invalidation`]). Purging only
    /// removes rows, so exactly-once dedupe on `(txid, vout)` stays intact.
    pub fn invalidate_from(&mut self, fork_height: u32) -> Result<(), ChainIntegrityError> {
        let checkpoint = ChainCheckpoint {
            height: self.checkpoint.0.to_consensus_u32(),
            block_hash: self.checkpoint.1,
        };
        let PurgePlan::PurgeAboveCheckpoint {
            purge_from_height, ..
        } = plan_reorg_invalidation(&checkpoint, fork_height)?;
        let (kept, purged) = partition_for_purge(&self.owned_rows, purge_from_height);
        let purged_keys: Vec<(Txid, u32)> = purged.iter().map(|r| (r.txid, r.vout)).collect();
        let kept_keys: HashSet<(Txid, u32)> = kept.iter().map(|r| (r.txid, r.vout)).collect();
        let kept_rows: Vec<OwnedOutputRow> = kept.into_iter().copied().collect();
        // Only a key with NO surviving row lost its confirmation anchor; the
        // re-scan then re-derives it. A key that still has a surviving row
        // (e.g. a purged Spent row above a surviving Confirmed row) keeps its
        // memo entry — its confirmation was never invalidated.
        for key in purged_keys {
            if !kept_keys.contains(&key) {
                self.confirmed_seen.remove(&key);
            }
        }
        self.owned_rows = kept_rows;
        self.observed_blocks
            .retain(|&height, _| height < purge_from_height);
        // Held (shallow) discoveries and bundles above the purge line die
        // with the old chain: they re-derive from the new chain on a later
        // fold and can only ever confirm under a post-fork hash (D5).
        self.pending_confirms
            .retain(|pending| pending.height < purge_from_height);
        self.pending_blocks
            .retain(|(block, _)| block.height.to_consensus_u32() < purge_from_height);
        // D5: the dead chain's tip dies with it — depth is measured against
        // the surviving chain (everything below the fork) until the new
        // chain grows past it. Without this clamp a shallow post-fork
        // re-delivery confirms prematurely against the pre-fork tip.
        self.depth_tip = self.depth_tip.min(purge_from_height.saturating_sub(1));
        Ok(())
    }

    /// D5: record a derived confirmed spend as an owned row anchored at the
    /// spend's confirming block, so a reorg of that block purges it.
    pub fn record_spend(&mut self, spend: &SpendEvent, spend_height: u32) {
        let Some(block_hash) = spend.block_hash else {
            return;
        };
        self.owned_rows.push(OwnedOutputRow {
            txid: spend.spent_outpoint.txid,
            vout: spend.spent_outpoint.vout,
            block_hash,
            block_height: spend_height,
            state: OutputState::Spent,
        });
    }

    /// Fold one history-sweep discovery batch (the startup sweep, a reconnect
    /// re-sweep, or a live silent-payments history delta — all are the
    /// backend's history-sweep surface, the only place an unconfirmed
    /// candidate may convert to a confirmation, CONTRACT rule 2).
    ///
    /// Height-0 batches emit [`MonitorEvent::Unconfirmed`] candidates only:
    /// never checkpoints, never confirmations (D2). Confirmed batches emit
    /// [`MonitorEvent::Confirmed`]; a confirmed height without a
    /// backend-attested hash reports a [`ChainError::SweepFailed`] fact and
    /// emits nothing for it (a confirmation without a hash can never commit,
    /// D3/D4). Discoveries below the checkpoint are already reflected in it
    /// and are never re-emitted; the checkpoint never regresses.
    pub fn on_sweep_discovery(&mut self, discovery: &SweepDiscovery) -> Vec<MonitorEvent> {
        if discovery.height == 0 {
            let mut events = Vec::with_capacity(discovery.outputs.len());
            for (txid, vout, output) in &discovery.outputs {
                if !self.unconfirmed.contains(&(*txid, *vout)) {
                    self.unconfirmed.push((*txid, *vout));
                    self.unconfirmed_material
                        .insert((*txid, *vout), output.clone());
                    events.push(MonitorEvent::Unconfirmed(OutputEvent {
                        txid: *txid,
                        vout: *vout,
                        block_hash: None,
                        confirmation_depth: 0,
                        spend: Some(output.clone()),
                    }));
                }
            }
            return events;
        }

        let Some(block_hash) = discovery.block_hash else {
            return vec![Self::disconnected(ChainError::SweepFailed {
                detail: format!(
                    "confirmed discovery at height {} has no backend-attested block hash",
                    discovery.height
                ),
            })];
        };
        let height = match Height::from_consensus(discovery.height) {
            Ok(height) => height,
            Err(e) => {
                return vec![Self::disconnected(ChainError::Consistency {
                    detail: format!(
                        "invalid block height {} from backend: {e}",
                        discovery.height
                    ),
                })];
            }
        };

        if height < self.checkpoint.0 {
            return Vec::new();
        }

        // The batch's block hash is a data-path attestation (D3/D4): the same
        // height re-observed with a DIFFERENT hash forks the chain there —
        // held pre-fork discoveries die with the old chain (D5) and a later
        // re-sweep re-derives them under the post-fork hash only.
        if let Some(&seen) = self.observed_blocks.get(&discovery.height)
            && seen != block_hash
            && let Err(e) = self.invalidate_from(discovery.height)
        {
            return vec![Self::disconnected(ChainError::Consistency {
                detail: e.to_string(),
            })];
        }
        self.observed_blocks.insert(discovery.height, block_hash);

        // D5 depth buffer: this batch's height is a tip candidate; anything
        // it makes deep drains first (older discoveries confirm before the
        // current batch's, ascending height).
        self.note_height(discovery.height);
        let mut events = self.drain_deep();
        let depth = self.depth_of(discovery.height);
        for (txid, vout, output) in &discovery.outputs {
            if !self.confirms(discovery.height) {
                // D5: held inside the depth buffer — nothing is committed
                // (no event, no row, no dedup memo, no checkpoint); a later
                // fold or re-sweep confirms it under this same hash once it
                // is deep. The spend material rides the buffer (WI-1/D-C).
                if !self.confirmed_seen.contains(&(*txid, *vout))
                    && !self
                        .pending_confirms
                        .iter()
                        .any(|pending| pending.txid == *txid && pending.vout == *vout)
                {
                    self.pending_confirms.push(PendingConfirm {
                        txid: *txid,
                        vout: *vout,
                        block_hash,
                        height: discovery.height,
                        output: output.clone(),
                    });
                }
                continue;
            }
            if !self.confirmed_seen.insert((*txid, *vout)) {
                continue;
            }
            // Unconfirmed→Confirmed conversion happens ONLY here, inside a
            // history-sweep fold (CONTRACT rule 2); the candidate is drained.
            if let Some(pos) = self.unconfirmed.iter().position(|&key| key == (*txid, *vout)) {
                self.unconfirmed.remove(pos);
                self.unconfirmed_material.remove(&(*txid, *vout));
            }
            events.push(MonitorEvent::Confirmed(OutputEvent {
                txid: *txid,
                vout: *vout,
                block_hash: Some(block_hash),
                confirmation_depth: depth,
                spend: Some(output.clone()),
            }));
            // D5 reserved schema: anchor the row at its confirming block.
            self.owned_rows.push(OwnedOutputRow {
                txid: *txid,
                vout: *vout,
                block_hash,
                block_height: discovery.height,
                state: OutputState::Confirmed,
            });
        }

        // The checkpoint only ever commits onto a DEEP height (D5): a
        // shallow tip block stays uncommitted so the re-sweep re-derives
        // everything the depth buffer still holds.
        if height > self.checkpoint.0 && self.confirms(discovery.height) {
            self.checkpoint = (height, block_hash);
        }
        // D-G: spends held behind this fold's confirmations release now,
        // appended after them (Confirmed-before-Spent across the gate).
        self.release_held_spends(&mut events);
        events
    }

    /// Map one confirmed pull-leg block (a [`BlockDataBundle`] from
    /// [`ChainMonitorCore::block_data_stream`]) plus its confirmed spend facts
    /// onto the unified stream, delegating the shared Confirmed-before-Spent
    /// ordering to [`events_for_block`] (fixture semantics preserved:
    /// same-block spend of an unconfirmed output confirms first; the dual
    /// outpoints of a same-script sweep arrive as the COMPLETE outpoint set in
    /// `spends`).
    ///
    /// D5: a bundle inside the depth buffer of the observed tip is held
    /// WHOLE (its Confirmed and Spent facts together, so the ordering
    /// invariant survives the deferral) and folds once the observed tip makes
    /// it deep — earlier-held bundles drain first, ascending height.
    pub fn on_confirmed_block(
        &mut self,
        block: &BlockDataBundle,
        spends: &[SpendEvent],
    ) -> Vec<MonitorEvent> {
        if block.height < self.checkpoint.0 {
            return Vec::new();
        }

        self.note_height(block.height.to_consensus_u32());
        let mut events = self.drain_deep();
        if self.confirms(block.height.to_consensus_u32()) {
            events.extend(self.fold_block(block, spends));
        } else {
            self.pending_blocks.push((block.clone(), spends.to_vec()));
        }
        // D-G: spends held behind this fold's confirmations release now,
        // appended after them (Confirmed-before-Spent across the gate).
        self.release_held_spends(&mut events);
        events
    }

    /// Fold one depth-passed block bundle + its confirmed spend facts onto
    /// events and state. The emitted `Confirmed` events carry the adapter's
    /// own truthful depth (the backend's bundle field is informational).
    fn fold_block(&mut self, block: &BlockDataBundle, spends: &[SpendEvent]) -> Vec<MonitorEvent> {
        let events = events_for_block(block, &self.unconfirmed, spends);
        let depth = self.depth_of(block.height.to_consensus_u32());
        let events = events
            .into_iter()
            .map(|event| match event {
                MonitorEvent::Confirmed(mut output) => {
                    output.confirmation_depth = depth;
                    MonitorEvent::Confirmed(output)
                }
                other => other,
            })
            .collect::<Vec<_>>();
        for event in &events {
            match event {
                MonitorEvent::Confirmed(output) => {
                    self.confirmed_seen.insert((output.txid, output.vout));
                    if let Some(pos) = self
                        .unconfirmed
                        .iter()
                        .position(|&key| key == (output.txid, output.vout))
                    {
                        self.unconfirmed.remove(pos);
                        self.unconfirmed_material.remove(&(output.txid, output.vout));
                    }
                    // D5 reserved schema: anchor the row at its block.
                    self.owned_rows.push(OwnedOutputRow {
                        txid: output.txid,
                        vout: output.vout,
                        block_hash: block.block_hash,
                        block_height: block.height.to_consensus_u32(),
                        state: OutputState::Confirmed,
                    });
                }
                MonitorEvent::Spent(spent) => {
                    // D5: the spend row anchors at the spend's block, so a
                    // reorg of that block purges and re-derives it.
                    self.owned_rows.push(OwnedOutputRow {
                        txid: spent.spent_outpoint.txid,
                        vout: spent.spent_outpoint.vout,
                        block_hash: block.block_hash,
                        block_height: block.height.to_consensus_u32(),
                        state: OutputState::Spent,
                    });
                }
                _ => {}
            }
        }
        // Deep fold only (the caller gates on the depth buffer): the
        // checkpoint commits onto this height.
        if block.height > self.checkpoint.0 {
            self.checkpoint = (block.height, block.block_hash);
        }
        events
    }

    /// WI-4 (t2 parity): does `txid` carry an OWNED mempool candidate?
    #[must_use]
    pub fn has_unconfirmed_candidate(&self, txid: Txid) -> bool {
        self.unconfirmed.iter().any(|&(candidate, _)| candidate == txid)
    }

    /// WI-4 (t2 parity): a script-history inspection found `txid` — an OWNED
    /// mempool candidate — confirmed at `height` under the backend-attested
    /// `block_hash` (the tx confirmed between the subscribe response and the
    /// inspection). Converts EVERY candidate vout of the tx (the dual-
    /// outpoint shape converts whole) through the same D5 depth gate as the
    /// discovery fold: a deep conversion emits `Confirmed` (the
    /// unconfirmed→confirmed conversion happens only on a history-sweep
    /// surface, CONTRACT rule 2); a shallow one is held with the buffer and
    /// releases once the observed tip makes it deep. Never moves the
    /// checkpoint backward: a candidate confirming below the checkpoint still
    /// converts (the consumer never received its `Confirmed`), it just does
    /// not re-commit the height.
    pub fn on_candidate_confirmation(
        &mut self,
        txid: Txid,
        height: u32,
        block_hash: BlockHash,
    ) -> Vec<MonitorEvent> {
        let candidates: Vec<(u32, DiscoveredOutput)> = self
            .unconfirmed
            .iter()
            .filter(|&&(candidate, _)| candidate == txid)
            .filter_map(|&(_, vout)| {
                self.unconfirmed_material
                    .get(&(txid, vout))
                    .map(|output| (vout, output.clone()))
            })
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        self.note_height(height);
        let mut events = self.drain_deep();
        let depth = self.depth_of(height);
        for (vout, output) in candidates {
            if !self.confirms(height) {
                // D5: held inside the depth buffer — the conversion releases
                // once deep (its material rides the buffer).
                if !self.confirmed_seen.contains(&(txid, vout))
                    && !self
                        .pending_confirms
                        .iter()
                        .any(|pending| pending.txid == txid && pending.vout == vout)
                {
                    self.pending_confirms.push(PendingConfirm {
                        txid,
                        vout,
                        output,
                        block_hash,
                        height,
                    });
                }
                continue;
            }
            if !self.confirmed_seen.insert((txid, vout)) {
                continue;
            }
            if let Some(pos) = self.unconfirmed.iter().position(|&key| key == (txid, vout)) {
                self.unconfirmed.remove(pos);
                self.unconfirmed_material.remove(&(txid, vout));
            }
            events.push(MonitorEvent::Confirmed(OutputEvent {
                txid,
                vout,
                block_hash: Some(block_hash),
                confirmation_depth: depth,
                spend: Some(output),
            }));
            // D5 reserved schema: anchor the row at its confirming block.
            self.owned_rows.push(OwnedOutputRow {
                txid,
                vout,
                block_hash,
                block_height: height,
                state: OutputState::Confirmed,
            });
        }
        // D-G: spends held behind this fold's conversions release now,
        // appended after them (Confirmed-before-Spent across the gate).
        self.release_held_spends(&mut events);
        events
    }

    /// Map confirmed spend facts observed on the push leg (script-hash
    /// monitoring) onto the stream. D-G depth gate (N2): a spend of an
    /// output whose confirmation is still held inside the depth buffer is
    /// held WITH the output — no `Spent` may precede its `Confirmed` — and
    /// releases (in hold order) right after the fold that emits it. A spend
    /// of an already-confirmed or untracked output releases immediately.
    /// The glue passes only *confirmed* spends — mempool spends never
    /// convert a candidate (CONTRACT rule 2) — and checks the COMPLETE
    /// tracked outpoint set per script.
    pub fn on_spends(&mut self, spends: Vec<SpendEvent>) -> Vec<MonitorEvent> {
        let mut events = Vec::new();
        for spend in spends {
            let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
            if self.output_held(&key) {
                self.pending_spends.push(spend);
                continue;
            }
            events.push(MonitorEvent::Spent(spend));
        }
        self.release_held_spends(&mut events);
        events
    }

    /// D-G: is the output's confirmation still held inside the depth buffer
    /// (a shallow history batch, a whole held block bundle, or an
    /// unconfirmed mempool candidate)? An already-confirmed output is never
    /// held.
    fn output_held(&self, key: &(Txid, u32)) -> bool {
        if self.confirmed_seen.contains(key) {
            return false;
        }
        self.unconfirmed.contains(key)
            || self
                .pending_confirms
                .iter()
                .any(|pending| pending.txid == key.0 && pending.vout == key.1)
            || self.pending_blocks.iter().any(|(block, _)| {
                block
                    .matched_outputs
                    .iter()
                    .any(|output| output.txid == key.0 && output.vout == key.1)
            })
    }

    /// Release held spends whose output's `Confirmed` has been emitted,
    /// preserving hold order, appended after `events` — Confirmed-before-
    /// Spent survives the gate. Called on every fold entry point and after
    /// [`Self::on_spends`].
    fn release_held_spends(&mut self, events: &mut Vec<MonitorEvent>) {
        let held = std::mem::take(&mut self.pending_spends);
        if held.is_empty() {
            return;
        }
        let mut still_held = Vec::new();
        for spend in held {
            let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
            if self.confirmed_seen.contains(&key) {
                events.push(MonitorEvent::Spent(spend));
            } else {
                still_held.push(spend);
            }
        }
        self.pending_spends = still_held;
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
    /// counterpart of the scanner's `previous_outputs` (WI-4). Kept on the
    /// monitor across streams and grown by every stream's discoveries; a
    /// consumer reconnecting from a checkpoint passes the persisted set back
    /// to [`FrigateMonitor::connect`] so outputs confirmed below the
    /// checkpoint are re-subscribed and their history re-swept — their
    /// offline spends surface as `Spent` after the reconnect (N4).
    tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
    adapter: FrigateAdapter,
    swept: bool,
}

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
    /// cross-check the capability stays undeclared. A resume from a committed
    /// checkpoint is this same connect path (the consumer re-connects and
    /// re-sweeps from [`ChainMonitor::checkpoint`], D6).
    ///
    /// `tracked_outputs` (WI-4) is the counterpart of the scanner's
    /// `previous_outputs`: the outputs (script → outpoints) of earlier runs
    /// of this wallet. They are re-subscribed at stream start and their
    /// history swept once — frigate reports a script's pre-existing history
    /// only in the subscribe response and does not re-notify it, so this is
    /// the only chance to detect spends that happened while the wallet was
    /// offline (N4). Consumers persist [`FrigateMonitor::tracked_outputs`]
    /// across restarts and pass it back here.
    // Mirrors the scanner's `new()` signature: the tracked-output set rides
    // `connect` like the checkpoint does (WI-4).
    #[expect(clippy::too_many_arguments)]
    pub async fn connect(
        host_url: String,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        labels: Option<Vec<u32>>,
        tracked_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
        checkpoint: (Height, BlockHash),
        expected_network: Network,
        cross_check: Option<&BitcoindRpc>,
    ) -> Result<Self, ChainError> {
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

    /// The tracked outputs (script → outpoints) accumulated by this monitor
    /// across its streams (WI-4): persist them and pass them back to
    /// [`FrigateMonitor::connect`] when reconnecting from a checkpoint, so
    /// outputs confirmed below the checkpoint keep reporting spends (N4).
    #[must_use]
    pub const fn tracked_outputs(&self) -> &HashMap<ScriptBuf, HashSet<OutPoint>> {
        &self.tracked_outputs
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
            retry_fetches: HashMap::new(),
            deferred_headers: Vec::new(),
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
    /// WI-4: the monitor-owned persistent tracked set (script → outpoints),
    /// shared `&mut` with the stream: every stream's discoveries accumulate
    /// here, so the next stream (or a restart via
    /// [`FrigateMonitor::tracked_outputs`]) re-subscribes and re-sweeps them.
    tracked_outputs: &'a mut HashMap<ScriptBuf, HashSet<OutPoint>>,
    /// Fresh per stream BY DESIGN (CONTRACT rule 5): every reconnect re-sweep
    /// re-derives spend facts from pull; cross-stream dedup is consumer
    /// policy (rule 8). Do not hoist this into the monitor. The value is the
    /// confirmation height the txid was inspected AT (D5 reorg anchor): a
    /// re-inspection that observes the same txid at a DIFFERENT height is a
    /// reorg and must re-derive, never memo-skip.
    inspected_txids: HashMap<ElectrumScriptHash, HashMap<Txid, u32>>,
    /// Transactions whose fetch was skipped below the failure budget (N5),
    /// queued for in-run re-request: a skip must not be final. Keyed by
    /// txid; `PendingFetch::height` is the entry's confirming block (0 =
    /// mempool leg).
    retry_fetches: HashMap<Txid, PendingFetch>,
    /// WI-3: header notifications that raced the pull sweep, deferred to the
    /// live leg — the sweep's facts (and `CaughtUp`) precede them, and the
    /// sweep's folds are not interleaved with tip advances it re-derives.
    deferred_headers: Vec<(u32, bitcoin::block::Header)>,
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
                Ok(()) => {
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
    let discovered = match process_outputs(
        &full_tx.tx,
        &state.b_scan,
        &state.sp_receiver,
        &tweak_key,
    ) {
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
    .await?;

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

/// Subscribe from `checkpoint().height` and fold history notifications
/// until the backend reports progress `1.0`. Runs on startup AND on every
/// reconnect (push is an optimization, pull is truth).
async fn run_sweep(
    state: &mut EventStream<'_>,
    driver: &mut FrigateWorker,
) -> Result<(), MonitorEvent> {
    // WI-3 header leg: subscribe to headers at every stream open. The tip
    // report is a D3 data-path observation — its hash anchors later
    // header-leg checkpoint commits — and the `Tip` fact (D-E) opens the
    // stream's facts. The reported tip does NOT advance the depth tip: a
    // tip that jumps the observed view (the monitor was offline) is
    // re-derived by this very sweep, and advancing depth on the jump would
    // confirm un-re-derived heights prematurely (D5).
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
            detail: format!("connect-tip continuity check failed at height {}: {e}", tip.height),
        }));
    }
    state.pending.push_back(MonitorEvent::Tip {
        height: tip_height,
        block_hash: tip_hash,
    });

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

    // WI-4: re-subscribe the outputs tracked from earlier runs/streams right
    // after the silent-payments subscribe (the scanner's `previous_outputs`
    // contract): they join `tracked_scripts`, so the end-of-sweep history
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

    loop {
        match drive(driver, state.client.events.next())
            .await
            .map_err(|err| io_lost(&err))?
        {
            Some(Event::Notification(Notification::SpSubscribe(notification))) => {
                fold_history(state, driver, &notification.history).await?;
                if notification.progress >= 1.0 {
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
                    // D-E (WI-3): the sweep ended — the history fold is done
                    // and the stream is live. `CaughtUp` is a readiness FACT
                    // after the last sweep-derived fact, before the live
                    // leg's opening `Extension` fact; terminality and
                    // recovery stay consumer policy (D6).
                    state.pending.push_back(MonitorEvent::CaughtUp);
                    return Ok(());
                }
            }
            Some(Event::Notification(Notification::Header(header))) => {
                // WI-3: a header notification that races the sweep is
                // deferred to the live leg — the sweep's own facts (and
                // `CaughtUp`) must precede every live-leg header fact, and
                // the sweep's folds must not be interleaved with tip
                // advances they are about to re-derive.
                state
                    .deferred_headers
                    .push((header.height(), *header.header()));
            }
            Some(_) => {}
            None => {
                return Err(FrigateAdapter::disconnected(ChainError::ConnectionLost {
                    detail: "event stream closed during the pull sweep".to_owned(),
                }));
            }
        }
    }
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
        let drained = state.adapter.drain_deep();
        state.pending.extend(drained);
        state.adapter.commit_deep_observed();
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

        let full_tx = drive(driver, state.client.get_transaction(txid))
            .await
            .map_err(|err| io_lost(&err))?
            .map_err(|e| {
                FrigateAdapter::disconnected(ChainError::FetchFailed {
                    detail: format!("transaction {txid} fetch failed: {e}"),
                })
            })?;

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
            continue;
        }

        let block_hash = observe_history_block(state, driver, confirmed_at).await?;

        for previous_output in spend_inputs {
            let spend = SpendEvent {
                spent_outpoint: previous_output,
                spent_by: txid,
                block_hash: Some(block_hash),
                // Real depth (N2): the spend's block measured against the
                // observed tip — never a hardcoded 1.
                confirmation_depth: state.adapter.depth_of(confirmed_at),
            };
            // D5: anchor the spend row at its block so a reorg of that
            // block purges and re-derives it.
            state.adapter.record_spend(&spend, confirmed_at);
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
    }

    Ok(spends)
}

/// Pull-shaped core leg for frigate (the "truth" leg, D2): yields
/// [`BlockDataBundle`]s for a closed height range by subscribing from the
/// range start and folding the returned history, one ascending height per
/// item. Failures surface as `Err(ChainError)` items on the stream and end it
/// — never swallowed (D6). `matched_inputs` is empty: frigate observes spends
/// through script-hash monitoring, not block scans; spends ride the
/// [`ChainMonitor`] surface as [`MonitorEvent::Spent`]. Height-0 entries are
/// excluded from bundles: candidates ride the [`ChainMonitor`] surface as
/// [`MonitorEvent::Unconfirmed`] (D2).
pub struct FrigateCore {
    client: AsyncMutex<FrigateClient>,
    driver: AsyncMutex<FrigateWorker>,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    caps: CapabilitySet,
}

impl FrigateCore {
    /// Connect to the frigate electrum backend.
    pub async fn connect(
        host_url: String,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        labels: Option<Vec<u32>>,
    ) -> Result<Self, ChainError> {
        let (client, driver) = connect_client(&host_url).await?;
        Ok(Self {
            client: AsyncMutex::new(client),
            driver: AsyncMutex::new(driver),
            b_scan,
            sp_receiver,
            labels,
            caps: frigate_capabilities(),
        })
    }
}

impl ChainMonitorCore for FrigateCore {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let state = CoreStream {
            client: &self.client,
            driver: &self.driver,
            b_scan: self.b_scan,
            sp_receiver: self.sp_receiver.clone(),
            labels: self.labels.clone(),
            start: *range.start(),
            end: *range.end(),
            subscribed: false,
            pending: VecDeque::new(),
            done: false,
        };
        Box::pin(unfold(state, |mut state| async move {
            let item = next_bundle(&mut state).await;
            item.map(|bundle| (bundle, state))
        }))
    }
}

struct CoreStream<'a> {
    client: &'a AsyncMutex<FrigateClient>,
    driver: &'a AsyncMutex<FrigateWorker>,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    start: Height,
    end: Height,
    subscribed: bool,
    pending: VecDeque<Result<BlockDataBundle, ChainError>>,
    done: bool,
}

/// Drive the core pull stream one step: subscribe on first poll, fold history
/// into per-height bundles, stop after `range.end()`.
async fn next_bundle(state: &mut CoreStream<'_>) -> Option<Result<BlockDataBundle, ChainError>> {
    loop {
        if let Some(item) = state.pending.pop_front() {
            if item.is_err() {
                // Fail-fast: an error fact ends the pull stream (D6).
                state.done = true;
            }
            return Some(item);
        }
        if state.done {
            return None;
        }
        match pull_history(state).await {
            Ok(true) => {}
            Ok(false) => state.done = true,
            Err(fact) => {
                state.pending.push_back(Err(fact));
            }
        }
    }
}

/// Subscribe from the range start and queue one bundle per confirmed height
/// bucket. Returns `Ok(false)` once the sweep reached progress `1.0`.
async fn pull_history(state: &mut CoreStream<'_>) -> Result<bool, ChainError> {
    let client_mutex = state.client;
    let driver_mutex = state.driver;
    let mut client = client_mutex.lock().await;
    let mut driver = driver_mutex.lock().await;
    if !state.subscribed {
        let subscribe_params = request::SpSubscribe {
            scan_priv_key: state.b_scan,
            spend_pub_key: state.sp_receiver.receiving_code().m_pubkey(),
            start: Some(request::SpSubscribeStart::Point(
                state.start.to_consensus_u32().into(),
            )),
            labels: state.labels.clone(),
        };
        if let Err(e) = drive(&mut driver, client.subscribe(subscribe_params))
            .await
            .map_err(|err| io_chain(&err))?
        {
            return Err(ChainError::SubscribeFailed {
                detail: format!("silent-payments subscribe failed: {e}"),
            });
        }
        state.subscribed = true;
    }

    loop {
        match drive(&mut driver, client.events.next())
            .await
            .map_err(|err| io_chain(&err))?
        {
            Some(Event::Notification(Notification::SpSubscribe(notification))) => {
                if !enqueue_core_history(state, &mut client, &mut driver, notification).await? {
                    return Ok(false);
                }
            }
            Some(_) => {}
            None => {
                return Err(ChainError::ConnectionLost {
                    detail: "event stream closed during the pull sweep".to_owned(),
                });
            }
        }
    }
}

/// Queue one [`BlockDataBundle`] per confirmed height in `notification`.
///
/// `Ok(false)` means the sweep is finished (progress `1.0`, or the range end
/// was reached). Height-0 entries are skipped: candidates ride the
/// [`ChainMonitor`] surface.
async fn enqueue_core_history(
    state: &mut CoreStream<'_>,
    client: &mut FrigateClient,
    driver: &mut FrigateWorker,
    notification: SpNotification,
) -> Result<bool, ChainError> {
    let mut by_height: BTreeMap<u32, Vec<TxTweak>> = BTreeMap::new();
    for entry in notification.history {
        if entry.height == 0 {
            continue;
        }
        by_height.entry(entry.height).or_default().push(entry);
    }

    for (height, entries) in by_height {
        let height = Height::from_consensus(height).map_err(|e| ChainError::Consistency {
            detail: format!("invalid block height from backend: {e}"),
        })?;
        let header = drive(driver, client.get_block_header(height.to_consensus_u32()))
            .await
            .map_err(|err| io_chain(&err))?
            .map_err(|e| ChainError::SweepFailed {
                detail: format!("block header fetch at height {height} failed: {e}"),
            })?;
        let block_hash = header.header.block_hash();

        let mut tweaks = Vec::new();
        let mut matched_outputs = Vec::new();
        for entry in &entries {
            tweaks.push(entry.tweak_key);
            let full_tx = match drive(driver, client.get_transaction(entry.tx_hash)).await {
                Err(e) => return Err(io_chain(&e)),
                Ok(Ok(full_tx)) => full_tx,
                Ok(Err(e)) => {
                    // Existing scanner fixture semantics: skip the transaction,
                    // keep the sweep moving.
                    warn!(
                        "Skipping transaction {} after fetch failure: {e}",
                        entry.tx_hash
                    );
                    continue;
                }
            };
            let discovered = match process_outputs(
                &full_tx.tx,
                &state.b_scan,
                &state.sp_receiver,
                &entry.tweak_key,
            ) {
                Ok(discovered) => discovered,
                Err(e) => {
                    warn!("Skipping malformed transaction {}: {e}", entry.tx_hash);
                    continue;
                }
            };
            for (outpoint, output) in discovered {
                matched_outputs.push(MatchedOutput {
                    txid: outpoint.txid,
                    vout: outpoint.vout,
                    // WI-1/D-C: the real spend material flows through — no
                    // `PublicKey` conversion that loses the spendable scalar.
                    spend: Some(output),
                });
            }
        }

        state.pending.push_back(Ok(BlockDataBundle {
            height,
            block_hash,
            tweaks,
            matched_outputs,
            matched_inputs: Vec::new(),
            confirmation_depth: 1,
        }));
        if height >= state.end {
            return Ok(false);
        }
    }

    Ok(notification.progress < 1.0)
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
async fn drive<T>(driver: &mut FrigateWorker, fut: impl Future<Output = T>) -> std::io::Result<T> {
    FrigateClient::drive_worker(driver, fut).await
}

fn io_lost(err: &std::io::Error) -> MonitorEvent {
    FrigateAdapter::disconnected(ChainError::ConnectionLost {
        detail: format!("electrum connection ended: {err}"),
    })
}

fn io_chain(err: &std::io::Error) -> ChainError {
    ChainError::ConnectionLost {
        detail: format!("electrum connection ended: {err}"),
    }
}

/// Track discovered outpoints and subscribe each new script once.
///
/// The scanner's `subscribe_outputs` also sweeps history into `FrigateEvent`s.
/// This monitor has its own tracking map and reports spends on the unified
/// stream, so it only needs the subscribe half of that function. The
/// outpoints accumulate into BOTH maps: the per-stream working set
/// (`tracked_scripts`, hash-keyed, what the spend/inspection paths consult)
/// and the monitor-owned persistent set (`tracked_outputs`, WI-4) that
/// survives the stream.
///
/// Mempool candidates subscribe too (WI-4/t2 parity): frigate does not
/// re-notify a mempool tx at confirmation, so only the script's history
/// surface can convert the candidate later. A refused subscription is
/// terminal (t4 parity): the script's pre-existing history rides only the
/// subscribe response, so the script is unrecoverable on this stream.
async fn subscribe_outputs(
    client: &FrigateClient,
    driver: &mut FrigateWorker,
    tracked_scripts: &mut HashMap<ElectrumScriptHash, HashSet<OutPoint>>,
    tracked_outputs: &mut HashMap<ScriptBuf, HashSet<OutPoint>>,
    discovered_outputs: &HashMap<OutPoint, DiscoveredOutput>,
) -> Result<(), MonitorEvent> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use spdk_core::monitor::{Capability, MatchedInput, MatchedOutput};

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
        assert_eq!(events.len(), 2, "one Confirmed per discovered outpoint");
        for (idx, event) in events.iter().enumerate() {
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
            adapter.on_sweep_discovery(&discovery(4, Some(hash(4)), vec![(txid(2), 0, discovered())])),
            []
        );
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)), "no regression");

        // Re-delivered history is idempotent (no duplicate Confirmed).
        assert_eq!(
            adapter.on_sweep_discovery(&discovery(5, Some(hash(5)), vec![(txid(1), 0, discovered())])),
            []
        );

        // A confirmed height without a backend-attested hash reports a fact
        // and emits nothing (D3/D4).
        let events = adapter.on_sweep_discovery(&discovery(6, None, vec![(txid(3), 0, discovered())]));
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
            adapter.on_sweep_discovery(&discovery(4, Some(hash(4)), vec![(txid(1), 0, discovered())])),
            []
        );
        assert_eq!(adapter.checkpoint(), (h(5), hash(5)));

        let events = adapter.on_sweep_discovery(&discovery(5, Some(hash(5)), vec![(txid(2), 0, discovered())]));
        assert!(matches!(
            &events[0],
            MonitorEvent::Confirmed(output) if output.txid == txid(2) && output.block_hash == Some(hash(5))
        ));

        let events = adapter.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(3), 0, discovered())]));
        assert!(matches!(
            &events[0],
            MonitorEvent::Confirmed(output) if output.txid == txid(3) && output.block_hash == Some(hash(6))
        ));
        assert_eq!(adapter.checkpoint(), (h(6), hash(6)));
    }

    /// Height-0 confinement (D2): mempool discoveries are candidates ONLY —
    /// Unconfirmed events, never checkpoints, never confirmations — and the
    /// unconfirmed→confirmed conversion happens exclusively in a history
    /// sweep, in that order.
    #[test]
    fn height0_discoveries_are_candidates_only() {
        let mut adapter = FrigateAdapter::new((h(1), hash(1))).with_confirm_depth(1);

        let events =
            adapter.on_sweep_discovery(&discovery(
                0,
                None,
                vec![(txid(1), 0, discovered()), (txid(1), 0, discovered())],
            ));
        assert_eq!(events.len(), 1, "duplicate candidate deduped");
        match &events[0] {
            MonitorEvent::Unconfirmed(output) => {
                assert_eq!(output.txid, txid(1));
                assert_eq!(output.block_hash, None);
                assert_eq!(output.confirmation_depth, 0);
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
        let events = adapter.on_sweep_discovery(&discovery(2, Some(hash(2)), vec![(txid(1), 0, discovered())]));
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

        let events = adapter.on_confirmed_block(&blk, &spends);
        assert_eq!(events.len(), 2, "one Confirmed + one Spent");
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

        let events = adapter.on_confirmed_block(&blk, &spends);
        assert_eq!(events.len(), 4, "two Spent + two Confirmed");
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
        let events = adapter.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(events.len(), 1);
        adapter.record_spend(&spend(1, 0, 2, 7), 7);
        assert_eq!(adapter.owned_rows.len(), 2);

        // Fork at 7: the spend row is purged, the confirmed row survives.
        adapter
            .invalidate_from(7)
            .expect("fork above checkpoint purges");
        assert_eq!(adapter.owned_rows.len(), 1);
        assert_eq!(adapter.owned_rows[0].state, OutputState::Confirmed);
        assert!(adapter.confirmed_seen.contains(&(txid(1), 0)));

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
        assert_eq!(adapter.owned_rows, []);
        assert_eq!(adapter.observed_blocks.get(&6), Some(&hash(9)));
        // The stale anchor above the fork is gone with the old chain.
        assert!(!adapter.observed_blocks.contains_key(&7));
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
        let events =
            adapter.on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));
        assert!(
            events.is_empty(),
            "shallow discovery must be held, got {events:?}"
        );
        assert_eq!(
            adapter.checkpoint(),
            (h(0), hash(0)),
            "the checkpoint never commits onto a shallow height"
        );
        assert!(
            adapter.owned_rows.is_empty(),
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
        let events =
            adapter.on_sweep_discovery(&discovery(105, Some(hash(105)), vec![(txid(2), 0, discovered())]));
        assert_eq!(
            events.len(),
            1,
            "only the now-deep discovery confirms, got {events:?}"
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
        assert_eq!(
            adapter.checkpoint(),
            (h(100), hash(100)),
            "checkpoint = deepest deep block, never the shallow tip"
        );

        // The tip-block discovery is itself shallow: held (dedup of the
        // already-confirmed key is separate from the hold queue).
        let events =
            adapter.on_sweep_discovery(&discovery(105, Some(hash(105)), vec![(txid(2), 0, discovered())]));
        assert!(events.is_empty(), "tip-block discovery stays held");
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
        assert!(
            adapter.on_confirmed_block(&blk100, &[]).is_empty(),
            "shallow bundle held whole"
        );
        assert!(
            adapter.owned_rows.is_empty(),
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
        let events = adapter.on_confirmed_block(&blk105, &[]);
        assert_eq!(
            events.len(),
            1,
            "held bundle drains at the depth boundary, got {events:?}"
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

        // Shallow at tip 6: held.
        assert!(
            adapter
                .on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]))
                .is_empty()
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
        let events = adapter.on_sweep_discovery(&discovery(6, Some(hash(9)), vec![(txid(1), 0, discovered())]));
        assert_eq!(
            events.len(),
            1,
            "re-derived on the new chain, got {events:?}"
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
        // Held at the live tip (1 conf < 6).
        assert!(
            adapter
                .on_sweep_discovery(&discovery(11, Some(hash(11)), vec![(txid(1), 0, discovered())]))
                .is_empty()
        );
        // Tip candidates record the observed chain (12 becomes the fork anchor).
        assert!(
            adapter
                .on_sweep_discovery(&discovery(12, Some(hash(12)), vec![]))
                .is_empty()
        );
        // Tip 17: the held discovery drains deep and commits its checkpoint.
        let events = adapter.on_sweep_discovery(&discovery(17, Some(hash(17)), vec![]));
        assert_eq!(events.len(), 1, "held discovery drains at 6+ deep");
        assert!(matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == txid(1)));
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
        let events = adapter.on_sweep_discovery(&discovery(12, Some(hash(52)), vec![(txid(2), 0, discovered())]));
        assert!(
            events.is_empty(),
            "post-fork discovery is held against the surviving chain, got {events:?}"
        );
        // It confirms only once the NEW chain makes it deep.
        let events = adapter.on_sweep_discovery(&discovery(17, Some(hash(57)), vec![]));
        assert_eq!(
            events.len(),
            1,
            "held post-fork discovery drains on the new chain, got {events:?}"
        );
        assert!(matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == txid(2)));
    }

    /// D-G depth-gated spends (N2): a spend of an output whose confirmation
    /// is still held inside the depth buffer is held WITH the output — no
    /// `Spent` may precede its `Confirmed`. The output confirms at tip-1
    /// (height 9, tip 10) and is spent at the tip (height 10): both facts
    /// shallow, both held. When the tip advances so the output is 6 deep,
    /// the held facts drain IN ORDER — `Confirmed` (under its own hash,
    /// truthful depth) first, then the `Spent` with the truthful depth it
    /// was reported with.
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
        assert!(
            adapter
                .on_sweep_discovery(&discovery(9, Some(hash(9)), vec![(txid(1), 0, discovered())]))
                .is_empty(),
            "a 2-conf discovery is held inside the depth buffer"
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

        // The tip advances to 14: height 9 is 6 deep — the held facts drain
        // in order, Confirmed then its Spent.
        adapter
            .observe_block(BlockLink {
                height: 14,
                hash: hash(14),
                parent_hash: hash(13),
            })
            .expect("honest tip observation");
        let events = adapter.on_sweep_discovery(&discovery(14, Some(hash(14)), vec![]));
        assert_eq!(events.len(), 2, "Confirmed then its Spent, in order");
        assert!(
            matches!(&events[0], MonitorEvent::Confirmed(o)
                if o.txid == txid(1) && o.block_hash == Some(hash(9)) && o.confirmation_depth == 6),
            "first event must be the deep Confirmed, got {:?}",
            events[0]
        );
        assert!(
            matches!(&events[1], MonitorEvent::Spent(s)
                if s.spent_outpoint == outpoint(1, 0) && s.confirmation_depth == 1),
            "second event must be the held Spent with its truthful depth, got {:?}",
            events[1]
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
        let mut discovered = process_outputs(
            &payment,
            &b_scan,
            &sp_receiver,
            &tweak.public_key(&secp),
        )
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
