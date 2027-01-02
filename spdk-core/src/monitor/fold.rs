//! Shared monitor fold (WI-5a, plan WI-5 part 1 - N9, N11): the
//! backend-neutral parts of the frigate adapter's mapping - the D5 depth
//! buffer, chain continuity, owned output rows, reorg purge, checkpoint
//! commit, and the D-G Confirmed-before-Spent spend gate - extracted
//! verbatim into `spdk_core::monitor` so every backend folds through ONE
//! state machine ([`MonitorFold`]). No behavior change in this card: the
//! frigate adapter becomes a thin wrapper and its existing unit tests prove
//! the extraction unchanged. Session sweep integration lands in WI-5 part 2.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, Txid};

use chain_correctness::checkpoint::ChainCheckpoint;
use chain_correctness::continuity::{BlockLink, validate_continuity};
use chain_correctness::depth::CONFIRMATION_DEPTH;
use chain_correctness::error::ChainIntegrityError;
use chain_correctness::owned::{
    OutputState, OwnedOutputRow, PurgePlan, partition_for_purge, plan_reorg_invalidation,
};

use crate::monitor::{
    BlockDataBundle, ChainError, DepthBuffer, MonitorEvent, OutputEvent, SpendEvent,
    events_for_block,
};
use crate::scanner::DiscoveredOutput;

/// Which leg delivered a confirmed bundle to the fold (D2: pull is truth).
/// A PULL delivery of a height already held in the depth buffer REPLACES the
/// held bundle — the live leg may have held it first through cut-through
/// /tweaks, which misses spent silent-payment outputs and full-index tweaks,
/// so discarding the full-index re-serve would make the incomplete live
/// delta the canonical scan of that height. A LIVE delivery of a held height
/// still dedupes away: it must never overwrite the canonical holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryLeg {
    /// The pull leg (`ChainMonitorCore::block_data_stream`) — the truth leg.
    Pull,
    /// The live/push leg — an accelerator, never canonical.
    Live,
}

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
pub struct PendingConfirm {
    pub txid: Txid,
    pub vout: u32,
    /// Spend material of the held discovery (WI-1/D-C); rides the buffer so
    /// the drained `Confirmed` is spendable.
    pub output: DiscoveredOutput,
    pub block_hash: BlockHash,
    pub height: u32,
}

/// Shared, backend-neutral mapping core of the unified monitor (WI-5a):
/// folds backend facts into the unified event stream while enforcing the
/// shared contract (`CONTRACT.md` next to this module). Holds no I/O.
///
/// Extracted verbatim from the frigate adapter; backends wrap it and add
/// only transport glue.
#[derive(Debug, Clone)]
pub struct MonitorFold {
    pub(crate) checkpoint: (Height, BlockHash),
    /// Mempool candidates awaiting confirmation, in discovery order.
    pub(crate) unconfirmed: Vec<(Txid, u32)>,
    /// WI-4 (t2 parity): the spendable material of the mempool candidates in
    /// `unconfirmed`, so a history-inspection conversion can emit the
    /// candidate's payload without re-deriving it. Membership truth lives in
    /// `unconfirmed`; entries here are removed with it.
    pub(crate) unconfirmed_material: HashMap<(Txid, u32), DiscoveredOutput>,
    /// Already-confirmed discoveries (dedup across repeated history
    /// notifications: idempotent re-sweeps, no duplicate `Confirmed` events).
    pub(crate) confirmed_seen: HashSet<(Txid, u32)>,
    /// Block hashes observed per height from the backend's data path (D5):
    /// the continuity view every history batch is validated against.
    pub(crate) observed_blocks: BTreeMap<u32, BlockHash>,
    /// Owned output rows (D5 reserved schema): every confirmed discovery and
    /// derived spend with its `(block_hash, block_height)` anchor, so a hash
    /// discontinuity can purge exactly the dead rows.
    pub(crate) owned_rows: Vec<OwnedOutputRow>,
    /// D5 confirm rule: required depth (default
    /// `chain_correctness::depth::CONFIRMATION_DEPTH`, 6). Nothing confirms
    /// until it is this deep below the observed tip.
    pub(crate) depth: u32,
    /// D5 depth-buffer tip: the highest block height observed in the
    /// backend's own data path (history batches, headers, block bundles).
    pub(crate) depth_tip: u32,
    /// Hash-attested discoveries held inside the depth buffer, in discovery
    /// order. They confirm — under their own hash — on a later observed-tip
    /// advance or fold; nothing is committed for them while shallow.
    pub(crate) pending_confirms: Vec<PendingConfirm>,
    /// Shallow block bundles held whole (D5): their Confirmed and Spent
    /// facts drain together in ascending height order, so
    /// Confirmed-before-Spent survives the deferral.
    pub(crate) pending_blocks: Vec<(BlockDataBundle, Vec<SpendEvent>)>,
    /// D-G spend gate (N2): confirmed spends of outputs whose own
    /// confirmation is still held inside the depth buffer. They release —
    /// in hold order, appended after the output's `Confirmed` — on the
    /// fold that emits it; no `Spent` may precede its `Confirmed`.
    pub(crate) pending_spends: Vec<SpendEvent>,
    /// CM-S2 ingest seam: the last connect tip observed through
    /// `Observation::Tip` (`observe_tip`-recorded, depth untouched), which
    /// `Observation::CatchUpComplete` settles (`settle_connect_tip`) once
    /// the history leg reports complete.
    pub(crate) last_connect_tip: Option<(u32, BlockHash)>,
}

impl MonitorFold {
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
            last_connect_tip: None,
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
    #[must_use]
    pub const fn confirms(&self, height: u32) -> bool {
        DepthBuffer::with_depth(self.depth_tip, self.depth).confirms(height)
    }

    /// Truthful confirmation count for a block at `height` against the
    /// observed tip (0 for the mempool sentinel).
    #[must_use]
    pub const fn depth_of(&self, height: u32) -> u32 {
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
    pub fn drain_deep(&mut self) -> Vec<MonitorEvent> {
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
                && let Some(event) = self.commit_pair(confirmed_height, pending.block_hash)
            {
                events.push(event);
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

    /// CM-FIX (grok review 2026-12-25 finding 3): settle the connect tip
    /// once the pull sweep is COMPLETE. While the sweep is in flight
    /// [`Self::observe_tip`] deliberately does not advance the depth tip —
    /// the sweep re-derives the jumped view, and advancing depth on the jump
    /// would confirm un-re-derived heights prematurely (D5). After the sweep
    /// completes, though, the observed connect tip is a data-path fact (D3):
    /// it advances the depth tip and drains what it has made deep — an
    /// already-deep held discovery confirms with NO further header (the
    /// quiet-chain case) — and the drain releases the output's held spends
    /// (grok finding 4: release after EVERY drain).
    ///
    /// A tip height whose observed hash DIFFERS from the reported one is
    /// stale (its chain died during the sweep): settling it drains NOTHING,
    /// invalidates NOTHING, and moves NOTHING — a live header re-derives the
    /// depth view for the surviving chain.
    pub fn settle_connect_tip(&mut self, height: u32, hash: BlockHash) -> Vec<MonitorEvent> {
        if let Some(&seen) = self.observed_blocks.get(&height)
            && seen != hash
        {
            return Vec::new();
        }
        self.observed_blocks.insert(height, hash);
        self.note_height(height);
        let mut events = self.drain_deep();
        self.release_held_spends(&mut events);
        events
    }

    /// N7/D-K header-leg checkpoint progress: commit the checkpoint onto the
    /// deepest OBSERVED height the current depth tip makes deep. The
    /// committed hash was observed in the backend's own data path (D3) — a
    /// header notification or the connect tip — and heights without this
    /// wallet's outputs commit too (D-K, the quiet-wallet case). Never
    /// regresses the checkpoint. Returns the [`MonitorEvent::Checkpoint`]
    /// fact when the committed pair moved (empty when nothing committed —
    /// the deep window held no observed height, or the deepest observed
    /// deep height was already committed).
    pub fn commit_deep_observed(&mut self) -> Vec<MonitorEvent> {
        // confirms(h) ⟺ tip - h + 1 ≥ depth ⟺ h ≤ tip - (depth - 1): scan
        // the deep window downward for the deepest observed height that is
        // still ahead of the committed checkpoint.
        let Some(mut candidate) = self
            .depth_tip
            .checked_sub(self.depth.saturating_sub(1))
        else {
            return Vec::new();
        };
        let committed = self.checkpoint.0.to_consensus_u32();
        while candidate > committed {
            if let Some(&hash) = self.observed_blocks.get(&candidate)
                && let Ok(height) = Height::from_consensus(candidate)
            {
                return self.commit_pair(height, hash).into_iter().collect();
            }
            candidate -= 1;
        }
        Vec::new()
    }

    /// CM-FIX grok F6, moved behind the gate (CM-FIX F13: the fold fields
    /// are no longer `pub`, so the header leg's queued-fetch commit cap runs
    /// HERE, on the fold's own state): never header-commit the checkpoint
    /// PAST a height that still has a queued fetch. A checkpoint at or above
    /// the queued tx's confirming height means a reconnect re-subscribes
    /// from there and the sweep never re-delivers the tx. The commit is
    /// deferred, not dropped: temporarily clamp the depth-buffer tip to the
    /// highest commitable candidate — `min_queued_height - 1 + (depth - 1)`
    /// — so the commit logic scans only heights strictly below the queued
    /// one; the true tip is restored immediately after. Mempool legs (height
    /// 0) have no confirming block to be jumped past, so `None` commits
    /// uncapped. Returns the [`MonitorEvent::Checkpoint`] fact when the
    /// (capped) commit moved the committed pair — the deferred commit fires
    /// once the queued fetch drains and the cap lifts, never while the cap
    /// holds.
    pub fn commit_deep_observed_capped(
        &mut self,
        min_queued_height: Option<u32>,
    ) -> Vec<MonitorEvent> {
        let Some(min_queued) = min_queued_height else {
            return self.commit_deep_observed();
        };
        let true_tip = self.depth_tip;
        self.depth_tip = true_tip.min(
            min_queued
                .saturating_sub(1)
                .saturating_add(self.depth.saturating_sub(1)),
        );
        let events = self.commit_deep_observed();
        self.depth_tip = true_tip;
        events
    }

    /// Commit the pair forward and return its [`MonitorEvent::Checkpoint`]
    /// fact when the committed pair moved. Never regresses: a height at or
    /// below the committed checkpoint commits nothing and fires nothing.
    fn commit_pair(&mut self, height: Height, block_hash: BlockHash) -> Option<MonitorEvent> {
        if height > self.checkpoint.0 {
            self.checkpoint = (height, block_hash);
            return Some(MonitorEvent::Checkpoint {
                height,
                block_hash,
            });
        }
        None
    }

    /// Read-only view of the owned output rows (D5 reserved schema). The
    /// rows themselves stay gated: mutation runs through the fold's entry
    /// points only (CM-FIX F13).
    #[must_use]
    pub fn owned_rows(&self) -> &[OwnedOutputRow] {
        &self.owned_rows
    }

    /// The hash observed in the backend's data path at `height`, if any (D5
    /// continuity view; read-only — CM-FIX F13).
    #[must_use]
    pub fn observed_block(&self, height: u32) -> Option<BlockHash> {
        self.observed_blocks.get(&height).copied()
    }

    /// Has this `(txid, vout)` already emitted its `Confirmed` fact? (dedupe
    /// memo; read-only — CM-FIX F13).
    #[must_use]
    pub fn has_confirmed(&self, txid: Txid, vout: u32) -> bool {
        self.confirmed_seen.contains(&(txid, vout))
    }

    /// D5: purge/invalidation pass over the owned-output rows from a fork
    /// height. Rows anchored at heights `>= fork_height` are purged
    /// ([`chain_correctness::owned::partition_for_purge`]) together with
    /// their stale block anchors (and the confirmed-seen memo entries of keys
    /// with no surviving row) so the re-scan re-derives them; the checkpoint
    /// survives
    /// ([`chain_correctness::owned::plan_reorg_invalidation`]). Held spends
    /// anchored on the dead chain (or whose outpoint lost its anchor) are
    /// dropped with it (grok finding 7). Purging only removes rows, so
    /// exactly-once dedupe on `(txid, vout)` stays intact.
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
        // Held (shallow) discoveries and bundles above the purge line die
        // with the old chain: they re-derive from the new chain on a later
        // fold and can only ever confirm under a post-fork hash (D5).
        self.pending_confirms
            .retain(|pending| pending.height < purge_from_height);
        self.pending_blocks
            .retain(|(block, _)| block.height.to_consensus_u32() < purge_from_height);
        // CM-FIX (grok review 2026-12-25 finding 7): held spends die with
        // the dead chain too. A spend whose OWN block sits at or above the
        // purge line is anchored on the dead chain; a spend whose outpoint
        // lost its confirmation anchor (its confirming buffer entry was
        // purged) can no longer release against a surviving confirmation.
        // Keeping either would let [`Self::release_held_spends`] emit a
        // `Spent` anchored on the dead chain once the outpoint re-confirms
        // there — both re-derive from the surviving chain on a later fold.
        let held = std::mem::take(&mut self.pending_spends);
        let mut surviving_holds = Vec::with_capacity(held.len());
        for spend in held {
            let dead_block = match self.spend_block_height(&spend) {
                Some(spend_height) => spend_height >= purge_from_height,
                None => false,
            };
            let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
            if dead_block || !(self.confirmed_seen.contains(&key) || self.output_held(&key)) {
                continue;
            }
            surviving_holds.push(spend);
        }
        self.pending_spends = surviving_holds;
        self.observed_blocks
            .retain(|&height, _| height < purge_from_height);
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

    /// D5 depth-buffer hold with the CM-R8 mined-fact surfacing: a shallow
    /// discovery is held inside the buffer — nothing is committed (no row,
    /// no dedup memo, no checkpoint); a later fold or re-sweep confirms it
    /// under this same hash once it is deep, the spend material riding the
    /// buffer (WI-1/D-C). The MINED fact still surfaces immediately — an
    /// `Unconfirmed` carrying `(height, block_hash)`, hash-attested and
    /// distinct from the height-0 mempool shape — exactly once per delivery
    /// of a not-yet-held output.
    fn hold_shallow_output(
        &mut self,
        txid: Txid,
        vout: u32,
        output: &DiscoveredOutput,
        block_hash: BlockHash,
        height: u32,
        events: &mut Vec<MonitorEvent>,
    ) {
        if self.output_held(&(txid, vout)) {
            return;
        }
        self.pending_confirms.push(PendingConfirm {
            txid,
            vout,
            block_hash,
            height,
            output: output.clone(),
        });
        events.push(MonitorEvent::Unconfirmed {
            output: OutputEvent {
                txid,
                vout,
                block_hash: Some(block_hash),
                confirmation_depth: self.depth_of(height),
                spend: Some(output.clone()),
            },
            height,
        });
    }

    /// Fold one history-sweep discovery batch (the startup sweep, a reconnect
    /// re-sweep, or a live silent-payments history delta — all are the
    /// backend's history-sweep surface, the only place an unconfirmed
    /// candidate may convert to a confirmation, CONTRACT rule 2).
    ///
    /// Height-0 batches emit [`MonitorEvent::Unconfirmed`] candidates only:
    /// never checkpoints, never confirmations (D2). A shallow MINED batch is
    /// held inside the depth buffer but still surfaces its mined facts as
    /// [`MonitorEvent::Unconfirmed`] events carrying `(height, block_hash)`
    /// (CM-R8); the `Confirmed` fact itself waits for depth. Confirmed
    /// batches emit [`MonitorEvent::Confirmed`]; a confirmed height without a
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
                    events.push(MonitorEvent::Unconfirmed {
                        output: OutputEvent {
                            txid: *txid,
                            vout: *vout,
                            block_hash: None,
                            confirmation_depth: 0,
                            spend: Some(output.clone()),
                        },
                        height: 0,
                    });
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
                self.hold_shallow_output(
                    *txid,
                    *vout,
                    output,
                    block_hash,
                    discovery.height,
                    &mut events,
                );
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
        // everything the depth buffer still holds. The commit fires the
        // `Checkpoint` fact when the committed pair moves.
        if self.confirms(discovery.height)
            && let Some(event) = self.commit_pair(height, block_hash)
        {
            events.push(event);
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
        leg: DeliveryLeg,
    ) -> Vec<MonitorEvent> {
        if block.height < self.checkpoint.0 {
            return Vec::new();
        }

        // CM-FIX (grok review 2026-12-25 finding 2/8; grok fix-series review
        // 2026-12-27 M2): exactly-once across re-served pulls and live
        // deltas — a block height already held in the depth buffer has a
        // canonical holder, and a duplicate delivery drains it instead of
        // double-folding. WHICH delivery may grow the holder is D2 (pull is
        // truth): a PULL delivery MERGES its matches into the held bundle,
        // because the live leg may have held the height first through
        // cut-through /tweaks — a scan that misses spent silent-payment
        // outputs and full-index tweaks; dropping the pull's full-index
        // re-serve left the incomplete live delta canonical, and the
        // checkpoint commits past the height so the missing facts never
        // surface. The merge is a union (never a replacement): a later
        // pull-leg re-delivery that serves FEWER matches for a held height
        // must not erase facts the fold already holds. The re-delivery's
        // hash was already fork-checked by the caller against
        // `observed_blocks`. A LIVE delivery still dedupes away: it must
        // never grow the canonical holder. The canonical entry drains
        // below, as deep as the observed tip allows.
        if let Some(pos) = self
            .pending_blocks
            .iter()
            .position(|(held, _)| held.height == block.height)
        {
            if leg == DeliveryLeg::Pull {
                let (held_block, held_spends) = &mut self.pending_blocks[pos];
                for matched in &block.matched_outputs {
                    if !held_block.matched_outputs.iter().any(|held_match| {
                        (held_match.txid, held_match.vout) == (matched.txid, matched.vout)
                    }) {
                        held_block.matched_outputs.push(matched.clone());
                    }
                }
                for input in &block.matched_inputs {
                    if !held_block
                        .matched_inputs
                        .iter()
                        .any(|held_input| held_input.outpoint == input.outpoint)
                    {
                        held_block.matched_inputs.push(input.clone());
                    }
                }
                for spend in spends {
                    if !held_spends
                        .iter()
                        .any(|held| held.spent_outpoint == spend.spent_outpoint)
                    {
                        held_spends.push(spend.clone());
                    }
                }
            }
            let mut events = self.drain_deep();
            self.release_held_spends(&mut events);
            return events;
        }

        self.note_height(block.height.to_consensus_u32());
        let mut events = self.drain_deep();
        if self.confirms(block.height.to_consensus_u32()) {
            events.extend(self.fold_block(block, spends));
        } else {
            // CM-R8: the mined facts of a held bundle surface immediately —
            // one `Unconfirmed` per matched output (hash-attested, not yet
            // spendable); the `Confirmed`/`Spent` facts themselves still
            // drain at depth, whole, in hold order.
            for matched in &block.matched_outputs {
                if !self.output_held(&(matched.txid, matched.vout)) {
                    events.push(MonitorEvent::Unconfirmed {
                        output: OutputEvent {
                            txid: matched.txid,
                            vout: matched.vout,
                            block_hash: Some(block.block_hash),
                            confirmation_depth: self
                                .depth_of(block.height.to_consensus_u32()),
                            spend: matched.spend.clone(),
                        },
                        height: block.height.to_consensus_u32(),
                    });
                }
            }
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
    pub fn fold_block(&mut self, block: &BlockDataBundle, spends: &[SpendEvent]) -> Vec<MonitorEvent> {
        let events = events_for_block(block, &self.unconfirmed, spends);
        let depth = self.depth_of(block.height.to_consensus_u32());
        // CM-FIX (grok review 2026-12-25 finding 2/8): exactly-once by
        // `(txid, vout)` — an output already confirmed via another delivery
        // (live delta vs pull re-serve, history batch vs block bundle) is
        // never re-emitted; the same holds for an already-anchored spend.
        let events = events
            .into_iter()
            .filter_map(|event| match event {
                MonitorEvent::Confirmed(mut output) => {
                    if !self.confirmed_seen.insert((output.txid, output.vout)) {
                        return None;
                    }
                    if let Some(pos) = self
                        .unconfirmed
                        .iter()
                        .position(|&key| key == (output.txid, output.vout))
                    {
                        self.unconfirmed.remove(pos);
                        self.unconfirmed_material.remove(&(output.txid, output.vout));
                    }
                    output.confirmation_depth = depth;
                    // D5 reserved schema: anchor the row at its block.
                    self.owned_rows.push(OwnedOutputRow {
                        txid: output.txid,
                        vout: output.vout,
                        block_hash: block.block_hash,
                        block_height: block.height.to_consensus_u32(),
                        state: OutputState::Confirmed,
                    });
                    Some(MonitorEvent::Confirmed(output))
                }
                MonitorEvent::Spent(mut spent) => {
                    let already_anchored = self.owned_rows.iter().any(|row| {
                        row.state == OutputState::Spent
                            && row.txid == spent.spent_outpoint.txid
                            && row.vout == spent.spent_outpoint.vout
                    });
                    if already_anchored {
                        return None;
                    }
                    // CM-FIX (grok review 2026-12-25 finding 8, drain
                    // path): this block IS the spend's own block — the
                    // bundle's informational `confirmation_depth` field is
                    // stale against the observed tip; re-measure truthfully
                    // (the consumer never sees a stale depth, the same rule
                    // `release_held_spends` enforces).
                    spent.confirmation_depth = depth;
                    // D5: the spend row anchors at the spend's block, so a
                    // reorg of that block purges and re-derives it.
                    self.owned_rows.push(OwnedOutputRow {
                        txid: spent.spent_outpoint.txid,
                        vout: spent.spent_outpoint.vout,
                        block_hash: block.block_hash,
                        block_height: block.height.to_consensus_u32(),
                        state: OutputState::Spent,
                    });
                    Some(MonitorEvent::Spent(spent))
                }
                other => Some(other),
            })
            .collect::<Vec<_>>();
        // CM-FIX (grok review 2026-12-25 finding 8, drain path): a held
        // bundle's output never joined `unconfirmed`, so
        // [`events_for_block`] orders its same-block facts Spent-first
        // when the held tail drains. D-G: no `Spent` may precede its own
        // `Confirmed` — swap each such pair (and only such a pair: the
        // fixture semantics for outpoints confirmed elsewhere are
        // untouched).
        let mut ordered = events;
        let mut i = 0;
        while i < ordered.len() {
            let key = if let MonitorEvent::Spent(spent) = &ordered[i] {
                (spent.spent_outpoint.txid, spent.spent_outpoint.vout)
            } else {
                i += 1;
                continue;
            };
            match ordered[i + 1..]
                .iter()
                .position(|event| matches!(event,
                    MonitorEvent::Confirmed(output) if (output.txid, output.vout) == key))
            {
                Some(pos) => {
                    let confirmed = ordered.remove(i + 1 + pos);
                    ordered.insert(i, confirmed);
                    i += 2;
                }
                None => i += 1,
            }
        }
        let mut events = ordered;
        // Deep fold only (the caller gates on the depth buffer): the
        // checkpoint commits onto this height, firing the `Checkpoint`
        // fact when the committed pair moves.
        if let Some(event) = self.commit_pair(block.height, block.block_hash) {
            events.push(event);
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
    /// held WITH the output — no `Spent` may precede its `Confirmed`. The
    /// F5 gate (grok review 2026-12-25) holds it independently of the
    /// output: a spend whose OWN block is shallower than `depth` against
    /// the observed tip is held too — a deep output's 1-conf spend is NOT
    /// reported yet — and releases once the tip makes that block deep. A
    /// spend of an already-confirmed output whose block is already deep
    /// releases immediately. The glue passes only *confirmed* spends —
    /// mempool spends never convert a candidate (CONTRACT rule 2) — and
    /// checks the COMPLETE tracked outpoint set per script.
    pub fn on_spends(&mut self, spends: Vec<SpendEvent>) -> Vec<MonitorEvent> {
        let mut events = Vec::new();
        for spend in spends {
            let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
            if self.output_held(&key) || !self.spend_block_deep(&spend) {
                // Exactly-once hold (CM-FIX grok F4 acceptance, S16b): a
                // re-sweep re-derives the SAME confirmed spend while its
                // output is still held — the outpoint already sits in the
                // hold buffer, and a second entry would double-emit `Spent` on release
                // (exactly-once). Hold it once; later deliveries of the same
                // outpoint dedup away.
                let already_held = self.pending_spends.iter().any(|held| {
                    (held.spent_outpoint.txid, held.spent_outpoint.vout) == key
                });
                if !already_held {
                    self.pending_spends.push(spend);
                }
                continue;
            }
            // CM-FIX (grok fix-series review 2026-12-27, minors): the
            // `Spent` owned row is recorded when the event LEAVES the fold —
            // never while a gate may still hold it (the consumer's owned set
            // must not claim a spend it has not been told about). The row
            // anchors at the spend's own observed block (D5).
            if let Some(height) = self.spend_block_height(&spend) {
                self.record_spend(&spend, height);
            }
            events.push(MonitorEvent::Spent(spend));
        }
        self.release_held_spends(&mut events);
        events
    }

    /// CM-FIX (grok review 2026-12-25 finding 5): height of a spend's OWN
    /// block as observed on this fold's data path, for the F5 depth gate.
    fn spend_block_height(&self, spend: &SpendEvent) -> Option<u32> {
        let hash = spend.block_hash?;
        self.observed_blocks
            .iter()
            .find(|(_, block_hash)| **block_hash == hash)
            .map(|(height, _)| *height)
    }

    /// CM-FIX (grok review 2026-12-25 finding 5): D5 gate on the spend's
    /// OWN block — a spend is reportable only once its containing block is
    /// `depth` deep against the observed tip, exactly like the output's
    /// confirmation. CM-FIX (grok fix-series review 2026-12-27, minors):
    /// the gate FAILS CLOSED — a spend whose containing block hash was
    /// never observed on this fold's data path cannot be depth-attested, so
    /// it is HELD (never emitted at depth 1) until the block is observed
    /// and deep. The production glue observes the spend header before
    /// folding (`observe_history_block`); mempool spends never convert
    /// (CONTRACT rule 2), so an unobserved hash is an invariant breach,
    /// not a pass.
    fn spend_block_deep(&self, spend: &SpendEvent) -> bool {
        match self.spend_block_height(spend) {
            Some(height) => self.confirms(height),
            None => false,
        }
    }

    /// D-G: is the output's confirmation still held inside the depth buffer
    /// (a shallow history batch, a whole held block bundle, or an
    /// unconfirmed mempool candidate)? An already-confirmed output is never
    /// held.
    pub fn output_held(&self, key: &(Txid, u32)) -> bool {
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

    /// Release held spends whose output's `Confirmed` has been emitted AND
    /// whose own block is `depth` deep against the observed tip (F5: the
    /// D5 gate applies to the spend's own block, not only to its output),
    /// preserving hold order, appended after `events` — Confirmed-before-
    /// Spent survives the gate. Called on every fold entry point and after
    /// [`Self::on_spends`].
    pub fn release_held_spends(&mut self, events: &mut Vec<MonitorEvent>) {
        let held = std::mem::take(&mut self.pending_spends);
        if held.is_empty() {
            return;
        }
        let mut still_held = Vec::new();
        for mut spend in held {
            let key = (spend.spent_outpoint.txid, spend.spent_outpoint.vout);
            if self.confirmed_seen.contains(&key) && self.spend_block_deep(&spend) {
                // Truthful depth on release (CM-FIX grok F3/F4): a spend
                // derived DURING the sweep carries its block's depth against
                // the sweep's shallower depth tip, but the drain that
                // releases it measures against the settling tip. Re-measure
                // from the spend block's observed height — the consumer must
                // never see a stale depth on a released spend.
                if let Some(hash) = spend.block_hash
                    && let Some((&height, _)) = self
                        .observed_blocks
                        .iter()
                        .find(|(_, block_hash)| **block_hash == hash)
                {
                    spend.confirmation_depth = self.depth_of(height);
                    // CM-FIX (grok fix-series review 2026-12-27, minors):
                    // the row leaves the fold WITH the event — anchored at
                    // the spend's own block (D5).
                    self.record_spend(&spend, height);
                }
                events.push(MonitorEvent::Spent(spend));
            } else {
                still_held.push(spend);
            }
        }
        self.pending_spends = still_held;
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{BlockHash, OutPoint, Txid};

    use super::{BlockLink, MonitorFold, SweepDiscovery};
    use crate::monitor::{BlockDataBundle, MonitorEvent, OutputEvent, SpendEvent};
    use crate::scanner::DiscoveredOutput;

    fn hash(byte: u8) -> BlockHash {
        BlockHash::from_byte_array([byte; 32])
    }

    /// Distinct hashes for heights above 255 (the tip-906 checkpoint fixtures).
    fn bh(n: u64) -> BlockHash {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        BlockHash::from_byte_array(bytes)
    }


    /// The header-leg commit fires `Checkpoint` at the deepest hash-observed
    /// height the depth tip makes deep: at tip 906 and the default depth 6
    /// that is 901 (`tip - 5`) — never 900 (`tip - CONFIRMATION_DEPTH`, one
    /// block too far back) and never 906 (the shallow tip). A commit that
    /// does not move the committed pair fires nothing.
    #[test]
    fn header_commit_emits_checkpoint_at_the_deepest_deep_observed_height() {
        let mut fold = MonitorFold::new((h(894), bh(894)));
        for height in 895..=906u32 {
            fold.observe_block(BlockLink {
                height,
                hash: bh(u64::from(height)),
                parent_hash: bh(u64::from(height - 1)),
            })
            .expect("fresh heights record cleanly");
        }
        let events = fold.commit_deep_observed();
        assert_eq!(
            events.len(),
            1,
            "exactly one Checkpoint fact for one commit, got {events:?}"
        );
        assert_eq!(
            events[0],
            MonitorEvent::Checkpoint {
                height: h(901),
                block_hash: bh(901),
            },
            "tip 906 at depth 6 commits 901, not 900 and not 906, got {events:?}"
        );
        assert_eq!(fold.checkpoint(), (h(901), bh(901)));

        // Quiet repeat: the committed pair did not move — no event.
        assert!(
            fold.commit_deep_observed().is_empty(),
            "a commit that does not move the pair fires nothing"
        );
    }

    /// A quiet advance over an UNOBSERVED deep window commits nothing: the
    /// checkpoint commits only on heights the backend's own data path
    /// attested (D3), so an unobserved window fires no `Checkpoint` event.
    #[test]
    fn deep_window_without_observed_heights_commits_nothing() {
        let mut fold = MonitorFold::new((h(894), bh(894)));
        fold.observe_block(BlockLink {
            height: 906,
            hash: bh(906),
            parent_hash: bh(905),
        })
        .expect("fresh height records cleanly");

        let events = fold.commit_deep_observed();
        assert!(
            events.is_empty(),
            "the deep window 900..=901 was never observed — nothing commits, got {events:?}"
        );
        assert_eq!(
            fold.checkpoint(),
            (h(894), bh(894)),
            "the committed pair never moves without an observed deep height"
        );
    }

    /// The `Checkpoint` fact never regresses: a deep fold at or below the
    /// committed height emits no event and leaves the committed pair alone.
    #[test]
    fn checkpoint_event_never_regresses() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        // Held at 6 (1 conf < 2), confirmed by the fold at 7: the pair
        // commits onto 6 and fires its event.
        let held = fold.on_sweep_discovery(&discovery(
            6,
            Some(hash(6)),
            vec![(txid(1), 0, discovered())],
        ));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 6),
            "the shallow discovery is held but its mined fact surfaces (CM-R8), got {held:?}"
        );
        let confirmed = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert_eq!(
            confirmed,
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
            "Confirmed then the Checkpoint fact for the moved pair, got {confirmed:?}"
        );
        assert_eq!(fold.checkpoint(), (h(6), hash(6)));

        // Regression attempt 1: a re-served discovery at the committed
        // height moves nothing.
        let re_served = fold.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![]));
        assert!(
            re_served.iter().all(
                |event| !matches!(event, MonitorEvent::Checkpoint { .. })
            ),
            "a re-serve at the committed height fires no Checkpoint, got {re_served:?}"
        );
        assert_eq!(fold.checkpoint(), (h(6), hash(6)));

        // Regression attempt 2: a deep fold BELOW the committed height is
        // skipped whole — below-checkpoint discoveries are already reflected
        // in it and are never re-emitted (the checkpoint never regresses).
        let below = fold.on_sweep_discovery(&discovery(
            5,
            Some(hash(5)),
            vec![(txid(2), 0, discovered())],
        ));
        assert!(
            below.is_empty(),
            "a discovery below the checkpoint is never re-emitted, got {below:?}"
        );
        assert_eq!(fold.checkpoint(), (h(6), hash(6)), "the pair never regresses");
    }

    /// The frigate queued-fetch cap holds: a commit capped behind a queued
    /// fetch never passes the queued height (the deferred commit fires once
    /// the cap lifts), and a queued height ABOVE the deep candidate does not
    /// defer anything.
    #[test]
    fn capped_commit_never_passes_a_queued_fetch_height() {
        let observed = |fold: &mut MonitorFold| {
            for height in 895..=906u32 {
                fold.observe_block(BlockLink {
                    height,
                    hash: bh(u64::from(height)),
                    parent_hash: bh(u64::from(height - 1)),
                })
                .expect("fresh heights record cleanly");
            }
        };

        // A queued fetch at 899 caps the commit at 898 — never at or above
        // the queued height.
        let mut fold = MonitorFold::new((h(894), bh(894)));
        observed(&mut fold);
        let events = fold.commit_deep_observed_capped(Some(899));
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(898),
                block_hash: bh(898),
            }],
            "the capped commit stays strictly below the queued height 899, got {events:?}"
        );
        assert_eq!(fold.checkpoint(), (h(898), bh(898)));

        // The deferred commit fires once the queued fetch drains (cap lifts):
        // the pair moves onto 901 and fires its event.
        let events = fold.commit_deep_observed_capped(None);
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(901),
                block_hash: bh(901),
            }],
            "the deferred commit fires when the cap lifts, got {events:?}"
        );

        // A queued height ABOVE the deep candidate defers nothing.
        let mut fold = MonitorFold::new((h(894), bh(894)));
        observed(&mut fold);
        let events = fold.commit_deep_observed_capped(Some(902));
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(901),
                block_hash: bh(901),
            }],
            "a queued fetch at 902 does not hold back the 901 commit, got {events:?}"
        );
    }

    fn txid(byte: u8) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        Txid::from_byte_array(bytes)
    }

    fn h(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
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

    /// CM-FIX (grok fix-series review 2026-12-27, minors): the spend depth
    /// gate FAILS CLOSED — a spend whose containing block hash has never
    /// been observed on this fold's data path cannot be depth-attested, so
    /// it is HELD (never emitted at depth 1). It releases once its block is
    /// observed and deep, like any other held spend.
    #[test]
    fn a_spend_whose_block_is_unobserved_is_held_until_its_block_is_observed_and_deep() {
        let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(2);
        // The output is 1 deep at the fold of its own block — held; the next
        // observation makes it deep and confirms it, so the spend below is
        // gated on its OWN block only (F5).
        let held = fold.on_sweep_discovery(&discovery(
            6,
            Some(hash(6)),
            vec![(txid(1), 0, discovered())],
        ));
        assert!(
            matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 6),
            "the shallow discovery is held but its mined fact surfaces (CM-R8), got {held:?}"
        );
        let confirmed = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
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
            "the commit onto the drained height fires its Checkpoint fact, got {confirmed:?}"
        );

        // The spend's block hash was NEVER observed: fail closed — hold.
        let spend = SpendEvent {
            spent_outpoint: OutPoint::new(txid(1), 0),
            spent_by: txid(2),
            block_hash: Some(hash(9)),
            confirmation_depth: 1,
        };
        let events = fold.on_spends(vec![spend]);
        assert!(
            events.is_empty(),
            "an unobserved spend block must fail the gate closed, got {events:?}"
        );
        assert_eq!(
            fold.pending_spends.len(),
            1,
            "the spend waits in the hold buffer"
        );

        // The spend block is observed (advancing the tip) and becomes deep:
        // the held spend releases with truthful depth.
        fold.observe_block(BlockLink {
            height: 9,
            hash: hash(9),
            parent_hash: hash(8),
        })
        .expect("fresh height records");
        fold.observe_block(BlockLink {
            height: 10,
            hash: hash(10),
            parent_hash: hash(9),
        })
        .expect("fresh height records");
        let mut events = Vec::new();
        fold.release_held_spends(&mut events);
        assert!(
            matches!(events.last(), Some(MonitorEvent::Spent(_))),
            "the observed, deep spend block releases the held spend, got {events:?}"
        );
        assert_eq!(fold.pending_spends.len(), 0, "the hold buffer drains");
    }

    fn spend(byte: u8, vout: u32, spent_by: u8, block: u8) -> SpendEvent {
        SpendEvent {
            spent_outpoint: OutPoint::new(txid(byte), vout),
            spent_by: txid(spent_by),
            block_hash: Some(hash(block)),
            confirmation_depth: 1,
        }
    }

    /// D5 depth gate on the shared fold: a shallow history batch is held
    /// (no event, no row, no checkpoint) and confirms under its own hash
    /// with truthful depth once the observed tip makes it deep.
    #[test]
    fn shared_fold_holds_shallow_batch_until_deep() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        // Block 100 folds with the observed tip at 100: 1 conf < 6 → held.
        let events =
            fold.on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 100),
            "held but the mined fact surfaces (CM-R8), got {events:?}"
        );
        assert_eq!(
            fold.checkpoint(),
            (h(0), hash(0)),
            "the checkpoint never commits onto a shallow height"
        );
        assert!(
            fold.owned_rows.is_empty(),
            "no owned row is anchored for a held discovery"
        );

        // The fifth subsequent observed block (tip 105) makes block 100
        // exactly 6 deep: the held discovery confirms under its own hash.
        for height in 101..=104u32 {
            let events = fold.on_sweep_discovery(&discovery(
                height,
                Some(hash(u8::try_from(height).expect("fits"))),
                vec![],
            ));
            assert!(events.is_empty(), "tip {height}: still held, got {events:?}");
        }
        let events =
            fold.on_sweep_discovery(&discovery(105, Some(hash(105)), vec![(txid(2), 0, discovered())]));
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
            fold.checkpoint(),
            (h(100), hash(100)),
            "checkpoint = deepest deep block, never the shallow tip"
        );
    }

    /// CM-R8: a shallow MINED discovery surfaces immediately as
    /// `Unconfirmed` carrying `(height, block_hash)` — a hash-attested mined
    /// fact, not yet spendable — and converts to `Confirmed` at depth through
    /// the EXISTING depth-buffer path (`pending_confirms`/`drain_deep`). The
    /// height-0 mempool shape is unchanged (rule 6).
    #[test]
    fn cm_r8_shallow_mined_discovery_surfaces_unconfirmed_then_confirmed() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);

        // Block 6 folds with the observed tip at 6: 1 conf < 2 → held, but
        // the mined fact surfaces NOW, under its own hash.
        let events =
            fold.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(
            events.len(), 1,
            "the shallow mined discovery surfaces immediately, got {events:?}"
        );
        match &events[0] {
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
        assert_eq!(fold.checkpoint(), (h(0), hash(0)), "a shallow height never commits");
        assert!(fold.owned_rows.is_empty(), "no owned row while shallow");

        // The next observed block makes it deep: the EXISTING drain emits
        // the Confirmed — no second Unconfirmed, no new state machine.
        let confirmed = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert_eq!(
            confirmed,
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
            "Unconfirmed converts to Confirmed at depth via drain_deep, got {confirmed:?}"
        );
    }

    /// CM-R8: a re-delivered shallow discovery (idempotent re-sweeps, a
    /// cross-leg re-serve) never duplicates the `Unconfirmed` fact.
    #[test]
    fn cm_r8_shallow_redelivery_never_duplicates_unconfirmed() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        let first =
            fold.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(first.len(), 1, "the first delivery surfaces the mined fact");

        let re_served =
            fold.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert!(
            re_served.iter().all(|event| !matches!(event, MonitorEvent::Unconfirmed { .. })),
            "a re-delivery of the held discovery dedupes away, got {re_served:?}"
        );
    }

    /// CM-R8 on the pull-leg bundle surface (the blindbit/session path): a
    /// shallow `BlockDataBundle` held whole surfaces `Unconfirmed` per
    /// matched output at hold time, then `Confirmed` when the tip makes it
    /// deep.
    #[test]
    fn cm_r8_shallow_bundle_surfaces_unconfirmed_per_output() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        let block = BlockDataBundle {
            height: h(6),
            block_hash: hash(6),
            tweaks: Vec::new(),
            matched_outputs: vec![crate::monitor::core::MatchedOutput {
                txid: txid(1),
                vout: 0,
                spend: Some(discovered()),
            }],
            matched_inputs: Vec::new(),
            confirmation_depth: 1,
        };
        let events = fold.on_confirmed_block(&block, &[], super::DeliveryLeg::Pull);
        assert_eq!(
            events.len(), 1,
            "the held bundle surfaces its mined facts, got {events:?}"
        );
        match &events[0] {
            MonitorEvent::Unconfirmed { output, height } => {
                assert_eq!(*height, 6);
                assert_eq!(output.block_hash, Some(hash(6)));
                assert_eq!(output.spend, Some(discovered()));
            }
            other => panic!("expected Unconfirmed, got {other:?}"),
        }

        // Tip advance: the held bundle drains whole — Confirmed under its
        // own hash.
        let drained = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
        assert!(
            matches!(&drained[0], MonitorEvent::Confirmed(output) if output.txid == txid(1)),
            "the held bundle drains Confirmed at depth, got {drained:?}"
        );
    }

    /// CM-R8: depth is NOT a reorg assumption. A reorg deeper than the
    /// confirmation threshold kills the held shallow discovery with the dead
    /// chain (purge) and the re-sweep re-derives it under the surviving
    /// chain's hash (pull is truth).
    #[test]
    fn cm_r8_reorg_deeper_than_depth_purges_and_resweeps() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        let first =
            fold.on_sweep_discovery(&discovery(6, Some(hash(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(first.len(), 1, "the shallow mined fact surfaced on the dead chain");

        // The same height re-observed under a DIFFERENT hash: a fork — the
        // held discovery dies with the old chain.
        fold.observe_block(BlockLink {
            height: 6,
            hash: bh(6),
            parent_hash: bh(5),
        })
        .expect("the fork height records");
        assert!(
            fold.pending_confirms.is_empty(),
            "the held shallow discovery was purged with the dead chain"
        );
        assert!(
            !fold.output_held(&(txid(1), 0)),
            "the stale mined fact no longer gates spends"
        );

        // The re-sweep over the surviving chain re-derives the discovery
        // under the post-fork hash only.
        let reswept =
            fold.on_sweep_discovery(&discovery(6, Some(bh(6)), vec![(txid(1), 0, discovered())]));
        assert_eq!(reswept.len(), 1, "the re-sweep re-surfaces the mined fact, got {reswept:?}");
        match &reswept[0] {
            MonitorEvent::Unconfirmed { output, height } => {
                assert_eq!(*height, 6);
                assert_eq!(output.block_hash, Some(bh(6)), "anchored on the surviving chain");
            }
            other => panic!("expected Unconfirmed, got {other:?}"),
        }

        // Depth on the surviving chain: the discovery confirms under the
        // post-fork hash.
        let confirmed = fold.on_sweep_discovery(&discovery(7, Some(bh(7)), vec![]));
        assert!(
            matches!(&confirmed[0], MonitorEvent::Confirmed(output) if output.block_hash == Some(bh(6))),
            "confirms under the surviving chain's hash, got {confirmed:?}"
        );
    }

    /// D-G spend gate on the shared fold: a confirmed spend of an output
    /// whose confirmation is still held inside the depth buffer is held WITH
    /// the output — no `Spent` may precede its `Confirmed` — and releases
    /// right after the fold that emits the confirmation.
    #[test]
    fn shared_fold_confirms_before_spent_across_the_gate() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        // The output's discovery is shallow (held); its confirmed spend on
        // the push leg must be held too.
        fold.on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));
        let events = fold.on_spends(vec![spend(1, 0, 9, 100)]);
        assert!(
            events.is_empty(),
            "a spend of a held output is held with it, got {events:?}"
        );

        // The tip advances past the depth gate: the fold emits the
        // Confirmed, the Checkpoint fact for the moved pair, then the
        // released Spent (Confirmed-before-Spent still holds).
        let events = fold.on_sweep_discovery(&discovery(105, Some(hash(105)), vec![]));
        assert_eq!(events.len(), 3, "Confirmed + Checkpoint + released Spent, got {events:?}");
        assert!(matches!(events[0], MonitorEvent::Confirmed(ref o) if o.txid == txid(1)));
        assert_eq!(
            events[1],
            MonitorEvent::Checkpoint {
                height: h(100),
                block_hash: hash(100),
            },
            "the drain's commit fires its Checkpoint fact, got {events:?}"
        );
        assert!(matches!(events[2], MonitorEvent::Spent(_)));
    }

    /// CM-FIX (grok review 2026-12-25 finding 3): after the sweep completes,
    /// the connect tip is a data-path fact and drains an already-deep held
    /// discovery — no new header required. While the sweep is in flight the
    /// same tip holds (`observe_tip` never advances the depth tip).
    #[test]
    fn connect_tip_settles_the_depth_buffer_once_the_sweep_completes() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        // During the sweep: the discovery at 100 is 7 confs deep against the
        // connect tip 106, but the tip must NOT advance depth in flight.
        fold.observe_tip(106, hash(106))
            .expect("connect tip continuity");
        let events = fold
            .on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 100),
            "held while the sweep is in flight, but the mined fact surfaces (CM-R8), got {events:?}"
        );

        // Sweep complete: the connect tip settles the buffer.
        let events = fold.settle_connect_tip(106, hash(106));
        match &events[0] {
            MonitorEvent::Confirmed(output) => {
                assert_eq!(output.txid, txid(1));
                assert_eq!(
                    output.block_hash,
                    Some(hash(100)),
                    "confirms under its own hash"
                );
                assert_eq!(output.confirmation_depth, 7, "truthful D5 depth");
            }
            other => panic!("expected Confirmed, got {other:?}"),
        }
        assert_eq!(
            fold.checkpoint(),
            (h(100), hash(100)),
            "the drain commits the confirmed height"
        );
        assert!(
            fold.pending_spends.is_empty() && fold.pending_confirms.is_empty(),
            "nothing stays held behind the settled tip"
        );
    }

    /// CM-FIX (grok review 2026-12-25 finding 3): a connect tip re-observed
    /// with a DIFFERENT hash during the sweep is stale (its chain died) —
    /// settling it must neither drain nor invalidate anything; a live
    /// header re-derives the depth view.
    #[test]
    fn a_stale_connect_tip_neither_drains_nor_invalidates() {
        let mut fold = MonitorFold::new((h(0), hash(0)));
        fold.observe_tip(106, hash(106))
            .expect("connect tip continuity");
        fold.on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));

        // The sweep re-observes the tip height with a different hash: the
        // connect tip died with a pre-fork chain.
        fold.observe_block(BlockLink {
            height: 106,
            hash: hash(207),
            parent_hash: hash(105),
        })
        .expect("no continuity anchor at 105 to contradict");

        let events = fold.settle_connect_tip(106, hash(106));
        assert!(
            events.is_empty(),
            "a stale tip drains nothing, got {events:?}"
        );
        assert!(
            fold.owned_rows.is_empty(),
            "a stale tip anchors no owned row"
        );
        assert_eq!(
            fold.checkpoint(),
            (h(0), hash(0)),
            "a stale tip never moves the checkpoint"
        );
        assert!(
            !fold.pending_confirms.is_empty(),
            "the held discovery survives for the re-derived chain"
        );
    }

    /// D5 purge on the shared fold: rows anchored at and above the fork
    /// height are purged (with their dedup memo entries), rows below
    /// survive, and the checkpoint survives.
    #[test]
    fn shared_fold_purges_owned_rows_above_fork() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);

        fold.on_sweep_discovery(&discovery(2, Some(hash(2)), vec![(txid(1), 0, discovered())]));
        fold.record_spend(&spend(1, 0, 2, 3), 3);
        assert_eq!(fold.owned_rows.len(), 2, "a Confirmed row and a Spent row");

        fold.invalidate_from(3).expect("fork above the checkpoint");
        assert_eq!(fold.owned_rows.len(), 1, "only the row below the fork survives");
        assert_eq!(fold.owned_rows[0].state, chain_correctness::owned::OutputState::Confirmed);
        assert!(
            fold.confirmed_seen.contains(&(txid(1), 0)),
            "a key with a surviving row keeps its dedup memo"
        );
        assert_eq!(fold.checkpoint(), (h(2), hash(2)), "the checkpoint survives");
    }

    /// Owner ruling (CM-N1 / matrix G-1 fix): a reorg does NOT purge
    /// mempool candidates. `invalidate_from` touches owned rows, the
    /// pending_* buffers, observed blocks and the depth tip — never
    /// `unconfirmed`: a mempool transaction is unaffected by a reorg of
    /// the confirmed chain and sits until a history sweep mines it (T14)
    /// or the stream ends.
    #[test]
    fn a_reorg_keeps_mempool_candidates() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);

        // A mempool candidate (height-0 batch) and a mined output with a
        // spend anchored above the fork the reorg below must purge.
        let candidates =
            fold.on_sweep_discovery(&discovery(0, None, vec![(txid(9), 0, discovered())]));
        assert!(
            matches!(&candidates[0], MonitorEvent::Unconfirmed { height: 0, .. }),
            "the height-0 batch surfaces a mempool candidate, got {candidates:?}"
        );
        fold.on_sweep_discovery(&discovery(2, Some(hash(2)), vec![(txid(1), 0, discovered())]));
        fold.record_spend(&spend(1, 0, 2, 3), 3);
        assert_eq!(fold.owned_rows.len(), 2, "a Confirmed row and a Spent row");

        fold.invalidate_from(3).expect("fork above the checkpoint");
        assert_eq!(
            fold.owned_rows.len(),
            1,
            "the Spent row anchored on the dead chain is purged"
        );
        assert_eq!(
            fold.unconfirmed(),
            &[(txid(9), 0)],
            "the reorg does NOT purge mempool candidates: a mempool tx is \
             unaffected by a reorg and sits until mined"
        );
    }

    /// CM-FIX (grok review 2026-12-25 finding 5): the D5 gate applies to the
    /// SPEND's own block, not only to the spend's output. A confirmed spend
    /// of an already-deep output at a shallow block is held until the
    /// observed tip makes the spend block `depth` deep, then released with
    /// truthful depth re-measured against the release tip. Before the fix a
    /// 1-conf spend of a confirmed output was emitted immediately.
    #[test]
    fn a_deep_outputs_shallow_spend_is_held_until_its_own_block_deepens() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        // A linear chain to 105: the payment in block 100 folds against the
        // tip 105 and is already exactly 6 deep — Confirmed immediately.
        for height in 100..=105u32 {
            fold.observe_block(BlockLink {
                height,
                hash: hash(u8::try_from(height).expect("fits")),
                parent_hash: hash(u8::try_from(height - 1).expect("fits")),
            })
            .expect("no continuity anchor to contradict");
        }
        let events = fold
            .on_sweep_discovery(&discovery(100, Some(hash(100)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(events.as_slice(), [MonitorEvent::Confirmed(_), MonitorEvent::Checkpoint { height, block_hash }]
                if *height == h(100) && *block_hash == hash(100)),
            "block 100 is 6 deep at tip 105 — Confirmed plus the commit's Checkpoint fact, got {events:?}"
        );

        // Its confirmed spend sits in block 105 — the tip itself: 1 conf,
        // far short of the gate. F5: held even though the OUTPUT is deep.
        let events = fold.on_spends(vec![spend(1, 0, 9, 105)]);
        assert!(
            events.is_empty(),
            "a shallow-block spend of a deep output must be held, got {events:?}"
        );
        assert_eq!(
            fold.pending_spends.len(),
            1,
            "the spend waits in the hold buffer"
        );

        // The tip advances to 110: block 105 is exactly 6 deep — the next
        // fold entry (here an empty spend batch, as any drain would run)
        // releases it with truthful depth re-measured against that tip.
        fold.observe_block(BlockLink {
            height: 110,
            hash: hash(110),
            parent_hash: hash(109),
        })
        .expect("linear growth");
        let events = fold.on_spends(vec![]);
        match &events[..] {
            [MonitorEvent::Spent(spent)] => {
                assert_eq!(spent.spent_outpoint, OutPoint::new(txid(1), 0));
                assert_eq!(
                    spent.confirmation_depth, 6,
                    "truthful D5 depth: block 105 at tip 110 is 6 deep"
                );
                assert_eq!(spent.block_hash, Some(hash(105)), "its own block");
            }
            other => panic!("expected the gated `Spent`, got {other:?}"),
        }
    }

    /// CM-FIX (grok review 2026-12-25 finding 7): a reorg purge drops held
    /// spends anchored on the dead chain. A held spend whose OWN block died
    /// with the fork must never surface when its outpoint re-confirms on
    /// the new chain — the spend re-derives there, exactly once, under the
    /// new chain's hash.
    #[test]
    fn a_reorg_purges_held_spends_anchored_on_the_dead_chain() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        // Linear chain 1..=6 observed; the payment at block 5 is 2 deep
        // against the tip — held inside the depth buffer.
        for height in 1..=6u32 {
            fold.observe_block(BlockLink {
                height,
                hash: hash(u8::try_from(height).expect("fits")),
                parent_hash: hash(u8::try_from(height - 1).expect("fits")),
            })
            .expect("linear growth");
        }
        let events =
            fold.on_sweep_discovery(&discovery(5, Some(hash(5)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 5),
            "held but the mined fact surfaces (CM-R8), got {events:?}"
        );

        // Its confirmed spend (push leg) sits in block 6 — 1 conf, held
        // with the output (D-G).
        let events = fold.on_spends(vec![spend(1, 0, 9, 6)]);
        assert!(
            events.is_empty(),
            "the spend is held with its output, got {events:?}"
        );
        assert_eq!(fold.pending_spends.len(), 1, "the spend waits in the hold buffer");

        // REORG: block 6 re-observed with a different hash — the fork
        // purges height 6 and above. The held spend's own block (6) died
        // with the old chain: the purge must drop it.
        fold.observe_block(BlockLink {
            height: 6,
            hash: hash(206),
            parent_hash: hash(5),
        })
        .expect("fork at 6");
        assert!(
            fold.pending_spends.is_empty(),
            "a held spend anchored on the dead chain is purged, got {:?}",
            fold.pending_spends
        );

        // The new chain grows; block 5 becomes 6 deep and the payment
        // confirms under its own (surviving) hash. NO `Spent` anchored on
        // the dead chain may surface with it.
        for height in 7..=10u32 {
            fold.observe_block(BlockLink {
                height,
                hash: hash(u8::try_from(height + 200).expect("fits")),
                parent_hash: hash(u8::try_from(height + 199).expect("fits")),
            })
            .expect("linear growth on the new chain");
        }
        let events = fold.on_sweep_discovery(&discovery(10, Some(hash(210)), vec![]));
        assert!(
            matches!(events.as_slice(), [MonitorEvent::Confirmed(_), MonitorEvent::Checkpoint { height, block_hash }]
                if *height == h(5) && *block_hash == hash(5)),
            "the held output confirms, exactly once, with no dead-chain spend — and the pair commits onto it, got {events:?}"
        );

        // The spend re-derives on the NEW chain (block 6', hash 206) and
        // emits exactly once, once its own block is deep.
        let events = fold.on_spends(vec![SpendEvent {
            spent_outpoint: OutPoint::new(txid(1), 0),
            spent_by: txid(9),
            block_hash: Some(hash(206)),
            confirmation_depth: 1,
        }]);
        assert!(
            events.is_empty(),
            "the re-derived spend is still shallow, got {events:?}"
        );
        assert_eq!(fold.pending_spends.len(), 1, "re-held on the new chain");
        fold.observe_block(BlockLink {
            height: 11,
            hash: hash(211),
            parent_hash: hash(210),
        })
        .expect("linear growth");
        let events = fold.on_spends(vec![]);
        match &events[..] {
            [MonitorEvent::Spent(spent)] => {
                assert_eq!(spent.spent_outpoint, OutPoint::new(txid(1), 0));
                assert_eq!(spent.block_hash, Some(hash(206)), "anchored on the NEW chain");
                assert_eq!(spent.confirmation_depth, 6, "truthful D5 depth");
            }
            other => panic!("expected exactly one re-derived `Spent`, got {other:?}"),
        }
    }

    /// CM-FIX (grok review 2026-12-25 finding 7): a held spend whose
    /// outpoint LOST its confirmation anchor in the purge (its confirming
    /// buffer entry died with the fork) is dropped too — with no attested
    /// block of its own it can only re-derive from the surviving chain.
    #[test]
    fn a_reorg_drops_held_spends_whose_outpoint_lost_its_anchor() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        for height in 1..=6u32 {
            fold.observe_block(BlockLink {
                height,
                hash: hash(u8::try_from(height).expect("fits")),
                parent_hash: hash(u8::try_from(height - 1).expect("fits")),
            })
            .expect("linear growth");
        }
        let events =
            fold.on_sweep_discovery(&discovery(5, Some(hash(5)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 5),
            "held but the mined fact surfaces (CM-R8), got {events:?}"
        );

        // A confirmed push-leg spend with NO observed block hash (the
        // backend served the spend fact without its block) is held behind
        // the output.
        let events = fold.on_spends(vec![SpendEvent {
            spent_outpoint: OutPoint::new(txid(1), 0),
            spent_by: txid(9),
            block_hash: None,
            confirmation_depth: 1,
        }]);
        assert!(events.is_empty(), "held with the output, got {events:?}");
        assert_eq!(fold.pending_spends.len(), 1, "the spend waits in the hold buffer");

        // REORG at 5: the output's held confirmation (block 5) dies with
        // the old chain — the outpoint loses its anchor. The held spend
        // (no block attestation of its own) must drop with it.
        fold.observe_block(BlockLink {
            height: 5,
            hash: hash(205),
            parent_hash: hash(4),
        })
        .expect("fork at 5");
        assert!(
            fold.pending_spends.is_empty(),
            "the unanchored held spend is purged, got {:?}",
            fold.pending_spends
        );

        // Re-derive on the new chain: the payment re-confirms there, and
        // no `Spent` ever surfaces from the stale hold.
        for height in 6..=10u32 {
            fold.observe_block(BlockLink {
                height,
                hash: hash(u8::try_from(height + 200).expect("fits")),
                parent_hash: hash(u8::try_from(height + 199).expect("fits")),
            })
            .expect("linear growth on the new chain");
        }
        let events = fold
            .on_sweep_discovery(&discovery(5, Some(hash(205)), vec![(txid(1), 0, discovered())]));
        assert!(
            matches!(events.as_slice(), [MonitorEvent::Confirmed(_), MonitorEvent::Checkpoint { height, block_hash }]
                if *height == h(5) && *block_hash == hash(205)),
            "the payment re-confirms on the new chain with no stale spend — and the pair commits onto it, got {events:?}"
        );
        assert!(
            fold.pending_spends.is_empty(),
            "nothing re-releases from the purged hold"
        );
    }
}
