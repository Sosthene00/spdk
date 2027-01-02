//! blindbit-v1 mapped onto the unified chain-monitor layer (card G2).
//!
//! Maps the existing pull primitives of this crate onto
//! `spdk_core::monitor::ChainMonitorCore` instead of duplicating them:
//!
//! - the pull core — and therefore every synthesized startup sweep — uses
//!   the **full** tweak index (`/tweak-index`, `with_cutthrough = false`);
//!   cut-through `/tweaks` is reserved for live deltas only
//!   ([`BlindbitMonitor::live_delta_stream`]). Birth/recovery scans on
//!   cut-through silently miss spent outputs (known defect, D2).
//! - per-block pull failures surface as closed [`ChainError`] facts, never
//!   swallowed (D6).
//! - the capability probe refuses to scan blindly when the server serves no
//!   usable tweak flavor; empty-but-valid data is a graded signal (D6).
//! - the tip is backend-verified **with block hash**: `/block-height` alone
//!   is a bare height and never a checkpoint (D4).

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint, Txid};
use futures::{Stream, StreamExt as _, stream};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::chain::ChainBackend as _;
use spdk_core::monitor::{
    BackendExtension, BlockDataBundle, CapabilitySet, ChainError, ChainMonitorCore, DepthBuffer,
    LocalScanCore, MatchedInput, MatchedOutput, MonitorSession, ObservedBlock, RefreshTipFuture,
    spender_unattested as core_spender_unattested, verify_resume,
};

use crate::{BlindbitBackend, BlindbitClient};

/// Blindbit's spent-index attests *that* an outpoint was consumed but not
/// the spending transaction; this all-zeros txid is the documented
/// "spender unattested by this backend" marker on `MatchedInput::spent_by`.
#[must_use]
pub fn spender_unattested() -> Txid {
    core_spender_unattested()
}

/// Graded empty signal (D6): warn after this many consecutive zero-match
/// blocks.
pub const DEFAULT_EMPTY_WARN_AFTER: u32 = 100;
/// Graded empty signal (D6): hard-fail after this many consecutive
/// zero-match blocks, when the stretch also extends below the tip delta.
pub const DEFAULT_EMPTY_FAIL_AFTER: u32 = 500;
/// Graded empty signal (D6): zero-match blocks within this distance of the
/// tip are exempt from the hard-fail (recent blocks are legitimately empty).
pub const DEFAULT_EMPTY_TIP_DELTA: u32 = 10;

/// The blindbit-v1 backend as a [`ChainMonitorCore`]: pull-shaped truth leg
/// over the full tweak index, with capability probe, backend-verified tip
/// and graded empty signal integrated.
///
/// Cheaply cloneable (WI-7): every clone shares ONE matcher state (the
/// rolling owned-outpoint set inside the `Arc`'d [`LocalScanCore`]) and ONE
/// graded empty counter, so the live-delta leg ([`crate::live::
/// BlindbitLiveSource`]) and the pull core are the same matching instance.
#[derive(Debug, Clone)]
pub struct BlindbitMonitor {
    inner: Arc<BlindbitMonitorInner>,
}

/// The shared state behind [`BlindbitMonitor`].
#[derive(Debug, Clone)]
struct BlindbitMonitorInner {
    /// WI-6: the pull core is the shared `LocalScanCore` over this crate's
    /// backend — ONE matching implementation (full tweak index, no
    /// cut-through), carrying the rolling owned-outpoint set so newly
    /// created silent-payment outputs are actually discoverable. The
    /// matcher is `Arc`-shared (WI-7): the live leg matches with the same
    /// rolling state.
    core: LocalScanCore<BlindbitBackend>,
    client: BlindbitClient,
    dust_limit: Amount,
    caps: CapabilitySet,
    /// The chain this monitor was configured for (validated against the
    /// server's self-report at connect). Anchors the genesis birth
    /// checkpoint (`BindPoint::Birth(None)`).
    network: Network,
    /// Provisional tip reported by the capability probe. Used **only** for
    /// the graded empty-signal geometry; a bare height is never a
    /// checkpoint (D4).
    provisional_tip: Height,
    /// Interior-mutable so the shared `Arc` state can grade the rolling
    /// empty signal through `&self`; clones share ONE counter.
    consecutive_empty: Arc<Mutex<u32>>,
    empty_warn_after: u32,
    empty_fail_after: u32,
    empty_tip_delta: u32,
    /// CM-R1: the D-J birth-sweep suspension of the per-block graded empty
    /// signal. `true` while a FIRST-run (birth) sweep is in flight — empty
    /// stretches are the expected case in full history, so the graded
    /// signal would false-trip long before the sweep reaches the tip. The
    /// flag is shared by every clone (same `Arc`), set by
    /// `resume_session` for birth binds and re-armed when the birth
    /// sweep's pull stream reaches its end block (`block_data_stream`) —
    /// the engine-side counterpart of the session re-arming its own
    /// zero-match gate on `CaughtUp`.
    birth_sweep: Arc<AtomicBool>,
}

impl BlindbitMonitorInner {
    /// Probe the server's capability and chain identity, then connect.
    ///
    /// Refuses to scan blindly (D6) with [`ChainError::CapabilityRefused`]
    /// when the server serves no usable tweak flavor, and with
    /// [`ChainError::Consistency`] when the self-reported network does not
    /// match `expected_network` or the block-0 hash contradicts the
    /// genesis of the expected chain (a genesis probe that the server does
    /// not serve is a warning, not a mismatch fact).
    ///
    /// The resulting monitor declares exactly
    /// [`spdk_core::monitor::Capability::VerifiedTipWithHash`] — no mempool
    /// leg, no push stream; capabilities are never faked.
    pub async fn connect(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<Self, ChainError> {
        let info = client.info().await.map_err(|e| ChainError::ConnectionLost {
            detail: format!("capability probe failed: {e}"),
        })?;

        // Chain identity probe (D4): self-reported network must match.
        if info.network != expected_network {
            return Err(ChainError::Consistency {
                detail: format!(
                    "chain identity mismatch: server reports {:?}, configured {:?}",
                    info.network, expected_network
                ),
            });
        }

        // Refuse to scan blindly (D6): no usable tweak flavor on the server.
        if !(info.tweaks_full_basic
            || info.tweaks_full_with_dust_filter
            || info.tweaks_cut_through_with_dust_filter)
        {
            return Err(ChainError::CapabilityRefused {
                capability: "usable tweak flavor: refuse to scan blindly".to_owned(),
            });
        }

        // Genesis attestation (D4): on a public chain the self-reported
        // network is cross-checked against the block-0 hash when the server
        // serves it; a mismatch refuses to scan.
        let genesis = genesis_block(expected_network).block_hash();
        match client
            .filter_new_utxos(Height::from_consensus(0).map_err(|e| ChainError::Consistency {
                detail: format!("height 0 rejected: {e}"),
            })?)
            .await
        {
            Ok(filter) if filter.block_hash != genesis => {
                return Err(ChainError::Consistency {
                    detail: format!(
                        "genesis mismatch: server block 0 is {}, expected {genesis}",
                        filter.block_hash
                    ),
                });
            }
            Ok(_) => {}
            Err(e) => {
                log::warn!("genesis attestation unavailable (server does not serve block 0): {e}");
            }
        }

        let backend = BlindbitBackend::new(client.clone());
        Ok(Self {
            core: LocalScanCore::new(
                backend,
                b_scan,
                sp_receiver,
                owned_outpoints,
                dust_limit,
                // Full tweak index on the truth leg; cut-through is
                // reserved for live deltas (`live_delta_stream`).
                false,
            ),
            client,
            dust_limit,
            caps: CapabilitySet::none().with_verified_tip_with_hash(),
            network: expected_network,
            provisional_tip: info.height,
            consecutive_empty: Arc::new(Mutex::new(0)),
            empty_warn_after: DEFAULT_EMPTY_WARN_AFTER,
            empty_fail_after: DEFAULT_EMPTY_FAIL_AFTER,
            empty_tip_delta: DEFAULT_EMPTY_TIP_DELTA,
            birth_sweep: Arc::new(AtomicBool::new(false)),
        })
    }


    /// Backend-verified tip `(height, block_hash)` (D4).
    ///
    /// `/block-height` is a bare height — never a checkpoint on its own.
    /// The hash is attested through the backend's own data path (the
    /// per-block filter responses, each carrying its block hash) and
    /// cross-checked for consistency before the pair is returned.
    pub async fn verified_tip(&self) -> Result<(Height, BlockHash), ChainError> {
        let height = self
            .client
            .block_height()
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("tip height fetch failed: {e}"),
            })?;
        let hash = self.attested_hash_at(height).await?;
        Ok((height, hash))
    }

    /// Data-path hash attestation for ANY height (D4): the filter endpoints
    /// each carry the block hash of the height they served; requesting both
    /// and cross-checking the pair attests the hash without ever trusting a
    /// bare height report. Used for the verified tip and for birth
    /// checkpoints ([`BindPoint::Birth`]).
    async fn attested_hash_at(&self, height: Height) -> Result<BlockHash, ChainError> {
        let new_utxos = self
            .client
            .filter_new_utxos(height)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("hash fetch at height {height} failed: {e}"),
            })?;
        if new_utxos.block_height != height {
            return Err(ChainError::Consistency {
                detail: format!(
                    "new-utxo filter reports block {} for requested height {height}",
                    new_utxos.block_height
                ),
            });
        }
        let spent = self
            .client
            .filter_spent(height)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("hash cross-check at height {height} failed: {e}"),
            })?;
        if spent.block_hash != new_utxos.block_hash {
            return Err(ChainError::Consistency {
                detail: format!(
                    "hash mismatch between filter endpoints at height {height}: {} vs {}",
                    new_utxos.block_hash, spent.block_hash
                ),
            });
        }
        Ok(new_utxos.block_hash)
    }

    /// Cut-through stream for **live deltas only** (`/tweaks`).
    ///
    /// The shared contract reserves cut-through for live deltas; history
    /// (birth/recovery/startup sweeps) must go through
    /// [`ChainMonitorCore::block_data_stream`], which always uses the full
    /// `/tweak-index` because cut-through silently misses spent outputs.
    ///
    /// `depth_tip` is the caller's already-verified tip (D5): the deltas
    /// are depth-attributed against the tip the tick emitted, not a
    /// re-fetched — possibly newer — one (CM-NC3 review finding 4).
    pub fn live_delta_stream(
        &self,
        range: RangeInclusive<Height>,
        depth_tip: u32,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let start = range.start().to_consensus_u32();
        let end = range.end().to_consensus_u32();
        Box::pin(stream::iter(start..=end).then(move |height| async move {
            self.live_bundle(height, true, depth_tip).await
        }))
    }

    /// The sync tip view of the armed pull core (D4) — the trait-level
    /// `verified_tip` of the wrapped [`LocalScanCore`].
    fn verified_tip_sync(&self) -> Option<(Height, BlockHash)> {
        self.core.verified_tip()
    }

    /// D5 tip for depth attribution: the backend-attested tip when reachable,
    /// otherwise the connect-time self-reported height (logged — a degraded
    /// but still data-path-sourced tip, never a silent guess).
    async fn depth_tip(&self) -> u32 {
        match self.verified_tip().await {
            Ok((height, _)) => height.to_consensus_u32(),
            Err(e) => {
                log::warn!(
                    "attested tip unavailable for D5 depth ({e}); using connect-time self-reported height {}",
                    self.provisional_tip.to_consensus_u32()
                );
                self.provisional_tip.to_consensus_u32()
            }
        }
    }

    /// Pull one LIVE block through the cut-through endpoint and map it onto
    /// a [`BlockDataBundle`]. Matching goes through the shared matcher held
    /// by the local scan core (WI-6) — one matching implementation for the
    /// pull core and the live leg.
    async fn live_bundle(
        &self,
        height: u32,
        cut_through: bool,
        depth_tip: u32,
    ) -> Result<BlockDataBundle, ChainError> {
        let block_height = Height::from_consensus(height).expect("range bounds are heights");
        let data = self
            .core
            .backend()
            .get_block_data_for_range(
                block_height..=block_height,
                self.dust_limit,
                cut_through,
            )
            .next()
            .await
            .ok_or_else(|| ChainError::FetchFailed {
                detail: format!("empty pull stream for block {block_height}"),
            })?
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("block {block_height} pull failed: {e}"),
            })?;
        let block_hash = data.blkhash();
        let tweaks = data.tweaks();

        let (outs, ins) = self
            .core
            .matcher()
            .match_block(self.core.backend(), &data)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("block {block_height} match failed: {e:#}"),
            })?;
        let matched_outputs: Vec<MatchedOutput> = outs
            .into_iter()
            .map(|(outpoint, out)| MatchedOutput {
                txid: outpoint.txid,
                vout: outpoint.vout,
                spend: Some(out),
            })
            .collect();
        let matched_inputs: Vec<MatchedInput> = ins
            .into_iter()
            .map(|outpoint| MatchedInput {
                outpoint,
                spent_by: spender_unattested(),
            })
            .collect();
        self.grade_empty_range(block_height, &matched_outputs, &matched_inputs)?;

        Ok(BlockDataBundle {
            height: block_height,
            block_hash,
            tweaks,
            matched_outputs,
            matched_inputs,
            // D5 depth attribution: the truthful confirmation count of this
            // block against the backend's tip (attested per stream, connect-
            // time self-report as the logged fallback). Height 0 stays 0 —
            // the mempool sentinel never counts a confirmation.
            confirmation_depth: DepthBuffer::new(depth_tip).confirmations(height),
        })
    }

    /// Graded empty signal (D6): zero-match blocks warn first, then
    /// hard-fail once the consecutive empty stretch exceeds the fail
    /// threshold **and** extends more than the tip delta below the
    /// provisional tip (recent blocks near the tip are legitimately empty).
    fn grade_empty_range(
        &self,
        block_height: Height,
        matched_outputs: &[MatchedOutput],
        matched_inputs: &[MatchedInput],
    ) -> Result<(), ChainError> {
        // CM-R1: suspended for a BIRTH sweep (D-J — empty stretches are the
        // expected case in full history); the session's zero-match gate
        // carries the same suspension and this flag is re-armed when the
        // birth sweep's pull stream reaches its end block.
        if self.birth_sweep.load(Ordering::Relaxed) {
            return Ok(());
        }
        if !matched_outputs.is_empty() || !matched_inputs.is_empty() {
            *self.consecutive_empty.lock().expect("empty-signal lock") = 0;
            return Ok(());
        }
        let empty = {
            let mut counter = self.consecutive_empty.lock().expect("empty-signal lock");
            *counter += 1;
            *counter
        };
        if empty == self.empty_warn_after {
            log::warn!("blindbit monitor: {empty} consecutive zero-match blocks (graded signal)");
        }
        let tip_floor = self
            .provisional_tip
            .to_consensus_u32()
            .saturating_sub(self.empty_tip_delta);
        if empty >= self.empty_fail_after && block_height.to_consensus_u32() < tip_floor {
            return Err(ChainError::Consistency {
                detail: format!(
                    "{empty} consecutive zero-match blocks below the tip delta — refusing to scan blindly"
                ),
            });
        }
        Ok(())
    }
}

impl ChainMonitorCore for BlindbitMonitor {
    fn capabilities(&self) -> &CapabilitySet {
        self.inner.capabilities()
    }

    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        self.inner.verified_tip_sync()
    }

    /// CM-FIX (grok review 2026-12-25 finding 2): re-attest the tip through
    /// the filter endpoints on EVERY session tick and re-arm the sync view
    /// the session's pull range reads — a tip armed once at bind never
    /// advanced, so the D5-held tail was never re-served and never
    /// confirmed. The re-arm forks the shared state only when the tip moved
    /// (the matcher `Arc` stays shared either way); a failed attestation is
    /// a fact (D6), never a silent stale tip.
    fn refresh_verified_tip(&mut self) -> RefreshTipFuture<'_> {
        Box::pin(async move {
            let (height, hash) = self.inner.verified_tip().await?;
            if self.inner.verified_tip_sync() != Some((height, hash)) {
                let inner = Arc::make_mut(&mut self.inner);
                inner.core.set_verified_tip((height, hash));
            }
            Ok(Some((height, hash)))
        })
    }

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        self.inner.block_data_stream(range)
    }
}

/// Where a session bound through [`BlindbitMonitor::connect_and_bind`]
/// starts its history.
///
/// Binding at the verified tip is ONLY correct for a wallet that is already
/// caught up: the session's pull leg sweeps `checkpoint+1..=verified_tip`,
/// so a birth wallet bound at the tip sees an empty sweep and never learns
/// about any payment mined before the bind (CM-FIX, grok review
/// 2026-12-25 finding 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindPoint {
    /// Birth wallet: sweep the FULL history — from genesis, or from the
    /// wallet birthday (the session checkpoint binds at `birthday - 1`,
    /// its hash attested through the filter endpoints — never a bare
    /// height, D4). Genesis carries no silent payments (its coinbase is
    /// unspendable), so a genesis bind skips nothing. Empty stretches are
    /// the expected case in a birth sweep, so the D-J graded zero-match
    /// gate is suspended for these sessions; the per-block capability
    /// cross-check still refuses a lying backend. Emptiness alone cannot
    /// detect a censored index over full history — that is inherent to
    /// history scanning, not a regression.
    Birth(Option<Height>),
    /// Already caught up: bind at the backend-verified tip; the pull leg
    /// is empty. ONLY for a wallet whose persisted checkpoint is the tip
    /// (or a wallet that provably has no earlier payments) — use
    /// [`BindPoint::Birth`] for every first bind, and
    /// [`BlindbitMonitor::connect_and_resume`] to resume from a persisted
    /// checkpoint.
    CaughtUp,
}

impl BlindbitMonitor {
    /// Probe the server's capability and chain identity, then connect
    /// (see [`BlindbitMonitorInner::connect`]).
    pub async fn connect(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<Self, ChainError> {
        let inner = BlindbitMonitorInner::connect(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
        )
        .await?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Builder: override the graded empty-signal thresholds (D6). The
    /// rebuilt shared state keeps the SAME `Arc`'d matcher, so the rolling
    /// owned-outpoint set survives the override.
    #[must_use]
    pub fn with_empty_signal_thresholds(
        self,
        warn_after: u32,
        fail_after: u32,
        tip_delta: u32,
    ) -> Self {
        let mut inner = (*self.inner).clone();
        inner.empty_warn_after = warn_after;
        inner.empty_fail_after = fail_after;
        inner.empty_tip_delta = tip_delta;
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Backend-verified tip `(height, block_hash)` (D4) — see
    /// [`BlindbitMonitorInner::verified_tip`].
    pub async fn verified_tip(&self) -> Result<(Height, BlockHash), ChainError> {
        self.inner.verified_tip().await
    }

    /// Connect, verify the tip and bind a [`MonitorSession`] whose
    /// checkpoint commits on the `bind` point's hash (D4):
    /// [`BindPoint::Birth`] sweeps the FULL history (genesis, or the wallet
    /// birthday) so a birth wallet actually sees payments mined before the
    /// bind; [`BindPoint::CaughtUp`] binds at the verified tip for an
    /// already-caught-up wallet. The session is returned unswept and
    /// WITHOUT a live leg: the startup sweep is a GATE here — the sweep
    /// itself runs as the first leg of the session's `events()` stream
    /// (CONTRACT rules 3/5: the full tweak index over
    /// `checkpoint+1..=verified_tip`), before any live event flows. Call
    /// [`MonitorSession::startup_sweep`] once, then consume `events()`
    /// ticks; add a live leg via `connect_and_bind_with_live`.
    pub async fn connect_and_bind(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        bind: BindPoint,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let monitor = Self::connect(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
        )
        .await?;
        let checkpoint = match bind {
            BindPoint::CaughtUp => monitor.verified_tip().await?,
            BindPoint::Birth(birthday) => monitor.birth_checkpoint(birthday).await?,
        };
        Self::resume_session(
            monitor,
            checkpoint,
            matches!(bind, BindPoint::Birth(_)),
            false,
        )
        .await
    }

    /// Like [`BlindbitMonitor::connect_and_bind`], with the WI-7 live leg
    /// folded in: a [`crate::live::BlindbitLiveSource`] sharing this
    /// monitor's matcher, tagged
    /// [`BackendExtension::Blindbit`]` { cut_through: true }` (D1). Polling
    /// ownership per D-H, superseded at the consumer layer (consumer
    /// redesign): at this layer the ticks stay consumer-driven with NO
    /// internal timer; the consumer facade drives them back to back on its
    /// long-lived stream, waiting `poll_interval` between ticks (CONTRACT
    /// rule 8) — each
    /// `events()` call is one live tick (the stream ends on a quiet tick).
    pub async fn connect_and_bind_with_live(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        bind: BindPoint,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let monitor = Self::connect(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
        )
        .await?;
        let checkpoint = match bind {
            BindPoint::CaughtUp => monitor.verified_tip().await?,
            BindPoint::Birth(birthday) => monitor.birth_checkpoint(birthday).await?,
        };
        Self::resume_session(
            monitor,
            checkpoint,
            matches!(bind, BindPoint::Birth(_)),
            true,
        )
        .await
    }

    /// WI-9 (rule 5 reconnect): bind a session whose pull leg re-sweeps from
    /// a CONSUMER-supplied checkpoint — the persisted checkpoint of an
    /// earlier session (`MonitorSession::checkpoint`). The tip is verified
    /// exactly as in [`Self::connect_and_bind`] (the pull leg runs
    /// `checkpoint+1..=verified_tip` through the shared fold); the supplied
    /// checkpoint's hash was committed on observed hashes by the earlier
    /// session, and connect RE-VERIFIES it against the data path before
    /// binding (D4, owner unpark 2026-12-30): the hash is attested at the
    /// checkpoint height through BOTH filter endpoints
    /// (`attested_hash_at`, never a bare height) and a mismatch is a loud
    /// `Consistency` fact — no session (and therefore no sweep) is ever
    /// armed from a refused checkpoint, and there is no fallback rescan
    /// from 0. This is also the sanctioned path for an already-caught-up
    /// wallet that wants to resume from its persisted checkpoint — a first
    /// bind belongs to [`Self::connect_and_bind`] with [`BindPoint::Birth`].
    pub async fn connect_and_resume(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        checkpoint: (Height, BlockHash),
    ) -> Result<MonitorSession<Self>, ChainError> {
        Self::connect_and_resume_inner(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
            checkpoint,
            false,
            false,
        )
        .await
    }

    /// Like [`BlindbitMonitor::connect_and_resume`], with the WI-7 live leg
    /// folded in (see [`Self::connect_and_bind_with_live`]).
    pub async fn connect_and_resume_with_live(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        checkpoint: (Height, BlockHash),
    ) -> Result<MonitorSession<Self>, ChainError> {
        Self::connect_and_resume_inner(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
            checkpoint,
            false,
            true,
        )
        .await
    }

    /// CM-R1 (facade birth flag): like [`Self::connect_and_resume_with_live`],
    /// but the binding is the wallet's FIRST run (a birth bind at a
    /// consumer-supplied checkpoint — the genesis or `(birthday - 1, hash)`
    /// pair a first-run wallet hands the facade). The checkpoint is verified
    /// exactly as in [`Self::connect_and_resume_inner`], and the D-J graded
    /// zero-match gate is suspended for the first sweep (empty stretches are
    /// the EXPECTED case in full history — the cumulative gate would
    /// false-trip into a `Disconnected` fact long before the sweep reaches
    /// the tip); the session re-arms the gate when the sweep reports
    /// `CaughtUp`, so post-catch-up empty growth is graded again. A RESUME
    /// from a persisted checkpoint belongs to
    /// [`Self::connect_and_resume_with_live`] (gate armed) — a persisted
    /// checkpoint was already caught up once.
    pub async fn connect_and_resume_first_run_with_live(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        checkpoint: (Height, BlockHash),
    ) -> Result<MonitorSession<Self>, ChainError> {
        Self::connect_and_resume_inner(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
            checkpoint,
            true,
            true,
        )
        .await
    }


    /// Shared consumer-resume binding (D4, owner unpark 2026-12-30): the
    /// consumer's persisted checkpoint hash is verified against the
    /// backend's own data path at that height — the attestation goes
    /// through BOTH filter endpoints (`attested_hash_at`), never a bare
    /// height — BEFORE the session binds. A mismatch is a loud
    /// `Consistency` fact and no session (and therefore no sweep) is ever
    /// armed from a refused checkpoint; there is no fallback rescan from 0.
    #[expect(clippy::too_many_arguments)]
    async fn connect_and_resume_inner(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        checkpoint: (Height, BlockHash),
        birth: bool,
        with_live: bool,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let monitor = Self::connect(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
        )
        .await?;
        // The checkpoint hash is verified against the backend's own data
        // path at that height — the attestation goes through BOTH filter
        // endpoints (`attested_hash_at`) — BEFORE the session binds. A
        // height-0 checkpoint carries a genesis-fallback arm: a blindbit
        // server may not serve block 0 (the connect-time genesis probe is
        // best-effort for the same reason). When the endpoints DO attest
        // block 0, the supplied hash must match it; when they cannot, the
        // genesis identity itself carries the check (a height-0 checkpoint
        // can only be the network's genesis hash — anything else is a
        // foreign checkpoint and refuses).
        match monitor.inner.attested_hash_at(checkpoint.0).await {
            Ok(observed_hash) => {
                verify_resume(
                    checkpoint.0.to_consensus_u32(),
                    checkpoint.1,
                    &ObservedBlock {
                        height: checkpoint.0.to_consensus_u32(),
                        hash: observed_hash,
                    },
                )?;
            }
            Err(err) if checkpoint.0.to_consensus_u32() == 0 => {
                let genesis = genesis_block(monitor.inner.network).block_hash();
                if checkpoint.1 != genesis {
                    return Err(ChainError::Consistency {
                        detail: format!(
                            "checkpoint at height 0 is {checkpoint_hash}, not the {network} genesis {genesis}, and the server cannot attest block 0: {err}",
                            checkpoint_hash = checkpoint.1,
                            network = monitor.inner.network,
                        ),
                    });
                }
            }
            Err(err) => return Err(err),
        }
        Self::resume_session(monitor, checkpoint, birth, with_live).await
    }

    /// Shared binding: verify the tip, arm the session's pull leg (D4/D-D)
    /// and optionally fold the live source in (WI-7/D1). The session
    /// checkpoint is the CALLER's ([`BindPoint::CaughtUp`] the
    /// backend-verified tip; [`BindPoint::Birth`] genesis or `birthday - 1`
    /// with a data-path-attested hash; `connect_and_resume` the consumer's
    /// persisted checkpoint, WI-9). `birth` marks a BIRTH session: the D-J
    /// graded zero-match gate is suspended for its sweeps (empty stretches
    /// are the expected case in full history).
    async fn resume_session(
        mut monitor: Self,
        checkpoint: (Height, BlockHash),
        birth: bool,
        with_live: bool,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let (height, hash) = monitor.verified_tip().await?;
        {
            // Still uniquely held here: arm the pull leg before sharing.
            let inner = Arc::make_mut(&mut monitor.inner);
            inner.core.set_verified_tip((height, hash));
        }
        let mut session = MonitorSession::new(monitor.clone(), checkpoint);
        if birth {
            // CM-R1: suspend the ENGINE-side graded empty signal too — the
            // session's zero-match gate is only one of the two gates that
            // would false-trip on a full-history sweep.
            monitor.inner.birth_sweep.store(true, Ordering::Relaxed);
            // D-J: empty stretches are the EXPECTED case in a birth sweep
            // (most history holds no payment for this wallet) — the
            // cumulative gate would false-trip into a `Disconnected` fact
            // long before the sweep reaches the tip. The per-block
            // capability cross-check still refuses a lying backend. The
            // suspension is SCOPED to the birth sweep (CM-FIX, grok
            // fix-series review 2026-12-27 minors): the session re-arms the
            // gate when the sweep reports `CaughtUp`, so post-catch-up empty
            // growth is graded again.
            session = session.with_zero_match_suspended();
        }
        if with_live {
            session = session.with_live_source(
                Box::new(crate::live::BlindbitLiveSource::new(monitor)),
                BackendExtension::Blindbit { cut_through: true },
            );
        }
        Ok(session)
    }

    /// The birth checkpoint for [`BindPoint::Birth`]: genesis
    /// `(0, genesis_hash)` when no birthday is given (or the birthday is
    /// block 0), else `(birthday - 1, hash)` with the hash attested through
    /// the filter endpoints (D4 — never a bare height). Genesis carries no
    /// silent payments (its coinbase is unspendable), so a genesis bind
    /// skips nothing.
    async fn birth_checkpoint(
        &self,
        birthday: Option<Height>,
    ) -> Result<(Height, BlockHash), ChainError> {
        let height_zero =
            Height::from_consensus(0).map_err(|e| ChainError::Consistency {
                detail: format!("height 0 rejected: {e}"),
            })?;
        match birthday {
            None => Ok((height_zero, genesis_block(self.inner.network).block_hash())),
            Some(birthday) if birthday.to_consensus_u32() == 0 => {
                Ok((height_zero, genesis_block(self.inner.network).block_hash()))
            }
            Some(birthday) => {
                let checkpoint_height = Height::from_consensus(
                    birthday
                        .to_consensus_u32()
                        .checked_sub(1)
                        .expect("birthday > 0 checked above"),
                )
                .map_err(|e| ChainError::Consistency {
                    detail: format!("birthday checkpoint height rejected: {e}"),
                })?;
                let hash = self.inner.attested_hash_at(checkpoint_height).await?;
                Ok((checkpoint_height, hash))
            }
        }
    }

    /// Cut-through stream for **live deltas only** (`/tweaks`) — see
    /// [`BlindbitMonitorInner::live_delta_stream`]. The caller supplies the
    /// D5 depth tip it already verified (one poll per tick, CM-NC3 review
    /// finding 4).
    pub fn live_delta_stream(
        &self,
        range: RangeInclusive<Height>,
        depth_tip: u32,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        self.inner.live_delta_stream(range, depth_tip)
    }
}

impl ChainMonitorCore for BlindbitMonitorInner {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        self.verified_tip_sync()
    }

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        // The pull core is the shared `LocalScanCore` (WI-6): full tweak
        // index, shared matcher, rolling owned-outpoint set. This wrapper
        // only adds the blindbit-specific D5 depth attribution and the
        // graded empty signal.
        let end = range.end().to_consensus_u32();
        let inner = self.core.block_data_stream(range);
        Box::pin(
            stream::once(async move { (self.depth_tip().await, inner) }).flat_map(
                move |(tip, inner)| {
                    inner.then(move |item| async move {
                        match item {
                            Ok(bundle) => {
                                let bundle = BlockDataBundle {
                                    confirmation_depth: DepthBuffer::new(tip)
                                        .confirmations(bundle.height.to_consensus_u32()),
                                    ..bundle
                                };
                                self.grade_empty_range(
                                    bundle.height,
                                    &bundle.matched_outputs,
                                    &bundle.matched_inputs,
                                )?;
                                // CM-R1: the birth sweep reached its end
                                // block — re-arm the graded signal so
                                // post-catch-up empty growth grades again
                                // (the session re-arms its own zero-match
                                // gate on `CaughtUp`).
                                if bundle.height.to_consensus_u32() == end {
                                    self.birth_sweep
                                        .store(false, Ordering::Relaxed);
                                }
                                Ok(bundle)
                            }
                            Err(fact) => Err(fact),
                        }
                    })
                },
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    /// CM-R1: the long mock sweeps (hundreds of sequential HTTP requests)
    /// serialize against each other — run concurrently their request storms
    /// exhaust the process fd budget mid-sweep (`Too many open files`).
    static LONG_SWEEP: std::sync::Mutex<()> = std::sync::Mutex::new(());

    use std::collections::{HashMap, HashSet};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::XOnlyPublicKey;
    use bitcoin::{Amount, BlockHash, Network, OutPoint, Txid};
    use futures::StreamExt as _;
    use spdk_core::monitor::{
        BackendExtension, ChainError, ChainMonitor as _, ChainMonitorCore as _, MonitorEvent,
        MonitorSession,
    };

    use super::{BindPoint, BlindbitMonitor, spender_unattested};
    use crate::producer::BlindbitObservationProducer;
    use spdk_core::monitor::{DeliveryLeg, Observation};
    use crate::BlindbitClient;
    use crate::live::BlindbitLiveSource;
    use crate::utils::input_hashes_map;

    /// Drive async client code on a tokio reactor (reqwest requires one);
    /// the mock server side stays plain `std::net`.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(fut)
    }

    const HASH_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const HASH_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const MAINNET_GENESIS: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    /// Minimal mock blindbit server: canned status+JSON per request path
    /// (query stripped), records every requested path. No new dependencies.
    /// Routes are MUTABLE (WI-7): a test can advance the mock tip (chain
    /// advance) by swapping routes between live ticks.
    struct MockServer {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        routes: Arc<Mutex<HashMap<String, (u16, String)>>>,
    }

    fn spawn_mock(routes: Vec<(String, u16, String)>) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let route_map: Arc<Mutex<HashMap<String, (u16, String)>>> = Arc::new(Mutex::new(
            routes
                .into_iter()
                .map(|(path, status, body)| (path, (status, body)))
                .collect(),
        ));
        let seen = Arc::clone(&requests);
        let served = Arc::clone(&route_map);
        // One thread per connection (the scenario fixture's pattern): the
        // single-threaded accept loop serialized every request behind one
        // blocking `read`, so a client connection pattern that opens a
        // socket before writing on it deadlocked the whole mock and the
        // next request timed out (seen on the CM-FIX re-sweep path).
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                let served = Arc::clone(&served);
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 8192];
                    let read = stream.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..read]);
                let request_line = head.lines().next().unwrap_or_default();
                let path = request_line.split_whitespace().nth(1).unwrap_or_default();
                let path = path.split('?').next().unwrap_or_default().to_owned();
                seen.lock().expect("lock").push(path.clone());
                let (status, body) = served
                    .lock()
                    .expect("lock")
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, "{}".to_owned()));
                let reason = if status == 200 { "OK" } else { "Internal Server Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        MockServer {
            port,
            requests,
            routes: route_map,
        }
    }

    impl MockServer {
        /// Swap in new routes (a chain advance between live ticks). Routes
        /// not mentioned keep serving.
        fn update_routes(&self, routes: Vec<(String, u16, String)>) {
            let mut map = self.routes.lock().expect("lock");
            for (path, status, body) in routes {
                map.insert(path, (status, body));
            }
        }

        fn requested(&self) -> Vec<String> {
            self.requests.lock().expect("lock").clone()
        }
    }

    fn info_json(
        network: &str,
        height: u32,
        full_basic: bool,
        full_dust: bool,
        cut_through: bool,
    ) -> String {
        format!(
            r#"{{"network":"{network}","height":{height},"tweaks_only":false,"tweaks_full_basic":{full_basic},"tweaks_full_with_dust_filter":{full_dust},"tweaks_cut_through_with_dust_filter":{cut_through}}}"#
        )
    }

    fn filter_json(hash: &str, height: u32) -> String {
        format!(
            r#"{{"block_hash":"{hash}","block_height":{height},"data":"00","filter_type":0}}"#
        )
    }

    fn h906() -> Height {
        Height::from_consensus(906).expect("valid height")
    }

    fn height(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
    }

    fn url(port: u16) -> String {
        format!("http://127.0.0.1:{port}")
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_scan_secret() -> (bitcoin::secp256k1::SecretKey, silentpayments::receiving::Receiver) {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use silentpayments::receiving::{Label, Receiver};
        use silentpayments::{Network as SpNetwork, SpVersion};

        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .unwrap();
        (scan_sk, receiver)
    }

    fn connect_monitor(port: u16, network: Network) -> BlindbitMonitor {
        let client = BlindbitClient::new(&url(port)).expect("client");
        let (scan_sk, receiver) = test_scan_secret();
        block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            network,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect")
    }

    /// The pull core (and thus the synthesized startup sweep) uses the FULL
    /// tweak index and never the cut-through endpoint (D2).
    #[test]
    fn pull_core_uses_full_tweak_index() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":101}"#.to_owned()),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/tweak-index/101".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/new-utxos/101".to_owned(), 200, filter_json(HASH_A, 101)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/101".to_owned(), 200, filter_json(HASH_A, 101)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
            ("/utxos/101".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert_eq!(bundles.len(), 2, "one bundle per block");
        assert!(bundles.iter().all(Result::is_ok), "no facts expected: {bundles:?}");

        let requests = server.requested();
        assert!(
            requests.contains(&"/tweak-index/100".to_owned())
                && requests.contains(&"/tweak-index/101".to_owned()),
            "full index requested per block, got {requests:?}"
        );
        assert!(
            !requests.iter().any(|path| path.starts_with("/tweaks/")),
            "cut-through must not serve the pull core, got {requests:?}"
        );
        assert!(
            !requests.iter().any(|path| path.starts_with("/spent-index/")),
            "no spend probe with no owned outpoints, got {requests:?}"
        );

        // WI-7 extension: the full session surface — the synthesized startup
        // sweep (pull leg over checkpoint+1..=verified_tip) plus the folded
        // live source — never touches `/tweaks/` either. HISTORY is the
        // full tweak index; cut-through serves live deltas only.
        let mut monitor = monitor;
        let (tip_height, tip_hash) = block_on(monitor.verified_tip()).expect("verified tip");
        {
            let inner = std::sync::Arc::make_mut(&mut monitor.inner);
            inner.core.set_verified_tip((tip_height, tip_hash));
        }
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let live = BlindbitLiveSource::new(monitor.clone());
        let mut session = MonitorSession::new(monitor, (height(99), hash_a))
            .with_live_source(
                Box::new(live),
                BackendExtension::Blindbit { cut_through: true },
            );
        session.startup_sweep().expect("sweep");

        let stream = session.events().expect("events after sweep");
        let events: Vec<_> = block_on(stream.collect::<Vec<_>>());
        // The pull leg matched nothing and closes with its D-E stream facts
        // (CM-FIX grok F9 residual): the tip observed in the pull's own data
        // path, then `CaughtUp`. The live leg's first observation is the
        // connect-time tip report (rule 11) under the session's cut-through
        // tag — then the quiet stream ends.
        assert_eq!(
            events,
            vec![
                MonitorEvent::Tip { height: tip_height, block_hash: tip_hash },
                MonitorEvent::CaughtUp,
                MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
                MonitorEvent::Tip { height: tip_height, block_hash: tip_hash },
            ],
            "pull Tip + CaughtUp + live Extension + live tip report, got {events:?}"
        );

        let requests = server.requested();
        assert!(
            requests.iter().any(|path| path == "/tweak-index/101"),
            "the session sweep goes through the full index, got {requests:?}"
        );
        assert!(
            !requests.iter().any(|path| path.starts_with("/tweaks/")),
            "history (pull leg or sweep) never touches /tweaks/, got {requests:?}"
        );
    }

    /// WI-9: `connect_and_resume` binds the session at the CONSUMER's
    /// checkpoint and the pull leg re-sweeps `checkpoint+1..=verified_tip`
    /// through the shared fold (rule-5 reconnect on the public surface).
    #[test]
    fn resume_session_rebinds_at_consumer_checkpoint_and_resweeps() {
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":105}"#.to_owned()),
            // D4 resume verification attests the CONSUMER checkpoint's hash
            // through both filter endpoints before the session binds.
            ("/filter/new-utxos/99".to_owned(), 200, filter_json(HASH_A, 99)),
            ("/filter/spent/99".to_owned(), 200, filter_json(HASH_A, 99)),
        ];
        for h in 100..=105u32 {
            let h_str = h.to_string();
            routes.push((format!("/tweak-index/{h_str}"), 200, "[]".to_owned()));
            routes.push((
                format!("/filter/new-utxos/{h_str}"),
                200,
                filter_json(HASH_A, h),
            ));
            routes.push((format!("/filter/spent/{h_str}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/utxos/{h_str}"), 200, "[]".to_owned()));
        }
        let server = spawn_mock(routes);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let (scan_sk, receiver) = test_scan_secret();
        let mut session = block_on(BlindbitMonitor::connect_and_resume(
            BlindbitClient::new(&url(server.port)).expect("client"),
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            (height(99), hash_a),
        ))
        .expect("resume session");
        assert_eq!(
            session.checkpoint(),
            (height(99), hash_a),
            "the session binds at the CONSUMER checkpoint, never a fresh tip"
        );
        session.startup_sweep().expect("sweep");
        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        // The pull leg sweeps 100..=105 (empty, no live source): the settle
        // commits the deepest deep observed height (100) and fires its
        // Checkpoint fact, then the D-E stream facts (CM-FIX grok F9
        // residual): the observed pull tip, then `CaughtUp` (readiness).
        assert_eq!(
            events,
            vec![
                MonitorEvent::Checkpoint { height: height(100), block_hash: hash_a },
                MonitorEvent::Tip { height: height(105), block_hash: hash_a },
                MonitorEvent::CaughtUp,
            ],
            "quiet resume ends with the pull leg's Tip then CaughtUp, got {events:?}"
        );

        let requested = server.requested();
        assert!(
            requested.iter().any(|p| p == "/tweak-index/100")
                && requested.iter().any(|p| p == "/tweak-index/105"),
            "the resume pull leg re-sweeps checkpoint+1..=verified_tip through the full index, got {requested:?}"
        );
        assert!(
            !requested.iter().any(|p| p.starts_with("/tweaks/")),
            "the resume pull leg never touches cut-through, got {requested:?}"
        );
    }

    /// D4 genesis resume: on a server that does NOT serve block 0, a
    /// height-0 checkpoint resumes only on the network genesis hash (the
    /// connect-time genesis probe carries the identity check — same
    /// best-effort semantics), and a foreign height-0 hash refuses as a
    /// `Consistency` fact.
    #[test]
    fn connect_and_resume_at_genesis_without_block0_attestation_resumes_on_genesis_only() {
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            // The server does not serve block 0 (no /filter/new-utxos/0).
            ("/block-height".to_owned(), 200, r#"{"block_height":5}"#.to_owned()),
        ];
        for h in 1..=5u32 {
            let h_str = h.to_string();
            routes.push((format!("/tweak-index/{h_str}"), 200, "[]".to_owned()));
            routes.push((
                format!("/filter/new-utxos/{h_str}"),
                200,
                filter_json(HASH_A, h),
            ));
            routes.push((format!("/filter/spent/{h_str}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/utxos/{h_str}"), 200, "[]".to_owned()));
        }
        let server = spawn_mock(routes);
        let mainnet_genesis: BlockHash = MAINNET_GENESIS.parse().expect("genesis hash");
        let (scan_sk, receiver) = test_scan_secret();
        let mut session = block_on(BlindbitMonitor::connect_and_resume(
            BlindbitClient::new(&url(server.port)).expect("client"),
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            (height(0), mainnet_genesis),
        ))
        .expect("a genesis checkpoint resumes without a block-0 attestation");
        session.startup_sweep().expect("sweep");

        // A FOREIGN height-0 hash is a Consistency fact even without a
        // block-0 attestation.
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/block-height".to_owned(), 200, r#"{"block_height":5}"#.to_owned()),
        ]);
        let (scan_sk, receiver) = test_scan_secret();
        let hash_b: BlockHash = HASH_B.parse().expect("hash");
        let Err(err) = block_on(BlindbitMonitor::connect_and_resume(
            BlindbitClient::new(&url(server.port)).expect("client"),
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            (height(0), hash_b),
        )) else {
            panic!("a foreign height-0 checkpoint hash must refuse the resume");
        };
        assert!(
            matches!(err, ChainError::Consistency { .. }),
            "foreign genesis checkpoint is a Consistency fact, got {err:?}"
        );
    }

    /// D4 (owner unpark 2026-12-30): `connect_and_resume` verifies the
    /// CONSUMER-supplied checkpoint hash against the backend's own data
    /// path at that height — the attestation goes through BOTH filter
    /// endpoints (`attested_hash_at`), never a bare height.
    #[test]
    fn connect_and_resume_attests_checkpoint_hash_through_filter_endpoints() {
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":105}"#.to_owned()),
            ("/filter/new-utxos/99".to_owned(), 200, filter_json(HASH_A, 99)),
            ("/filter/spent/99".to_owned(), 200, filter_json(HASH_A, 99)),
        ];
        for h in 100..=105u32 {
            let h_str = h.to_string();
            routes.push((format!("/tweak-index/{h_str}"), 200, "[]".to_owned()));
            routes.push((
                format!("/filter/new-utxos/{h_str}"),
                200,
                filter_json(HASH_A, h),
            ));
            routes.push((format!("/filter/spent/{h_str}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/utxos/{h_str}"), 200, "[]".to_owned()));
        }
        let server = spawn_mock(routes);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let (scan_sk, receiver) = test_scan_secret();
        let mut session = block_on(BlindbitMonitor::connect_and_resume(
            BlindbitClient::new(&url(server.port)).expect("client"),
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            (height(99), hash_a),
        ))
        .expect("a matching checkpoint hash resumes");
        session.startup_sweep().expect("sweep");

        let requested = server.requested();
        assert!(
            requested.iter().any(|p| p == "/filter/new-utxos/99")
                && requested.iter().any(|p| p == "/filter/spent/99"),
            "the checkpoint hash is attested through BOTH filter endpoints, got {requested:?}"
        );
    }

    /// D4 (owner unpark 2026-12-30): a consumer checkpoint whose hash
    /// disagrees with the backend's data-path attestation at that height is
    /// a loud `Consistency` fact — connect refuses, no session is bound and
    /// NO sweep is ever armed from the refused checkpoint (never a silent
    /// rescan from 0).
    #[test]
    fn connect_and_resume_with_mismatched_checkpoint_hash_is_consistency_and_does_not_sweep() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":105}"#.to_owned()),
            ("/filter/new-utxos/99".to_owned(), 200, filter_json(HASH_A, 99)),
            ("/filter/spent/99".to_owned(), 200, filter_json(HASH_A, 99)),
            ("/filter/new-utxos/105".to_owned(), 200, filter_json(HASH_A, 105)),
            ("/filter/spent/105".to_owned(), 200, filter_json(HASH_A, 105)),
        ]);
        let hash_b: BlockHash = HASH_B.parse().expect("hash");
        let (scan_sk, receiver) = test_scan_secret();
        let Err(err) = block_on(BlindbitMonitor::connect_and_resume(
            BlindbitClient::new(&url(server.port)).expect("client"),
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            (height(99), hash_b),
        ))
        else {
            panic!("a mismatched checkpoint hash must refuse the resume");
        };
        assert!(
            matches!(err, ChainError::Consistency { .. }),
            "mismatch is a Consistency fact, got {err:?}"
        );
        let requested = server.requested();
        assert!(
            !requested.iter().any(|p| p.starts_with("/tweak-index/")),
            "no sweep may be armed from a refused checkpoint, got {requested:?}"
        );
    }

    /// CM-FIX (grok review 2026-12-25 finding 1): a BIRTH session bound
    /// from genesis sweeps the full history and CONFIRMS a payment mined
    /// at a height > 0 before any live tick — binding at the tip (the old
    /// behavior) leaves the pull leg `checkpoint+1..=verified_tip` empty
    /// and skips the payment entirely.
    #[test]
    fn birth_session_from_genesis_confirms_pre_bind_payment() {
        const PAY_HEIGHT: u32 = 101;
        const TIP: u32 = 107; // the payment sits 6 deep — past the D5 gate.
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let mainnet_genesis: BlockHash = MAINNET_GENESIS.parse().expect("genesis hash");

        let server =
            spawn_mock(birth_sweep_routes(TIP, Some(PAY_HEIGHT), &output_key, &tweak.to_string()));

        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            BindPoint::Birth(None),
        ))
        .expect("birth session");
        assert_eq!(
            session.checkpoint(),
            (height(0), mainnet_genesis),
            "a birth session binds at genesis, never at the tip"
        );
        session.startup_sweep().expect("sweep");

        // The FIRST events stream — no live source, no second tick: the
        // pre-bind payment confirms during the birth sweep itself.
        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        let confirmed: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                MonitorEvent::Confirmed(out) => Some(out),
                _ => None,
            })
            .collect();
        assert_eq!(
            confirmed.len(),
            1,
            "exactly the pre-bind payment confirms, got {events:?}"
        );
        assert_eq!(
            (confirmed[0].txid, confirmed[0].vout),
            (Txid::from_byte_array([0xaa; 32]), 0),
            "the pre-bind payment"
        );
        assert_eq!(
            confirmed[0].block_hash,
            Some(hash_a),
            "the payment's own block"
        );
        assert_eq!(
            confirmed[0].confirmation_depth,
            TIP - PAY_HEIGHT,
            "truthful D5 depth against the verified tip"
        );

        let requested = server.requested();
        assert!(
            requested.iter().any(|p| p == "/tweak-index/1")
                && requested.iter().any(|p| p == "/tweak-index/107"),
            "the birth sweep covers genesis+1..=verified tip, got {requested:?}"
        );
        assert!(
            !requested.iter().any(|p| p.starts_with("/tweaks/")),
            "the payment confirmed before any live leg ran, got {requested:?}"
        );
    }

    /// PIN (card `t_99e5c560`, unparked by the owner 2026-12-30): the
    /// blindbit matcher production path — bundle → fold → `Confirmed` —
    /// must carry `spend: Some` on every confirmed event so a reconnect
    /// rebuild from persisted `Confirmed` outputs can recover
    /// `script_pubkey`. Passes on the current production path and fails if
    /// the bundle mapping emits `spend: None`.
    #[test]
    fn pin_blindbit_confirmed_events_carry_spend_material() {
        const PAY_HEIGHT: u32 = 101;
        const TIP: u32 = 107; // the payment sits 6 deep — past the D5 gate.
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let server = spawn_mock(birth_sweep_routes(
            TIP,
            Some(PAY_HEIGHT),
            &output_key,
            &tweak.to_string(),
        ));

        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            BindPoint::Birth(None),
        ))
        .expect("birth session");
        session.startup_sweep().expect("sweep");

        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        let confirmed: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                MonitorEvent::Confirmed(out) => Some(out),
                _ => None,
            })
            .collect();
        assert_eq!(
            confirmed.len(),
            1,
            "exactly the pre-bind payment confirms, got {events:?}"
        );
        let spend = confirmed[0].spend.as_ref().unwrap_or_else(|| {
            panic!(
                "PIN: blindbit production Confirmed {}/{} emitted spend: None",
                confirmed[0].txid, confirmed[0].vout
            )
        });
        assert!(
            !spend.txout.script_pubkey.is_empty(),
            "PIN: blindbit spend material carries script_pubkey"
        );
    }

    /// CM-R1: a BIRTH sweep over a >500-block EMPTY stretch must complete —
    /// the per-block graded empty signal (`grade_empty_range`, fail threshold
    /// 500) is suspended alongside the session's zero-match gate for a birth
    /// bind, and re-arms when the birth sweep's pull reaches its end block (the
    /// engine-side counterpart of the session re-arming on `CaughtUp`).
    #[test]
    fn birth_sweep_over_a_long_empty_stretch_suspends_the_graded_empty_signal() {
        const TIP: u32 = 700; // > DEFAULT_EMPTY_FAIL_AFTER (500) empty blocks.
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();

        let routes = birth_sweep_routes(TIP, None, &output_key, &tweak.to_string());
        let server = spawn_mock(routes);

        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            BindPoint::Birth(None),
        ))
        .expect("birth session");
        session.startup_sweep().expect("sweep");
        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        assert!(
            events.iter().all(|e| !matches!(e, MonitorEvent::Disconnected(_))),
            "a birth sweep over {TIP} empty blocks must NOT trip the graded empty signal, got {events:?}"
        );
        assert!(
            events.iter().any(|e| matches!(e, MonitorEvent::CaughtUp)),
            "the birth sweep reaches CaughtUp over the long empty stretch, got {events:?}"
        );
    }

    /// CM-FIX: a birth session bound at the wallet birthday checkpoints at
    /// `birthday - 1` with a data-path-attested hash (never the tip, never
    /// a bare height), and the D-J graded zero-match gate is suspended —
    /// this sweep crosses 200 consecutive empty blocks, which would
    /// hard-fail an armed gate mid-sweep.
    #[test]
    fn birth_session_at_birthday_binds_at_birthday_minus_one_and_suspends_zero_match() {
        const BIRTHDAY: u32 = 100;
        const TIP: u32 = 300; // 201 empty swept blocks — past the D-J limit.
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let mut routes =
            birth_sweep_routes(TIP, None, &output_key, &tweak.to_string());
        // The birthday-1 hash attestation: BOTH filter endpoints agree
        // (later routes win the mock's path map over the sweep's empty 99).
        routes.push(("/filter/new-utxos/99".to_owned(), 200, filter_json(HASH_A, 99)));
        routes.push(("/filter/spent/99".to_owned(), 200, filter_json(HASH_A, 99)));
        let server = spawn_mock(routes);

        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            BindPoint::Birth(Some(height(BIRTHDAY))),
        ))
        .expect("birth session");
        assert_eq!(
            session.checkpoint(),
            (height(BIRTHDAY - 1), hash_a),
            "binds at birthday-1 with the data-path-attested hash"
        );
        session.startup_sweep().expect("sweep");
        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        assert!(
            events.iter().all(|e| !matches!(e, MonitorEvent::Disconnected(_))),
            "201 empty blocks are the expected birth-sweep case — no D-J hard-fail, got {events:?}"
        );
        // Every newly-deep empty birth-sweep height moves the committed
        // pair and fires its Checkpoint fact; beside them the leg closes
        // with Tip then CaughtUp.
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, MonitorEvent::Checkpoint { .. }))
                .count(),
            196,
            "heights 100..=295 (tip 300, depth 6) each commit and fire their Checkpoint fact, got {events:?}"
        );
        let non_checkpoint: Vec<_> = events
            .iter()
            .filter(|e| !matches!(e, MonitorEvent::Checkpoint { .. }))
            .collect();
        assert_eq!(
            non_checkpoint.len(),
            2,
            "beside the Checkpoint facts the empty birth sweep closes with Tip then CaughtUp, got {non_checkpoint:?}"
        );

        let requested = server.requested();
        assert!(
            !requested.iter().any(|p| p == "/tweak-index/99"),
            "only the hash is attested below the birthday; no sweep of it, got {requested:?}"
        );
        assert!(
            requested.iter().any(|p| p == "/tweak-index/100")
                && requested.iter().any(|p| p == "/tweak-index/300"),
            "the birth sweep covers birthday..=verified tip, got {requested:?}"
        );
    }

    /// `BindPoint::CaughtUp` is the explicit already-caught-up bind: the
    /// checkpoint is the verified tip and the pull leg is empty.
    #[test]
    fn caught_up_bind_binds_at_the_verified_tip() {
        let (scan_sk, receiver, _output_key, _tweak) = live_fixture();
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let server = spawn_mock(vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            BindPoint::CaughtUp,
        ))
        .expect("caught-up session");
        assert_eq!(
            session.checkpoint(),
            (height(900), hash_a),
            "the explicit caught-up bind commits on the verified tip"
        );
        session.startup_sweep().expect("sweep");
        let events: Vec<_> =
            block_on(session.events().expect("events").collect::<Vec<_>>());
        assert_eq!(
            events,
            vec![MonitorEvent::CaughtUp],
            "no pull leg at the tip, but the empty sweep reports CaughtUp, got {events:?}"
        );
        let requested = server.requested();
        assert!(
            !requested.iter().any(|p| p.starts_with("/tweak-index/")),
            "the caught-up bind sweeps nothing, got {requested:?}"
        );
    }

    /// Refuse to scan blindly when the server serves no usable flavor (D6).
    #[test]
    fn refuses_to_scan_without_usable_flavor() {
        let server = spawn_mock(vec![(
            "/info".to_owned(),
            200,
            info_json("main", 900, false, false, false),
        )]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let err = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            test_scan_secret().0,
            test_scan_secret().1,
            HashSet::new(),
        ))
        .expect_err("must refuse");
        assert!(
            matches!(err, ChainError::CapabilityRefused { .. }),
            "got {err:?}"
        );
        assert_eq!(
            server.requests.lock().expect("lock").len(),
            1,
            "probe only, no scanning"
        );
    }

    /// The tip is verified with a block hash through the backend's own data
    /// path; a bare height alone is never a checkpoint (D4).
    #[test]
    fn verified_tip_attests_block_hash() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let tip = block_on(monitor.verified_tip()).expect("verified tip");
        assert_eq!(tip.0, height(900));
        assert_eq!(tip.1.to_string(), HASH_A, "hash attested, not a bare height");

        // Hash mismatch between the two attesting endpoints is a fact.
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_B, 900)),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let err = block_on(monitor.verified_tip()).expect_err("mismatch must be a fact");
        assert!(matches!(err, ChainError::Consistency { .. }), "got {err:?}");
    }

    /// Per-block pull failures surface as closed [`ChainError`] facts,
    /// never swallowed (D6).
    #[test]
    fn per_block_failure_is_a_chain_error_fact() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 500, "{}".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let item =
            block_on(monitor.block_data_stream(height(100)..=height(100)).next());
        assert!(
            matches!(item, Some(Err(ChainError::FetchFailed { .. }))),
            "got {item:?}"
        );
    }

    /// Empty-but-valid data is graded: hard-fail once the consecutive empty
    /// stretch exceeds the threshold below the tip, exempt within the tip
    /// delta (D6).
    #[test]
    fn graded_empty_signal_hard_fails_below_tip() {
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
        ];
        for h in [100u32, 101] {
            routes.push((format!("/tweak-index/{h}"), 200, "[]".to_owned()));
            routes.push((format!("/filter/new-utxos/{h}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/filter/spent/{h}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/utxos/{h}"), 200, "[]".to_owned()));
        }
        let server = spawn_mock(routes.clone());
        let monitor = connect_monitor(server.port, Network::Bitcoin)
            .with_empty_signal_thresholds(1, 2, 0);

        let items: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert!(
            items[0].is_ok(),
            "first empty block still streams: {items:?}"
        );
        assert!(
            matches!(items[1], Err(ChainError::Consistency { .. })),
            "graded hard-fail once past the threshold below the tip: {items:?}"
        );

        // Within the tip delta the stretch is exempt (recent blocks are
        // legitimately empty).
        let server = spawn_mock(routes.clone());
        let monitor = connect_monitor(server.port, Network::Bitcoin)
            .with_empty_signal_thresholds(1, 2, 900);
        let items: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert!(
            items.iter().all(Result::is_ok),
            "no hard-fail within the tip delta: {items:?}"
        );
    }

    /// Chain-identity probe: a self-reported network that contradicts the
    /// configured one refuses to scan (D4).
    #[test]
    fn chain_identity_mismatch_refuses() {
        let server = spawn_mock(vec![(
            "/info".to_owned(),
            200,
            info_json("test", 900, true, true, true),
        )]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let err = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            test_scan_secret().0,
            test_scan_secret().1,
            HashSet::new(),
        ))
        .expect_err("must refuse");
        assert!(matches!(err, ChainError::Consistency { .. }), "got {err:?}");
    }

    // ---- D5 depth attribution (t_be59f872) ----

    /// D5: the bundle's `confirmation_depth` is the truthful confirmation
    /// count against the backend's verified tip — never the constant-0
    /// reservation. Block 100 at verified tip 105 is exactly 6 deep (the
    /// default D5 depth).
    #[test]
    fn bundle_depth_is_truthful_against_the_verified_tip() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":105}"#.to_owned()),
            ("/filter/new-utxos/105".to_owned(), 200, filter_json(HASH_A, 105)),
            ("/filter/spent/105".to_owned(), 200, filter_json(HASH_A, 105)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(100)).collect::<Vec<_>>());
        let bundle = bundles
            .into_iter()
            .next()
            .expect("one bundle")
            .expect("ok bundle");
        assert_eq!(
            bundle.confirmation_depth, 6,
            "block 100 at tip 105 is 6 deep (D5), got {}",
            bundle.confirmation_depth
        );
        assert!(
            server
                .requests
                .lock()
                .expect("lock")
                .iter()
                .any(|path| path == "/block-height"),
            "depth comes from the attested tip surface"
        );
    }

    /// A shallow block reports its PARTIAL depth (below the D5 default of 6
    /// it is not confirmed), and height 0 stays the mempool sentinel (0).
    #[test]
    fn shallow_bundle_reports_partial_depth() {
        // Verified tip 102: block 100 is 3 deep — not yet confirmed.
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":102}"#.to_owned()),
            ("/filter/new-utxos/102".to_owned(), 200, filter_json(HASH_A, 102)),
            ("/filter/spent/102".to_owned(), 200, filter_json(HASH_A, 102)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(100)).collect::<Vec<_>>());
        let bundle = bundles
            .into_iter()
            .next()
            .expect("one bundle")
            .expect("ok bundle");
        assert_eq!(
            bundle.confirmation_depth, 3,
            "3 confirmations at tip 102, got {}",
            bundle.confirmation_depth
        );
    }
    // ---- WI-6 (CM6): /utxos and /spent-index only on filter-matched blocks ----

    /// BIP-158 GCS over `items` keyed by `block_hash` (`M=784_931`, `P=19` — the
    /// `BlockFilter` parameters), hex-encoded for the mock filter `data` field.
    fn gcs_filter_hex(block_hash: &BlockHash, items: &[Vec<u8>]) -> String {
        use bitcoin::bip158::GcsFilterWriter;

        let hash = block_hash.to_byte_array();
        let k0 = u64::from_le_bytes(hash[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(hash[8..16].try_into().expect("8 bytes"));
        let mut content = Vec::new();
        {
            let mut writer = GcsFilterWriter::new(&mut content, k0, k1, 784_931, 19);
            for item in items {
                writer.add_element(item);
            }
            writer.finish().expect("gcs encode");
        }
        hex::encode(content)
    }

    fn filter_json_data(hash: &str, height: u32, data: &str) -> String {
        format!(
            r#"{{"block_hash":"{hash}","block_height":{height},"data":"{data}","filter_type":0}}"#
        )
    }

    /// Mock routes for a two-block stretch: block 100 carries NO tweaks (its
    /// filters cannot match), block 101 carries one tweak whose derived
    /// candidate keys are planted in the new-utxo filter, and the owned
    /// outpoint hash in the spent filter.
    fn filter_gated_routes(
        output_key: XOnlyPublicKey,
        tweak: &str,
        owned_input_hash: &[u8],
    ) -> Vec<(String, u16, String)> {
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let out_txid = Txid::from_byte_array([0xaa; 32]);
        let utxo = format!(
            r#"{{"txid":"{out_txid}","vout":0,"value":1000,"scriptpubkey":"5120{output_key}","block_height":101,"block_hash":"{HASH_A}","timestamp":0,"spent":false}}"#
        );
        let new_utxo_data = gcs_filter_hex(&hash_a, &[output_key.serialize().to_vec()]);
        let spent_data = gcs_filter_hex(&hash_a, &[owned_input_hash.to_vec()]);
        vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/tweak-index/101".to_owned(), 200, format!("[\"{tweak}\"]")),
            ("/filter/new-utxos/101".to_owned(), 200, filter_json_data(HASH_A, 101, &new_utxo_data)),
            ("/filter/spent/101".to_owned(), 200, filter_json_data(HASH_A, 101, &spent_data)),
            ("/utxos/101".to_owned(), 200, format!("[{utxo}]")),
            (
                "/spent-index/101".to_owned(),
                200,
                format!(
                    r#"{{"block_hash":"{HASH_A}","data":["{}"]}}"#,
                    hex::encode(owned_input_hash)
                ),
            ),
        ]
    }

    /// WI-6 acceptance: `/utxos` and `/spent-index` are fetched only on
    /// filter-matched blocks (the shared matcher gates on the block filters),
    /// and a matched output carries REAL spend material (no fixed scan-key
    /// set: newly created silent-payment outputs are discoverable).
    #[test]
    fn utxos_and_spent_index_fetched_only_on_filter_matched_blocks() {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use silentpayments::receiving::{Label, Receiver};
        use silentpayments::utils::receiving::calculate_ecdh_shared_secret;
        use silentpayments::{Network as SpNetwork, SpVersion};

        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .unwrap();

        let tweak_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
        let tweak = tweak_sk.public_key(&secp);
        let secret = calculate_ecdh_shared_secret(&tweak, &scan_sk);
        let output_key = receiver
            .generate_output_keys_from_shared_secret(&secret)
            .expect("output keys")
            .into_values()
            .next()
            .expect("one output key");

        let owned = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 3);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let owned_input_hash = *input_hashes_map(&HashSet::from([owned]), hash_a)
            .expect("hashes")
            .keys()
            .next()
            .expect("one hash");

        let server = spawn_mock(filter_gated_routes(
            output_key,
            &tweak.to_string(),
            &owned_input_hash,
        ));
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let monitor = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::from([owned]),
        ))
        .expect("connect");

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert_eq!(bundles.len(), 2, "one bundle per block: {bundles:?}");
        let bundle_100 = bundles[0].as_ref().expect("block 100 bundle ok");
        let bundle_101 = bundles[1].as_ref().expect("block 101 bundle ok");

        assert!(
            bundle_100.matched_outputs.is_empty() && bundle_100.matched_inputs.is_empty(),
            "no tweaks and no spend filter match on block 100: {bundle_100:?}"
        );
        assert_eq!(bundle_101.matched_outputs.len(), 1, "{bundle_101:?}");
        let matched = &bundle_101.matched_outputs[0];
        assert_eq!((matched.txid, matched.vout), (Txid::from_byte_array([0xaa; 32]), 0));
        let spend = matched
            .spend
            .as_ref()
            .expect("the shared matcher restores real spend material");
        assert_eq!(spend.txout.value, Amount::from_sat(1000));
        let expected_spk: Vec<u8> = [0x51u8, 0x20]
            .into_iter()
            .chain(output_key.serialize())
            .collect();
        assert_eq!(
            spend.txout.script_pubkey.as_bytes(),
            expected_spk,
            "p2tr script of the matched output key"
        );
        assert_eq!(bundle_101.matched_inputs.len(), 1, "{bundle_101:?}");
        assert_eq!(bundle_101.matched_inputs[0].outpoint, owned);
        assert_eq!(bundle_101.matched_inputs[0].spent_by, spender_unattested());

        let requests = server.requests.lock().expect("lock");
        assert!(requests.contains(&"/utxos/101".to_owned()), "{requests:?}");
        assert!(requests.contains(&"/spent-index/101".to_owned()), "{requests:?}");
        assert!(
            !requests.contains(&"/utxos/100".to_owned()),
            "/utxos only on filter-matched blocks, got {requests:?}"
        );
        assert!(
            !requests.contains(&"/spent-index/100".to_owned()),
            "/spent-index only on filter-matched blocks, got {requests:?}"
        );
    }

    // ---- WI-7 (CM7): the blindbit live leg ----

    /// Mock routes for one live-delta stretch: block 901 carries the
    /// matching cut-through tweak with the derived output key planted in
    /// its new-utxo filter; every block 901..=tip gets cut-through, full
    /// index (CM-FIX: every tick re-sweeps the uncommitted window through
    /// the full index), filter and utxo routes (empty tweaks, empty filters
    /// for the non-matching ones).
    fn live_delta_routes(
        tip: u32,
        output_key: &XOnlyPublicKey,
        tweak: &str,
    ) -> Vec<(String, u16, String)> {
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let out_txid = Txid::from_byte_array([0xaa; 32]);
        let utxo = format!(
            r#"{{"txid":"{out_txid}","vout":0,"value":1000,"scriptpubkey":"5120{output_key}","block_height":901,"block_hash":"{HASH_A}","timestamp":0,"spent":false}}"#
        );
        let new_utxo_data = gcs_filter_hex(&hash_a, &[output_key.serialize().to_vec()]);
        let mut routes = Vec::new();
        for block in 901..=tip {
            let (tweaks_body, utxo_body) = if block == 901 {
                (format!("[\"{tweak}\"]"), format!("[{utxo}]"))
            } else {
                ("[]".to_owned(), "[]".to_owned())
            };
            let new_utxo = if block == 901 {
                filter_json_data(HASH_A, block, &new_utxo_data)
            } else {
                filter_json_data(HASH_A, block, "00")
            };
            routes.push((format!("/tweaks/{block}"), 200, tweaks_body.clone()));
            routes.push((format!("/tweak-index/{block}"), 200, tweaks_body));
            routes.push((format!("/filter/new-utxos/{block}"), 200, new_utxo));
            routes.push((
                format!("/filter/spent/{block}"),
                200,
                filter_json_data(HASH_A, block, "00"),
            ));
            routes.push((format!("/utxos/{block}"), 200, utxo_body));
        }
        routes
    }

    /// Mock routes for a full birth sweep `1..=tip`: every block gets
    /// tweak-index + both filter routes (empty filters, empty index), except
    /// the optional payment block, which carries the matching tweak with the
    /// derived output key planted in its new-utxo filter (and the matched
    /// utxo).
    fn birth_sweep_routes(
        tip: u32,
        pay_height: Option<u32>,
        output_key: &XOnlyPublicKey,
        tweak: &str,
    ) -> Vec<(String, u16, String)> {
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let new_utxo_data = gcs_filter_hex(&hash_a, &[output_key.serialize().to_vec()]);
        let out_txid = Txid::from_byte_array([0xaa; 32]);
        let mut routes = vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            (
                "/block-height".to_owned(),
                200,
                format!(r#"{{"block_height":{tip}}}"#),
            ),
        ];
        for block in 1..=tip {
            let h = block.to_string();
            let (tweaks, utxo_body, new_utxo) = if Some(block) == pay_height {
                let utxo = format!(
                    r#"[{{"txid":"{out_txid}","vout":0,"value":1000,"scriptpubkey":"5120{output_key}","block_height":{block},"block_hash":"{HASH_A}","timestamp":0,"spent":false}}]"#
                );
                (
                    format!("[\"{tweak}\"]"),
                    utxo,
                    filter_json_data(HASH_A, block, &new_utxo_data),
                )
            } else {
                (
                    "[]".to_owned(),
                    "[]".to_owned(),
                    filter_json_data(HASH_A, block, "00"),
                )
            };
            routes.push((format!("/tweak-index/{h}"), 200, tweaks));
            routes.push((format!("/filter/new-utxos/{h}"), 200, new_utxo));
            routes.push((
                format!("/filter/spent/{h}"),
                200,
                filter_json_data(HASH_A, block, "00"),
            ));
            routes.push((format!("/utxos/{h}"), 200, utxo_body));
        }
        routes
    }

    /// Receiver + tweak fixture shared by the live-leg tests: block 901's
    /// tweak derives an output key planted in the block's new-utxo filter.
    fn live_fixture() -> (
        bitcoin::secp256k1::SecretKey,
        silentpayments::receiving::Receiver,
        XOnlyPublicKey,
        bitcoin::secp256k1::PublicKey,
    ) {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use silentpayments::receiving::{Label, Receiver};
        use silentpayments::utils::receiving::calculate_ecdh_shared_secret;
        use silentpayments::{Network as SpNetwork, SpVersion};

        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .unwrap();
        let tweak_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
        let tweak = tweak_sk.public_key(&secp);
        let secret = calculate_ecdh_shared_secret(&tweak, &scan_sk);
        let output_key = receiver
            .generate_output_keys_from_shared_secret(&secret)
            .expect("output keys")
            .into_values()
            .next()
            .expect("one output key");
        (scan_sk, receiver, output_key, tweak)
    }

    /// Assert the advance tick's delta `Confirmed` carries the expected
    /// cut-through spend material (WI-7 acceptance, split out to keep the
    /// test under the line-count lint).
    fn assert_delta_confirmed(
        events: &[MonitorEvent],
        expected_block: BlockHash,
        output_key: &XOnlyPublicKey,
    ) {
        let spdk_core::monitor::OutputEvent {
            txid,
            vout,
            block_hash,
            confirmation_depth,
            spend,
        } = match events.iter().find(|event| matches!(event, MonitorEvent::Confirmed(_))) {
            Some(MonitorEvent::Confirmed(out)) => out,
            other => panic!("expected the delta Confirmed, got {other:?}"),
        };
        assert_eq!((*txid, *vout), (Txid::from_byte_array([0xaa; 32]), 0));
        assert_eq!(
            *block_hash,
            Some(expected_block),
            "the delta's confirming block"
        );
        assert_eq!(
            *confirmation_depth, 6,
            "truthful D5 depth against the new tip"
        );
        let spend = spend.as_ref().expect("real spend material rides the delta");
        let expected_spk: Vec<u8> = [0x51u8, 0x20]
            .into_iter()
            .chain(output_key.serialize())
            .collect();
        assert_eq!(spend.txout.script_pubkey.as_bytes(), expected_spk);
    }

    /// WI-7 acceptance: a tip advance emits a delta `Confirmed` under the
    /// cut-through tag. Each `events()` call is ONE consumer-driven tick
    /// (D-H, superseded at the consumer layer — the facade's long-lived
    /// stream drives the ticks back to back, CONTRACT rule 8): a quiet tick
    /// ends the stream with no
    /// facts, an advance drains the D5 depth-gated delta then reports Tip.
    #[test]
    fn live_tip_advance_emits_cut_through_delta() {
        let (scan_sk, receiver, output_key, tweak) = live_fixture();

        // Tip 900 with the checkpoint AT the tip: the pull leg is empty and
        // the live leg is the whole story.
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ];
        routes.extend(live_delta_routes(906, &output_key, &tweak.to_string()));
        let server = spawn_mock(routes);

        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut session = block_on(BlindbitMonitor::connect_and_bind_with_live(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            // Already-caught-up bind: the checkpoint AT the tip keeps the
            // pull leg empty and the live leg the whole story.
            BindPoint::CaughtUp,
        ))
        .expect("connect and bind");
        session.startup_sweep().expect("sweep");

        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let hash_b: BlockHash = HASH_B.parse().expect("hash");

        // Tick 1 (quiet): the connect-time tip report under the cut-through
        // tag, then the stream ends.
        let stream = session.events().expect("events after sweep");
        let events: Vec<_> = block_on(stream.collect::<Vec<_>>());
        // CM-FIX (grok F9 residual): the empty pull sweep reports `CaughtUp`
        // before the live leg opens with the cut-through tag.
        assert_eq!(
            events,
            vec![
                MonitorEvent::CaughtUp,
                MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
                MonitorEvent::Tip { height: height(900), block_hash: hash_a },
            ],
            "CaughtUp + connect-time tip report under the cut-through tag, got {events:?}"
        );

        // Chain advance 900 -> 906. Block 901 carries the matching
        // cut-through tweak; at tip 906 it is exactly 6 deep. CM-FIX: the
        // tick re-attests the tip, so the pull leg re-sweeps the whole
        // uncommitted window 901..=906 through the FULL index and the D5
        // gate releases block 901 there; the live cut-through delta folds
        // through the SAME session fold and dedupes against it.
        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":906}"#.to_owned()),
            ("/filter/new-utxos/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/filter/spent/906".to_owned(), 200, filter_json(HASH_B, 906)),
        ]);

        // Tick 2 (advance): block 901 folds SHALLOW (the sweep's depth tip
        // has not settled yet), so its mined fact surfaces first as
        // `Unconfirmed` under its own hash (CM-R8); the settle makes it 6
        // deep and the drain releases the `Confirmed`, then the pull leg's
        // D-E stream facts (CM-FIX grok F9 residual: pull Tip + CaughtUp),
        // then the live leg's Extension tag and the new tip fact.
        let stream = session.events().expect("events after advance");
        let events: Vec<_> = block_on(stream.collect::<Vec<_>>());
        assert_eq!(
            events.len(),
            7,
            "Unconfirmed + Confirmed + the commit Checkpoint (901, not 900/906) + pull Tip + CaughtUp + Extension + Tip, got {events:?}"
        );
        assert!(
            matches!(
                &events[0],
                MonitorEvent::Unconfirmed { output, height }
                    if *height == 901 && output.block_hash == Some(hash_a)
            ) && matches!(
                &events[1],
                MonitorEvent::Confirmed(o)
                    if o.block_hash == Some(hash_a) && o.confirmation_depth == 6
            ),
            "the shallow-folded mined payment surfaces Unconfirmed first (CM-R8), \
             then the settle drains it Confirmed at depth 6, got {events:?}"
        );
        assert_eq!(
            events[2],
            MonitorEvent::Checkpoint { height: height(901), block_hash: hash_a },
            "the settle commits the deepest deep height 901 at tip 906/depth 6, got {events:?}"
        );
        assert!(
            matches!(&events[3], MonitorEvent::Tip { height, .. } if *height == h906()),
            "the pull leg reports the re-swept window's tip, got {events:?}"
        );
        assert!(
            matches!(&events[4], MonitorEvent::CaughtUp),
            "the re-sweep completes with CaughtUp, got {events:?}"
        );
        assert_delta_confirmed(&events, hash_a, &output_key);
        assert_eq!(
            events[5],
            MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
            "the live leg opens with the session's cut-through tag"
        );
        assert_eq!(
            events[6],
            MonitorEvent::Tip { height: height(906), block_hash: hash_b },
            "the advance reports the new tip after its drain"
        );
        assert_eq!(
            session.checkpoint(),
            (height(901), hash_a),
            "the session checkpoint commits from the fold onto the deepest deep block"
        );

        // The live leg served cut-through `/tweaks/` per new block; the
        // re-attested tip re-swept the SAME window through the full index;
        // the fold emitted the payment exactly once.
        let requests = server.requested();
        for block in 901..=906 {
            assert!(
                requests.contains(&format!("/tweaks/{block}")),
                "cut-through serves the live delta, got {requests:?}"
            );
            assert!(
                requests.contains(&format!("/tweak-index/{block}")),
                "the re-attested tip re-sweeps the uncommitted window through the full index, got {requests:?}"
            );
        }
    }

    /// Rule 11 on the live leg: a same-height re-observation with a
    /// different hash is a reorg of the observed view — a terminal
    /// `Disconnected` fact, never silently resolved (D6).
    #[test]
    fn live_source_reports_reorg_observation() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let (scan_sk, receiver, _output_key, _tweak) = live_fixture();
        let mut session = block_on(BlindbitMonitor::connect_and_bind_with_live(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
            // Already-caught-up bind: the checkpoint AT the tip keeps the
            // pull leg empty and the live leg the whole story.
            BindPoint::CaughtUp,
        ))
        .expect("connect and bind");
        session.startup_sweep().expect("sweep");

        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let stream = session.events().expect("events after sweep");
        let events: Vec<_> = block_on(stream.collect::<Vec<_>>());
        // CM-FIX (grok F9 residual): the empty pull sweep reports `CaughtUp`
        // before the live leg opens with the cut-through tag.
        assert_eq!(
            events,
            vec![
                MonitorEvent::CaughtUp,
                MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
                MonitorEvent::Tip { height: height(900), block_hash: hash_a },
            ],
            "CaughtUp + connect-time tip report, got {events:?}"
        );

        // Reorg: same height 900, different hash on BOTH attesting
        // endpoints (the verified tip itself moved).
        server.update_routes(vec![
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_B, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_B, 900)),
        ]);

        let stream = session.events().expect("events after reorg");
        let events: Vec<_> = block_on(stream.collect::<Vec<_>>());
        assert_eq!(
            events.len(),
            3,
            "CaughtUp + Extension + terminal fact, got {events:?}"
        );
        assert_eq!(events[0], MonitorEvent::CaughtUp);
        assert_eq!(
            events[1],
            MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true })
        );
        match &events[2] {
            MonitorEvent::Disconnected(ChainError::Consistency { detail }) => {
                assert!(
                    detail.contains("reorg of the observed view"),
                    "the reorg fact names the observed-view conflict: {detail}"
                );
            }
            other => panic!("expected a terminal reorg fact, got {other:?}"),
        }
    }

    // ---- CM-N3: the blindbit Observation PRODUCER beside the engine ----

    /// CM-N3 acceptance (catch-up leg): the producer's catch-up over
    /// `checkpoint+1..=verified_tip` emits the N2-table sequence — the
    /// verified tip as [`Observation::Tip`] (the connect tip the fold's
    /// `CatchUpComplete` settles), one PULL-leg `ConfirmedBlock` per block
    /// of the FULL tweak-index sweep, then `CatchUpComplete`.
    #[test]
    fn producer_catch_up_emits_tip_pull_blocks_and_catch_up_complete() {
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let server = spawn_mock(birth_sweep_routes(
            107,
            Some(101),
            &output_key,
            &tweak.to_string(),
        ));
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let observations: Vec<Observation> = block_on(async {
            producer
                .catch_up(height(100))
                .await
                .expect("catch-up stream")
                .collect::<Vec<_>>()
                .await
        });

        assert_eq!(
            observations.first(),
            Some(&Observation::Tip {
                height: 107,
                hash: hash_a
            }),
            "the verified tip opens the catch-up, got {observations:?}"
        );
        assert_eq!(
            observations.last(),
            Some(&Observation::CatchUpComplete),
            "the catch-up ends with the readiness fact"
        );
        let blocks: Vec<_> = observations[1..observations.len() - 1]
            .iter()
            .map(|obs| match obs {
                Observation::ConfirmedBlock { leg, block, .. } => (*leg, block),
                other => panic!("expected a ConfirmedBlock, got {other:?}"),
            })
            .collect();
        assert_eq!(
            blocks.len(),
            7,
            "one PULL ConfirmedBlock per block 101..=107: {blocks:?}"
        );
        for (offset, (leg, block)) in blocks.iter().enumerate() {
            let height_u32 = u32::try_from(101 + offset).expect("fixture height fits u32");
            assert_eq!(*leg, DeliveryLeg::Pull, "the catch-up leg is Pull");
            assert_eq!(
                block.height,
                height(height_u32),
                "ascending full-index sweep: {blocks:?}"
            );
        }
        let (_, pay) = blocks[0];
        assert_eq!(
            pay.matched_outputs.len(),
            1,
            "the payment block carries its match: {pay:?}"
        );
        assert!(
            pay.matched_outputs[0].spend.is_some(),
            "real spend material rides the pull leg"
        );
        assert!(
            pay.matched_inputs.is_empty(),
            "the birth fixture has no owned inputs"
        );

        // The pull leg never touches cut-through `/tweaks/` — the legs'
        // scan split is unchanged (full index is reserved for catch-up).
        let requests = server.requests.lock().expect("lock");
        assert!(
            !requests.iter().any(|path| path.starts_with("/tweaks/")),
            "catch-up is a FULL tweak-index sweep, got {requests:?}"
        );
    }

    /// CM-N3 (rule 4): a per-block pull failure surfaces as a
    /// [`Observation::Failed`] fact and the catch-up ends — a
    /// `CatchUpComplete` readiness fact NEVER follows a failure.
    #[test]
    fn producer_catch_up_failure_is_a_failed_fact_never_catch_up_complete() {
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let server = spawn_mock(vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":107}"#.to_owned()),
            ("/filter/new-utxos/107".to_owned(), 200, filter_json(HASH_A, 107)),
            ("/filter/spent/107".to_owned(), 200, filter_json(HASH_A, 107)),
            ("/tweak-index/101".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/101".to_owned(), 500, "{}".to_owned()),
        ]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            test_scan_secret().0,
            test_scan_secret().1,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let observations: Vec<Observation> = block_on(async {
            producer
                .catch_up(height(100))
                .await
                .expect("catch-up stream")
                .collect::<Vec<_>>()
                .await
        });

        assert_eq!(observations.len(), 2, "the stream ends at the fact: {observations:?}");
        assert_eq!(
            observations[0],
            Observation::Tip {
                height: 107,
                hash: hash_a
            }
        );
        assert!(
            matches!(
                &observations[1],
                Observation::Failed {
                    fact: ChainError::FetchFailed { .. }
                }
            ),
            "the pull failure is a reported fact, got {observations:?}"
        );
        assert!(
            !observations
                .iter()
                .any(|obs| matches!(obs, Observation::CatchUpComplete)),
            "readiness never follows a failure"
        );
    }

    /// CM-N3 (AMENDED D2, scenario-matrix §5 W2): blindbit's spent index
    /// attests THAT an outpoint was consumed, not who spent it — the
    /// producer passes the all-zeros `spender_unattested()` marker through
    /// VERBATIM on the spend fact. The fact is DELIVERED with an unattested
    /// spender (degraded UX, acceptable), never silently dropped; the
    /// server-side fix is deferred (N1 erasure cells).
    #[test]
    fn producer_passes_the_zero_marker_spent_by_through_verbatim() {
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let owned = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 3);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let owned_input_hash = *input_hashes_map(&HashSet::from([owned]), hash_a)
            .expect("hashes")
            .keys()
            .next()
            .expect("one hash");
        let mut routes = filter_gated_routes(output_key, &tweak.to_string(), &owned_input_hash);
        routes.push(("/block-height".to_owned(), 200, r#"{"block_height":101}"#.to_owned()));
        let server = spawn_mock(routes);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::from([owned]),
        ))
        .expect("connect producer");

        let observations: Vec<Observation> = block_on(async {
            producer
                .catch_up(height(100))
                .await
                .expect("catch-up stream")
                .collect::<Vec<_>>()
                .await
        });

        assert_eq!(observations.len(), 3, "Tip + the one sweep block + CatchUpComplete: {observations:?}");
        let Observation::ConfirmedBlock { leg, block, spends } = &observations[1] else {
            panic!("expected the block-101 ConfirmedBlock, got {observations:?}");
        };
        assert_eq!(*leg, DeliveryLeg::Pull);
        assert_eq!(block.height, height(101));
        assert_eq!(block.matched_inputs.len(), 1, "{block:?}");
        assert_eq!(spends.len(), 1, "the spend fact rides the ConfirmedBlock: {spends:?}");
        assert_eq!(spends[0].spent_outpoint, owned);
        assert_eq!(
            spends[0].spent_by,
            spender_unattested(),
            "the zero marker passes through verbatim (AMENDED D2)"
        );
        assert_eq!(spends[0].block_hash, Some(hash_a));
    }

    /// CM-N3 acceptance (live leg): consumer-driven ticks (D-H) — the first
    /// tick reports the connect-time tip with no bundles, an advance serves
    /// the cut-through deltas as LIVE-leg `ConfirmedBlock`s (same TYPE,
    /// different leg — grok M3), and a quiet tick yields no facts.
    #[test]
    fn producer_live_ticks_report_tip_advance_and_quiet() {
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let mut routes = vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ];
        routes.extend(live_delta_routes(906, &output_key, &tweak.to_string()));
        let server = spawn_mock(routes);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let hash_b: BlockHash = HASH_B.parse().expect("hash");

        // Tick 1: the connect-time tip report, no bundles.
        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick,
            vec![Observation::Tip {
                height: 900,
                hash: hash_a
            }],
            "first observation is the connect-time tip, got {tick:?}"
        );

        // Chain advance 900 -> 906: block 901 carries the matching
        // cut-through tweak.
        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":906}"#.to_owned()),
            ("/filter/new-utxos/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/filter/spent/906".to_owned(), 200, filter_json(HASH_B, 906)),
        ]);
        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick.len(),
            7,
            "Tip + one LIVE ConfirmedBlock per new block 901..=906: {tick:?}"
        );
        assert_eq!(
            tick[0],
            Observation::Tip {
                height: 906,
                hash: hash_b
            }
        );
        for (i, block_height) in (901u32..=906).enumerate() {
            let Observation::ConfirmedBlock { leg, block, .. } = &tick[1 + i] else {
                panic!("expected a ConfirmedBlock, got {tick:?}");
            };
            assert_eq!(*leg, DeliveryLeg::Live, "the delta leg is Live (grok M3)");
            assert_eq!(block.height, height(block_height));
        }
        let Observation::ConfirmedBlock { block, .. } = &tick[1] else {
            panic!("expected a ConfirmedBlock, got {tick:?}");
        };
        assert_eq!(
            block.matched_outputs.len(),
            1,
            "block 901 carries the cut-through match: {block:?}"
        );
        assert!(
            block.matched_outputs[0].spend.is_some(),
            "real spend material rides the live leg"
        );

        // Quiet tick: no facts.
        let tick = block_on(producer.live_tick());
        assert!(tick.is_empty(), "a quiet tick yields no facts: {tick:?}");

        // The live leg served cut-through `/tweaks/` per new block and
        // never the full index — the legs' scan split is unchanged.
        let requests = server.requests.lock().expect("lock");
        assert!(
            requests.contains(&"/tweaks/901".to_owned()),
            "cut-through serves the live delta, got {requests:?}"
        );
        assert!(
            !requests.contains(&"/tweak-index/901".to_owned()),
            "the live leg never touches the full index, got {requests:?}"
        );
    }

    /// Rule 11 on the producer's live leg: a same-height re-observation
    /// with a different hash is a reorg of the observed view — a terminal
    /// [`Observation::Failed`] fact, never silently resolved (D6).
    #[test]
    fn producer_live_reorg_of_view_is_a_terminal_failed_fact() {
        let server = spawn_mock(vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let (scan_sk, receiver, _output_key, _tweak) = live_fixture();
        let mut producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick,
            vec![Observation::Tip {
                height: 900,
                hash: hash_a
            }]
        );

        // Reorg: same height 900, different hash on BOTH attesting
        // endpoints (the verified tip itself moved).
        server.update_routes(vec![
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_B, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_B, 900)),
        ]);
        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 1, "the fact ends the stream: {tick:?}");
        match &tick[0] {
            Observation::Failed {
                fact: ChainError::Consistency { detail },
            } => assert!(
                detail.contains("reorg of the observed view"),
                "the reorg fact names the observed-view conflict: {detail}"
            ),
            other => panic!("expected the terminal reorg fact, got {other:?}"),
        }
    }

    /// CM-NC3 (review finding 2): a mid-delta failure on the live leg is a
    /// PARTIAL stream — the tip fact and the successfully served deltas,
    /// then the terminal [`Observation::Failed`] fact — and the observed
    /// view stays at the last GOOD tip, so the next tick re-serves from
    /// the failed block onward.
    #[test]
    fn producer_live_mid_delta_failure_is_partial_then_a_failed_fact() {
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let mut routes = vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ];
        routes.extend(live_delta_routes(906, &output_key, &tweak.to_string()));
        let server = spawn_mock(routes);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_b: BlockHash = HASH_B.parse().expect("hash");

        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick,
            vec![Observation::Tip {
                height: 900,
                hash: HASH_A.parse().expect("hash")
            }]
        );

        // Advance 900 -> 906 with block 903's cut-through endpoint failing:
        // 901 and 902 are served first, then the fact ends the tick.
        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":906}"#.to_owned()),
            ("/filter/new-utxos/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/filter/spent/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/tweaks/903".to_owned(), 500, r#"{"error":"boom"}"#.to_owned()),
        ]);
        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick.len(),
            4,
            "Tip + the deltas served before the failure + the fact: {tick:?}"
        );
        assert_eq!(
            tick[0],
            Observation::Tip {
                height: 906,
                hash: hash_b
            }
        );
        for (i, block_height) in (901u32..=902).enumerate() {
            let Observation::ConfirmedBlock { block, .. } = &tick[1 + i] else {
                panic!("expected a ConfirmedBlock, got {tick:?}");
            };
            assert_eq!(block.height, height(block_height));
        }
        match &tick[3] {
            Observation::Failed {
                fact: ChainError::FetchFailed { detail },
            } => assert!(
                detail.contains("903"),
                "the fact names the failed block: {detail}"
            ),
            other => panic!("expected the terminal fetch fact, got {other:?}"),
        }

        // The observed view stayed at the last GOOD tip (900): the next
        // tick re-serves from 901 once the endpoint recovers.
        server.update_routes(vec![(
            "/tweaks/903".to_owned(),
            200,
            "[]".to_owned(),
        )]);
        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 7, "re-served 901..=906: {tick:?}");
        let Observation::ConfirmedBlock { block, .. } = &tick[1] else {
            panic!("expected a ConfirmedBlock, got {tick:?}");
        };
        assert_eq!(
            block.height,
            height(901),
            "the re-serve starts AT the failed block, not after it"
        );
    }

    /// CM-NC3 (review finding 2): a backwards tip is a terminal
    /// [`Observation::Failed`] reorg-of-view fact (rule 11).
    #[test]
    fn producer_live_backwards_tip_is_a_terminal_failed_fact() {
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let mut routes = vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ];
        routes.extend(live_delta_routes(906, &output_key, &tweak.to_string()));
        let server = spawn_mock(routes);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");

        let tick = block_on(producer.live_tick());
        assert_eq!(
            tick,
            vec![Observation::Tip {
                height: 900,
                hash: HASH_A.parse().expect("hash")
            }]
        );

        // Advance first so the observed view moves past the connect tip.
        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":906}"#.to_owned()),
            ("/filter/new-utxos/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/filter/spent/906".to_owned(), 200, filter_json(HASH_B, 906)),
        ]);
        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 7, "the advance tick served: {tick:?}");

        // The backend reports a LOWER height: terminal fact, no facts
        // about the regression are invented.
        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":899}"#.to_owned()),
            ("/filter/new-utxos/899".to_owned(), 200, filter_json(HASH_A, 899)),
            ("/filter/spent/899".to_owned(), 200, filter_json(HASH_A, 899)),
        ]);
        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 1, "the fact ends the stream: {tick:?}");
        match &tick[0] {
            Observation::Failed {
                fact: ChainError::Consistency { detail },
            } => assert!(
                detail.contains("observed tip went backwards"),
                "the fact names the backwards tip: {detail}"
            ),
            other => panic!("expected the terminal backwards fact, got {other:?}"),
        }
    }

    /// CM-NC3 (review finding 4): an advancing tick polls the verified tip
    /// exactly ONCE — the delta depth attribution reuses the tick's
    /// already-attested tip instead of re-fetching it (a duplicate poll can
    /// also attribute depths against a NEWER tip than the emitted Tip).
    #[test]
    fn producer_live_advance_polls_the_verified_tip_once_per_tick() {
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let mut routes = vec![
            (
                "/info".to_owned(),
                200,
                info_json("main", 900, true, true, true),
            ),
            (
                "/filter/new-utxos/0".to_owned(),
                200,
                filter_json(MAINNET_GENESIS, 0),
            ),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ];
        routes.extend(live_delta_routes(906, &output_key, &tweak.to_string()));
        let server = spawn_mock(routes);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let mut producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");

        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 1, "first tick: {tick:?}");

        server.update_routes(vec![
            ("/block-height".to_owned(), 200, r#"{"block_height":906}"#.to_owned()),
            ("/filter/new-utxos/906".to_owned(), 200, filter_json(HASH_B, 906)),
            ("/filter/spent/906".to_owned(), 200, filter_json(HASH_B, 906)),
        ]);
        server.requests.lock().expect("lock").clear();
        let tick = block_on(producer.live_tick());
        assert_eq!(tick.len(), 7, "the advance tick served: {tick:?}");
        let polls = server
            .requests
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| *r == "/block-height")
            .count();
        assert_eq!(
            polls, 1,
            "one verified-tip poll per advancing tick, got {polls}"
        );
    }

    /// An already-caught-up wallet (checkpoint AT the verified tip): the
    /// sweep range is empty — the catch-up is the tip fact and the
    /// readiness fact, nothing else.
    #[test]
    fn producer_catch_up_from_the_tip_emits_only_tip_and_catch_up() {
        let _sweep_lock = LONG_SWEEP.lock().expect("sweep lock");
        let (scan_sk, receiver, output_key, tweak) = live_fixture();
        let server = spawn_mock(birth_sweep_routes(
            101,
            None,
            &output_key,
            &tweak.to_string(),
        ));
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let producer = block_on(BlindbitObservationProducer::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect producer");
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let observations: Vec<Observation> = block_on(async {
            producer
                .catch_up(height(101))
                .await
                .expect("catch-up stream")
                .collect::<Vec<_>>()
                .await
        });

        assert_eq!(
            observations,
            vec![
                Observation::Tip {
                    height: 101,
                    hash: hash_a
                },
                Observation::CatchUpComplete,
            ],
            "an empty sweep is still a readiness fact, got {observations:?}"
        );
    }

}
