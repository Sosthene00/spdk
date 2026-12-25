//! WI-6 (plan gap 3, D-A): the local scanner as a [`ChainMonitorCore`].
//!
//! `chain::ChainBackend` stays the internal data-source trait (D-A):
//! [`LocalScanCore`] wraps it in the unified pull-core shape and maps
//! `anyhow` errors onto closed [`ChainError`] facts at exactly this boundary
//! (the two pull traits sit at different layers and carry different error
//! types; the mapping lives in one place). Matching goes through the shared
//! [`SpMatcher`] — the same implementation `SpScanner` drives, so the
//! scanner and the monitor core can never drift.

use std::collections::HashSet;
use std::fmt;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Result;
use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, OutPoint, Txid};
use futures::{Stream, StreamExt as _};
use silentpayments::receiving::Receiver as SpReceiver;

use crate::chain::{BoxedBlockData, ChainBackend};
use crate::monitor::capability::CapabilitySet;
use crate::monitor::core::{BlockDataBundle, ChainMonitorCore, MatchedInput, MatchedOutput};
use crate::monitor::error::ChainError;
use crate::monitor::integrity::DepthBuffer;
use crate::scanner::SpMatcher;

/// Marker [`MatchedInput::spent_by`] value for backends that attest *that*
/// an outpoint was consumed but not the spending transaction (blindbit's
/// spent index, the local spent-index probe).
#[must_use]
pub fn spender_unattested() -> Txid {
    Txid::from_byte_array([0u8; 32])
}

/// The local scan core (WI-6): a `ChainBackend` data source plus the shared
/// [`SpMatcher`], shaped as a [`ChainMonitorCore`] pull leg. Every bundle
/// carries REAL spend material (the shared matcher derives the tweak scalar
/// and the output `TxOut`), and the rolling owned-outpoint set lives inside
/// the matcher — a receive-then-spend inside one sweep is discovered.
pub struct LocalScanCore<B: ChainBackend + Send + Sync> {
    backend: B,
    matcher: Arc<SpMatcher>,
    dust_limit: Amount,
    with_cutthrough: bool,
    /// Backend-attested tip (D4): arms the session's pull leg
    /// (`checkpoint+1..=verified_tip`) and declares
    /// [`crate::monitor::Capability::VerifiedTipWithHash`]. `None` until the
    /// backend attests one — a bare height is never a checkpoint.
    tip: Option<(Height, BlockHash)>,
    caps: CapabilitySet,
}

/// WI-7: the shared matcher lives behind an `Arc` so every leg of a backend
/// (the pull core AND the live-delta leg) matches with ONE rolling
/// owned-outpoint state — a live delta can spend what the pull sweep
/// discovered, and clones of the backend share the same matching state.
impl<B: ChainBackend + Send + Sync> Clone for LocalScanCore<B>
where
    B: Clone,
{
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            matcher: Arc::clone(&self.matcher),
            dust_limit: self.dust_limit,
            with_cutthrough: self.with_cutthrough,
            tip: self.tip,
            caps: self.caps,
        }
    }
}

impl<B: ChainBackend + Send + Sync> LocalScanCore<B> {
    /// Bind a backend and matcher inputs. The core uses the FULL block-data
    /// flavor (`with_cutthrough` as given — blindbit's truth leg passes
    /// `false`, cut-through is reserved for live deltas).
    #[must_use]
    pub fn new(
        backend: B,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        dust_limit: Amount,
        with_cutthrough: bool,
    ) -> Self {
        Self {
            backend,
            matcher: Arc::new(SpMatcher::new(b_scan, sp_receiver, owned_outpoints)),
            dust_limit,
            with_cutthrough,
            tip: None,
            caps: CapabilitySet::none(),
        }
    }

    /// Builder: arm the verified tip (D4).
    #[must_use]
    pub const fn with_verified_tip(mut self, tip: (Height, BlockHash)) -> Self {
        self.set_verified_tip(tip);
        self
    }

    /// Arm the verified tip after an async attestation
    /// (e.g. `BlindbitMonitor::verified_tip`).
    pub const fn set_verified_tip(&mut self, tip: (Height, BlockHash)) {
        self.tip = Some(tip);
        self.caps = self.caps.with_verified_tip_with_hash();
    }

    /// The shared matcher (rolling owned-outpoint state included) — exposed
    /// for backends whose extra legs (live deltas) run their own block data.
    #[must_use]
    pub fn matcher(&self) -> &SpMatcher {
        &self.matcher
    }

    /// The wrapped data source — exposed for the same reason.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: ChainBackend + Send + Sync> fmt::Debug for LocalScanCore<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalScanCore")
            .field("tip", &self.tip)
            .finish_non_exhaustive()
    }
}

impl<B: ChainBackend + Send + Sync> ChainMonitorCore for LocalScanCore<B> {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        self.tip
    }

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let blocks = self
            .backend
            .get_block_data_for_range(range, self.dust_limit, self.with_cutthrough);
        Box::pin(blocks.then(move |item| async move { self.map_block(item).await }))
    }
}

impl<B: ChainBackend + Send + Sync> LocalScanCore<B> {
    /// Per-block mapping; the `anyhow` → [`ChainError`] mapping lives HERE
    /// (D-A): every pull-leg failure is a [`ChainError::FetchFailed`] fact
    /// whose detail carries the full anyhow context chain (the failing stage
    /// included).
    async fn map_block(
        &self,
        item: Result<BoxedBlockData>,
    ) -> Result<BlockDataBundle, ChainError> {
        let blockdata = item.map_err(|e| ChainError::FetchFailed {
            detail: format!("block data fetch failed: {e:#}"),
        })?;
        let height = blockdata.blkheight();
        let block_hash = blockdata.blkhash();
        let tweaks = blockdata.tweaks();

        let (outs, ins) = self
            .matcher
            .match_block(&self.backend, &blockdata)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("block {height} match failed: {e:#}"),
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

        // D5: the truthful confirmation count against the attested tip when
        // one is armed; 0 otherwise (the session's fold measures depth
        // against its own observed tip — this field is informational).
        let confirmation_depth = self
            .tip
            .map_or(0, |(tip, _)| {
                DepthBuffer::new(tip.to_consensus_u32())
                    .confirmations(height.to_consensus_u32())
            });

        Ok(BlockDataBundle {
            height,
            block_hash,
            tweaks,
            matched_outputs,
            matched_inputs,
            confirmation_depth,
        })
    }
}
