//! CM-N2 (D1 expand phase): the Observation ingest seam — the shared
//! alphabet a backend speaks to the fold, and the ONE fold entry point that
//! consumes it. EXPANDS the CM-S2 alphabet to cover every fold transition of
//! the scenario matrix (`docs/monitor-streamline/SCENARIO-MATRIX.md`,
//! T1-T26): the committed mapping table
//! (`docs/monitor-streamline/OBSERVATION-TRANSITIONS.md`) names each
//! transition's variant and fold method — no gaps. This card ADDS beside the
//! existing internals and deletes nothing (D1: the trait/session layer
//! deletion happens by series end, not here): [`MonitorFold::observe`] maps
//! every observation onto the fold's EXISTING entry points with NO fold
//! behavior change — mempool never confirms (rule 6), mined confirms only at
//! `CONFIRMATION_DEPTH` through the existing depth buffer (CM-R8, rule 13),
//! `Confirmed` emits before `Spent` (D-G, rule 1), and the checkpoint
//! commits only on a hash seen in observations (D3, rule 7).
//!
//! **grok B3 — one commit owner.** The rule-7 checkpoint commit-on-observed
//! gate has exactly ONE owner in this seam: the [`MonitorFold::observe`]
//! entry point verifies, after EVERY observation, that any checkpoint
//! advance it produced is hash-backed by the seam's own observations
//! (through [`commit_on_observed`], exactly as the session's
//! `fold_session_bundle` gate does today — that session-layer copy is
//! legacy pending D1 deletion). The gate needs no state: it compares the
//! fold's checkpoint before and after the single observation, so an
//! unmoved checkpoint re-verifies harmlessly and a verified one is never
//! re-advanced mid-observation.
//!
//! **Graded stop.** [`MonitorFold::observe`] returns `(Vec<MonitorEvent>,
//! Stop)`: the consumer learns whether the stream must end from the TYPE,
//! not by sniffing event variants. [`Stop::Ended`] fires exactly when the
//! observation produced a [`MonitorEvent::Disconnected`] fact — a terminal
//! observation ([`Observation::Disconnected`], [`Observation::Failed`]) or
//! a fold-surfaced failure (rule 4: failures are never swallowed;
//! terminality is consumer policy, D6).
//!
//! Mapping (each variant onto the existing internals):
//!
//! | Observation | Fold internals composed |
//! |---|---|
//! | [`Observation::Tip`] | [`MonitorFold::observe_tip`] (records the data-path `(height, hash)` observation; does NOT advance the depth tip) → [`MonitorEvent::Tip`] (D-E, rule 11) |
//! | [`Observation::BlockHeader`] | [`MonitorFold::observe_block`] (continuity fork-check, T23 purge — mempool candidates survive, owner ruling; depth-tip candidate advance) |
//! | [`Observation::ConnectTipSettle`] | [`MonitorFold::settle_connect_tip`] (advances the depth tip and drains — T13/T16/T17/T18) |
//! | [`Observation::SweepDiscoveries`] | [`MonitorFold::on_sweep_discovery`] (T1-T7; height-0 batch = mempool) |
//! | [`Observation::Output`] | [`MonitorFold::on_sweep_discovery`] — single-output shape kept beside the batch (CM-S2 legacy) |
//! | [`Observation::Spend`] | [`MonitorFold::observe_tip`] (the spend's own block is a data-path attestation) then [`MonitorFold::on_spends`] (T15; the D-G / F5 fail-closed depth gates) |
//! | [`Observation::ConfirmedBlock`] | data-path attestation of the bundle's own hash, then [`MonitorFold::on_confirmed_block`] (T8-T12, with the [`DeliveryLeg`] discriminator: pull may grow a held bundle, T9/T10 merge needs it) |
//! | [`Observation::CandidateConfirmation`] | [`MonitorFold::on_candidate_confirmation`] (T14) |
//! | [`Observation::CheckpointCap`] | [`MonitorFold::commit_deep_observed_capped`] (T22; `None` → the uncapped T21 commit) |
//! | [`Observation::CatchUpComplete`] | [`MonitorFold::settle_connect_tip`] (drains what the connect tip made deep) + [`MonitorFold::commit_deep_observed`] (D3/D-K) + [`MonitorEvent::CaughtUp`] (D-E, rule 11) |
//! | [`Observation::Failed`] | [`MonitorEvent::Disconnected`] — a reported FACT, never swallowed (D6, rule 4) |
//! | [`Observation::Disconnected`] | [`MonitorEvent::Disconnected`] — the transport is gone; the stream ends ([`Stop::Ended`]) |
//!
//! [`MonitorFold::observe_block`] and [`MonitorFold::record_spend`] are
//! reached transitively inside those folds (batch hash attestation and
//! forking; the spend owned-row anchoring on release).

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, OutPoint, Txid};
use chain_correctness::checkpoint::ObservedBlock;
use chain_correctness::continuity::BlockLink;

use crate::monitor::fold::{DeliveryLeg, MonitorFold, SweepDiscovery};
use crate::monitor::integrity::{commit_on_observed, integrity_fact};
use crate::monitor::{BlockDataBundle, ChainError, MonitorEvent, SpendEvent};
use crate::scanner::DiscoveredOutput;

/// The mempool-vs-mined origin of an observed fact (CM-S2): a REAL enum
/// replacing the height-0 / `block_hash: None` sentinel at this layer,
/// aligned with the [`crate::monitor::Capability::MempoolLeg`] vocabulary
/// (rule 6). `Mempool` facts are candidates only — they never confirm, never
/// move the checkpoint (D2); `Mined` facts are hash-attested data-path
/// observations (D3) that confirm only at `CONFIRMATION_DEPTH` (D5, CM-R8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// An unconfirmed (mempool, height-0) candidate — the shape rule 6
    /// governs. Emitted as [`MonitorEvent::Unconfirmed`] with
    /// `block_hash: None`, `confirmation_depth: 0`, `height: 0`.
    Mempool,
    /// A hash-attested mined fact at `(height, hash)` observed in the
    /// backend's own data path (D3) — the CM-R8 shape. `height` is the
    /// confirming height (`0` is the mempool sentinel, never a mined
    /// height).
    Mined {
        /// Confirming block height.
        height: u32,
        /// Hash of the confirming block, attested in the backend's own data
        /// path (D3/D4) — never a bare external-URL height.
        hash: BlockHash,
    },
}

/// One fact a backend hands the fold (CM-S2, D1): the shared ingest alphabet
/// of the unified monitor — `backends -> Observation -> MonitorFold ->
/// MonitorEvent`. Closed set; consumed through [`MonitorFold::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// The backend's reported tip `(height, hash)` — a D3 data-path
    /// observation recorded through `observe_tip` (which does NOT advance
    /// the depth tip; the catch-up's settle does) and surfaced as
    /// [`MonitorEvent::Tip`] (D-E, rule 11). A same-height fact with a
    /// different hash is a reorg of the observed view: the fold purges and
    /// re-derives (D5, rule 9); the fact itself is reported, never silently
    /// resolved.
    Tip {
        /// Height of the observed best block.
        height: u32,
        /// Hash of the observed best block.
        hash: BlockHash,
    },
    /// An owned silent-payment output discovered at `origin`, carrying its
    /// spend material (WI-1/D-C: the `TxOut`, the tweak `Scalar` and the
    /// optional `Label` — sensitive spend material that MAY cross the FRB,
    /// same as `ScanResult` today). Mempool origins are candidates only
    /// (rule 6); mined origins fold through the history-sweep surface, the
    /// only place a candidate converts (rule 2), gated at
    /// `CONFIRMATION_DEPTH` (D5, CM-R8).
    Output {
        /// The discovered outpoint.
        outpoint: OutPoint,
        /// Mempool candidate or hash-attested mined fact.
        origin: Origin,
        /// The spendable payload the emitted events carry.
        spend: DiscoveredOutput,
    },
    /// A tracked outpoint was spent by `spent_by` (D2: `spent_by` is a
    /// REQUIRED `Txid` — never a marker). A mined spend's own block is
    /// observed as a data-path attestation, then the fold's D-G / F5
    /// fail-closed gates apply: no `Spent` may precede its `Confirmed`, and
    /// a spend whose own block is shallow is held until deep (rule 1, N2).
    /// A mempool spend is NOT folded (rule 2: mempool never converts
    /// anything) — the fact surfaces when the spend's own block is observed
    /// mined.
    Spend {
        /// The outpoint consumed.
        outpoint: OutPoint,
        /// Transaction doing the spending (REQUIRED, D2).
        spent_by: Txid,
        /// Mempool or hash-attested mined origin.
        origin: Origin,
    },
    /// The backend reported its history leg complete (rule 11): the fold
    /// settles the last observed connect tip — draining everything it made
    /// deep — commits the checkpoint onto the deepest hash-observed height
    /// the tip makes deep (D3/D-K), and the stream reports
    /// [`MonitorEvent::CaughtUp`]. A readiness FACT only; terminality and
    /// recovery stay consumer policy (D6).
    CatchUpComplete,
    /// A reported failure fact (D6, rule 4): surfaces as
    /// [`MonitorEvent::Disconnected`] carrying the same fact. The fold never
    /// retries and never decides recovery — terminality is consumer policy.
    /// Distinct from [`Observation::Disconnected`]: a `Failed` fact is
    /// reported by the backend's own operation; a `Disconnected` fact means
    /// the connection carrying the observations is gone. Both end the
    /// stream ([`Stop::Ended`]).
    Failed {
        /// What happened (facts only, D6).
        fact: ChainError,
    },
    /// The transport/backend itself reported disconnection (D6): surfaces as
    /// [`MonitorEvent::Disconnected`] carrying the error and ENDS the stream
    /// ([`Stop::Ended`]). Terminality is consumer policy: the monitor never
    /// retries; on reconnect the consumer re-sweeps from the checkpoint.
    Disconnected {
        /// Why the connection is gone (facts only, D6).
        err: ChainError,
    },
    /// A header/history continuity observation (T19): one block link
    /// `(height, hash, parent_hash)` observed in the backend's own data
    /// path. Folds through [`MonitorFold::observe_block`], which fork-checks
    /// the observed view and purges on a reorg (T23 — the mempool candidate
    /// set is UNTOUCHED by the purge, owner ruling CM-N1), and advances the
    /// depth-buffer tip candidate (heights without matching outputs still
    /// advance it, D-K). Emits nothing by itself; the drain surfaces at the
    /// settle (T16) or the catch-up.
    BlockHeader {
        /// Height of the observed block.
        height: u32,
        /// Hash of the observed block.
        hash: BlockHash,
        /// Parent hash the block claims (continuity check against the
        /// previously observed block).
        parent_hash: BlockHash,
    },
    /// The connect tip settles (T18): the sweep is COMPLETE (CM-FIX grok
    /// finding 3), so the observed tip now advances the depth tip and
    /// drains everything it made deep — an already-deep held discovery
    /// confirms with no further header (the quiet-chain case) and held
    /// spends release after their Confirmed (D-G). Only legal after sweep
    /// completion; a stale tip whose observed hash differs settles nothing
    /// and moves nothing.
    ConnectTipSettle {
        /// Height of the connect tip being settled.
        height: u32,
        /// Hash of the connect tip being settled.
        hash: BlockHash,
    },
    /// A history-sweep discovery batch (T1-T7): the ONLY surface on which
    /// an unconfirmed candidate converts (rule 2). `height = 0` with
    /// `block_hash: None` is the mempool candidate batch. The fold needs
    /// the batch alone — [`MonitorFold::on_sweep_discovery`] performs the
    /// batch hash attestation and forking (D5), the depth hold, the
    /// conversion and the hash-observed commit. (The card draft's `leg`
    /// field has no fold meaning on the sweep surface and is not carried.)
    SweepDiscoveries {
        /// The discovery batch (height-0 = mempool).
        batch: SweepDiscovery,
    },
    /// One confirmed block delivered over a leg (T8-T12): the pull-shaped
    /// bundle plus the spend facts derived from its matched inputs, tagged
    /// with the [`DeliveryLeg`] that carried it (D2: pull is truth). A PULL
    /// re-delivery of a held height MERGES into the canonical holder (T10:
    /// it may grow it, never shrink); a LIVE re-delivery dedupes away (T9:
    /// it never grows the holder). The bundle carries the card draft's
    /// `height`/`hash`/`outputs` fields.
    ConfirmedBlock {
        /// Which leg delivered the bundle.
        leg: DeliveryLeg,
        /// The confirmed block bundle.
        block: BlockDataBundle,
        /// Spend facts derived from the bundle's matched inputs.
        spends: Vec<SpendEvent>,
    },
    /// A mempool candidate's transaction confirmed mined (T14): the history
    /// inspection of the confirming block converts every owned vout of the
    /// tx through [`MonitorFold::on_candidate_confirmation`] — the
    /// candidate is consumed, the Confirmed facts carry the confirming
    /// hash, and held spends release after.
    CandidateConfirmation {
        /// The confirmed candidate transaction.
        txid: Txid,
        /// Confirming height.
        height: u32,
        /// Hash of the confirming block.
        hash: BlockHash,
    },
    /// A header-leg checkpoint commit request (T21/T22): commit the
    /// checkpoint onto the deepest OBSERVED height the depth tip makes
    /// deep, capped — never committing at or above `min_queued`'s
    /// confirming height while a fetch is queued (grok F6; the frigate
    /// readiness withhold depends on it). `None` runs the uncapped commit
    /// (T21). The DEFERRED commit fires on a later cap-lifted request,
    /// never while the cap holds.
    CheckpointCap {
        /// Height with a queued fetch, if any (grok F6 cap).
        min_queued: Option<u32>,
    },
}

/// The graded-stop fact of one observation (CM-N2): the structural second
/// half of [`MonitorFold::observe`]'s return — the consumer learns whether
/// the stream must end from the TYPE, not by sniffing event variants. The
/// stream ends exactly when the observation produced a
/// [`MonitorEvent::Disconnected`] fact (a terminal
/// [`Observation::Disconnected`]/[`Observation::Failed`], or a
/// fold-surfaced failure — rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The stream continues after this observation.
    Continue,
    /// The observation was terminal: the stream ends here.
    Ended,
}

impl Stop {
    /// The graded-stop flag: `true` exactly when the stream must end.
    #[must_use]
    pub const fn ended(self) -> bool {
        matches!(self, Self::Ended)
    }
}

impl MonitorFold {
    /// CM-N2 ingest seam: fold ONE observation onto the unified event stream
    /// through the fold's EXISTING internals (no fold behavior change — see
    /// the module docs for the mapping table) and return the events together
    /// with the graded-stop flag. Mempool never confirms (rule 6); mined
    /// confirms only at `CONFIRMATION_DEPTH` under its own hash (D5, CM-R8);
    /// `Confirmed` emits before `Spent` (D-G); the checkpoint commits only
    /// on a hash seen in observations (D3, rule 7 — grok B3: this entry
    /// point is the gate's ONE owner).
    pub fn observe(&mut self, observation: &Observation) -> (Vec<MonitorEvent>, Stop) {
        let checkpoint_before = self.checkpoint();
        let events = match observation {
            Observation::Tip { height, hash } => self.observe_tip_observation(*height, *hash),
            Observation::BlockHeader {
                height,
                hash,
                parent_hash,
            } => self.observe_block_header(*height, *hash, *parent_hash),
            Observation::ConnectTipSettle { height, hash } => {
                self.settle_connect_tip(*height, *hash)
            }
            Observation::SweepDiscoveries { batch } => self.on_sweep_discovery(batch),
            Observation::Output {
                outpoint,
                origin,
                spend,
            } => self.observe_output(*outpoint, origin, spend),
            Observation::Spend {
                outpoint,
                spent_by,
                origin,
            } => self.observe_spend(*outpoint, *spent_by, origin),
            Observation::ConfirmedBlock { leg, block, spends } => {
                self.observe_confirmed_block(*leg, block, spends)
            }
            Observation::CandidateConfirmation { txid, height, hash } => {
                self.on_candidate_confirmation(*txid, *height, *hash)
            }
            Observation::CheckpointCap { min_queued } => {
                self.commit_deep_observed_capped(*min_queued)
            }
            Observation::CatchUpComplete => self.observe_catch_up_complete(),
            Observation::Failed { fact } | Observation::Disconnected { err: fact } => {
                vec![Self::disconnected(fact.clone())]
            }
        };
        // Graded stop (CM-N2): any Disconnected fact — a terminal observation
        // or a fold-surfaced failure — ends the stream (D6, rule 4, V5).
        let stop = if events
            .iter()
            .any(|event| matches!(event, MonitorEvent::Disconnected(_)))
        {
            Stop::Ended
        } else {
            Stop::Continue
        };
        // grok B3: the ONE rule-7 commit-on-observed owner in the seam.
        self.commit_on_observed_gate(events, stop, checkpoint_before)
    }

    /// grok B3 (CM-N2): the ONE owner of the rule-7 commit-on-observed gate
    /// in the observe seam. After every observation, any checkpoint advance
    /// THAT observation produced must be hash-backed by the seam's own
    /// observations — verified through [`commit_on_observed`] exactly as the
    /// session's `fold_session_bundle` gate does today (that session-layer
    /// copy is legacy pending D1 deletion). Stateless by construction: the
    /// gate compares the fold's checkpoint before and after the single
    /// observation, so an unmoved checkpoint re-verifies harmlessly. A
    /// checkpoint advance that is not hash-backed is a loud
    /// [`ChainError::Consistency`] fact and ends the stream (rule 4).
    fn commit_on_observed_gate(
        &mut self,
        mut events: Vec<MonitorEvent>,
        stop: Stop,
        checkpoint_before: (Height, BlockHash),
    ) -> (Vec<MonitorEvent>, Stop) {
        if stop.ended() {
            return (events, stop);
        }
        let (fold_height, fold_hash) = self.checkpoint();
        if fold_height <= checkpoint_before.0 {
            return (events, stop);
        }
        let fold_u32 = fold_height.to_consensus_u32();
        match self.observed_blocks.get(&fold_u32).copied() {
            Some(observed_hash) if observed_hash == fold_hash => {
                let observed = ObservedBlock {
                    height: fold_u32,
                    hash: observed_hash,
                };
                match commit_on_observed(fold_u32, fold_hash, &observed) {
                    Ok(_verified) => (events, stop),
                    Err(fact) => {
                        events.push(MonitorEvent::Disconnected(fact));
                        (events, Stop::Ended)
                    }
                }
            }
            _ => {
                events.push(MonitorEvent::Disconnected(ChainError::Consistency {
                    detail: format!(
                        "observation-stream checkpoint advance to height {fold_u32} is not hash-backed by the seam's own observations"
                    ),
                }));
                (events, Stop::Ended)
            }
        }
    }

    /// [`Observation::Tip`]: record the data-path observation via
    /// `observe_tip` (no depth advance — the settle drains), remember it as
    /// the connect tip for `CatchUpComplete`, and report the
    /// [`MonitorEvent::Tip`] fact (D-E). A fork at or below the checkpoint
    /// is a loud [`ChainError::Consistency`] fact (D4).
    fn observe_tip_observation(&mut self, height: u32, hash: BlockHash) -> Vec<MonitorEvent> {
        if let Err(e) = self.observe_tip(height, hash) {
            return vec![Self::disconnected(ChainError::Consistency {
                detail: e.to_string(),
            })];
        }
        self.last_connect_tip = Some((height, hash));
        match Height::from_consensus(height) {
            Ok(height) => vec![MonitorEvent::Tip {
                height,
                block_hash: hash,
            }],
            Err(e) => vec![Self::disconnected(ChainError::Consistency {
                detail: format!("invalid tip height {height} from backend: {e}"),
            })],
        }
    }

    /// [`Observation::BlockHeader`]: fold the continuity link through
    /// `observe_block` — the fork check against the observed view, the T23
    /// purge (the mempool candidate set is UNTOUCHED, owner ruling), and the
    /// depth-tip candidate advance. Emits nothing by itself (T19); the drain
    /// surfaces at the settle (T16) or the catch-up.
    fn observe_block_header(
        &mut self,
        height: u32,
        hash: BlockHash,
        parent_hash: BlockHash,
    ) -> Vec<MonitorEvent> {
        let link = BlockLink {
            height,
            hash,
            parent_hash,
        };
        match self.observe_block(link) {
            Ok(()) => Vec::new(),
            Err(e) => vec![Self::disconnected(integrity_fact(&e))],
        }
    }

    /// [`Observation::Output`]: fold through the history-sweep surface
    /// (`on_sweep_discovery`), which performs the batch hash attestation and
    /// forking (D5), the depth-buffer hold with the CM-R8 mined-fact
    /// surfacing, the unconfirmed→confirmed conversion (rule 2), and the
    /// hash-observed checkpoint commit (D3). A `Mined` origin at height 0 is
    /// a loud [`ChainError::Consistency`] fact: the mempool sentinel is
    /// [`Origin::Mempool`].
    fn observe_output(
        &mut self,
        outpoint: OutPoint,
        origin: &Origin,
        spend: &DiscoveredOutput,
    ) -> Vec<MonitorEvent> {
        let (height, block_hash) = match *origin {
            Origin::Mempool => (0, None),
            Origin::Mined { height, hash } => {
                if height == 0 {
                    return vec![Self::disconnected(ChainError::Consistency {
                        detail: "Mined origin at height 0: the mempool sentinel is Origin::Mempool"
                            .to_owned(),
                    })];
                }
                (height, Some(hash))
            }
        };
        self.on_sweep_discovery(&SweepDiscovery {
            height,
            block_hash,
            outputs: vec![(outpoint.txid, outpoint.vout, spend.clone())],
        })
    }

    /// [`Observation::Spend`]: observe the spend's own block as a data-path
    /// attestation (`observe_tip`), then fold through `on_spends` — the D-G
    /// hold (no `Spent` before its `Confirmed`) and the F5 fail-closed gate
    /// on the spend's own block depth. `spent_by` is REQUIRED (D2). A
    /// mempool spend is not folded (rule 2, S11): it would fail closed
    /// forever, and the fact surfaces when the spend's own block is observed
    /// mined.
    fn observe_spend(
        &mut self,
        outpoint: OutPoint,
        spent_by: Txid,
        origin: &Origin,
    ) -> Vec<MonitorEvent> {
        let (height, hash) = match *origin {
            Origin::Mempool => return Vec::new(),
            Origin::Mined { height, hash } => {
                if height == 0 {
                    return vec![Self::disconnected(ChainError::Consistency {
                        detail: "Mined origin at height 0: the mempool sentinel is Origin::Mempool"
                            .to_owned(),
                    })];
                }
                (height, hash)
            }
        };
        if let Err(e) = self.observe_tip(height, hash) {
            return vec![Self::disconnected(ChainError::Consistency {
                detail: e.to_string(),
            })];
        }
        let spend = SpendEvent {
            spent_outpoint: outpoint,
            spent_by,
            block_hash: Some(hash),
            confirmation_depth: self.depth_of(height),
        };
        self.on_spends(vec![spend])
    }

    /// [`Observation::ConfirmedBlock`]: attest the bundle's own hash in the
    /// backend's own data path (D3/D5 — fork-check against the observed
    /// view, then observe it), exactly as the session's
    /// `fold_session_bundle` does today (legacy copy pending D1 deletion),
    /// then fold through `on_confirmed_block` with the [`DeliveryLeg`]
    /// discriminator (T8-T12: pull may grow a held bundle, T9/T10 merge).
    fn observe_confirmed_block(
        &mut self,
        leg: DeliveryLeg,
        block: &BlockDataBundle,
        spends: &[SpendEvent],
    ) -> Vec<MonitorEvent> {
        let height_u32 = block.height.to_consensus_u32();
        if let Some(&seen) = self.observed_blocks.get(&height_u32)
            && seen != block.block_hash
            && let Err(e) = self.invalidate_from(height_u32)
        {
            return vec![Self::disconnected(integrity_fact(&e))];
        }
        self.observed_blocks.insert(height_u32, block.block_hash);
        self.on_confirmed_block(block, spends, leg)
    }

    /// [`Observation::CatchUpComplete`]: settle the last observed connect tip
    /// (drains everything it made deep — an already-deep held discovery
    /// confirms with no further header, the quiet-chain case), commit the
    /// checkpoint onto the deepest hash-observed deep height (D3/D-K), then
    /// report [`MonitorEvent::CaughtUp`] (D-E, rule 11). With no tip ever
    /// observed there is nothing to settle or commit — readiness is still
    /// reported.
    fn observe_catch_up_complete(&mut self) -> Vec<MonitorEvent> {
        let mut events = Vec::new();
        if let Some((height, hash)) = self.last_connect_tip {
            events.extend(self.settle_connect_tip(height, hash));
            events.extend(self.commit_deep_observed());
        }
        events.push(MonitorEvent::CaughtUp);
        events
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{BlockHash, OutPoint, Txid};

    use super::{Observation, Origin, Stop};
    use crate::monitor::{
        ChainError, DeliveryLeg, MonitorEvent, MonitorFold, OutputEvent, SweepDiscovery,
    };
    use crate::scanner::DiscoveredOutput;

    fn hash(byte: u8) -> BlockHash {
        BlockHash::from_byte_array([byte; 32])
    }

    /// Distinct hashes for heights above 255.
    fn bh(n: u64) -> BlockHash {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        BlockHash::from_byte_array(bytes)
    }

    fn txid(byte: u8) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        Txid::from_byte_array(bytes)
    }

    fn h(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
    }

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint::new(txid(byte), 0)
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

    /// A mined `Observation::Output` for `outpoint` at `(height, hash)`.
    fn mined(byte: u8, height: u32, block_hash: BlockHash) -> Observation {
        Observation::Output {
            outpoint: outpoint(byte),
            origin: Origin::Mined {
                height,
                hash: block_hash,
            },
            spend: discovered(),
        }
    }

    /// A `BlockDataBundle` for `ConfirmedBlock` observations: one matched
    /// output per txid, no inputs.
    fn bundle(
        height: u32,
        block_hash: BlockHash,
        matched_txids: Vec<Txid>,
    ) -> crate::monitor::BlockDataBundle {
        crate::monitor::BlockDataBundle {
            height: h(height),
            block_hash,
            tweaks: vec![],
            matched_outputs: matched_txids
                .into_iter()
                .map(|txid| crate::monitor::MatchedOutput {
                    txid,
                    vout: 0,
                    spend: Some(discovered()),
                })
                .collect(),
            matched_inputs: vec![],
            confirmation_depth: 0,
        }
    }

    /// CM-N2 (T19/T16 via T18): a `BlockHeader` continuity observation emits
    /// nothing by itself — it fork-checks, purges on a break and advances
    /// the depth-tip candidate; the drain surfaces at the settle.
    #[test]
    fn block_header_continuity_advances_the_tip_and_the_settle_drains() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);

        let (_, stop) = fold.observe(&Observation::Tip {
            height: 10,
            hash: bh(10),
        });
        assert_eq!(stop, Stop::Continue);
        let (events, _) = fold.observe(&mined(1, 10, bh(10)));
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));

        let (events, stop) = fold.observe(&Observation::BlockHeader {
            height: 11,
            hash: bh(11),
            parent_hash: bh(10),
        });
        assert_eq!(
            (events.as_slice(), stop),
            (&[][..], Stop::Continue),
            "a header observation emits nothing by itself (T19)"
        );
        fold.observe(&Observation::BlockHeader {
            height: 12,
            hash: bh(12),
            parent_hash: bh(11),
        });

        let (events, stop) = fold.observe(&Observation::ConnectTipSettle {
            height: 12,
            hash: bh(12),
        });
        assert_eq!(stop, Stop::Continue);
        assert!(
            matches!(events.first(), Some(MonitorEvent::Confirmed(o)) if o.txid == txid(1) && o.block_hash == Some(bh(10))),
            "the settle drained the held discovery deep under its own hash, got {events:?}"
        );
    }

    /// CM-N2 (T19/T23): a header whose parent is NOT the observed previous
    /// block forks the observed view — the fold purges the forked heights'
    /// held state. Mempool candidates survive the purge (owner ruling,
    /// CM-N1): they are re-derivable facts, not chain-anchored ones.
    #[test]
    fn block_header_continuity_break_purges_held_state_but_keeps_mempool_candidates() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);

        let (events, _) = fold.observe(&Observation::SweepDiscoveries {
            batch: SweepDiscovery {
                height: 0,
                block_hash: None,
                outputs: vec![(txid(3), 0, discovered())],
            },
        });
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));
        fold.observe(&Observation::BlockHeader {
            height: 10,
            hash: bh(10),
            parent_hash: bh(9),
        });
        let (events, _) = fold.observe(&mined(2, 10, bh(10)));
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));
        assert!(
            fold.output_held(&(txid(2), 0)),
            "the mined discovery is held at height 10"
        );

        let (events, stop) = fold.observe(&Observation::BlockHeader {
            height: 11,
            hash: bh(11),
            parent_hash: bh(999),
        });
        assert_eq!(stop, Stop::Continue);
        assert!(
            events.is_empty(),
            "the purge itself is silent, got {events:?}"
        );
        assert!(
            !fold.output_held(&(txid(2), 0)),
            "the held MINED discovery died with the dead chain (T23)"
        );
        assert_eq!(fold.observed_block(11), Some(bh(11)));
        assert!(
            fold.has_unconfirmed_candidate(txid(3)),
            "the mempool candidate SURVIVED the reorg purge (owner ruling)"
        );
    }

    /// CM-N2 (T1): the height-0 `SweepDiscoveries` batch IS the mempool
    /// candidate batch — every NEW candidate surfaces in discovery order,
    /// nothing commits (rule 6).
    #[test]
    fn sweep_discoveries_height0_batch_is_the_mempool_candidate_batch() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        let (events, stop) = fold.observe(&Observation::SweepDiscoveries {
            batch: SweepDiscovery {
                height: 0,
                block_hash: None,
                outputs: vec![(txid(1), 0, discovered()), (txid(2), 0, discovered())],
            },
        });
        let unconfirmed = events
            .iter()
            .filter(|e| matches!(e, MonitorEvent::Unconfirmed { height: 0, .. }))
            .count();
        assert_eq!(
            unconfirmed, 2,
            "each NEW candidate surfaces, got {events:?}"
        );
        assert_eq!(stop, Stop::Continue);
        assert_eq!(
            fold.checkpoint(),
            (h(0), hash(0)),
            "mempool never commits (rule 6)"
        );
    }

    /// CM-N2 (T14): a mempool candidate's transaction confirmed mined —
    /// `CandidateConfirmation` converts every owned vout of the tx.
    #[test]
    fn candidate_confirmation_converts_the_mempool_candidate() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);

        fold.observe(&Observation::SweepDiscoveries {
            batch: SweepDiscovery {
                height: 0,
                block_hash: None,
                outputs: vec![(txid(3), 0, discovered())],
            },
        });
        let (events, stop) = fold.observe(&Observation::CandidateConfirmation {
            txid: txid(3),
            height: 7,
            hash: bh(7),
        });
        assert_eq!(stop, Stop::Continue);
        assert!(
            matches!(events.first(), Some(MonitorEvent::Confirmed(o)) if o.txid == txid(3) && o.block_hash == Some(bh(7))),
            "the candidate converted under the confirming hash, got {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, MonitorEvent::Unconfirmed { .. }))
        );
    }

    /// CM-N2 (T9/T10): a LIVE re-delivery of a held height dedupes away —
    /// it never grows the canonical holder; the PULL re-delivery MERGES
    /// (a union: it may grow, never shrink) and the merge surfaces at the
    /// drain.
    #[test]
    fn confirmed_block_live_held_height_dedupes_and_pull_merges() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(3);
        fold.observe(&Observation::Tip {
            height: 20,
            hash: bh(20),
        });

        let (events, stop) = fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Live,
            block: bundle(20, bh(20), vec![txid(1)]),
            spends: vec![],
        });
        assert_eq!(stop, Stop::Continue);
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));

        let (events, stop) = fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Live,
            block: bundle(20, bh(20), vec![txid(1), txid(2)]),
            spends: vec![],
        });
        assert_eq!(
            (events.as_slice(), stop),
            (&[][..], Stop::Continue),
            "a LIVE re-delivery never grows the canonical holder (T9)"
        );

        let (events, _) = fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Pull,
            block: bundle(20, bh(20), vec![txid(1), txid(2)]),
            spends: vec![],
        });
        assert_eq!(
            events,
            vec![],
            "the merge itself surfaces nothing until the drain"
        );

        fold.observe(&Observation::Tip {
            height: 22,
            hash: bh(22),
        });
        let (events, _) = fold.observe(&Observation::ConnectTipSettle {
            height: 22,
            hash: bh(22),
        });
        let confirmed: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                MonitorEvent::Confirmed(o) => Some((o.txid, o.vout)),
                _ => None,
            })
            .collect();
        assert_eq!(
            confirmed.len(),
            2,
            "the pull merge grew the holder; both matches confirm at the drain, got {events:?}"
        );
    }

    /// CM-N2 (T21/T22): the capped header-leg commit lands strictly below
    /// the queued fetch's confirming height and the deferred commit fires
    /// once the cap lifts (`None` → the uncapped T21 commit).
    #[test]
    fn checkpoint_cap_defers_commits_past_the_queued_height() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        for tip in 10..=14u32 {
            fold.observe(&Observation::BlockHeader {
                height: tip,
                hash: bh(u64::from(tip)),
                parent_hash: bh(u64::from(tip - 1)),
            });
        }

        let (events, stop) = fold.observe(&Observation::CheckpointCap {
            min_queued: Some(13),
        });
        assert_eq!(stop, Stop::Continue);
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(12),
                block_hash: bh(12)
            }],
            "capped: never commits at/above the queued height's confirming window"
        );
        let (events, _) = fold.observe(&Observation::CheckpointCap { min_queued: None });
        assert_eq!(
            events,
            vec![MonitorEvent::Checkpoint {
                height: h(13),
                block_hash: bh(13)
            }],
            "cap lifted: the deferred commit fires (T21)"
        );
    }

    /// CM-N2 (grok B3): the observe entry point is the ONE owner of the
    /// rule-7 commit-on-observed gate — a checkpoint advance surfaced
    /// through the seam is verified hash-backed against the seam's OWN
    /// observations before its `Checkpoint` fact leaves the fold.
    #[test]
    fn checkpoint_advances_through_the_seam_are_hash_backed_one_owner() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);
        fold.observe(&Observation::BlockHeader {
            height: 30,
            hash: bh(30),
            parent_hash: bh(29),
        });

        let (events, stop) = fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Pull,
            block: bundle(30, bh(30), vec![txid(4)]),
            spends: vec![],
        });
        assert_eq!(stop, Stop::Continue);
        assert!(
            matches!(
                events.iter().find(|e| matches!(e, MonitorEvent::Checkpoint { .. })),
                Some(MonitorEvent::Checkpoint { height, block_hash }) if height == &h(30) && block_hash == &bh(30)
            ),
            "the hash-backed advance commits through the seam, got {events:?}"
        );
        assert_eq!(
            fold.observed_block(30),
            Some(bh(30)),
            "the committed hash was observed in the stream (rule 7)"
        );
    }

    /// CM-NC2 (CM-NR2 S3): the B3 gate's failure branch is unreachable
    /// through `observe()` — every fold commit path hash-observes its height
    /// before committing — so pin it with a direct same-module test: a
    /// checkpoint advance that is NOT hash-backed by the seam's own
    /// observations (missing or mismatched observed hash) is a loud
    /// Consistency fact and ends the stream (rule 4).
    #[test]
    fn seam_gate_failure_on_unbacked_checkpoint_advance_ends_the_stream() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);
        fold.observe(&Observation::BlockHeader {
            height: 30,
            hash: bh(30),
            parent_hash: bh(29),
        });
        let (_, stop) = fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Pull,
            block: bundle(30, bh(30), vec![txid(4)]),
            spends: vec![],
        });
        assert_eq!(stop, Stop::Continue);
        assert!(fold.checkpoint().0 > h(0), "the fold advanced its checkpoint");

        // Missing observation: the seam never hash-observed the advanced
        // height, so the advance has no hash-backed attestation.
        fold.observed_blocks.remove(&30);
        let (events, stop) =
            fold.commit_on_observed_gate(Vec::new(), Stop::Continue, (h(0), hash(0)));
        assert_eq!(stop, Stop::Ended, "an unbacked advance ends the stream (rule 4)");
        assert!(
            matches!(
                events.first(),
                Some(MonitorEvent::Disconnected(ChainError::Consistency { detail }))
                    if detail.contains("not hash-backed")
            ),
            "a missing observed hash is a loud Consistency fact, got {events:?}"
        );

        // Mismatched observation: the height WAS observed, but with a
        // different hash than the fold's checkpoint carries.
        fold.observed_blocks.insert(30, bh(99));
        let (events, stop) =
            fold.commit_on_observed_gate(Vec::new(), Stop::Continue, (h(0), hash(0)));
        assert_eq!(stop, Stop::Ended, "a mismatched advance ends the stream (rule 4)");
        assert!(
            matches!(
                events.first(),
                Some(MonitorEvent::Disconnected(ChainError::Consistency { detail }))
                    if detail.contains("not hash-backed")
            ),
            "a mismatched observed hash is a loud Consistency fact, got {events:?}"
        );
    }

    /// CM-N2: the graded-stop flag — a terminal observation
    /// (`Disconnected`/`Failed`) ends the stream; every other observation
    /// continues it.
    #[test]
    fn graded_stop_ends_the_stream_only_on_disconnected_facts() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        let (_, stop) = fold.observe(&Observation::Tip {
            height: 1,
            hash: bh(1),
        });
        assert_eq!(stop, Stop::Continue);

        let fact = ChainError::SweepFailed {
            detail: "transport gone".to_owned(),
        };
        let (events, stop) = fold.observe(&Observation::Disconnected { err: fact.clone() });
        assert_eq!(events, vec![MonitorEvent::Disconnected(fact)]);
        assert_eq!(
            stop,
            Stop::Ended,
            "a Disconnected observation ends the stream"
        );

        let (_, stop) = fold.observe(&Observation::Failed {
            fact: ChainError::SweepFailed {
                detail: "tweak index fetch failed".to_owned(),
            },
        });
        assert_eq!(stop, Stop::Ended, "a Failed fact ends the stream (rule 4)");
    }

    /// CM-N2 (T2): a confirmed sweep discovery at `height > 0` with NO
    /// backend-attested block hash is a loud alone-`Disconnected` fact —
    /// and the graded stop ends the stream.
    #[test]
    fn a_fold_surfaced_disconnected_fact_also_ends_the_stream() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        let (events, stop) = fold.observe(&Observation::SweepDiscoveries {
            batch: SweepDiscovery {
                height: 9,
                block_hash: None,
                outputs: vec![(txid(5), 0, discovered())],
            },
        });
        assert!(
            matches!(events.as_slice(), [MonitorEvent::Disconnected(_)]),
            "T2 is a loud alone fact, got {events:?}"
        );
        assert_eq!(stop, Stop::Ended);
    }

    /// CM-N2 (S11): a mempool-origin spend observation is NEVER folded —
    /// a mempool spend is never a confirmed `Spent`; the fact surfaces when
    /// the spend's own block is observed mined.
    #[test]
    fn mempool_spend_never_folds_into_a_confirmed_spent() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);
        fold.observe(&Observation::BlockHeader {
            height: 30,
            hash: bh(30),
            parent_hash: bh(29),
        });
        fold.observe(&Observation::ConfirmedBlock {
            leg: DeliveryLeg::Pull,
            block: bundle(30, bh(30), vec![txid(4)]),
            spends: vec![],
        });

        let (events, stop) = fold.observe(&Observation::Spend {
            outpoint: outpoint(4),
            spent_by: txid(8),
            origin: Origin::Mempool,
        });
        assert_eq!(
            (events.as_slice(), stop),
            (&[][..], Stop::Continue),
            "a mempool spend is not folded (rule 2 / S11)"
        );
    }

    /// CM-N2 (T18/T13/T16/T17): the connect tip settles only AFTER sweep
    /// completion — it advances the depth tip, drains the held facts
    /// (Confirmed ascending, held Spent released after its Confirmed).
    #[test]
    fn connect_tip_settle_drains_held_facts_after_sweep_completion() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        let mut stream = Vec::new();

        let (events, _) = fold.observe(&Observation::SweepDiscoveries {
            batch: SweepDiscovery {
                height: 10,
                block_hash: Some(bh(10)),
                outputs: vec![(txid(1), 0, discovered())],
            },
        });
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));
        let (spend_events, _) = fold.observe(&Observation::Spend {
            outpoint: outpoint(1),
            spent_by: txid(9),
            origin: Origin::Mined {
                height: 11,
                hash: bh(11),
            },
        });
        stream.extend(spend_events);
        fold.observe(&Observation::BlockHeader {
            height: 11,
            hash: bh(11),
            parent_hash: bh(10),
        });
        fold.observe(&Observation::BlockHeader {
            height: 12,
            hash: bh(12),
            parent_hash: bh(11),
        });

        let (events, stop) = fold.observe(&Observation::ConnectTipSettle {
            height: 12,
            hash: bh(12),
        });
        assert_eq!(stop, Stop::Continue);
        stream.extend(events);

        let confirmed_pos = stream
            .iter()
            .position(|e| matches!(e, MonitorEvent::Confirmed(o) if o.txid == txid(1)))
            .expect("the settle confirmed the held discovery");
        let spent_pos = stream
            .iter()
            .position(|e| matches!(e, MonitorEvent::Spent(_)))
            .expect("the settle released the held spend");
        assert!(
            confirmed_pos < spent_pos,
            "Confirmed-before-Spent across the settle drain: {stream:?}"
        );
    }
    /// CONTRACT rule 6 / D2: a mempool (height-0) candidate NEVER confirms —
    /// no tip advance, no catch-up, no amount of depth ever converts it
    /// through mempool data alone — and it never moves the checkpoint.
    #[test]
    fn mempool_candidate_never_confirms() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        let (events, _) = fold.observe(&Observation::Output {
            outpoint: outpoint(1),
            origin: Origin::Mempool,
            spend: discovered(),
        });
        assert_eq!(
            events,
            vec![MonitorEvent::Unconfirmed {
                output: OutputEvent {
                    txid: txid(1),
                    vout: 0,
                    block_hash: None,
                    confirmation_depth: 0,
                    spend: Some(discovered()),
                },
                height: 0,
            }],
            "the mempool candidate surfaces as the height-0 Unconfirmed shape"
        );

        // A tip + catch-up confirms nothing and commits nothing.
        assert_eq!(
            fold.observe(&Observation::Tip {
                height: 100,
                hash: bh(100)
            })
            .0,
            vec![MonitorEvent::Tip {
                height: h(100),
                block_hash: bh(100)
            }],
        );
        assert_eq!(
            fold.observe(&Observation::CatchUpComplete).0,
            vec![MonitorEvent::CaughtUp],
            "settle + commit produce no facts for a quiet mempool-only fold"
        );
        assert_eq!(fold.checkpoint(), (h(0), hash(0)), "mempool never commits");

        // Depth alone never converts the candidate: tips keep advancing, the
        // candidate stays a candidate (conversion is a history-sweep fact,
        // rule 2).
        for tip in 101..=110u32 {
            fold.observe(&Observation::Tip {
                height: tip,
                hash: bh(u64::from(tip)),
            });
        }
        let (events, _) = fold.observe(&Observation::CatchUpComplete);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, MonitorEvent::Confirmed(_) | MonitorEvent::Spent(_))),
            "a mempool candidate never confirms from mempool data, got {events:?}"
        );
    }

    /// CONTRACT rule 2: an OWNED mempool candidate converts when its
    /// transaction is re-observed MINED by the history-sweep surface — and
    /// exactly once: a re-delivery of the same mined observation dedupes
    /// away entirely.
    #[test]
    fn mempool_candidate_converts_through_a_deep_mined_observation() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(1);

        let (events, _) = fold.observe(&Observation::Output {
            outpoint: outpoint(1),
            origin: Origin::Mempool,
            spend: discovered(),
        });
        assert!(matches!(
            events.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));

        // The same outpoint re-observed MINED (deep at confirm-depth 1)
        // converts.
        let (events, _) = fold.observe(&mined(1, 5, bh(5)));
        assert_eq!(
            events,
            vec![
                MonitorEvent::Confirmed(OutputEvent {
                    txid: txid(1),
                    vout: 0,
                    block_hash: Some(bh(5)),
                    confirmation_depth: 1,
                    spend: Some(discovered()),
                }),
                MonitorEvent::Checkpoint {
                    height: h(5),
                    block_hash: bh(5)
                },
            ],
            "candidate → Confirmed under the mined hash, then the Checkpoint fact"
        );

        // Exactly-once: the same observation again emits NOTHING.
        assert_eq!(
            fold.observe(&mined(1, 5, bh(5))).0,
            vec![],
            "a re-delivered mined observation dedupes away"
        );
    }

    /// CM-R8 / D5: a shallow MINED output surfaces immediately as
    /// `Unconfirmed` carrying `(height, block_hash)` — a hash-attested mined
    /// fact — and confirms ONLY at `CONFIRMATION_DEPTH` through the fold's
    /// existing depth buffer, firing `Checkpoint` for the confirmed height,
    /// then `CaughtUp` closes the catch-up.
    #[test]
    fn mined_output_surfaces_unconfirmed_then_confirms_at_depth() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);

        assert!(matches!(
            fold.observe(&Observation::Tip {
                height: 10,
                hash: bh(10)
            })
            .0
            .first(),
            Some(MonitorEvent::Tip { .. })
        ));
        let (events, _) = fold.observe(&mined(1, 10, bh(10)));
        assert_eq!(
            events,
            vec![MonitorEvent::Unconfirmed {
                output: OutputEvent {
                    txid: txid(1),
                    vout: 0,
                    block_hash: Some(bh(10)),
                    confirmation_depth: 1,
                    spend: Some(discovered()),
                },
                height: 10,
            }],
            "shallow mined fact surfaces at once, hash-attested, not yet Confirmed"
        );
        assert_eq!(
            fold.checkpoint(),
            (h(0), hash(0)),
            "shallow height never commits"
        );

        fold.observe(&Observation::Tip {
            height: 11,
            hash: bh(11),
        });
        let (events, _) = fold.observe(&Observation::CatchUpComplete);
        assert_eq!(
            events,
            vec![
                MonitorEvent::Confirmed(OutputEvent {
                    txid: txid(1),
                    vout: 0,
                    block_hash: Some(bh(10)),
                    confirmation_depth: 2,
                    spend: Some(discovered()),
                }),
                MonitorEvent::Checkpoint {
                    height: h(10),
                    block_hash: bh(10)
                },
                MonitorEvent::CaughtUp,
            ],
            "Confirmed at depth under its OWN hash, Checkpoint for the pair, CaughtUp last"
        );
    }

    /// D-G / D2: `spent_by` is a REQUIRED `Txid`; a mined spend of an output
    /// whose confirmation is still shallow (or whose own block is shallow)
    /// is HELD by the fold's fail-closed gates and releases only after its
    /// `Confirmed` — Confirmed-before-Spent across the whole observation
    /// stream.
    #[test]
    fn spend_releases_only_after_its_output_confirmed_and_deep() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);
        let mut stream_events = Vec::new();

        stream_events.extend(
            fold.observe(&Observation::Tip {
                height: 5,
                hash: bh(5),
            })
            .0,
        );
        stream_events.extend(fold.observe(&mined(1, 5, bh(5))).0);
        stream_events.extend(
            fold.observe(&Observation::Tip {
                height: 6,
                hash: bh(6),
            })
            .0,
        );
        stream_events.extend(fold.observe(&Observation::CatchUpComplete).0);

        // The spend at block 6 (1 conf < 2) is HELD — no Spent yet.
        let (events, _) = fold.observe(&Observation::Spend {
            outpoint: outpoint(1),
            spent_by: txid(9),
            origin: Origin::Mined {
                height: 6,
                hash: bh(6),
            },
        });
        assert!(
            !events.iter().any(|e| matches!(e, MonitorEvent::Spent(_))),
            "a shallow spend of a confirmed output is held (F5 gate), got {events:?}"
        );

        stream_events.extend(
            fold.observe(&Observation::Tip {
                height: 7,
                hash: bh(7),
            })
            .0,
        );
        stream_events.extend(fold.observe(&Observation::CatchUpComplete).0);

        let confirmed_pos = stream_events
            .iter()
            .position(|e| matches!(e, MonitorEvent::Confirmed(output) if output.txid == txid(1)))
            .expect("the output confirmed somewhere in the stream");
        let spent_pos = stream_events
            .iter()
            .position(|e| matches!(e, MonitorEvent::Spent(_)))
            .expect("the spend released once deep");
        assert!(
            confirmed_pos < spent_pos,
            "Confirmed-before-Spent across the stream: {stream_events:?}"
        );
        assert_eq!(
            stream_events[spent_pos],
            MonitorEvent::Spent(crate::monitor::SpendEvent {
                spent_outpoint: outpoint(1),
                spent_by: txid(9),
                block_hash: Some(bh(6)),
                confirmation_depth: 2,
            }),
            "the released Spent carries the REQUIRED spent_by and truthful depth"
        );
    }

    /// D3 / rule 7: the checkpoint commits ONLY on a hash seen in
    /// observations — a quiet tip observation alone (its height shallow, its
    /// window unobserved) commits nothing.
    #[test]
    fn quiet_tip_observation_commits_no_checkpoint() {
        let mut fold = MonitorFold::new((h(894), bh(894)));

        fold.observe(&Observation::Tip {
            height: 906,
            hash: bh(906),
        });
        let (events, _) = fold.observe(&Observation::CatchUpComplete);
        assert_eq!(
            events,
            vec![MonitorEvent::CaughtUp],
            "the unobserved deep window 895..=905 commits nothing, got {events:?}"
        );
        assert_eq!(
            fold.checkpoint(),
            (h(894), bh(894)),
            "the pair never moves without an observed deep height"
        );
    }

    /// D6 / rule 4: a `Failed` observation is a reported FACT — it maps to
    /// `MonitorEvent::Disconnected` carrying the same fact, never swallowed.
    #[test]
    fn failed_observation_maps_to_a_disconnected_fact() {
        let mut fold = MonitorFold::new((h(0), hash(0)));
        let fact = ChainError::SweepFailed {
            detail: "tweak index fetch failed".to_owned(),
        };
        assert_eq!(
            fold.observe(&Observation::Failed { fact: fact.clone() }).0,
            vec![MonitorEvent::Disconnected(fact)],
        );
    }

    /// D5 / rule 11: a same-height tip observation with a DIFFERENT hash is
    /// a reorg of the observed view — the fold purges and re-derives: a
    /// discovery held at that height dies with the dead chain, the new hash
    /// is observed.
    #[test]
    fn same_height_tip_with_a_different_hash_purges_held_state() {
        let mut fold = MonitorFold::new((h(0), hash(0))).with_confirm_depth(2);

        fold.observe(&Observation::Tip {
            height: 8,
            hash: bh(8),
        });
        assert!(matches!(
            fold.observe(&mined(2, 8, bh(8))).0.first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));
        assert!(
            fold.output_held(&(txid(2), 0)),
            "the discovery is held at height 8"
        );

        let (events, _) = fold.observe(&Observation::Tip {
            height: 8,
            hash: bh(9),
        });
        assert_eq!(
            events,
            vec![MonitorEvent::Tip {
                height: h(8),
                block_hash: bh(9)
            }],
            "the reorg fact is reported, never silently resolved"
        );
        assert!(
            !fold.output_held(&(txid(2), 0)),
            "the held discovery died with the dead chain"
        );
        assert_eq!(
            fold.observed_block(8),
            Some(bh(9)),
            "the surviving chain's hash is the observed one"
        );
    }

    /// Readiness is a fact even with no tip ever observed:
    /// `CatchUpComplete` alone reports `CaughtUp` (rule 11) and moves
    /// nothing.
    #[test]
    fn catchup_without_a_tip_reports_ready_and_moves_nothing() {
        let mut fold = MonitorFold::new((h(0), hash(0)));
        assert_eq!(
            fold.observe(&Observation::CatchUpComplete).0,
            vec![MonitorEvent::CaughtUp],
        );
        assert_eq!(fold.checkpoint(), (h(0), hash(0)));
    }
}
