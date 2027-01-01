//! CM-S2 (D1 expand phase): the Observation ingest seam — the shared
//! alphabet a backend speaks to the fold, and the ONE fold entry point that
//! consumes it. This card ADDS beside the existing internals and deletes
//! nothing (D1: the trait/session layer deletion happens by series end, not
//! here): [`MonitorFold::observe`] is a new front door that maps every
//! observation onto the fold's EXISTING entry points with NO fold behavior
//! change — mempool never confirms (rule 6), mined confirms only at
//! `CONFIRMATION_DEPTH` through the existing depth buffer (CM-R8, rule 13),
//! `Confirmed` emits before `Spent` (D-G, rule 1), and the checkpoint
//! commits only on a hash seen in observations (D3, rule 7).
//!
//! Mapping (each variant onto the existing internals):
//!
//! | Observation | Fold internals composed |
//! |---|---|
//! | [`Observation::Tip`] | [`MonitorFold::observe_tip`] (records the data-path `(height, hash)` observation; does NOT advance the depth tip) → [`MonitorEvent::Tip`] (D-E, rule 11) |
//! | [`Observation::Output`] | [`MonitorFold::on_sweep_discovery`] — the history-sweep surface, the only place a candidate converts (rule 2) |
//! | [`Observation::Spend`] | [`MonitorFold::observe_tip`] (the spend's own block is a data-path attestation) then [`MonitorFold::on_spends`] (the D-G / F5 fail-closed depth gates) |
//! | [`Observation::CatchUpComplete`] | [`MonitorFold::settle_connect_tip`] (drains what the connect tip made deep) + [`MonitorFold::commit_deep_observed`] (D3/D-K) + [`MonitorEvent::CaughtUp`] (D-E, rule 11) |
//! | [`Observation::Failed`] | [`MonitorEvent::Disconnected`] — a reported FACT, never swallowed (D6, rule 4) |
//!
//! [`MonitorFold::observe_block`] and [`MonitorFold::record_spend`] are
//! reached transitively inside those folds (batch hash attestation and
//! forking; the spend owned-row anchoring on release).

use bitcoin::absolute::Height;
use bitcoin::{BlockHash, OutPoint, Txid};

use crate::monitor::fold::{MonitorFold, SweepDiscovery};
use crate::monitor::{ChainError, MonitorEvent, SpendEvent};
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
    Failed {
        /// What happened (facts only, D6).
        fact: ChainError,
    },
}

impl MonitorFold {
    /// CM-S2 ingest seam: fold ONE observation onto the unified event stream
    /// through the fold's EXISTING internals (no fold behavior change — see
    /// the module docs for the mapping table). Mempool never confirms
    /// (rule 6); mined confirms only at `CONFIRMATION_DEPTH` under its own
    /// hash (D5, CM-R8); `Confirmed` emits before `Spent` (D-G); the
    /// checkpoint commits only on a hash seen in observations (D3).
    pub fn observe(&mut self, observation: &Observation) -> Vec<MonitorEvent> {
        match observation {
            Observation::Tip { height, hash } => self.observe_tip_observation(*height, *hash),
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
            Observation::CatchUpComplete => self.observe_catch_up_complete(),
            Observation::Failed { fact } => vec![Self::disconnected(fact.clone())],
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
            Ok(height) => vec![MonitorEvent::Tip { height, block_hash: hash }],
            Err(e) => vec![Self::disconnected(ChainError::Consistency {
                detail: format!("invalid tip height {height} from backend: {e}"),
            })],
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
    /// mempool spend is not folded (rule 2): it would fail closed forever,
    /// and the fact surfaces when the spend's own block is observed mined.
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

    use super::{Observation, Origin};
    use crate::monitor::{ChainError, MonitorEvent, MonitorFold, OutputEvent};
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
            origin: Origin::Mined { height, hash: block_hash },
            spend: discovered(),
        }
    }

    /// CONTRACT rule 6 / D2: a mempool (height-0) candidate NEVER confirms —
    /// no tip advance, no catch-up, no amount of depth ever converts it
    /// through mempool data alone — and it never moves the checkpoint.
    #[test]
    fn mempool_candidate_never_confirms() {
        let mut fold = MonitorFold::new((h(0), hash(0)));

        let events = fold.observe(&Observation::Output {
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
            fold.observe(&Observation::Tip { height: 100, hash: bh(100) }),
            vec![MonitorEvent::Tip { height: h(100), block_hash: bh(100) }],
        );
        assert_eq!(
            fold.observe(&Observation::CatchUpComplete),
            vec![MonitorEvent::CaughtUp],
            "settle + commit produce no facts for a quiet mempool-only fold"
        );
        assert_eq!(fold.checkpoint(), (h(0), hash(0)), "mempool never commits");

        // Depth alone never converts the candidate: tips keep advancing, the
        // candidate stays a candidate (conversion is a history-sweep fact,
        // rule 2).
        for tip in 101..=110u32 {
            fold.observe(&Observation::Tip { height: tip, hash: bh(u64::from(tip)) });
        }
        let events = fold.observe(&Observation::CatchUpComplete);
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

        let events = fold.observe(&Observation::Output {
            outpoint: outpoint(1),
            origin: Origin::Mempool,
            spend: discovered(),
        });
        assert!(matches!(events.first(), Some(MonitorEvent::Unconfirmed { .. })));

        // The same outpoint re-observed MINED (deep at confirm-depth 1)
        // converts.
        let events = fold.observe(&mined(1, 5, bh(5)));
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
                MonitorEvent::Checkpoint { height: h(5), block_hash: bh(5) },
            ],
            "candidate → Confirmed under the mined hash, then the Checkpoint fact"
        );

        // Exactly-once: the same observation again emits NOTHING.
        assert_eq!(
            fold.observe(&mined(1, 5, bh(5))),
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
            fold.observe(&Observation::Tip { height: 10, hash: bh(10) }).first(),
            Some(MonitorEvent::Tip { .. })
        ));
        let events = fold.observe(&mined(1, 10, bh(10)));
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
        assert_eq!(fold.checkpoint(), (h(0), hash(0)), "shallow height never commits");

        fold.observe(&Observation::Tip { height: 11, hash: bh(11) });
        let events = fold.observe(&Observation::CatchUpComplete);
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
                MonitorEvent::Checkpoint { height: h(10), block_hash: bh(10) },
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

        stream_events.extend(fold.observe(&Observation::Tip { height: 5, hash: bh(5) }));
        stream_events.extend(fold.observe(&mined(1, 5, bh(5))));
        stream_events.extend(fold.observe(&Observation::Tip { height: 6, hash: bh(6) }));
        stream_events.extend(fold.observe(&Observation::CatchUpComplete));

        // The spend at block 6 (1 conf < 2) is HELD — no Spent yet.
        let events = fold.observe(&Observation::Spend {
            outpoint: outpoint(1),
            spent_by: txid(9),
            origin: Origin::Mined { height: 6, hash: bh(6) },
        });
        assert!(
            !events.iter().any(|e| matches!(e, MonitorEvent::Spent(_))),
            "a shallow spend of a confirmed output is held (F5 gate), got {events:?}"
        );

        stream_events.extend(fold.observe(&Observation::Tip { height: 7, hash: bh(7) }));
        stream_events.extend(fold.observe(&Observation::CatchUpComplete));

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

        fold.observe(&Observation::Tip { height: 906, hash: bh(906) });
        let events = fold.observe(&Observation::CatchUpComplete);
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
            fold.observe(&Observation::Failed { fact: fact.clone() }),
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

        fold.observe(&Observation::Tip { height: 8, hash: bh(8) });
        assert!(matches!(
            fold.observe(&mined(2, 8, bh(8))).first(),
            Some(MonitorEvent::Unconfirmed { .. })
        ));
        assert!(fold.output_held(&(txid(2), 0)), "the discovery is held at height 8");

        let events = fold.observe(&Observation::Tip { height: 8, hash: bh(9) });
        assert_eq!(
            events,
            vec![MonitorEvent::Tip { height: h(8), block_hash: bh(9) }],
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
            fold.observe(&Observation::CatchUpComplete),
            vec![MonitorEvent::CaughtUp],
        );
        assert_eq!(fold.checkpoint(), (h(0), hash(0)));
    }
}
