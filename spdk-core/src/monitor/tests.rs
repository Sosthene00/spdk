//! Mock-based unit tests proving the shared-contract guarantees of the
//! monitor trait layer (card deliverable 6).

use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Mutex;

use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::{BlockHash, OutPoint, Txid};
use futures::Stream;

use crate::monitor::capability::{Capability, CapabilitySet};
use crate::monitor::core::{
    BlockDataBundle, ChainMonitor as _, ChainMonitorCore, LiveEventSource, LiveTick, MatchedInput,
    MatchedOutput, MonitorSession,
};
use crate::monitor::error::ChainError;
use crate::monitor::events::{BackendExtension, MonitorEvent, SpendEvent, events_for_block};

fn dummy_hash() -> BlockHash {
    BlockHash::from_byte_array([0u8; 32])
}

fn dummy_txid(byte: u8) -> Txid {
    let mut bytes = [0u8; 32];
    bytes[0] = byte;
    Txid::from_byte_array(bytes)
}

fn block(hash: BlockHash, outs: Vec<MatchedOutput>, ins: Vec<MatchedInput>) -> BlockDataBundle {
    BlockDataBundle {
        height: Height::from_consensus(100).expect("valid height"),
        block_hash: hash,
        tweaks: Vec::new(),
        matched_outputs: outs,
        matched_inputs: ins,
        confirmation_depth: 1,
    }
}

/// WI-5b pull-leg fixture: a bundle at an explicit height with its own hash
/// (`hash_byte` used for all 32 bytes).
fn bundle(
    height: u32,
    hash_byte: u8,
    outs: Vec<MatchedOutput>,
    ins: Vec<MatchedInput>,
) -> BlockDataBundle {
    BlockDataBundle {
        height: Height::from_consensus(height).expect("valid height"),
        block_hash: BlockHash::from_byte_array([hash_byte; 32]),
        tweaks: Vec::new(),
        matched_outputs: outs,
        matched_inputs: ins,
        confirmation_depth: 1,
    }
}

/// Empty pull-window bundles for `range` (each block carries no matches).
fn empty_bundles(range: std::ops::RangeInclusive<u32>) -> Vec<Result<BlockDataBundle, ChainError>> {
    range
        .map(|h| Ok(bundle(h, u8::try_from(h).expect("fits u8"), Vec::new(), Vec::new())))
        .collect()
}

/// Mock core whose pull stream reports the given facts in order.
struct MockCore {
    caps: CapabilitySet,
    facts: Mutex<Vec<Result<BlockDataBundle, ChainError>>>,
    /// Verified tip (D-F): `Some` when the core can attest its tip.
    tip: Option<(Height, BlockHash)>,
}

impl ChainMonitorCore for MockCore {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        self.tip
    }

    fn block_data_stream(
        &self,
        _range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let facts: Vec<_> = self.facts.lock().expect("lock").drain(..).collect();
        Box::pin(futures::stream::iter(facts))
    }
}

/// Confirmed-before-Spent under a same-block spend of an unconfirmed output.
#[test]
fn confirmed_before_spent_on_same_block_spend() {
    let outpoint = OutPoint::new(dummy_txid(1), 0);
    let blk = block(
        dummy_hash(),
        vec![MatchedOutput {
            txid: dummy_txid(1),
            vout: 0,
            spend: None,
        }],
        vec![MatchedInput {
            outpoint,
            spent_by: dummy_txid(2),
        }],
    );
    let spends = vec![SpendEvent {
        spent_outpoint: outpoint,
        spent_by: dummy_txid(2),
        block_hash: Some(dummy_hash()),
        confirmation_depth: 1,
    }];

    let events = events_for_block(&blk, &[(dummy_txid(1), 0)], &spends);

    assert_eq!(events.len(), 2, "one Confirmed + one Spent");
    assert!(
        matches!(&events[0], MonitorEvent::Confirmed(o) if o.txid == dummy_txid(1) && o.vout == 0),
        "first event must be Confirmed, got {:?}",
        events[0]
    );
    assert!(
        matches!(&events[1], MonitorEvent::Spent(s) if s.spent_outpoint == outpoint),
        "second event must be Spent, got {:?}",
        events[1]
    );
}

/// A spend of an already-confirmed output emits `Spent` only (no forced
/// re-confirmation), and unrelated discoveries still confirm.
#[test]
fn spend_of_confirmed_output_emits_spent_only() {
    let outpoint = OutPoint::new(dummy_txid(1), 0);
    let blk = block(
        dummy_hash(),
        vec![MatchedOutput {
            txid: dummy_txid(3),
            vout: 1,
            spend: None,
        }],
        vec![MatchedInput {
            outpoint,
            spent_by: dummy_txid(2),
        }],
    );
    let spends = vec![SpendEvent {
        spent_outpoint: outpoint,
        spent_by: dummy_txid(2),
        block_hash: Some(dummy_hash()),
        confirmation_depth: 1,
    }];

    // (txid(1),0) is NOT in the unconfirmed set: it was confirmed earlier.
    let events = events_for_block(&blk, &[], &spends);

    assert!(
        matches!(&events[0], MonitorEvent::Spent(s) if s.spent_outpoint == outpoint),
        "already-confirmed spend emits Spent only, got {:?}",
        events[0]
    );
    assert!(
        matches!(&events[1], MonitorEvent::Confirmed(o) if o.txid == dummy_txid(3)),
        "unrelated discovery still confirms, got {:?}",
        events[1]
    );
}

/// Terminal failure is a reported fact: a pull error surfaces on the stream
/// and is not swallowed or silently retried.
#[test]
fn terminal_failure_surfaces_as_fact() {
    let core = MockCore {
        caps: CapabilitySet::none(),
        tip: None,
        facts: Mutex::new(vec![Err(ChainError::ConnectionLost {
            detail: "electrum EOF during pull".to_owned(),
        })]),
    };

    let facts: Vec<_> = futures::executor::block_on_stream(core.block_data_stream(
        Height::from_consensus(1).expect("h1")..=Height::from_consensus(2).expect("h2"),
    ))
    .collect();

    assert_eq!(facts.len(), 1);
    assert!(
        matches!(&facts[0], Err(ChainError::ConnectionLost { detail }) if detail.contains("EOF")),
        "failure must surface verbatim as a fact, got {:?}",
        facts[0]
    );
}

/// No capability is silently faked: an undeclared request is refused.
#[test]
fn undeclared_capability_is_refused() {
    let caps = CapabilitySet::none();
    assert_eq!(caps, CapabilitySet::default());
    for capability in [
        Capability::MempoolLeg,
        Capability::VerifiedTipWithHash,
        Capability::PushStream,
    ] {
        assert!(
            matches!(
                caps.requires(capability),
                Err(ChainError::CapabilityRefused { .. })
            ),
            "undeclared {capability:?} must be refused"
        );
    }
    // Declaring exactly one capability enables exactly that one.
    assert!(
        caps.with_push_stream()
            .requires(Capability::PushStream)
            .is_ok()
    );
    assert!(
        caps.with_push_stream()
            .requires(Capability::MempoolLeg)
            .is_err()
    );
}

/// Startup sweep is mandatory: live events are refused before it, and the
/// sweep itself is one-shot.
#[test]
fn startup_sweep_is_mandatory_and_one_shot() {
    let session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: None,
            facts: Mutex::new(Vec::new()),
        },
        (Height::from_consensus(1).expect("h1"), dummy_hash()),
    );
    let mut session = session;

    assert!(
        matches!(session.checkpoint(), (h, _) if h.to_consensus_u32() == 1),
        "checkpoint accessor reports the bound checkpoint"
    );
    match session.events() {
        Err(ChainError::ContractViolation { detail }) => {
            assert!(detail.contains("startup sweep"));
        }
        other => panic!(
            "events before sweep must be refused, got {:?}",
            other.map(|_| ())
        ),
    }

    session.startup_sweep().expect("first sweep succeeds");
    assert!(
        matches!(session.startup_sweep(), Err(ChainError::Consistency { .. })),
        "second sweep must be refused (one-shot)"
    );
    let _ = session.events().expect("events allowed after sweep");
}

/// Push-shaped mock live source serving the queued ticks in order — one
/// tick per `events()` call (D-H).
struct MockLiveSource {
    ticks: Mutex<Vec<Result<LiveTick, ChainError>>>,
}

impl LiveEventSource for MockLiveSource {
    fn live_tick(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<LiveTick, ChainError>> + Send + '_>> {
        let tick = self
            .ticks
            .lock()
            .expect("lock")
            .drain(..1)
            .next()
            .expect("a queued tick");
        Box::pin(std::future::ready(tick))
    }
}

/// A live tick whose observed tip advanced without new blocks.
fn quiet_tip_tick(h: u32) -> LiveTick {
    LiveTick {
        tip: Some((height(h), dummy_hash())),
        bundles: Vec::new(),
    }
}

/// A live tick carrying one matched-output bundle at `height`.
fn output_tick(h: u32, byte: u8) -> LiveTick {
    LiveTick {
        tip: Some((height(h), dummy_hash())),
        bundles: vec![bundle(
            h,
            1,
            vec![MatchedOutput {
                txid: dummy_txid(byte),
                vout: 0,
                spend: None,
            }],
            Vec::new(),
        )],
    }
}

fn height(h: u32) -> bitcoin::absolute::Height {
    bitcoin::absolute::Height::from_consensus(h).expect("valid height")
}

fn live_session(ticks: Vec<Result<LiveTick, ChainError>>) -> MonitorSession<MockCore> {
    MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: None,
            facts: Mutex::new(Vec::new()),
        },
        (Height::from_consensus(1).expect("h1"), dummy_hash()),
    )
    // Depth 1 restores the pre-D5 fold semantics: a live tick's bundle at
    // the observed tip folds immediately in these unit fixtures.
    .with_confirm_depth(1)
    .with_live_source(
        Box::new(MockLiveSource {
            ticks: Mutex::new(ticks),
        }),
        BackendExtension::Blindbit { cut_through: true },
    )
}

fn collect<C: ChainMonitorCore>(session: &mut MonitorSession<C>) -> Vec<MonitorEvent> {
    let stream = session.events().expect("events after the startup sweep");
    futures::executor::block_on_stream(stream).collect()
}

/// The D1 fold point (D-I): a session with a live-data source opens its
/// stream with the session's backend-tagged `Extension` fact, then folds the
/// source's bundles through the SAME shared [`MonitorFold`] as the pull leg
/// — the live leg is not a second event vocabulary or state machine.
#[test]
fn live_source_events_are_extension_tagged_then_forwarded() {
    let mut session = live_session(vec![Ok(output_tick(2, 1))]);
    session.startup_sweep().expect("sweep");

    let events = collect(&mut session);
    // CM-FIX (grok F9 residual): the pull leg's readiness facts precede the
    // live leg — `CaughtUp` (no pull bundles: the window was empty), then
    // the Extension fact, the fold's Confirmed, the commit's Checkpoint
    // fact, the tick's Tip.
    assert_eq!(
        events.len(),
        5,
        "CaughtUp + Extension fact + the fold's Confirmed + the commit's Checkpoint + the tick's Tip, got {events:?}"
    );
    assert_eq!(
        events[0],
        MonitorEvent::CaughtUp,
        "the completed (empty-window) pull sweep reports CaughtUp first"
    );
    assert_eq!(
        events[1],
        MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
        "the stream must open the live leg with the backend-tagged extension fact"
    );
    assert!(
        matches!(&events[2], MonitorEvent::Confirmed(o) if o.txid == dummy_txid(1) && o.vout == 0),
        "the live bundle folded through the shared fold, got {events:?}"
    );
    assert_eq!(
        events[3],
        MonitorEvent::Checkpoint {
            height: height(2),
            block_hash: BlockHash::from_byte_array([1; 32]),
        },
        "the live fold's commit moves the pair and fires its Checkpoint fact, got {events:?}"
    );
    assert_eq!(
        events[4],
        MonitorEvent::Tip {
            height: height(2),
            block_hash: dummy_hash()
        },
        "the tick's tip fact closes the stream"
    );
}

/// A live-source failure is a reported fact (D6): it surfaces as
/// `Disconnected`, ends the stream, and is never swallowed or retried
/// inside the monitor.
#[test]
fn live_source_error_is_a_terminal_disconnected_fact() {
    let mut session = live_session(vec![
        Ok(output_tick(2, 2)),
        Err(ChainError::ConnectionLost {
            detail: "push leg EOF".to_owned(),
        }),
    ]);
    session.startup_sweep().expect("sweep");

    let events = collect(&mut session);
    assert_eq!(
        events.len(),
        5,
        "CaughtUp + Extension + Confirmed + Checkpoint + Tip, got {events:?}"
    );
    assert!(matches!(&events[1], MonitorEvent::Extension(_)));
    assert_eq!(
        events[3],
        MonitorEvent::Checkpoint {
            height: height(2),
            block_hash: BlockHash::from_byte_array([1; 32]),
        },
        "the live fold's commit fires its Checkpoint fact, got {events:?}"
    );

    // The next tick reports the source failure verbatim as a fact and ends
    // the stream (D6).
    let events = collect(&mut session);
    assert_eq!(
        events.len(),
        3,
        "CaughtUp + Extension + terminal fact, got {events:?}"
    );
    assert!(matches!(&events[0], MonitorEvent::CaughtUp));
    assert!(matches!(&events[1], MonitorEvent::Extension(_)));
    assert!(
        matches!(&events[2], MonitorEvent::Disconnected(ChainError::ConnectionLost { detail }) if detail.contains("EOF")),
        "the failure must surface verbatim as a fact, got {events:?}"
    );
}

/// WI-5b/D-D inversion of `session_without_live_source_yields_no_live_events`:
/// the startup sweep is the FIRST LEG of `events()` — a pull leg over
/// `checkpoint+1..=verified_tip` through the shared fold — so a session
/// WITHOUT a live source still sweeps the core and emits `Confirmed` events.
#[test]
fn session_sweeps_the_core_and_emits_confirmed_events() {
    let blk100 = BlockHash::from_byte_array([100; 32]);
    let core = MockCore {
        caps: CapabilitySet::none(),
        tip: Some((
            Height::from_consensus(105).expect("valid"),
            BlockHash::from_byte_array([105; 32]),
        )),
        facts: Mutex::new(vec![
            Ok(bundle(
                100,
                100,
                vec![MatchedOutput {
                    txid: dummy_txid(1),
                    vout: 0,
                    spend: None,
                }],
                vec![],
            )),
            Ok(bundle(101, 101, vec![], vec![])),
            Ok(bundle(102, 102, vec![], vec![])),
            Ok(bundle(103, 103, vec![], vec![])),
            Ok(bundle(104, 104, vec![], vec![])),
            Ok(bundle(
                105,
                105,
                vec![MatchedOutput {
                    txid: dummy_txid(2),
                    vout: 0,
                    spend: None,
                }],
                vec![],
            )),
        ]),
    };
    let mut session = MonitorSession::new(
        core,
        (Height::from_consensus(99).expect("valid"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);

    // Block 100 folded SHALLOW inside the sweep (the depth tip had not
    // settled yet), so its mined fact surfaces first (CM-R8); the settle
    // drains the Confirmed right behind it, under its own hash, with the
    // truthful D5 depth against the verified tip.
    assert!(
        matches!(
            &events[0],
            MonitorEvent::Unconfirmed { height, output }
                if *height == 100 && output.block_hash == Some(blk100)
        ),
        "the shallow fold surfaces its mined fact (CM-R8), got {events:?}"
    );
    assert!(
        matches!(
            &events[1],
            MonitorEvent::Confirmed(output)
                if output.txid == dummy_txid(1)
                    && output.block_hash == Some(blk100)
                    && output.confirmation_depth == 6
        ),
        "the session sweep must emit the core's Confirmed, got {events:?}"
    );
    // The block-105 discovery is shallow (1 conf): held in the depth buffer
    // (its mined `Unconfirmed` fact surfaces; its `Confirmed` never does).
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, MonitorEvent::Confirmed(o) if o.txid == dummy_txid(2))),
        "a shallow discovery stays held, got {events:?}"
    );
    // The checkpoint committed only through the observed deep block (D3/D5).
    assert_eq!(
        session.checkpoint(),
        (Height::from_consensus(100).expect("valid"), blk100),
        "the checkpoint commits on the deep observed block only"
    );
}

/// Consumer redesign: the fold's committed pair surfaces on the session
/// stream as a `MonitorEvent::Checkpoint` fact exactly when it moves —
/// here on the pull leg, when the deep block 100 commits (and never for the
/// shallow tip 105, the last scanned block). `Tip` stays the observed
/// best-block fact; the `Checkpoint` is the persisted resume point.
#[test]
fn session_pull_leg_emits_checkpoint_when_the_committed_pair_moves() {
    let blk100 = BlockHash::from_byte_array([100; 32]);
    let core = MockCore {
        caps: CapabilitySet::none(),
        tip: Some((
            Height::from_consensus(105).expect("valid"),
            BlockHash::from_byte_array([105; 32]),
        )),
        facts: Mutex::new(vec![
            Ok(bundle(
                100,
                100,
                vec![MatchedOutput {
                    txid: dummy_txid(1),
                    vout: 0,
                    spend: None,
                }],
                vec![],
            )),
            Ok(bundle(101, 101, vec![], vec![])),
            Ok(bundle(102, 102, vec![], vec![])),
            Ok(bundle(103, 103, vec![], vec![])),
            Ok(bundle(104, 104, vec![], vec![])),
            Ok(bundle(105, 105, vec![], vec![])),
        ]),
    };
    let mut session = MonitorSession::new(
        core,
        (Height::from_consensus(99).expect("valid"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);

    // The shallow fold surfaces the mined fact first (CM-R8); the deep
    // block 100 folds (Confirmed) and its commit moves the pair: the
    // Checkpoint fact rides right after it.
    assert!(
        matches!(&events[0], MonitorEvent::Unconfirmed { height, .. } if *height == 100),
        "the shallow fold surfaces its mined fact (CM-R8), got {events:?}"
    );
    assert!(
        matches!(&events[1], MonitorEvent::Confirmed(o) if o.txid == dummy_txid(1)),
        "the Confirmed fact of the deep block, got {events:?}"
    );
    assert_eq!(
        events[2],
        MonitorEvent::Checkpoint {
            height: Height::from_consensus(100).expect("valid"),
            block_hash: blk100,
        },
        "the committed pair's Checkpoint fact follows its Confirmed, got {events:?}"
    );
    // Blocks 101-105 are shallow against tip 105 (held in the depth
    // buffer): the last scanned block NEVER commits, so no further
    // Checkpoint fires on this leg.
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, MonitorEvent::Checkpoint { height, .. } if *height != Height::from_consensus(100).expect("valid"))),
        "only the deep block 100 commits, got {events:?}"
    );
    // `Tip` stays the observed best-block fact; readiness closes the leg.
    assert_eq!(
        events[3],
        MonitorEvent::Tip {
            height: Height::from_consensus(105).expect("valid"),
            block_hash: BlockHash::from_byte_array([105; 32]),
        },
        "the pull leg still closes with the observed tip, got {events:?}"
    );
    assert_eq!(events[4], MonitorEvent::CaughtUp);
    assert_eq!(
        session.checkpoint(),
        (Height::from_consensus(100).expect("valid"), blk100),
        "the session checkpoint mirrors the fold's committed pair"
    );
}

/// A pull failure inside the startup-sweep leg is a reported fact (D6): it
/// surfaces as `Disconnected` and ends the leg — never swallowed.
#[test]
fn session_pull_failure_surfaces_as_disconnected_fact() {
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: Some((Height::from_consensus(10).expect("valid"), dummy_hash())),
            facts: Mutex::new(vec![Err(ChainError::ConnectionLost {
                detail: "electrum EOF during pull".to_owned(),
            })]),
        },
        (Height::from_consensus(1).expect("valid"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);
    assert_eq!(events.len(), 1, "the fact ends the leg, got {events:?}");
    assert!(
        matches!(
            &events[0],
            MonitorEvent::Disconnected(ChainError::ConnectionLost { detail })
                if detail.contains("EOF")
        ),
        "the failure must surface verbatim as a fact, got {:?}",
        events[0]
    );
}

/// D-J adoption in the session pull leg: a zero-match stretch past the
/// tip-delta limit escalates to a loud `Disconnected` fact — never silently
/// swallowed as "no payments".
#[test]
fn session_pull_leg_escalates_zero_match_stretches_to_a_fact() {
    let facts: Vec<_> = (1..=145u32)
        .map(|height| {
            Ok(bundle(
                height,
                u8::try_from(height).expect("fits"),
                vec![],
                vec![],
            ))
        })
        .collect();
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: Some((
                Height::from_consensus(145).expect("valid"),
                BlockHash::from_byte_array([145; 32]),
            )),
            facts: Mutex::new(facts),
        },
        (Height::from_consensus(0).expect("valid"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);
    assert!(
        matches!(
            events.last(),
            Some(MonitorEvent::Disconnected(ChainError::Consistency { .. }))
        ),
        "145 consecutive empty blocks must escalate to a fact, got {events:?}"
    );
}

/// CM-FIX (birth sweeps): a session with the D-J gate suspended does NOT
/// escalate long empty stretches — empty history is the expected case for a
/// session bound at a birth checkpoint, and a `Disconnected` fact there
/// would abort every real-world birth scan.
#[test]
fn session_with_suspended_zero_match_gate_survives_long_empty_sweeps() {
    let facts: Vec<_> = (1..=200u32)
        .map(|height| {
            Ok(bundle(
                height,
                u8::try_from(height % 256).expect("fits"),
                vec![],
                vec![],
            ))
        })
        .collect();
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: Some((
                Height::from_consensus(200).expect("valid"),
                BlockHash::from_byte_array([200; 32]),
            )),
            facts: Mutex::new(facts),
        },
        (Height::from_consensus(0).expect("valid"), dummy_hash()),
    )
    .with_zero_match_suspended();
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);
    assert!(
        events
            .iter()
            .all(|e| !matches!(e, MonitorEvent::Disconnected(_))),
        "200 consecutive empty blocks must not escalate once the gate is suspended, got {events:?}"
    );
}

/// CM-FIX (grok fix-series review 2026-12-27, minors): the birth D-J
/// suspension ENDS when the birth sweep reaches the tip — the gate re-arms
/// at the sweep's `CaughtUp`, so a later tick's FIRST-OBSERVED empty growth
/// is graded again (a long-lived birth session must not leave the graded
/// signal off forever).
#[test]
fn session_birth_suspension_re_arms_after_the_sweep_reaches_the_tip() {
    // Tick 1: the birth sweep 1..=200, all empty — the suspended gate
    // must survive it.
    let tick1: Vec<Result<BlockDataBundle, ChainError>> = (1..=200u32)
        .map(|height| {
            Ok(bundle(
                height,
                u8::try_from(height).expect("fits"),
                vec![],
                vec![],
            ))
        })
        .collect();
    // Tick 2: the chain advanced 200 -> 346 and every new block is empty —
    // the RE-ARMED gate grades the first-observed empty stretch and
    // escalates past the tip-delta limit.
    let tick2: Vec<Result<BlockDataBundle, ChainError>> = (201..=346u32)
        .map(|height| {
            Ok(bundle(
                height,
                u8::try_from(height % 256).expect("fits"),
                vec![],
                vec![],
            ))
        })
        .collect();
    let mut session = MonitorSession::new(
        TickingCore {
            caps: CapabilitySet::none(),
            tips: Mutex::new(vec![
                Some((
                    Height::from_consensus(200).expect("valid"),
                    BlockHash::from_byte_array([200; 32]),
                )),
                Some((
                    Height::from_consensus(346).expect("valid"),
                    BlockHash::from_byte_array([250; 32]),
                )),
            ]),
            batches: Mutex::new(vec![tick1, tick2]),
        },
        (Height::from_consensus(0).expect("valid"), dummy_hash()),
    )
    .with_zero_match_suspended();
    session.startup_sweep().expect("sweep gate");

    let first = collect(&mut session);
    assert!(
        first
            .iter()
            .all(|e| !matches!(e, MonitorEvent::Disconnected(_))),
        "the birth sweep's empty history must not trip the suspended gate, got {first:?}"
    );
    let second = collect(&mut session);
    assert!(
        matches!(
            second.last(),
            Some(MonitorEvent::Disconnected(ChainError::Consistency { .. }))
        ),
        "after the birth sweep reached the tip the gate re-arms: the new empty \
         stretch escalates to a fact, got {second:?}"
    );
}

/// D-J graded signal: a match resets the zero-match stretch, so empty
/// stretches that never exceed the limit within one grade window stay clean.
#[test]
fn session_pull_leg_zero_match_signal_resets_on_a_match() {
    let mut facts: Vec<_> = (1..=100u32)
        .map(|height| {
            Ok(bundle(
                height,
                u8::try_from(height).expect("fits"),
                vec![],
                vec![],
            ))
        })
        .collect();
    facts.push(Ok(bundle(
        101,
        101,
        vec![MatchedOutput {
            txid: dummy_txid(1),
            vout: 0,
            spend: None,
        }],
        vec![],
    )));
    facts.extend((102..=201u32).map(|height| {
        Ok(bundle(
            height,
            u8::try_from(height).expect("fits"),
            vec![],
            vec![],
        ))
    }));
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: Some((
                Height::from_consensus(201).expect("valid"),
                BlockHash::from_byte_array([201; 32]),
            )),
            facts: Mutex::new(facts),
        },
        (Height::from_consensus(0).expect("valid"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);
    assert!(
        events
            .iter()
            .all(|e| !matches!(e, MonitorEvent::Disconnected(_))),
        "the reset keeps the leg clean: no graded fact, got {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, MonitorEvent::Checkpoint { .. }))
            .count(),
        196,
        "every newly-deep height 1..=196 moved the committed pair and fired its Checkpoint fact, got {events:?}"
    );
    let non_checkpoint: Vec<&MonitorEvent> = events
        .iter()
        .filter(|e| !matches!(e, MonitorEvent::Checkpoint { .. }))
        .collect();
    assert_eq!(
        non_checkpoint.len(),
        4,
        "beside the Checkpoint facts: exactly the mined Unconfirmed, the Confirmed, the pull leg's Tip and CaughtUp, got {non_checkpoint:?}"
    );
    assert!(
        matches!(
            non_checkpoint[0],
            MonitorEvent::Unconfirmed { height: 101, .. }
        ),
        "the shallow fold surfaces its mined fact (CM-R8), got {non_checkpoint:?}"
    );
    assert!(
        matches!(non_checkpoint[1], MonitorEvent::Confirmed(o) if o.txid == dummy_txid(1)),
        "the matched output confirms, got {non_checkpoint:?}"
    );
    assert!(
        matches!(non_checkpoint[3], MonitorEvent::CaughtUp),
        "the pull sweep completes with CaughtUp, got {non_checkpoint:?}"
    );
}

/// The live source changes nothing about the mandatory-startup-sweep gate:
/// events stay refused before it even with a source bound.
#[test]
fn live_source_still_refused_before_startup_sweep() {
    let mut session = live_session(vec![Ok(output_tick(2, 1))]);
    match session.events() {
        Err(ChainError::ContractViolation { detail }) => {
            assert!(detail.contains("startup sweep"));
        }
        other => panic!(
            "events before sweep must be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}

/// Each `events()` call re-opens its stream with the session's extension
/// fact: a fresh stream is a fresh provenance scope (and a reconnect is a
/// fresh stream, D2).
#[test]
fn events_reopens_with_the_extension_fact() {
    let mut session = live_session(vec![Ok(quiet_tip_tick(2)), Ok(quiet_tip_tick(3))]);
    session.startup_sweep().expect("sweep");

    // CM-FIX (grok F9 residual): each stream now opens with the pull leg's
    // `CaughtUp`, and the live leg re-opens with the extension fact.
    let first = collect(&mut session);
    assert!(
        matches!(first[0], MonitorEvent::CaughtUp)
            && matches!(first[1], MonitorEvent::Extension(_)),
        "the first stream reports CaughtUp, then the extension fact, got {first:?}"
    );
    let reopened = collect(&mut session);
    assert!(
        matches!(reopened[0], MonitorEvent::CaughtUp)
            && matches!(reopened[1], MonitorEvent::Extension(_)),
        "a re-opened stream reports CaughtUp, then the extension fact again, got {reopened:?}"
    );
}

/// Mock core whose verified tip re-attests per tick (one tip per tick, in
/// order) and whose pull stream serves one queued batch per
/// `block_data_stream` call.
struct TickingCore {
    caps: CapabilitySet,
    tips: Mutex<Vec<Option<(Height, BlockHash)>>>,
    batches: Mutex<Vec<Vec<Result<BlockDataBundle, ChainError>>>>,
}

impl TickingCore {
    fn block_hash(height: u32) -> BlockHash {
        BlockHash::from_byte_array([u8::try_from(height).expect("fits u8"); 32])
    }
}

impl ChainMonitorCore for TickingCore {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn refresh_verified_tip(
        &mut self,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<(Height, BlockHash)>, ChainError>>
                + Send
                + '_,
        >,
    > {
        let tip = self
            .tips
            .lock()
            .expect("lock")
            .drain(..1)
            .next()
            .unwrap_or(None);
        Box::pin(std::future::ready(Ok(tip)))
    }

    fn block_data_stream(
        &self,
        _range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let batch = self
            .batches
            .lock()
            .expect("lock")
            .drain(..1)
            .next()
            .unwrap_or_default();
        Box::pin(futures::stream::iter(batch))
    }
}

/// CM-FIX (grok review 2026-12-25 finding 2): EVERY tick re-attests the tip
/// and re-sweeps `checkpoint+1..=tip` through the shared fold — the D5 tail
/// held at tick 1 drains on a later tick of the SAME session, exactly once,
/// and the session checkpoint commits from that fold onto the deepest deep
/// height.
#[test]
fn session_tail_confirms_after_the_tip_re_attests() {
    // Tick 1: tip 10; one matched output at height 8 (3 deep — held).
    let tick1: Vec<Result<BlockDataBundle, ChainError>> = (1..=10u32)
        .map(|h| {
            Ok(bundle(
                h,
                u8::try_from(h).expect("fits"),
                if h == 8 {
                    vec![MatchedOutput {
                        txid: dummy_txid(1),
                        vout: 0,
                        spend: None,
                    }]
                } else {
                    Vec::new()
                },
                Vec::new(),
            ))
        })
        .collect();
    // Tick 2: tip 14; the re-sweep serves 6..=14 (empty re-deliveries of the
    // held tail plus the new blocks).
    let tick2: Vec<Result<BlockDataBundle, ChainError>> = (6..=14u32)
        .map(|h| {
            Ok(bundle(
                h,
                u8::try_from(h).expect("fits"),
                Vec::new(),
                Vec::new(),
            ))
        })
        .collect();
    let mut session = MonitorSession::new(
        TickingCore {
            caps: CapabilitySet::none(),
            tips: Mutex::new(vec![
                Some((
                    Height::from_consensus(10).expect("h10"),
                    TickingCore::block_hash(10),
                )),
                Some((
                    Height::from_consensus(14).expect("h14"),
                    TickingCore::block_hash(14),
                )),
            ]),
            batches: Mutex::new(vec![tick1, tick2]),
        },
        (
            Height::from_consensus(0).expect("h0"),
            TickingCore::block_hash(0),
        ),
    );
    session.startup_sweep().expect("sweep");

    // Tick 1: the payment sits 3 deep — held inside the D5 buffer, no
    // Confirmed; the checkpoint commits onto the deepest deep height (5).
    let events = collect(&mut session);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "a shallow tail stays held, got {events:?}"
    );
    assert_eq!(
        session.checkpoint(),
        (
            Height::from_consensus(5).expect("h5"),
            TickingCore::block_hash(5)
        ),
        "the checkpoint commits onto the deepest deep height only"
    );

    // Tick 2: the re-attested tip (14) makes block 8 exactly 6 deep — the
    // re-swept tail drains and the payment confirms, exactly once, on the
    // SAME session.
    let events = collect(&mut session);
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
        "the held tail confirms exactly once on the same session, got {events:?}"
    );
    assert_eq!(confirmed[0].txid, dummy_txid(1));
    assert_eq!(
        confirmed[0].block_hash,
        Some(TickingCore::block_hash(8)),
        "confirms under its own hash"
    );
    assert_eq!(confirmed[0].confirmation_depth, 6, "truthful D5 depth");
    assert_eq!(
        session.checkpoint(),
        (
            Height::from_consensus(9).expect("h9"),
            TickingCore::block_hash(9)
        ),
        "the fold's commit advances onto the new deepest deep height"
    );
}

/// CM-FIX (grok review 2026-12-25 finding 8): a second `events()` on the
/// SAME session re-pulls `checkpoint+1..=tip` and can re-serve the very
/// bundle that is still held shallow in the depth buffer. The fold must
/// enqueue it once (`pending_blocks` dedupe by height) and, when the tail
/// drains, emit each `Confirmed`/`Spent` exactly once (`fold_block`
/// consults `confirmed_seen` / the anchored-spend memo).
#[test]
fn session_re_pull_of_the_same_bundle_emits_each_fact_exactly_once() {
    let outpoint = OutPoint::new(dummy_txid(1), 0);
    let matched = || -> (Vec<MatchedOutput>, Vec<MatchedInput>) {
        (
            vec![MatchedOutput {
                txid: dummy_txid(1),
                vout: 0,
                spend: None,
            }],
            vec![MatchedInput {
                outpoint,
                spent_by: dummy_txid(2),
            }],
        )
    };
    // Tick 1: tip 10; block 8 carries the payment AND its same-block
    // spend — 3 deep against the tip: the WHOLE bundle is held.
    let tick1: Vec<Result<BlockDataBundle, ChainError>> = (1..=10u32)
        .map(|h| {
            let (outs, ins) = if h == 8 {
                matched()
            } else {
                (Vec::new(), Vec::new())
            };
            Ok(bundle(h, u8::try_from(h).expect("fits"), outs, ins))
        })
        .collect();
    // Tick 2: tip 14; the re-sweep re-serves 6..=14 INCLUDING the
    // identical block-8 bundle.
    let tick2: Vec<Result<BlockDataBundle, ChainError>> = (6..=14u32)
        .map(|h| {
            let (outs, ins) = if h == 8 {
                matched()
            } else {
                (Vec::new(), Vec::new())
            };
            Ok(bundle(h, u8::try_from(h).expect("fits"), outs, ins))
        })
        .collect();
    let mut session = MonitorSession::new(
        TickingCore {
            caps: CapabilitySet::none(),
            tips: Mutex::new(vec![
                Some((
                    Height::from_consensus(10).expect("h10"),
                    TickingCore::block_hash(10),
                )),
                Some((
                    Height::from_consensus(14).expect("h14"),
                    TickingCore::block_hash(14),
                )),
            ]),
            batches: Mutex::new(vec![tick1, tick2]),
        },
        (
            Height::from_consensus(0).expect("h0"),
            TickingCore::block_hash(0),
        ),
    );
    session.startup_sweep().expect("sweep");

    // Tick 1: the payment and its spend sit 3 deep — the whole bundle is
    // held inside the D5 buffer; nothing emits.
    let events = collect(&mut session);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, MonitorEvent::Confirmed(_) | MonitorEvent::Spent(_))),
        "the shallow tail stays held, got {events:?}"
    );

    // Tick 2: the re-attested tip (14) makes block 8 exactly 7 deep — the
    // re-served duplicate must NOT double-enqueue or double-emit: exactly
    // one Confirmed then one Spent, on the SAME session.
    let events = collect(&mut session);
    let confirmed: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, MonitorEvent::Confirmed(_)))
        .collect();
    let spent: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, MonitorEvent::Spent(_)))
        .collect();
    assert_eq!(
        confirmed.len(),
        1,
        "the re-pulled bundle confirms exactly once, got {events:?}"
    );
    assert_eq!(
        spent.len(),
        1,
        "the re-pulled spend emits exactly once, got {events:?}"
    );
    let confirmed_pos = events
        .iter()
        .position(|e| matches!(e, MonitorEvent::Confirmed(_)))
        .expect("confirmed present");
    let spent_pos = events
        .iter()
        .position(|e| matches!(e, MonitorEvent::Spent(_)))
        .expect("spent present");
    assert!(
        confirmed_pos < spent_pos,
        "Confirmed-before-Spent survives the re-pull, got {events:?}"
    );
    assert!(
        matches!(&events[confirmed_pos], MonitorEvent::Confirmed(o)
            if o.txid == dummy_txid(1) && o.block_hash == Some(TickingCore::block_hash(8))),
        "confirms under its own hash, got {:?}",
        events[confirmed_pos]
    );
}

/// CM-FIX (grok review 2026-12-25 finding 9 residual): the session pull leg
/// reports the D-E stream facts itself — `Tip` for the tip observed in the
/// pull's OWN data path (the last served bundle's `(height, hash)`), then
/// `CaughtUp` once the sweep reached the backend's reported completion.
/// Without them the session path never tells the consumer the sweep is done
/// (the frigate adapter emitted them; the generic session did not).
#[test]
fn session_pull_leg_reports_tip_then_caughtup_stream_facts() {
    let tip_hash = BlockHash::from_byte_array([3; 32]);
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            tip: Some((height(3), tip_hash)),
            facts: Mutex::new(vec![
                Ok(bundle(2, 2, vec![], vec![])),
                Ok(bundle(3, 3, vec![], vec![])),
            ]),
        },
        (height(1), dummy_hash()),
    );
    session.startup_sweep().expect("sweep gate");

    let events = collect(&mut session);
    assert_eq!(
        events,
        vec![
            MonitorEvent::Tip {
                height: height(3),
                block_hash: tip_hash
            },
            MonitorEvent::CaughtUp,
        ],
        "the pull leg closes with Tip (last observed bundle) then CaughtUp, got {events:?}"
    );
}

/// The session emits `CaughtUp` even on a QUIET tick: an empty pull window
/// means the sweep trivially reached the backend's reported completion.
/// Contract rule 11: `CaughtUp` is emitted once per stream, after the last
/// sweep-derived fact, BEFORE the live leg's opening `Extension` fact.
#[test]
fn session_quiet_tick_reports_caughtup_before_the_live_leg() {
    let mut session = live_session(vec![Ok(quiet_tip_tick(2))]);
    session.startup_sweep().expect("sweep");

    let events = collect(&mut session);
    assert_eq!(
        events,
        vec![
            MonitorEvent::CaughtUp,
            MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
            MonitorEvent::Tip {
                height: height(2),
                block_hash: dummy_hash()
            },
        ],
        "CaughtUp precedes the live leg's opening Extension fact, got {events:?}"
    );
}

/// CM-FIX (grok fix-series review 2026-12-27 M2, D2 inversion): the live leg
/// can fold a new tip height FIRST (cut-through /tweaks) while the pull leg
/// is still behind — the bundle is then held shallow in `pending_blocks` by
/// the LIVE delivery. The next tick's pull re-serves the same height through
/// the FULL tweak index, and cut-through misses spent silent-payment outputs
/// (chain/blindbit-v1/src/monitor.rs:7-9), so the full-index bundle carries
/// facts the held live bundle lacks. The height-dedupe must not discard it:
/// a PULL delivery of a held height MERGES its matches into the held bundle
/// (a union — never a replacement, so an emptier re-delivery cannot erase
/// held facts). Live deltas may accelerate; they never grow the canonical
/// scan of the height. With the dedupe dropping the re-serve, the
/// checkpoint commits past the height and the missing `Confirmed`/`Spent`
/// facts never surface on any later tick.
#[test]
fn pull_re_serve_of_a_live_held_height_completes_the_held_bundle() {
    let outpoint_b = OutPoint::new(dummy_txid(9), 0);
    let out = |byte: u8| MatchedOutput {
        txid: dummy_txid(byte),
        vout: 0,
        spend: None,
    };
    // The pull leg's full-index view of block 16: output A AND the spent B.
    let full16 = || {
        bundle(
            16,
            16,
            vec![out(1), out(9)],
            vec![MatchedInput {
                outpoint: outpoint_b,
                spent_by: dummy_txid(2),
            }],
        )
    };
    let empty = empty_bundles;
    // Tick 1: tip 15; the sweep serves 1..=15 (all empty). Tick 2: the
    // re-sweep re-serves the uncommitted window 11..=15.
    let tick1 = empty(1..=15);
    let tick2 = empty(11..=15);
    // Tick 3: the re-sweep re-serves 11..=17 INCLUDING block 16 through the
    // FULL tweak index — the delivery the height-dedupe must not discard.
    let mut tick3 = empty(11..=15);
    tick3.push(Ok(full16()));
    tick3.push(Ok(bundle(17, 17, Vec::new(), Vec::new())));
    // Tick 4: tip 21; block 16 is now exactly 6 deep and drains under its
    // own hash. Tick 5: the checkpoint has committed past 16 — the pull
    // window starts above it, so block 16 is never re-served again.
    let mut tick4 = empty(11..=15);
    tick4.push(Ok(full16()));
    tick4.extend(empty(17..=21));
    let tick5: Vec<Result<BlockDataBundle, ChainError>> = Vec::new();
    // The live leg of tick 2 observes the advanced tip 16 and folds block 16
    // through cut-through FIRST: output A only — the spent B is invisible to
    // cut-through. The bundle is shallow (1 conf): held by the LIVE delivery.
    let live_ticks = vec![
        Ok(quiet_tip_tick(15)),
        Ok(LiveTick {
            tip: Some((height(16), TickingCore::block_hash(16))),
            bundles: vec![bundle(16, 16, vec![out(1)], Vec::new())],
        }),
        Ok(quiet_tip_tick(17)),
        Ok(quiet_tip_tick(21)),
        Ok(quiet_tip_tick(21)),
    ];
    let tips = |heights: [u32; 5]| -> Vec<Option<(Height, BlockHash)>> {
        heights
            .iter()
            .map(|&h| Some((height(h), TickingCore::block_hash(h))))
            .collect()
    };
    let mut session = MonitorSession::new(
        TickingCore {
            caps: CapabilitySet::none(),
            tips: Mutex::new(tips([15, 15, 17, 21, 21])),
            batches: Mutex::new(vec![tick1, tick2, tick3, tick4, tick5]),
        },
        (height(0), TickingCore::block_hash(0)),
    )
    .with_live_source(
        Box::new(MockLiveSource {
            ticks: Mutex::new(live_ticks),
        }),
        BackendExtension::Blindbit { cut_through: true },
    );
    session.startup_sweep().expect("sweep");

    let _ = collect(&mut session); // tick 1: quiet.
    // Tick 2: the live-folded block 16 is shallow — held whole.
    let events = collect(&mut session);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, MonitorEvent::Confirmed(_) | MonitorEvent::Spent(_))),
        "the live-folded shallow bundle stays held, got {events:?}"
    );
    let mut all = collect(&mut session);
    all.extend(collect(&mut session));

    let confirmed_a = all
        .iter()
        .filter(|e| matches!(e, MonitorEvent::Confirmed(o) if o.txid == dummy_txid(1)))
        .count();
    let confirmed_b_pos = all
        .iter()
        .position(|e| matches!(e, MonitorEvent::Confirmed(o) if o.txid == dummy_txid(9)))
        .expect(
            "the pull-leg full-index re-serve must MERGE into the live-held bundle: \
             cut-through missed the spent output B and the pull is truth (D2)",
        );
    let spent_b_pos = all
        .iter()
        .position(|e| matches!(e, MonitorEvent::Spent(s) if s.spent_outpoint == outpoint_b))
        .expect("the spent output B the cut-through missed must surface from the merged bundle");
    assert_eq!(
        confirmed_a, 1,
        "output A confirms exactly once, got {all:?}"
    );
    assert!(
        confirmed_b_pos < spent_b_pos,
        "Confirmed-before-Spent survives the merged bundle, got {all:?}"
    );
}
