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
    BlockDataBundle, ChainMonitor as _, ChainMonitorCore, LiveEventSource, MatchedInput,
    MatchedOutput, MonitorSession,
};
use crate::monitor::error::ChainError;
use crate::monitor::events::{
    BackendExtension, MonitorEvent, OutputEvent, SpendEvent, events_for_block,
};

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

/// Mock core whose pull stream reports the given facts in order.
struct MockCore {
    caps: CapabilitySet,
    facts: Mutex<Vec<Result<BlockDataBundle, ChainError>>>,
}

impl ChainMonitorCore for MockCore {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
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
            tweak: {
                let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32])
                    .expect("valid secret key");
                bitcoin::secp256k1::PublicKey::from_secret_key(
                    &bitcoin::secp256k1::Secp256k1::signing_only(),
                    &sk,
                )
            },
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
            tweak: {
                let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32])
                    .expect("valid secret key");
                bitcoin::secp256k1::PublicKey::from_secret_key(
                    &bitcoin::secp256k1::Secp256k1::signing_only(),
                    &sk,
                )
            },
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

/// Push-shaped mock live source yielding the queued items in order.
struct MockLiveSource {
    items: Mutex<Vec<Result<MonitorEvent, ChainError>>>,
}

impl LiveEventSource for MockLiveSource {
    fn live_events(
        &mut self,
    ) -> Pin<Box<dyn Stream<Item = Result<MonitorEvent, ChainError>> + Send + '_>> {
        let items: Vec<_> = self.items.lock().expect("lock").drain(..).collect();
        Box::pin(futures::stream::iter(items))
    }
}

fn confirmed_out(byte: u8) -> MonitorEvent {
    MonitorEvent::Confirmed(OutputEvent {
        txid: dummy_txid(byte),
        vout: 0,
        block_hash: Some(dummy_hash()),
        confirmation_depth: 1,
    })
}

fn spent_out(byte: u8) -> MonitorEvent {
    MonitorEvent::Spent(SpendEvent {
        spent_outpoint: OutPoint::new(dummy_txid(byte), 0),
        spent_by: dummy_txid(byte + 1),
        block_hash: Some(dummy_hash()),
        confirmation_depth: 1,
    })
}

fn live_session(items: Vec<Result<MonitorEvent, ChainError>>) -> MonitorSession<MockCore> {
    MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            facts: Mutex::new(Vec::new()),
        },
        (Height::from_consensus(1).expect("h1"), dummy_hash()),
    )
    .with_live_source(
        Box::new(MockLiveSource {
            items: Mutex::new(items),
        }),
        BackendExtension::Blindbit { cut_through: true },
    )
}

fn collect(session: &mut MonitorSession<MockCore>) -> Vec<MonitorEvent> {
    let stream = session.events().expect("events after the startup sweep");
    futures::executor::block_on_stream(stream).collect()
}

/// The D1 fold point: a session with a live-event source opens its stream
/// with the session's backend-tagged `Extension` fact, then forwards the
/// source's events verbatim — ONE unified surface, no second event
/// vocabulary.
#[test]
fn live_source_events_are_extension_tagged_then_forwarded() {
    let mut session = live_session(vec![Ok(confirmed_out(1)), Ok(spent_out(1))]);
    session.startup_sweep().expect("sweep");

    let events = collect(&mut session);
    assert_eq!(
        events.len(),
        3,
        "Extension fact + two forwarded events, got {events:?}"
    );
    assert_eq!(
        events[0],
        MonitorEvent::Extension(BackendExtension::Blindbit { cut_through: true }),
        "the stream must open with the backend-tagged extension fact"
    );
    assert_eq!(events[1], confirmed_out(1));
    assert_eq!(events[2], spent_out(1));
}

/// A live-source failure is a reported fact (D6): it surfaces as
/// `Disconnected`, ends the stream, and is never swallowed — later source
/// items are not delivered after the terminal fact.
#[test]
fn live_source_error_is_a_terminal_disconnected_fact() {
    let mut session = live_session(vec![
        Ok(spent_out(2)),
        Err(ChainError::ConnectionLost {
            detail: "push leg EOF".to_owned(),
        }),
        Ok(spent_out(3)),
    ]);
    session.startup_sweep().expect("sweep");

    let events = collect(&mut session);
    assert_eq!(
        events.len(),
        3,
        "Extension + event + terminal fact, got {events:?}"
    );
    assert!(matches!(&events[0], MonitorEvent::Extension(_)));
    assert_eq!(events[1], spent_out(2));
    assert!(
        matches!(&events[2], MonitorEvent::Disconnected(ChainError::ConnectionLost { detail }) if detail.contains("EOF")),
        "the failure must surface verbatim as a fact, got {:?}",
        events[2]
    );
}

/// A session without a live-event source keeps the G1 behavior: no live
/// events (the D2 pull-is-truth sweep wiring is a separate card).
#[test]
fn session_without_live_source_yields_no_live_events() {
    let mut session = MonitorSession::new(
        MockCore {
            caps: CapabilitySet::none(),
            facts: Mutex::new(Vec::new()),
        },
        (Height::from_consensus(1).expect("h1"), dummy_hash()),
    );
    session.startup_sweep().expect("sweep");
    assert!(collect(&mut session).is_empty());
}

/// The live source changes nothing about the mandatory-startup-sweep gate:
/// events stay refused before it even with a source bound.
#[test]
fn live_source_still_refused_before_startup_sweep() {
    let mut session = live_session(vec![Ok(spent_out(1))]);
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
    let mut session = live_session(vec![Ok(spent_out(1)), Ok(spent_out(2))]);
    session.startup_sweep().expect("sweep");

    assert!(
        matches!(collect(&mut session)[0], MonitorEvent::Extension(_)),
        "the first stream opens with the extension fact"
    );
    assert!(
        matches!(collect(&mut session)[0], MonitorEvent::Extension(_)),
        "a re-opened stream opens with the extension fact again"
    );
}
