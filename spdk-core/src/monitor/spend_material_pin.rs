//! PIN (card `t_99e5c560`, unparked by the owner 2026-12-30): every
//! PRODUCTION `Confirmed` emission must carry `spend: Some(..)` — real
//! spend material (WI-1/D-C) — so a frigate reconnect rebuild from
//! persisted `Confirmed` outputs can recover `script_pubkey`. The
//! invariant is by convention, not by type (`OutputEvent::spend` stays
//! `Option`), so these tests pin it: they pass on the current production
//! paths and FAIL if a production path is edited to emit `spend: None`.
//!
//! Covered production paths:
//! - the fold's direct deep confirm (`MonitorFold::on_sweep_discovery`),
//! - the fold's depth-buffer drain (`PendingConfirm` release through
//!   `drain_deep`),
//! - the WI-4 candidate conversion
//!   (`MonitorFold::on_candidate_confirmation`, both the deep conversion
//!   and the held-then-drained one),
//! - the bundle passthrough (`events_for_block`, including the
//!   confirm-first-before-spend branch),
//! - the backend matcher paths are pinned end-to-end where they live: the
//!   blindbit matcher in `chain/blindbit-v1/src/monitor.rs`
//!   (`pin_blindbit_confirmed_events_carry_spend_material`), the local
//!   scan core in `scanners/local/tests/local_core.rs`
//!   (`local_core_matches_scanner_outputs` and
//!   `receive_and_spend_within_one_sweep_emits_confirmed_then_spent`).
//!
//! Test fixtures constructing `spend: None` are NOT production paths and
//! are intentionally out of scope.

use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::{BlockHash, OutPoint, Txid};

use chain_correctness::continuity::BlockLink;

use super::events_for_block;
use super::fold::{MonitorFold, SweepDiscovery};
use super::core::{BlockDataBundle, MatchedInput, MatchedOutput};
use super::{MonitorEvent, SpendEvent};
use crate::scanner::DiscoveredOutput;

/// Shared pin assertion: every `Confirmed` in `events` carries spend
/// material with a recoverable `script_pubkey`.
fn assert_confirmed_spend_material(events: &[MonitorEvent], path: &str) {
    for event in events {
        if let MonitorEvent::Confirmed(out) = event {
            let spend = out.spend.as_ref().unwrap_or_else(|| {
                panic!(
                    "PIN: production Confirmed path `{path}` emitted spend: None for {}/{}",
                    out.txid, out.vout
                )
            });
            assert!(
                !spend.txout.script_pubkey.is_empty(),
                "PIN: production Confirmed path `{path}` carries spend material without script_pubkey"
            );
        }
    }
}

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
            // A p2tr-shaped script: the pin asserts the wallet can recover
            // a REAL script_pubkey, so the fixture carries non-empty bytes.
            script_pubkey: bitcoin::ScriptBuf::from_hex(
                "5120dbd93fdd869e3522405749a594c2e3f4833ac98d0f4e70da6e7294f6623258c3",
            )
            .expect("valid script"),
        },
        tweak: bitcoin::secp256k1::Scalar::ONE,
        label: None,
    }
}

/// PIN: the fold's direct deep confirm (`on_sweep_discovery` past the D5
/// gate) emits `spend: Some`.
#[test]
fn pin_direct_sweep_confirm_carries_spend_material() {
    let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(1);
    let events = fold.on_sweep_discovery(&discovery(
        6,
        Some(hash(6)),
        vec![(txid(1), 0, discovered())],
    ));
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the deep discovery confirms, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "MonitorFold::on_sweep_discovery (deep confirm)",
    );
}

/// PIN: the fold's depth-buffer drain releases a held `PendingConfirm` as
/// a `Confirmed` that still carries the spend material that rode the
/// buffer (WI-1/D-C).
#[test]
fn pin_depth_buffer_drain_carries_spend_material() {
    let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(2);
    let held = fold.on_sweep_discovery(&discovery(
        6,
        Some(hash(6)),
        vec![(txid(1), 0, discovered())],
    ));
    assert!(
        matches!(&held[0], MonitorEvent::Unconfirmed { height, .. } if *height == 6),
        "the 1-deep discovery is held in the depth buffer, but its mined fact surfaces (CM-R8), got {held:?}"
    );
    // The next sweep at a deeper height makes the held block deep: the
    // drain releases it as a Confirmed.
    let events = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the drain releases the held confirmation, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "MonitorFold::drain_deep (PendingConfirm release)",
    );
}

/// PIN: the WI-4 candidate conversion emits `spend: Some` when a mempool
/// candidate converts deep (the whole dual-outpoint shape converts).
#[test]
fn pin_wi4_candidate_confirmation_carries_spend_material() {
    let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(1);
    let candidates =
        fold.on_sweep_discovery(&discovery(0, None, vec![(txid(1), 0, discovered())]));
    assert!(
        matches!(candidates.first(), Some(MonitorEvent::Unconfirmed { .. })),
        "the height-0 batch registers the mempool candidate, got {candidates:?}"
    );
    let events = fold.on_candidate_confirmation(txid(1), 6, hash(6));
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the deep conversion confirms the candidate, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "MonitorFold::on_candidate_confirmation (deep conversion)",
    );
}

/// PIN: a WI-4 candidate conversion held behind the D5 gate releases
/// through the depth-buffer drain WITH its spend material.
#[test]
fn pin_wi4_held_candidate_conversion_drains_with_spend_material() {
    let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(2);
    let candidates =
        fold.on_sweep_discovery(&discovery(0, None, vec![(txid(1), 0, discovered())]));
    assert!(
        matches!(candidates.first(), Some(MonitorEvent::Unconfirmed { .. })),
        "the height-0 batch registers the mempool candidate, got {candidates:?}"
    );
    // The conversion at 6 is 1 deep: held inside the depth buffer.
    let held = fold.on_candidate_confirmation(txid(1), 6, hash(6));
    assert!(
        !held.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the shallow conversion is held, got {held:?}"
    );
    // The next sweep makes the held conversion deep: the drain releases it.
    let events = fold.on_sweep_discovery(&discovery(7, Some(hash(7)), vec![]));
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the drain releases the held conversion, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "MonitorFold::on_candidate_confirmation (held, drained)",
    );
}

/// PIN: the bundle passthrough `events_for_block` — the surface every
/// backend bundle folds through — propagates the matchers' `spend: Some`
/// material on BOTH branches: the plain confirm and the confirm-first-
/// before-spend branch of a same-block spend of an unconfirmed output.
#[test]
fn pin_events_for_block_passthrough_carries_spend_material() {
    let block = BlockDataBundle {
        height: h(6),
        block_hash: hash(6),
        tweaks: vec![],
        matched_outputs: vec![
            MatchedOutput {
                txid: txid(1),
                vout: 0,
                spend: Some(discovered()),
            },
            MatchedOutput {
                txid: txid(2),
                vout: 1,
                spend: Some(discovered()),
            },
        ],
        matched_inputs: vec![MatchedInput {
            outpoint: OutPoint::new(txid(2), 1),
            spent_by: txid(9),
        }],
        confirmation_depth: 2,
    };
    // (txid(2), 1) is an unconfirmed candidate spent in its own confirming
    // block: the confirm-first branch. (txid(1), 0) is a plain confirm.
    let spends = vec![SpendEvent {
        spent_outpoint: OutPoint::new(txid(2), 1),
        spent_by: txid(9),
        block_hash: Some(hash(6)),
        confirmation_depth: 2,
    }];
    let events = events_for_block(&block, &[(txid(2), 1)], &spends);
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the block folds into confirmations, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "events_for_block (confirm-first + plain passthrough)",
    );
}

/// PIN: an observed continuity link still records cleanly with spend
/// material asserted on the fold's combined sweep surface — guards the
/// `on_confirmed_block` glue path used by every backend adapter.
#[test]
fn pin_confirmed_block_glue_carries_spend_material() {
    let mut fold = MonitorFold::new((h(5), hash(5))).with_confirm_depth(1);
    fold.observe_block(BlockLink {
        height: 6,
        hash: hash(6),
        parent_hash: hash(5),
    })
    .expect("fresh height records");
    let block = BlockDataBundle {
        height: h(6),
        block_hash: hash(6),
        tweaks: vec![],
        matched_outputs: vec![MatchedOutput {
            txid: txid(1),
            vout: 0,
            spend: Some(discovered()),
        }],
        matched_inputs: vec![],
        confirmation_depth: 1,
    };
    let events = fold.on_confirmed_block(&block, &[], super::fold::DeliveryLeg::Pull);
    assert!(
        events.iter().any(|e| matches!(e, MonitorEvent::Confirmed(_))),
        "the pull-leg bundle confirms, got {events:?}"
    );
    assert_confirmed_spend_material(
        &events,
        "MonitorFold::on_confirmed_block (pull-leg glue)",
    );
}
