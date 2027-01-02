//! Event-order, candidate-conversion, tracked-output persistence and
//! terminal-failure contracts for the frigate Observation PRODUCER (CM-N4):
//! the `monitor_event_order.rs` contracts (T1M–T5M, N4M) re-run through
//! `FrigateObservationProducer` — the producer emits the N2-table
//! [`Observation`]s and a consumer-side [`MonitorFold`] folds them, so every
//! assertion below is a consumer-visible `MonitorEvent` sequence produced
//! ONLY through `Observation` → `MonitorFold::observe`.
//!
//! Contracts pinned:
//!
//! * T1M — same-block spend: `Confirmed(F)` before `Spent(F:0)`, exactly
//!   once (the producer's `SweepDiscoveries` precedes its `Spend`).
//! * T2M — confirm-during-subscribe: a height-0 discovery converts through
//!   the script-history inspection (`CandidateConfirmation` observation) —
//!   `Unconfirmed(F)` then `Confirmed(F)`.
//! * T3M — dual-outpoint same-script sweep: exactly ONE `Spent`, naming
//!   exactly the spent sibling.
//! * T4M — fatal `scripthash.subscribe` refusal: a terminal
//!   `Observation::Failed` fact naming the refused script.
//! * T5M — fatal `get_history` failure: a terminal fact naming the script.
//! * S11 (CM-N4) — a height-0 script-history spender is NOT emitted as a
//!   confirmed `Spend` (CONTRACT rule 2): the producer never folds a
//!   mempool spend; no `Spent` surfaces.
//! * N4M — an output confirmed below the checkpoint and spent while the
//!   wallet was offline produces `Spent` after reconnect: run 2 reconnects
//!   FROM run 1's folded `Checkpoint` (the consumer's persisted pair) with
//!   run 1's persisted still-unspent `Confirmed` material.
//!
//! The fake electrum streaming server fixture is included verbatim from
//! `event_order.rs` (`#[path]`), so both suites pin the same wire shapes.

#[path = "event_order.rs"]
mod fixture;

use std::collections::HashMap;
use std::time::Duration;

use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::serialize as consensus_serialize;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, OutPoint};
use electrum_streaming_client::ElectrumScriptHash;
use fixture::{
    BLOCK_N, EXPECTED_TWEAK_HEX, Fixture, SCAN_PRIV_KEY_HEX, SPEND_PRIV_KEY_HEX,
    confirmed_history_entry, funding_transaction_with_outputs, hex_decode, hex_encode,
    spawn_fake_server, spending_transaction, tweak_entry_hex,
};
use frigate::producer::FrigateObservationProducer;
use frigate::FrigateMonitor;
use futures::StreamExt as _;
use serde_json::Value;
use spdk_core::monitor::{
    MonitorEvent, MonitorFold, Observation, Origin, OutputEvent, SpendEvent,
};
use spdk_wallet::client::{SpClient, SpendKey};
use tokio::time::timeout;

/// Drive the producer stream and fold every observation through a fresh
/// depth-1 consumer fold, until the readiness fact (`CaughtUp`, from
/// `Observation::CatchUpComplete`) or a terminal fact ends the collection —
/// mirroring `collect_until_leg_switch`: the readiness fact is the sweep's
/// end marker on the producer seam. Returns the folded consumer events, the
/// raw observations seen (for seam-level assertions), and the fold (its
/// checkpoint is the consumer's persisted pair for the reconnect).
async fn run_producer_sweep(
    url: &str,
    confirmed_outputs: Vec<OutputEvent>,
    checkpoint: (Height, bitcoin::BlockHash),
) -> (Vec<MonitorEvent>, Vec<Observation>, MonitorFold) {
    let (scan_sk, sp_client) = wallet();
    let monitor = FrigateMonitor::connect(
        url.to_owned(),
        scan_sk,
        sp_client.receiver(),
        None,
        confirmed_outputs,
        checkpoint,
        Network::Bitcoin,
        None,
    )
    .await
    .expect("monitor connects to the fake server")
    .with_confirm_depth(1);
    let mut producer = FrigateObservationProducer::from_monitor(monitor);

    let mut observations: Vec<Observation> = Vec::new();
    {
        let mut stream = producer
            .events(checkpoint)
            .expect("producer event stream");
        loop {
            match timeout(Duration::from_secs(60), stream.next()).await {
                Ok(Some(observation)) => {
                    let sweep_done = matches!(observation, Observation::CatchUpComplete);
                    let terminal = matches!(
                        observation,
                        Observation::Failed { .. } | Observation::Disconnected { .. }
                    );
                    observations.push(observation);
                    if sweep_done || terminal {
                        break;
                    }
                }
                Ok(None) => break,
                Err(elapsed) => {
                    panic!("timed out waiting for producer observations ({elapsed}); got {observations:#?}")
                }
            }
        }
    }

    let mut fold = MonitorFold::new(checkpoint).with_confirm_depth(1);
    let mut events = Vec::new();
    for observation in &observations {
        let (mut folded, stop) = fold.observe(observation);
        events.append(&mut folded);
        if stop.ended() {
            break;
        }
    }
    (events, observations, fold)
}

fn wallet() -> (SecretKey, SpClient) {
    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let sp_client =
        SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Bitcoin).expect("valid wallet");
    (scan_sk, sp_client)
}

fn genesis_checkpoint() -> (Height, bitcoin::BlockHash) {
    (
        Height::from_consensus(0).expect("valid height"),
        genesis_block(Network::Bitcoin).block_hash(),
    )
}

/// One fake server serving `sp_history` / `script_history` with the vector's
/// funding (and spending) transactions; returns its URL.
async fn spawn_fixture(
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
    funding_outputs: usize,
    fail_scripthash_subscribe: bool,
    fail_get_history: bool,
) -> String {
    let (funding, _tweak) = funding_transaction_with_outputs(funding_outputs);
    let spending = spending_transaction(funding.compute_txid());
    let mut txs = HashMap::new();
    txs.insert(
        funding.compute_txid().to_string(),
        hex_encode(&consensus_serialize(&funding)),
    );
    txs.insert(
        spending.compute_txid().to_string(),
        hex_encode(&consensus_serialize(&spending)),
    );
    let fixture = Fixture {
        sp_history,
        script_history,
        txs,
        fail_scripthash_subscribe,
        fail_get_history,
    };
    spawn_fake_server(fixture).await
}

/// T1M through the producer: same-block spend. The SP history carries F at
/// block N; F's output script history already shows the spending tx in the
/// same block. Contract: `Confirmed(F)` BEFORE `Spent(F:0)`, and
/// `Spent(F:0)` exactly once — the producer's `SweepDiscoveries` precedes
/// its `Spend`, and the fold orders Confirmed-before-Spent (rule 1).
#[tokio::test]
async fn t1m_producer_confirmed_reported_before_spent_for_same_block_spend() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };

    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        1,
        false,
        false,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    // Seam level: the discovery batch precedes the spend observation.
    let discovery_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::SweepDiscoveries { .. }))
        .expect("the producer emits the history batch as SweepDiscoveries");
    let spend_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::Spend { origin: Origin::Mined { .. }, .. }))
        .expect("the confirmed spend is an Origin::Mined Spend observation");
    assert!(
        discovery_pos < spend_pos,
        "the discovery batch must precede the spend observation; observations: {observations:#?}"
    );
    assert!(
        observations.iter().any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "the sweep ends with the readiness observation; observations: {observations:#?}"
    );

    // Consumer level: Confirmed before Spent, exactly once.
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .unwrap_or_else(|| {
            panic!("Confirmed for outpoint {outpoint} never reported; events: {events:#?}")
        });
    let spent_positions: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            matches!(event, MonitorEvent::Spent(spent) if spent.spent_outpoint == outpoint)
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        spent_positions.len(),
        1,
        "Spent({outpoint}) must be reported exactly once; events: {events:#?}"
    );
    assert!(
        confirmed_pos < spent_positions[0],
        "wrong event order: Confirmed({outpoint}) must be yielded before Spent({outpoint}); \
         events: {events:#?}"
    );
}

/// T2M through the producer: confirm-during-subscribe. The SP history
/// reports F in the mempool (height 0), but the script-history inspection
/// shows F confirmed at height N. Contract: `Unconfirmed(F)` followed by
/// `Confirmed(F)` — the producer emits the height-0 batch (candidates only,
/// rule 6) and the `CandidateConfirmation` observation drives the conversion
/// on the history-sweep surface (rule 2).
#[tokio::test]
async fn t2m_producer_unconfirmed_then_confirmed_when_tx_confirms_during_subscribe() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();

    let url = spawn_fixture(
        vec![tweak_entry_hex(0, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        1,
        false,
        false,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    // Seam level: the height-0 batch is the mempool candidate discovery, and
    // the script-history inspection emits the candidate confirmation.
    assert!(
        observations.iter().any(|obs| matches!(obs,
            Observation::SweepDiscoveries { batch } if batch.height == 0)),
        "the height-0 history batch is the mempool candidate discovery; observations: {observations:#?}"
    );
    assert!(
        observations.iter().any(|obs| matches!(obs, Observation::CandidateConfirmation { .. })),
        "the confirmed inspection converts the candidate; observations: {observations:#?}"
    );

    let unconfirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Unconfirmed { output, .. } if output.txid == funding_txid)
        })
        .unwrap_or_else(|| {
            panic!("Unconfirmed for funding tx {funding_txid} never reported; events: {events:#?}")
        });
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .unwrap_or_else(|| {
            panic!("Confirmed for funding tx {funding_txid} never reported; events: {events:#?}")
        });
    assert!(
        unconfirmed_pos < confirmed_pos,
        "wrong event order: Unconfirmed must precede Confirmed; events: {events:#?}"
    );
}

/// T3M through the producer: dual-outpoint same-script sweep. One discovery
/// carrying TWO outpoints on the SAME script, history showing exactly vout 0
/// spent. Contract: exactly ONE `Spent`, naming exactly the spent sibling.
#[tokio::test]
async fn t3m_producer_dual_outpoint_same_script_sweep_names_exactly_the_spent_sibling() {
    let funding = funding_transaction_with_outputs(2).0;
    let funding_txid = funding.compute_txid();
    let spent_outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };
    let sibling_outpoint = OutPoint {
        txid: funding_txid,
        vout: 1,
    };

    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        2,
        false,
        false,
    )
    .await;
    let (events, _observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    let confirmed_keys: Vec<(bitcoin::Txid, u32)> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Confirmed(output) => Some((output.txid, output.vout)),
            _ => None,
        })
        .collect();
    assert!(
        confirmed_keys.contains(&(funding_txid, 0)) && confirmed_keys.contains(&(funding_txid, 1)),
        "fixture sanity: the sweep must confirm BOTH same-script siblings; events: {events:#?}"
    );

    let spent_events: Vec<&SpendEvent> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Spent(spent) => Some(spent),
            _ => None,
        })
        .collect();
    assert_eq!(
        spent_events.len(),
        1,
        "exactly one Spent event expected; events: {events:#?}"
    );
    assert_eq!(
        spent_events[0].spent_outpoint, spent_outpoint,
        "Spent must name exactly the spent sibling (not {sibling_outpoint}); events: {events:#?}"
    );
}

/// T4M through the producer: fatal `scripthash.subscribe` refusal. A refused
/// script is unrecoverable on this stream (the pre-existing history rides
/// only the subscribe response): the producer reports a terminal fact naming
/// the refused script, and readiness NEVER follows it.
#[tokio::test]
async fn t4m_producer_scripthash_subscribe_refusal_is_a_terminal_fact() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let script_hash =
        ElectrumScriptHash::from(funding.output[0].script_pubkey.as_script()).to_string();

    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        1,
        true,
        false,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    let message = events
        .iter()
        .find_map(|event| match event {
            MonitorEvent::Disconnected(err) => Some(err.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!("stream stayed up after scripthash.subscribe refusal; events: {events:#?}")
        });
    assert!(
        message.contains(&script_hash),
        "the terminal fact must name the refused script hash {script_hash}; got: {message}"
    );
    assert!(
        !observations
            .iter()
            .any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "readiness never follows a terminal fact; observations: {observations:#?}"
    );
}

/// T5M through the producer: fatal `get_history` failure. A failed sweep can
/// never be repeated (no re-notify): the producer reports a terminal fact
/// naming the script instead of silently returning an empty inspection.
#[tokio::test]
async fn t5m_producer_get_history_failure_is_a_terminal_fact() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let script_hash =
        ElectrumScriptHash::from(funding.output[0].script_pubkey.as_script()).to_string();

    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        1,
        false,
        true,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    let message = events
        .iter()
        .find_map(|event| match event {
            MonitorEvent::Disconnected(err) => Some(err.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!("stream stayed up after get_history failure; events: {events:#?}")
        });
    assert!(
        message.contains(&script_hash),
        "the terminal fact must name the failed history inspection for {script_hash}; got: {message}"
    );
    assert!(
        !observations
            .iter()
            .any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "readiness never follows a terminal fact; observations: {observations:#?}"
    );
}

/// S11 (CM-N4, CONTRACT rule 2): a height-0 script-history spender is NOT
/// emitted as a confirmed `Spend`. The script history carries the spending
/// tx as a mempool entry (`confirmation_height` absent): the producer skips
/// it entirely — no mempool `Spend` observation, and the fold never reports
/// a `Spent` for it. The fact surfaces when the spend's own block is
/// observed mined.
#[tokio::test]
async fn s11_producer_height0_script_history_spender_is_not_a_confirmed_spend() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };
    let spending_txid = spending_transaction(funding_txid).compute_txid();

    // The spending tx sits in the script history as a MEMPOOL entry. Wire
    // shape: electrum renders unconfirmed entries as height 0 (all inputs
    // confirmed) or -1; the streaming client parses {tx_hash, height: 0,
    // fee} as a MempoolTx (a height-0 entry WITHOUT the fee field would
    // deserialize as a ConfirmedTx at height 0 — the genesis-height shape,
    // not a mempool entry).
    let mempool_spender = serde_json::json!({
        "tx_hash": spending_txid.to_string(),
        "height": 0,
        "fee": 1000u64,
    });
    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            mempool_spender,
        ],
        1,
        false,
        false,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    // Seam level: NO mempool-origin Spend observation exists at all.
    assert!(
        !observations
            .iter()
            .any(|obs| matches!(obs, Observation::Spend { origin: Origin::Mempool, .. })),
        "a height-0 script-history spender must never surface as a mempool Spend \
         observation (CONTRACT rule 2); observations: {observations:#?}"
    );
    assert!(
        !observations.iter().any(|obs| matches!(obs, Observation::Spend { .. })),
        "the mempool spender is skipped entirely — no Spend observation of any \
         origin for it; observations: {observations:#?}"
    );

    // Consumer level: the funding output confirms; the mempool spend never
    // becomes a `Spent` fact.
    assert!(
        events.iter().any(|event| matches!(event, MonitorEvent::Confirmed(output)
            if output.txid == funding_txid && output.vout == 0)),
        "the funding output still confirms; events: {events:#?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, MonitorEvent::Spent(spent) if spent.spent_outpoint == outpoint)),
        "a height-0 script-history spender must NOT be reported as a confirmed Spent \
         (CONTRACT rule 2, S11); events: {events:#?}"
    );
}

/// N4M through the producer: an output confirmed below the checkpoint and
/// spent while the wallet was offline produces `Spent` after reconnect.
/// Run 1 confirms F at `BLOCK_N` (the consumer's fold commits its
/// `Checkpoint` there); run 2 reconnects FROM that checkpoint with run 1's
/// persisted still-unspent `Confirmed` material, on a chain where F was
/// spent at `BLOCK_N` + 3 while offline. Contract: run 2 reports
/// `Spent(F:0)` even though F sits below the checkpoint and is never
/// re-discovered by the silent-payments sweep.
#[tokio::test]
async fn n4m_producer_output_confirmed_below_checkpoint_spent_while_offline_reports_spent_after_reconnect()
{
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };

    // Run 1: F confirms at BLOCK_N; it is unspent on this chain.
    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        1,
        false,
        false,
    )
    .await;
    let (events, _observations, fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;
    assert!(
        events.iter().any(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        }),
        "run 1 must confirm the funding output; events: {events:#?}"
    );
    assert!(
        !events.iter().any(|event| matches!(event, MonitorEvent::Spent(_))),
        "run 1 must not report a spend (the output is unspent on this chain); events: {events:#?}"
    );
    assert_eq!(
        fold.checkpoint().0.to_consensus_u32(),
        BLOCK_N,
        "run 1 must commit its checkpoint at the confirmation height (depth 1)"
    );
    // The consumer persists the still-unspent `Confirmed` material and the
    // last `Checkpoint` pair (events-only consumer redesign).
    let confirmed: Vec<OutputEvent> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Confirmed(output) => Some(output.clone()),
            _ => None,
        })
        .collect();
    let checkpoint = fold.checkpoint();

    // Run 2: reconnect from run 1's checkpoint on a chain where F was spent
    // while offline; the silent-payments sweep from the checkpoint is empty.
    let spend_height = BLOCK_N + 3;
    let url = spawn_fixture(
        vec![],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(
                &spending_transaction(funding_txid).compute_txid(),
                spend_height,
            ),
        ],
        1,
        false,
        false,
    )
    .await;
    let (events, observations, _fold) = run_producer_sweep(&url, confirmed, checkpoint).await;

    let spent_events: Vec<&SpendEvent> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Spent(spent) => Some(spent),
            _ => None,
        })
        .collect();
    assert_eq!(
        spent_events.len(),
        1,
        "the offline spend must be reported exactly once after reconnect; events: {events:#?}"
    );
    assert_eq!(
        spent_events[0].spent_outpoint, outpoint,
        "the spend must name the tracked outpoint; events: {events:#?}"
    );
    assert!(
        observations.iter().any(|obs| matches!(obs,
            Observation::Spend { origin: Origin::Mined { height, .. }, .. } if *height == spend_height)),
        "the offline spend rides a Mined Spend observation at its confirming height; \
         observations: {observations:#?}"
    );
}

/// N1 ruling through the producer: every `Confirmed` event folded from the
/// producer's observations carries the spendable material (`spend: Some`) —
/// the tweak scalar rides the seam (WI-1/D-C), so the consumer can derive a
/// spending key from the producer surface alone.
#[tokio::test]
async fn producer_confirmed_events_carry_spendable_material() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();

    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        1,
        false,
        false,
    )
    .await;
    let (events, _observations, _fold) = run_producer_sweep(&url, Vec::new(), genesis_checkpoint()).await;

    let confirmed: Vec<&OutputEvent> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Confirmed(output) => Some(output),
            _ => None,
        })
        .collect();
    assert_eq!(
        confirmed.len(),
        1,
        "exactly one Confirmed expected; events: {events:#?}"
    );
    assert!(
        confirmed[0].spend.is_some(),
        "Confirmed must carry spend material (WI-1/D-C); events: {events:#?}"
    );
}
