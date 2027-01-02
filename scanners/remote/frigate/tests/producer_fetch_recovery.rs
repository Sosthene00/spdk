//! Transaction-fetch recovery for the frigate Observation PRODUCER (CM-N4):
//! the `monitor_tx_fetch_recovery.rs` contracts (T6M, T7M, F6M, F6S) re-run
//! through `FrigateObservationProducer` + a consumer-side [`MonitorFold`].
//!
//! The producer's N5 withhold machinery (`retry_fetches` / `deferred_spends`)
//! is BACKEND-PRIVATE (grok M5): no observation carries it — but its effects
//! are consumer-visible through the seam:
//!
//! * T6M — a skipped fetch is re-requested in-run: `Confirmed(F)` still
//!   arrives, before the readiness fact.
//! * T7M — intermittent fetch failures trip the budget: a terminal
//!   `Observation::Failed` fact names the budget; readiness never follows.
//! * F6M — `CaughtUp` is WITHHELD while the queue is non-empty (the
//!   acceptance test): the undrainable queue ends in the terminal fact and
//!   no readiness fact ever flows; the consumer's fold never commits past
//!   the queued height, because the live-leg commit requests the producer
//!   emits carry `CheckpointCap { min_queued }` — the cap observable through
//!   the seam.
//! * F6S — the withhold does not latch: once the queue drains on the same
//!   stream, `CatchUpComplete` releases readiness (the fold settles + emits
//!   `CaughtUp`), and the deferred racing header then folds as the live-leg
//!   observation sequence `BlockHeader` → `ConnectTipSettle` →
//!   `CheckpointCap` → `Tip`.
//!
//! The fake electrum streaming server fixture is included verbatim from
//! `tx_fetch_recovery.rs` (`#[path]`).

#[path = "tx_fetch_recovery.rs"]
mod fixture;

use std::collections::HashMap;
use std::time::Duration;

use bitcoin::Network;
use bitcoin::OutPoint;
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use fixture::{
    BLOCK_N, FixtureOpts, REQUEST_ATTEMPTS, SCAN_PRIV_KEY_HEX, SPEND_PRIV_KEY_HEX, build_fixture,
    confirmed_history_entry, funding_transaction, hex_decode, hex_encode, spawn_fake_server,
    tweak_entry_hex, tweak_hex,
};
use frigate::producer::FrigateObservationProducer;
use frigate::FrigateMonitor;
use futures::{Stream, StreamExt as _};
use spdk_core::monitor::{ChainError, MonitorEvent, MonitorFold, Observation};
use spdk_wallet::client::{SpClient, SpendKey};
use tokio::time::timeout;

/// Collect observations until the readiness fact or a terminal fact ends the
/// collection (the sweep-phase markers on the producer seam).
async fn collect_until_sweep_end<S>(stream: &mut S) -> Vec<Observation>
where
    S: Stream<Item = Observation> + Unpin,
{
    let mut observations = Vec::new();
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
                    return observations;
                }
            }
            Ok(None) => return observations,
            Err(elapsed) => {
                panic!("timed out waiting for producer observations ({elapsed}); got {observations:#?}")
            }
        }
    }
}

/// Fold a collected observation sequence through a fresh depth-1 consumer
/// fold; returns the consumer-visible events.
fn fold_all(checkpoint: (Height, bitcoin::BlockHash), observations: &[Observation]) -> Vec<MonitorEvent> {
    let mut fold = MonitorFold::new(checkpoint).with_confirm_depth(1);
    let mut events = Vec::new();
    for observation in observations {
        let (mut folded, stop) = fold.observe(observation);
        events.append(&mut folded);
        if stop.ended() {
            break;
        }
    }
    events
}

/// Common setup: fake server + [`FrigateObservationProducer`] over a
/// [`FrigateMonitor`] connected at depth 1. Returns the producer and the
/// funding txid. The confirm-depth-1 fold lives in the test.
async fn setup_producer(
    sp_history: Vec<serde_json::Value>,
    script_history: Vec<serde_json::Value>,
    opts: FixtureOpts,
) -> (FrigateObservationProducer, bitcoin::Txid) {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();

    let mut txs = HashMap::new();
    txs.insert(
        funding_txid.to_string(),
        hex_encode(&bitcoin::consensus::serialize(&funding)),
    );
    for extra in &opts.extra_txs {
        txs.insert(
            extra.compute_txid().to_string(),
            hex_encode(&bitcoin::consensus::serialize(extra)),
        );
    }

    let fixture = build_fixture(sp_history, script_history, txs, opts);
    let _ = env_logger::try_init();
    let url = spawn_fake_server(fixture).await;

    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let sp_client =
        SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Bitcoin).expect("valid wallet");

    let monitor = FrigateMonitor::connect(
        url,
        scan_sk,
        sp_client.receiver(),
        None,
        Vec::new(),
        (
            Height::from_consensus(0).expect("valid height"),
            genesis_block(Network::Bitcoin).block_hash(),
        ),
        Network::Bitcoin,
        None,
    )
    .await
    .expect("monitor connects to the fake server")
    .with_confirm_depth(1);
    (FrigateObservationProducer::from_monitor(monitor), funding_txid)
}

fn genesis_checkpoint() -> (Height, bitcoin::BlockHash) {
    (
        Height::from_consensus(0).expect("valid height"),
        genesis_block(Network::Bitcoin).block_hash(),
    )
}

/// A child of the fixture's advanced header: parent-hash continuity with the
/// header notification at `BLOCK_N + 1`.
fn second_header_hex() -> String {
    let advanced: bitcoin::block::Header =
        bitcoin::consensus::deserialize(&fixture::hex_decode(&fixture::advanced_header_hex()))
            .expect("valid advanced header hex");
    let child = bitcoin::block::Header {
        prev_blockhash: advanced.block_hash(),
        ..advanced
    };
    fixture::hex_encode(&bitcoin::consensus::serialize(&child))
}

/// T6M through the producer: a skipped tx fetch is re-requested in-run. The
/// FIRST `blockchain.transaction.get` CALL for the funding tx fails (all
/// in-call attempts), later calls succeed. Contract: the sweep still yields
/// `Confirmed(F)` before the readiness fact.
#[tokio::test]
async fn t6m_producer_retries_skipped_tx_fetch_in_run() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };

    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), REQUEST_ATTEMPTS);

    let (mut producer, _) = setup_producer(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        FixtureOpts {
            fail_gettx_requests,
            ..FixtureOpts::default()
        },
    )
    .await;

    let observations = {
        let mut stream = producer.events(genesis_checkpoint()).expect("producer event stream");
        collect_until_sweep_end(&mut stream).await
    };
    let events = fold_all(genesis_checkpoint(), &observations);

    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .unwrap_or_else(|| {
            panic!(
                "Confirmed for outpoint {outpoint} never reported: the producer skipped a \
                 below-budget fetch failure without an in-run retry; events: {events:#?}"
            )
        });
    let caught_up_pos = events
        .iter()
        .rposition(|event| matches!(event, MonitorEvent::CaughtUp))
        .expect("readiness fact present (sweep ended)");
    assert!(
        confirmed_pos < caught_up_pos,
        "Confirmed must precede readiness (recovered in-run); events: {events:#?}"
    );
    assert!(
        observations.iter().any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "the drained queue releases readiness; observations: {observations:#?}"
    );
}

/// T7M through the producer: intermittent fetch failures eventually break
/// the connection. Every OTHER history entry is a tx the server always
/// refuses, so a consecutive counter never rises above 1. After 11
/// cumulative failures the budget trips: a terminal
/// [`Observation::Failed`] fact names the transaction-fetch budget, and
/// readiness NEVER follows it.
#[tokio::test]
async fn t7m_producer_intermittent_fetch_failures_end_in_terminal_failed_fact() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();

    // 11 always-failing txids, each interleaved with a fetchable filler tx.
    let failing: Vec<bitcoin::Txid> = (1..=11)
        .map(|i| format!("{i:062x}{i:02x}").parse().expect("valid txid hex"))
        .collect();
    let mut sp_history = Vec::new();
    sp_history.push(tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex()));
    let mut extra_txs = Vec::new();
    for (i, txid) in failing.iter().enumerate() {
        let filler = fixture::filler_transaction(i as u64 + 1);
        extra_txs.push(filler.clone());
        sp_history.push(tweak_entry_hex(BLOCK_N, txid, fixture::INPUT_PUB_KEY_SUM_HEX));
        sp_history.push(tweak_entry_hex(
            BLOCK_N,
            &filler.compute_txid(),
            fixture::INPUT_PUB_KEY_SUM_HEX,
        ));
    }

    let (mut producer, _) = setup_producer(
        sp_history,
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        FixtureOpts {
            fail_gettx_always: failing.iter().map(ToString::to_string).collect(),
            extra_txs,
            ..FixtureOpts::default()
        },
    )
    .await;

    let observations = {
        let mut stream = producer.events(genesis_checkpoint()).expect("producer event stream");
        collect_until_sweep_end(&mut stream).await
    };
    let events = fold_all(genesis_checkpoint(), &observations);

    let message = events
        .iter()
        .find_map(|event| match event {
            MonitorEvent::Disconnected(err) => Some(match err {
                ChainError::SweepFailed { detail } => detail.clone(),
                other => format!("{other:?}"),
            }),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "producer stream stayed up through intermittent fetch failures; \
                 observations: {observations:#?}"
            )
        });
    assert!(
        message.contains("transaction-fetch"),
        "the terminal fact must name the transaction-fetch failure budget; got: {message}"
    );

    // The fetchable funding tx was delivered before the budget tripped.
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .expect("fetchable txs must still be delivered before the terminal fact");
    let terminal_pos = events
        .iter()
        .position(|event| matches!(event, MonitorEvent::Disconnected(_)))
        .expect("terminal fact present");
    assert!(
        confirmed_pos < terminal_pos,
        "partial scan results must precede the terminal fact; events: {events:#?}"
    );

    // Seam level: the stream ends at the Failed fact; readiness never follows.
    let last = observations.last().expect("observations collected");
    assert!(
        matches!(last, Observation::Failed { fact: ChainError::SweepFailed { .. } }),
        "the terminal observation is a Failed fact naming the budget; got {last:?}"
    );
    assert!(
        !observations
            .iter()
            .any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "readiness never follows a terminal fact; observations: {observations:#?}"
    );
}

/// F6M through the producer (the CM-N4 acceptance): `CaughtUp` is WITHHELD
/// while a re-fetch queue is non-empty. Eleven full `get_transaction` CALLS
/// fail: the initial fold, the in-run retry, and the held-open sweep's
/// deferred-header-triggered retries all fail; F stays queued and the budget
/// trips the terminal fact. Contracts: no readiness fact ever flows, the
/// racing headers stay deferred (no `Tip` past the queued height), and the
/// terminal observation names the budget.
#[tokio::test]
async fn f6m_producer_caughtup_withheld_while_queue_non_empty_until_budget_trips() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let sp_history = vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())];
    let script_history = vec![confirmed_history_entry(&funding_txid, BLOCK_N)];

    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), 11 * REQUEST_ATTEMPTS);

    let (mut producer, _) = setup_producer(
        sp_history,
        script_history,
        FixtureOpts {
            fail_gettx_requests,
            header_push: vec![
                fixture::header_notification(&fixture::advanced_header_hex(), BLOCK_N + 1),
                fixture::header_notification(&second_header_hex(), BLOCK_N + 2),
            ],
            ..FixtureOpts::default()
        },
    )
    .await;

    let observations = {
        let mut stream = producer.events(genesis_checkpoint()).expect("producer event stream");
        collect_until_sweep_end(&mut stream).await
    };

    // No readiness fact ever flowed while the queue held F.
    assert!(
        !observations
            .iter()
            .any(|obs| matches!(obs, Observation::CatchUpComplete)),
        "`CatchUpComplete` emitted while a re-fetch is still queued — readiness withheld \
         (F6 latch); observations: {observations:#?}"
    );
    // The racing headers stayed deferred: no header observation past the
    // queued height while readiness was withheld.
    assert!(
        !observations.iter().any(|obs| matches!(obs, Observation::BlockHeader { height, .. }
            if *height > BLOCK_N)),
        "a header past the queued height was folded while readiness was withheld — \
         header facts stay deferred until the queue drains; observations: {observations:#?}"
    );
    // The undrainable queue ends the stream at the terminal Failed fact
    // naming the budget.
    let last = observations.last().expect("observations collected");
    assert!(
        matches!(last, Observation::Failed { fact: ChainError::SweepFailed { detail } }
            if detail.contains("transaction-fetch")),
        "the undrainable queue ends in the terminal Failed fact naming the budget; got {last:?}"
    );

    // Consumer level: the fold never commits past the queued height — the
    // only commit requests that flowed carried the F6 cap (min_queued), and
    // a capped commit never reaches the queued height.
    let events = fold_all(genesis_checkpoint(), &observations);
    assert!(
        !events.iter().any(|event| matches!(event, MonitorEvent::Checkpoint { height, .. }
            if height.to_consensus_u32() >= BLOCK_N)),
        "the consumer checkpoint committed at or past the queued fetch's height; events: {events:#?}"
    );
}

/// F6S through the producer: the withhold does not latch. The FIRST TWO
/// `get_transaction` CALLS for F fail (initial fold + in-run retry, below the
/// budget): the sweep completes with F queued and readiness withheld. The
/// racing header at `BLOCK_N + 1` triggers the re-fetch: it succeeds, F's
/// batch folds, and the SAME stream releases readiness. The deferred header
/// then folds as the live-leg observation sequence `BlockHeader` →
/// `ConnectTipSettle` → `CheckpointCap { min_queued }` → `Tip` (T19 → T16 →
/// T22 → T20), with the drained queue's cap lifted (`min_queued: None`).
#[tokio::test]
async fn f6s_producer_same_stream_queue_drain_releases_readiness_before_the_live_leg() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let sp_history = vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())];
    let script_history = vec![confirmed_history_entry(&funding_txid, BLOCK_N)];

    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), 2 * REQUEST_ATTEMPTS);

    let (mut producer, _) = setup_producer(
        sp_history,
        script_history,
        FixtureOpts {
            fail_gettx_requests,
            header_push: vec![fixture::header_notification(
                &fixture::advanced_header_hex(),
                BLOCK_N + 1,
            )],
            ..FixtureOpts::default()
        },
    )
    .await;

    // Collect through readiness AND the deferred header's live-leg sequence:
    // stop at the header's `Tip` fact (the live leg then waits on the wire).
    let observations: Vec<Observation> = {
        let mut stream = producer.events(genesis_checkpoint()).expect("producer event stream");
        let mut collected = Vec::new();
        loop {
            match timeout(Duration::from_secs(60), stream.next()).await {
                Ok(Some(observation)) => {
                    let stop = matches!(observation, Observation::Tip { height, .. }
                        if height > BLOCK_N);
                    collected.push(observation);
                    if stop {
                        break;
                    }
                }
                Ok(None) => break,
                Err(elapsed) => panic!(
                    "timed out waiting for the header sequence ({elapsed}); got {collected:#?}"
                ),
            }
        }
        collected
    };

    // The recovered output is a sweep fact before readiness.
    let confirmed_batch_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::SweepDiscoveries { batch }
            if batch.outputs.iter().any(|(txid, _, _)| *txid == funding_txid)))
        .unwrap_or_else(|| {
            panic!("the re-fetched tx's batch never folded; observations: {observations:#?}")
        });
    let catch_up_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::CatchUpComplete))
        .expect("readiness released on the same stream");
    assert!(
        confirmed_batch_pos < catch_up_pos,
        "the recovered batch must precede readiness; observations: {observations:#?}"
    );

    // The deferred header folds AFTER readiness, as the live-leg sequence
    // BlockHeader → ConnectTipSettle → CheckpointCap → Tip (T19/T16/T22/T20).
    let header_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::BlockHeader { height, .. } if *height == BLOCK_N + 1))
        .expect("the deferred header folds after readiness");
    assert!(
        header_pos > catch_up_pos,
        "header facts stay deferred until readiness releases; observations: {observations:#?}"
    );
    let settle_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::ConnectTipSettle { height, .. } if *height == BLOCK_N + 1))
        .expect("the header settles the tip (the T16 drain path)");
    let cap_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::CheckpointCap { min_queued: None }))
        .expect("the drained queue's commit request carries the lifted cap (min_queued: None)");
    let tip_pos = observations
        .iter()
        .position(|obs| matches!(obs, Observation::Tip { height, .. } if *height == BLOCK_N + 1))
        .expect("the header reports its Tip fact");
    assert!(
        header_pos < settle_pos && settle_pos < cap_pos && cap_pos < tip_pos,
        "the live-leg sequence must be BlockHeader → ConnectTipSettle → CheckpointCap → Tip; \
         observations: {observations:#?}"
    );

    // Consumer level: Confirmed before CaughtUp, and the header's settle
    // commits the checkpoint onto the deep observed header height (N7).
    let events = fold_all(genesis_checkpoint(), &observations);
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .expect("Confirmed(F) reported");
    let caught_up_pos = events
        .iter()
        .position(|event| matches!(event, MonitorEvent::CaughtUp))
        .expect("CaughtUp reported");
    assert!(confirmed_pos < caught_up_pos, "Confirmed before CaughtUp; events: {events:#?}");
    assert!(
        events.iter().any(|event| matches!(event, MonitorEvent::Checkpoint { height, .. }
            if height.to_consensus_u32() == BLOCK_N + 1)),
        "the header leg commits the checkpoint onto the deep observed height (N7/D-K); \
         events: {events:#?}"
    );
}
