//! Transaction-fetch recovery for the UNIFIED monitor (WI-2, N5).
//!
//! Port of `tx_fetch_recovery.rs` t6/t7 from [`FrigateScanner`] to
//! [`FrigateMonitor`]. The scanner got a failure budget plus in-run retry
//! (F-rev1214); the monitor's history fold must behave the same — a failed
//! `get_transaction` may never be a logged warning and continue.
//!
//! Two consumer-visible contracts are pinned (both currently FAIL):
//!
//! * T6M — a skipped fetch is re-requested in-run. The first
//!   `blockchain.transaction.get` CALL for the funding tx fails (all 3
//!   in-call attempts), later calls succeed. Contract: the sweep still
//!   yields `Confirmed(F)` for F's outpoint, before the pull→push leg
//!   switch (the monitor's end-of-sweep marker).
//! * T7M — intermittent fetch failures eventually break the connection.
//!   Every OTHER history entry fails all its fetch attempts, interleaved
//!   with successful ones, so a consecutive counter never rises above 1.
//!   After 11 cumulative failures the connection must be treated as
//!   broken: `Disconnected` naming the transaction-fetch budget instead of
//!   a silent partial scan.
//!
//! The fake electrum streaming server fixture is included verbatim from
//! `tx_fetch_recovery.rs` (`#[path]`), so both suites pin the same wire
//! shapes; its own t6/t7 re-run here unchanged as the scanner originals.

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
use frigate::FrigateMonitor;
use futures::{Stream, StreamExt as _};
use spdk_core::monitor::{BackendExtension, ChainError, ChainMonitor as _, MonitorEvent};
use spdk_wallet::client::{SpClient, SpendKey};
use tokio::time::timeout;

/// Collect monitor events until the pull→push leg-switch `Extension` fact
/// (the monitor's end-of-sweep marker) or stream end — `Disconnected` ends
/// the stream, so the same collector covers the disconnect case.
async fn collect_until_leg_switch<S>(stream: &mut S) -> Vec<MonitorEvent>
where
    S: Stream<Item = MonitorEvent> + Unpin,
{
    let mut events = Vec::new();
    loop {
        match timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let leg_switch = matches!(event, MonitorEvent::Extension(_)) && !events.is_empty();
                events.push(event);
                if leg_switch {
                    return events;
                }
            }
            Ok(None) => return events,
            Err(elapsed) => {
                panic!("timed out waiting for monitor events ({elapsed}); got {events:#?}")
            }
        }
    }
}

/// Common setup: fake server + [`FrigateMonitor`] over it. The monitor runs
/// at confirm depth 1 so the vector's `BLOCK_N` discovery confirms on fold —
/// the fetch-recovery contracts are orthogonal to the D5 depth gate.
async fn setup_monitor(
    sp_history: Vec<serde_json::Value>,
    script_history: Vec<serde_json::Value>,
    opts: FixtureOpts,
) -> (FrigateMonitor, bitcoin::Txid) {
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

    let mut monitor = FrigateMonitor::connect(
        url,
        scan_sk,
        sp_client.receiver(),
        None,
        HashMap::new(),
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
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    (monitor, funding_txid)
}

/// Common setup: fake server + [`FrigateMonitor`] over it; returns the
/// collected events up to the end of the pull sweep.
async fn run_monitor_opts(
    sp_history: Vec<serde_json::Value>,
    script_history: Vec<serde_json::Value>,
    opts: FixtureOpts,
) -> Vec<MonitorEvent> {
    let (mut monitor, _funding_txid) = setup_monitor(sp_history, script_history, opts).await;
    let mut stream = monitor.events().expect("events stream after startup sweep");
    collect_until_leg_switch(&mut stream).await
}

/// T6M: a skipped tx fetch is re-requested in-run by the monitor. The
/// SP-subscribe history carries the funding tx F confirmed at block N; the
/// FIRST `blockchain.transaction.get` call for F fails (all in-call
/// attempts), later calls succeed. Contract: the sweep still yields
/// `Confirmed(F)` for F's outpoint, before the pull→push leg switch. A
/// single skipped fetch must never drop a confirmed output silently.
#[tokio::test]
async fn t6m_monitor_retries_skipped_tx_fetch_in_run() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };

    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), REQUEST_ATTEMPTS);

    let events = run_monitor_opts(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        FixtureOpts {
            fail_gettx_requests,
            ..FixtureOpts::default()
        },
    )
    .await;

    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .unwrap_or_else(|| {
            panic!(
                "Confirmed for outpoint {outpoint} never reported: the monitor skipped a \
                 below-budget fetch failure without an in-run retry; events: {events:#?}"
            )
        });

    let leg_switch_pos = events
        .iter()
        .rposition(|event| matches!(event, MonitorEvent::Extension(_)))
        .expect("the leg-switch fact always emitted at the end of the sweep");
    assert!(
        confirmed_pos < leg_switch_pos,
        "Confirmed must precede the pull→push leg switch (recovered in-run); events: {events:#?}"
    );
}

/// T7M: intermittent fetch failures eventually break the monitor's
/// connection. Every OTHER confirmed history entry is a tx the server
/// always refuses; interleaved with fetching txids, so a
/// CONSECUTIVE-failure counter never rises above 1 and the old logic kept
/// the stream alive while silently dropping every refused output. After 11
/// cumulative failed fetch calls the connection must be treated as broken:
/// `Disconnected` instead of a silent partial scan.
#[tokio::test]
async fn t7m_monitor_intermittent_fetch_failures_disconnect() {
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
        sp_history.push(tweak_entry_hex(
            BLOCK_N,
            txid,
            fixture::INPUT_PUB_KEY_SUM_HEX,
        ));
        // SP history entries are TxTweaks and MUST carry a tweak_key; the
        // filler's tweak scans to nothing because the filler tx has no
        // silent-payment output.
        sp_history.push(tweak_entry_hex(
            BLOCK_N,
            &filler.compute_txid(),
            fixture::INPUT_PUB_KEY_SUM_HEX,
        ));
    }

    let events = run_monitor_opts(
        sp_history,
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        FixtureOpts {
            fail_gettx_always: failing.iter().map(ToString::to_string).collect(),
            extra_txs,
            ..FixtureOpts::default()
        },
    )
    .await;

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
                "monitor stream stayed up through intermittent fetch failures: a \
                 consecutive-only failure budget never trips on a flaky server, so outputs \
                 were dropped silently; events: {events:#?}"
            )
        });

    // The scan must not trip prematurely: the fetchable funding tx (first
    // history entry) was fully delivered before the budget tripped.
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        })
        .expect("fetchable txs must still be delivered before the disconnect");
    let disconnected_pos = events
        .iter()
        .position(|event| matches!(event, MonitorEvent::Disconnected(_)))
        .expect("Disconnected present");
    assert!(
        confirmed_pos < disconnected_pos,
        "partial scan results must precede Disconnected; events: {events:#?}"
    );
    assert!(
        message.contains("transaction-fetch"),
        "Disconnected must name the transaction-fetch failure budget; got: {message}"
    );
}

/// A child of the fixture's advanced header: parent-hash continuity with the
/// header notification at `BLOCK_N + 1`, so the D5 check accepts the chain
/// `BLOCK_N → BLOCK_N+1 → BLOCK_N+2`.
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

/// Collects the stream until its terminal `Disconnected` fact (the N5
/// budget's terminal semantics); a stream that ends or wedges first fails
/// the test with the facts collected so far.
async fn collect_until_terminal_disconnected(
    stream: &mut (impl Stream<Item = MonitorEvent> + Unpin),
) -> Vec<MonitorEvent> {
    let mut events = Vec::new();
    loop {
        match timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let terminal = matches!(event, MonitorEvent::Disconnected(_));
                events.push(event);
                if terminal {
                    return events;
                }
            }
            Ok(None) => panic!("stream ended without a `Disconnected` fact; got {events:#?}"),
            Err(elapsed) => panic!(
                "timed out waiting for the terminal fact of the undrainable queue \
                 ({elapsed}); got {events:#?}"
            ),
        }
    }
}

/// F6M (CM-FIX grok F6, updated by the grok fix-series review 2026-12-27
/// Major 1 — F6 residual): a queued re-fetch that cannot drain withholds
/// `CaughtUp`, the sweep phase STAYS OPEN (the live leg never opens while
/// readiness is withheld), and the undrainable queue trips the N5 budget —
/// the stream reports its terminal `Disconnected` fact. The checkpoint stays
/// frozen below the queued height, so the reconnect (consumer policy, D6)
/// re-delivers the tx and reports readiness.
///
/// The funding tx F confirmed at `BLOCK_N`; ELEVEN `blockchain.transaction.get`
/// CALLS for F fail (the budget counts EXHAUSTED CALLS, not wire requests:
/// 11 > `MAX_TX_FETCH_FAILURES` of 10). The initial fold, the end-of-fold N5
/// retry, and the held-open sweep's deferred-header-triggered retries all
/// fail; F stays queued in `retry_fetches`, the racing headers at
/// `BLOCK_N + 1` / `BLOCK_N + 2` keep the drain stepping, and the budget
/// trips the terminal fact.
///
/// Consumer-visible contracts pinned:
///
/// * no `CaughtUp` while the queue still holds F — `CaughtUp` is a
///   readiness fact, not a sweep-end marker;
/// * the live leg never opens while readiness is withheld: no push-leg
///   `Extension`, and the racing header's `Tip` stays deferred;
/// * the undrainable queue ends the stream with `Disconnected` naming the
///   transaction-fetch budget (N5's terminal semantics) — never a silent
///   live leg;
/// * the checkpoint commit stays strictly BELOW `BLOCK_N`, so the reconnect
///   re-subscribes from there instead of past the tx;
/// * on the reconnect (fetches now succeed) F's `Confirmed` IS delivered,
///   and with the queue drained `CaughtUp` reports readiness again.
#[tokio::test]
async fn f6m_failed_in_run_retry_withholds_caughtup_and_freezes_checkpoint_below_queued_fetch() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let sp_history = vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())];
    let script_history = vec![confirmed_history_entry(&funding_txid, BLOCK_N)];

    // Eleven full gettx CALLS fail (11 * REQUEST_ATTEMPTS failed wire
    // requests; the budget counts exhausted CALLS — 11 > 10): the initial
    // fold, the N5 in-run retry, and the held-open sweep's drain steps all
    // fail, F stays queued, and the withhold ends in the budget's terminal
    // fact.
    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), 11 * REQUEST_ATTEMPTS);

    let (mut monitor, _) = setup_monitor(
        sp_history,
        script_history,
        FixtureOpts {
            fail_gettx_requests,
            // Two header notifications: BLOCK_N + 1 whose parent is the
            // header the history fold itself observed at BLOCK_N, and
            // BLOCK_N + 2 chained onto it. They race the sweep and sit in
            // `deferred_headers` — the held-open sweep steps its drain on
            // them (their facts stay deferred to the live leg), so the
            // queued re-fetches keep retrying until the budget trips.
            header_push: vec![
                fixture::header_notification(&fixture::advanced_header_hex(), BLOCK_N + 1),
                fixture::header_notification(&second_header_hex(), BLOCK_N + 2),
            ],
            ..FixtureOpts::default()
        },
    )
    .await;

    // Stream 1: the sweep (fetches fail, F queued), then the withhold. The
    // queue cannot drain, so the N5 budget trips: the stream ends with its
    // terminal `Disconnected` fact.
    let mut stream = monitor.events().expect("events stream after startup sweep");
    let events = collect_until_terminal_disconnected(&mut stream).await;

    // The queue held F: `CaughtUp` was never reported.
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, MonitorEvent::CaughtUp)),
        "`CaughtUp` emitted while a re-fetch is still queued — a consumer persisting \
         the checkpoint from here lets header progress move past the tx forever; \
         events: {events:#?}"
    );

    // The live leg never opened while readiness was withheld: no push-leg
    // Extension, and the racing header's `Tip` stayed deferred.
    assert!(
        !events.iter().any(|event| matches!(
            event,
            MonitorEvent::Extension(BackendExtension::Frigate {
                via_push_stream: true
            })
        )),
        "the live leg opened while readiness was withheld — `CaughtUp` must precede \
         the live leg's opening `Extension` (CONTRACT rule 11); events: {events:#?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, MonitorEvent::Tip { height, .. }
            if height.to_consensus_u32() > BLOCK_N)),
        "a header past the queued height was folded while readiness was withheld — \
         the header fact must stay deferred until `CaughtUp`; events: {events:#?}"
    );

    // The terminal fact names the transaction-fetch budget.
    let message = events
        .iter()
        .find_map(|event| match event {
            MonitorEvent::Disconnected(err) => Some(match err {
                ChainError::SweepFailed { detail } => detail.clone(),
                other => format!("{other:?}"),
            }),
            _ => None,
        })
        .expect("Disconnected present (loop break condition)");
    assert!(
        message.contains("transaction-fetch"),
        "Disconnected must name the transaction-fetch failure budget; got: {message}"
    );

    drop(stream);

    // The header-leg commit never moves the checkpoint PAST the queued
    // height: a reconnect re-subscribes strictly below it and re-delivers F.
    let checkpoint_height = monitor.checkpoint().0.to_consensus_u32();
    assert!(
        checkpoint_height < BLOCK_N,
        "checkpoint committed past the queued fetch's height ({checkpoint_height} >= {BLOCK_N}): \
         a reconnect re-subscribes from there and never re-delivers the tx; events: {events:#?}"
    );

    // Reconnect (consumer policy, D6): the stream re-sweeps from the frozen
    // checkpoint, the history re-delivers F, and the fetch now succeeds.
    let mut stream = monitor.events().expect("reconnect events stream");
    let mut events = Vec::new();
    loop {
        match timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let caught_up = matches!(event, MonitorEvent::CaughtUp);
                events.push(event);
                if caught_up {
                    break;
                }
            }
            Ok(None) => panic!("reconnect stream ended before `CaughtUp`; got {events:#?}"),
            Err(elapsed) => {
                panic!("timed out waiting for reconnect events ({elapsed}); got {events:#?}")
            }
        }
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)),
        "the reconnect sweep never re-delivered the tx whose fetch had failed: \
         the checkpoint moved past its height; events: {events:#?}"
    );
    // Readiness reports again once the queue drained.
    assert!(
        events
            .iter()
            .any(|event| matches!(event, MonitorEvent::CaughtUp)),
        "`CaughtUp` never re-reported after the queued fetch drained; events: {events:#?}"
    );
}

/// F6S (CM-FIX grok fix-series review 2026-12-27, Major 1 — F6 residual):
/// `CaughtUp` is released ON THE SAME STREAM once the queued re-fetch drains.
/// The withhold must not latch for the stream's life: the sweep phase stays
/// open while readiness is withheld, header notifications trigger the queued
/// re-fetches (scanner.rs header-retry parity), and once the queue drains the
/// held-open sweep releases `CaughtUp` and settles the connect tip BEFORE the
/// live leg opens.
///
/// The funding tx F confirmed at `BLOCK_N`; the FIRST TWO
/// `blockchain.transaction.get` CALLS for F fail (the initial fold AND the
/// end-of-fold N5 retry — 6 cumulative failed requests, below the budget),
/// so the sweep completes with F queued and `CaughtUp` withheld. The header
/// notification at `BLOCK_N + 1` then triggers the re-fetch: it succeeds,
/// F's `Confirmed` folds, and the same stream reports `CaughtUp`.
///
/// Consumer-visible contracts pinned (all on ONE stream, no reconnect):
///
/// * `Confirmed(F)` and `CaughtUp` are both delivered on the first stream;
/// * `Confirmed` precedes `CaughtUp` (the recovered output is a sweep fact,
///   and settle drains with it — the F3 settle is no longer skipped);
/// * `CaughtUp` precedes the push-leg `Extension` (CONTRACT rule 11);
/// * the racing header's `Tip` follows the leg switch (WI-3 deferral).
#[tokio::test]
async fn f6s_same_stream_queue_drain_releases_caughtup_before_the_live_leg() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();

    // Two full gettx CALLS fail (2 * REQUEST_ATTEMPTS failed requests = 6
    // cumulative, below the budget of 10): the initial fold and the
    // end-of-fold retry both fail, F stays queued at the end of the sweep,
    // and `CaughtUp` is withheld. The header-triggered retry succeeds.
    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), 2 * REQUEST_ATTEMPTS);

    let (mut monitor, _) = setup_monitor(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        FixtureOpts {
            fail_gettx_requests,
            // One header notification at BLOCK_N + 1 whose parent is the
            // header the history fold itself observed at BLOCK_N: it
            // triggers the queued re-fetch while the sweep phase is held
            // open, then folds as the live leg's first header fact.
            header_push: vec![fixture::header_notification(
                &fixture::advanced_header_hex(),
                BLOCK_N + 1,
            )],
            ..FixtureOpts::default()
        },
    )
    .await;

    // ONE stream: no reconnect, no drop — the withhold must release here.
    // Collect through the live leg's first header fact: the leg switch and
    // the deferred header's `Tip` flush on the polls AFTER `CaughtUp`, so
    // the break condition is the advanced `Tip`.
    let mut stream = monitor.events().expect("events stream after startup sweep");
    let mut events = Vec::new();
    loop {
        match timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let advanced_tip = matches!(&event, MonitorEvent::Tip { height, .. }
                    if height.to_consensus_u32() == BLOCK_N + 1);
                events.push(event);
                if advanced_tip {
                    break;
                }
            }
            Ok(None) => panic!("stream ended before the withhold released; got {events:#?}"),
            Err(elapsed) => panic!(
                "timed out waiting for `CaughtUp` on the SAME stream: the withhold \
                 latched for the stream's life and the live leg opened without \
                 readiness ever being re-checked ({elapsed}); got {events:#?}"
            ),
        }
    }

    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
            if output.txid == funding_txid && output.vout == 0)
        })
        .unwrap_or_else(|| {
            panic!(
                "the drained re-fetch never folded F's `Confirmed` on the same stream; \
                 events: {events:#?}"
            )
        });
    let caught_up_pos = events
        .iter()
        .position(|event| matches!(event, MonitorEvent::CaughtUp))
        .expect("CaughtUp present (loop break condition)");
    assert!(
        confirmed_pos < caught_up_pos,
        "the recovered `Confirmed` must precede `CaughtUp` — a sweep fact whose \
         drain releases the readiness report and settles the connect tip; \
         events: {events:#?}"
    );

    let live_leg_pos = events
        .iter()
        .rposition(|event| {
            matches!(
                event,
                MonitorEvent::Extension(BackendExtension::Frigate {
                    via_push_stream: true
                })
            )
        })
        .unwrap_or_else(|| {
            panic!("the push leg never opened after `CaughtUp`; events: {events:#?}")
        });
    assert!(
        caught_up_pos < live_leg_pos,
        "`CaughtUp` must precede the live leg's opening `Extension` (CONTRACT \
         rule 11); events: {events:#?}"
    );

    let advanced_tip_pos = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Tip { height, .. }
            if height.to_consensus_u32() == BLOCK_N + 1)
        })
        .unwrap_or_else(|| panic!("the racing header's `Tip` never reported; events: {events:#?}"));
    assert!(
        live_leg_pos < advanced_tip_pos,
        "the header held back during the withhold must fold on the live leg, after \
         the leg-switch fact (WI-3); events: {events:#?}"
    );
}
