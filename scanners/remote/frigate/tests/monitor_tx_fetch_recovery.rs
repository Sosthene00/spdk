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
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use bitcoin::OutPoint;
use fixture::{
    BLOCK_N, FixtureOpts, REQUEST_ATTEMPTS, SCAN_PRIV_KEY_HEX, SPEND_PRIV_KEY_HEX,
    build_fixture, confirmed_history_entry, funding_transaction, hex_decode, hex_encode,
    spawn_fake_server, tweak_entry_hex, tweak_hex,
};
use frigate::FrigateMonitor;
use futures::{Stream, StreamExt as _};
use spdk_core::monitor::{ChainError, ChainMonitor as _, MonitorEvent};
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
        .position(
            |event| matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0),
        )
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
        sp_history.push(tweak_entry_hex(BLOCK_N, txid, fixture::INPUT_PUB_KEY_SUM_HEX));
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

/// F6M (CM-FIX grok F6): a failed IN-RUN retry withholds `CaughtUp` and
/// freezes the header-leg checkpoint below the queued height — a reconnect
/// re-delivers the tx.
///
/// The funding tx F confirmed at `BLOCK_N`; the FIRST TWO
/// `blockchain.transaction.get` CALLS for F fail (the initial fold AND the
/// N5 in-run retry — 6 cumulative failed requests, below the budget of 10,
/// so the stream stays up). F stays queued in `retry_fetches`. A header
/// notification then drives the header leg one block past `BLOCK_N`.
///
/// Consumer-visible contracts pinned:
///
/// * no `CaughtUp` while the queue still holds F — `CaughtUp` is a
///   readiness fact, not a sweep-end marker (scanner.rs retry-before-
///   `CaughtUp` parity);
/// * the header-leg checkpoint commit stays strictly BELOW `BLOCK_N`, so a
///   reconnect re-subscribes from there instead of past the tx;
/// * on the reconnect (fetches now succeed) F's `Confirmed` IS delivered,
///   and with the queue drained `CaughtUp` reports readiness again.
#[tokio::test]
async fn f6m_failed_in_run_retry_withholds_caughtup_and_freezes_checkpoint_below_queued_fetch() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let sp_history = vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())];
    let script_history = vec![confirmed_history_entry(&funding_txid, BLOCK_N)];

    // Two full gettx CALLS fail (2 * REQUEST_ATTEMPTS failed requests = 6
    // cumulative, below the budget of 10): the initial fold and the N5
    // in-run retry both fail, F stays queued, and the stream stays up.
    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), 2 * REQUEST_ATTEMPTS);

    let (mut monitor, _) = setup_monitor(
        sp_history,
        script_history,
        FixtureOpts {
            fail_gettx_requests,
            // One header notification at BLOCK_N + 1 whose parent is the
            // header the history fold itself observed at BLOCK_N: the header
            // leg observes past the queued height, and an unfixed commit
            // would move the checkpoint past it.
            header_push: vec![fixture::header_notification(
                &fixture::advanced_header_hex(),
                BLOCK_N + 1,
            )],
            ..FixtureOpts::default()
        },
    )
    .await;

    // Stream 1: the sweep (fetch fails, F queued), the leg switch, then the
    // header leg driving one block past BLOCK_N. Collect until the header
    // leg's `Tip` fact for the advanced height.
    let mut stream = monitor.events().expect("events stream after startup sweep");
    let mut events = Vec::new();
    loop {
        match timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let header_tip_past_queued =
                    matches!(&event, MonitorEvent::Tip { height, .. }
                        if height.to_consensus_u32() > BLOCK_N);
                events.push(event);
                if header_tip_past_queued {
                    break;
                }
            }
            Ok(None) => panic!(
                "stream ended before the header leg ran past BLOCK_N; got {events:#?}"
            ),
            Err(elapsed) => {
                panic!("timed out waiting for monitor events ({elapsed}); got {events:#?}")
            }
        }
    }

    // The queue holds F: `CaughtUp` is withheld.
    assert!(
        !events.iter().any(|event| matches!(event, MonitorEvent::CaughtUp)),
        "`CaughtUp` emitted while a re-fetch is still queued — a consumer persisting \
         the checkpoint from here lets header progress move past the tx forever; \
         events: {events:#?}"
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
            Err(elapsed) => panic!(
                "timed out waiting for reconnect events ({elapsed}); got {events:#?}"
            ),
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
        events.iter().any(|event| matches!(event, MonitorEvent::CaughtUp)),
        "`CaughtUp` never re-reported after the queued fetch drained; events: {events:#?}"
    );
}
