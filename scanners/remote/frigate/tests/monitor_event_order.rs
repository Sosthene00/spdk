//! Event-order + tracked-output persistence contracts for the UNIFIED
//! frigate monitor (WI-4, N4): port of `event_order.rs` t1–t5 from
//! `FrigateScanner` to `FrigateMonitor`, plus the N4 restart scenario.
//!
//! Contracts pinned (consumer-visible `MonitorEvent` sequences):
//!
//! * T1M — same-block spend: `Confirmed(F)` is yielded BEFORE `Spent(F:0)`,
//!   and `Spent(F:0)` exactly once.
//! * T2M — confirm-during-subscribe: the SP-subscribe history reports F in
//!   the mempool (height 0), but the script-history inspection shows F
//!   confirmed at height N. Contract: `Unconfirmed(F)` followed by
//!   `Confirmed(F)` — the monitor must track and subscribe mempool
//!   candidates' scripts too, and convert the candidate when the history
//!   inspection finds it confirmed; otherwise the consumer is stuck with
//!   `Unconfirmed` forever.
//! * T3M — dual-outpoint same-script sweep: one discovery carrying TWO
//!   outpoints on the SAME script, history showing exactly vout 0 spent.
//!   Contract: exactly ONE `Spent`, naming exactly the spent sibling.
//! * T4M — fatal `scripthash.subscribe` refusal: the pre-existing history is
//!   only reported in the subscribe response, so a refused script is
//!   unrecoverable. Contract: the stream terminates with `Disconnected`
//!   naming the refused script.
//! * T5M — fatal `get_history` failure: a failed sweep is unrecoverable.
//!   Contract: the stream terminates with `Disconnected` naming the script.
//! * N4M — an output confirmed BELOW the checkpoint and spent while the
//!   wallet was offline produces `Spent` after reconnect: run 1 confirms F
//!   and commits its checkpoint; run 2 reconnects FROM that checkpoint,
//!   passing run 1's persisted still-unspent `Confirmed` material (the
//!   Confirmed-only subscription rebuild — there is no `tracked_outputs`
//!   argument), and the sweep of the rebuilt scripts' history reports the
//!   offline spend even though F is never re-discovered by the
//!   silent-payments sweep. A second contract: persisted Confirmed material
//!   WITHOUT spend material is refused loudly at connect (it cannot be
//!   re-subscribed; failures are never swallowed).
//!
//! The fake electrum streaming server fixture is included verbatim from
//! `event_order.rs` (`#[path]`), so both suites pin the same wire shapes;
//! its own t1–t5 re-run here unchanged as the scanner originals.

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
use frigate::FrigateMonitor;
use futures::{Stream, StreamExt as _};
use serde_json::Value;
use spdk_core::monitor::{ChainMonitor as _, MonitorEvent, OutputEvent, SpendEvent};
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

/// Connect a depth-1 monitor over the fixture, take the sweep gate, and
/// collect the pull sweep's events; returns them with the monitor so a test
/// can assert on its checkpoint / Confirmed material (N4M). The second
/// argument is the persisted still-unspent `Confirmed` material the
/// reconnect rebuild subscribes from — there is no `tracked_outputs`
/// argument (consumer redesign: `tracked_outputs` left the connect signature).
async fn run_monitor(
    url: &str,
    confirmed_outputs: Vec<OutputEvent>,
    checkpoint: (Height, bitcoin::BlockHash),
) -> (Vec<MonitorEvent>, FrigateMonitor) {
    let (scan_sk, sp_client) = wallet();
    let mut monitor = FrigateMonitor::connect(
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
    monitor.startup_sweep().expect("sweep gate");
    let events = {
        let mut stream = monitor.events().expect("event stream");
        collect_until_leg_switch(&mut stream).await
    };
    (events, monitor)
}

/// T1M (port of `event_order.rs` t1): same-block spend. The SP history
/// carries F at block N; F's output script history already shows the
/// spending tx in the same block. Contract: `Confirmed(F)` BEFORE
/// `Spent(F:0)`, and `Spent(F:0)` exactly once.
#[tokio::test]
async fn t1m_confirmed_reported_before_spent_for_same_block_spend() {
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
    let (events, _monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;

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
        .filter(
            |(_, event)| {
                matches!(event, MonitorEvent::Spent(spent) if spent.spent_outpoint == outpoint)
            },
        )
        .map(|(index, _)| index)
        .collect();

    assert_eq!(
        spent_positions.len(),
        1,
        "Spent({outpoint}) must be reported exactly once; events: {events:#?}"
    );
    assert!(
        confirmed_pos < spent_positions[0],
        "wrong event order: Confirmed({outpoint}) must be yielded before Spent({outpoint}), \
         but Spent came first (Spent at index {}, Confirmed at index {confirmed_pos}); \
         events: {events:#?}",
        spent_positions[0]
    );
}

/// T2M (port of `event_order.rs` t2): confirm-during-subscribe. The SP
/// history reports F in the mempool (height 0), but the script-history
/// inspection shows F confirmed at height N. Contract: `Unconfirmed(F)`
/// followed by `Confirmed(F)`.
#[tokio::test]
async fn t2m_unconfirmed_then_confirmed_when_tx_confirms_during_subscribe() {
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
    let (events, _monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;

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
            panic!(
                "Confirmed never reported for {funding_txid}: a tx confirmed between the \
                 subscribe response and the history inspection stays Unconfirmed forever \
                 (the monitor inspected it without emitting Confirmed); events: {events:#?}"
            )
        });

    assert!(
        unconfirmed_pos < confirmed_pos,
        "wrong event order: Unconfirmed must precede Confirmed \
         (Unconfirmed at index {unconfirmed_pos}, Confirmed at index {confirmed_pos}); \
         events: {events:#?}"
    );
}

/// T3M (port of `event_order.rs` t3): dual-outpoint same-script sweep. One
/// discovery carries TWO outpoints on the SAME script; the history shows
/// exactly vout 0 spent. Contract: exactly ONE `Spent`, naming exactly {F:0};
/// the unspent sibling never appears in any `Spent`.
#[tokio::test]
async fn t3m_dual_outpoint_same_script_sweep_reports_only_the_spent_sibling() {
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
    let (events, _monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;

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
    assert!(
        !spent_events
            .iter()
            .any(|spent| spent.spent_outpoint == sibling_outpoint),
        "the unspent sibling must never be reported spent; events: {events:#?}"
    );
}

/// T4M (port of `event_order.rs` t4): fatal subscribe failure. The fake
/// server errors `blockchain.scripthash.subscribe` for the discovered
/// script. The pre-existing history is only reported in the subscribe
/// response, so a refused script is unrecoverable: the stream must terminate
/// with `Disconnected` naming the refused script.
#[tokio::test]
async fn t4m_scripthash_subscribe_refusal_terminates_stream_with_disconnected() {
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
    let (events, _monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;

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
        "Disconnected must name the refused script hash {script_hash}; got: {message}"
    );
}

/// T5M (port of `event_order.rs` t5): fatal `get_history` failure. A failed
/// sweep can never be repeated (no re-notify), so the stream must terminate
/// with `Disconnected` naming the script instead of silently returning an
/// empty sweep.
#[tokio::test]
async fn t5m_get_history_failure_terminates_stream_with_disconnected() {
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
    let (events, _monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;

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
        "Disconnected must name the failed history inspection for {script_hash}; got: {message}"
    );
}

/// N4M (the Confirmed-rebuild acceptance scenario): an output confirmed below the
/// checkpoint and spent while the wallet was offline produces `Spent` after
/// reconnect. Run 1 confirms F at `BLOCK_N` and commits its checkpoint; run 2
/// reconnects FROM that checkpoint, passing run 1's persisted still-unspent
/// `Confirmed` material (spend material present, so the rebuild recovers the
/// script — there is no `tracked_outputs` argument), against
/// a chain where F was spent at `BLOCK_N` + 3 while offline. Contract: run 2's
/// sweep reports `Spent(F:0)` even though F sits below the checkpoint and is
/// never re-discovered by the silent-payments sweep.
#[tokio::test]
async fn n4m_output_confirmed_below_checkpoint_spent_while_offline_reports_spent_after_reconnect() {
    let funding = funding_transaction_with_outputs(1).0;
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };
    let script = funding.output[0].script_pubkey.clone();

    // Run 1: F confirms at BLOCK_N; it is unspent on this chain.
    let url = spawn_fixture(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, EXPECTED_TWEAK_HEX)],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
        1,
        false,
        false,
    )
    .await;
    let (events, monitor) = run_monitor(&url, Vec::new(), genesis_checkpoint()).await;
    assert!(
        events.iter().any(|event| {
            matches!(event, MonitorEvent::Confirmed(output)
                if output.txid == funding_txid && output.vout == 0)
        }),
        "run 1 must confirm the funding output; events: {events:#?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, MonitorEvent::Spent(_))),
        "run 1 must not report a spend (the output is unspent on this chain); events: {events:#?}"
    );
    assert_eq!(
        monitor.checkpoint().0.to_consensus_u32(),
        BLOCK_N,
        "run 1 must commit its checkpoint at the confirmation height (depth 1)"
    );
    // The persisted Confirmed material the consumer keeps across the
    // restart (the still-unspent Confirmed events; a later `Spent` would be
    // applied against this set before the reconnect). The rebuild recovers
    // each script from the event's spend material.
    let confirmed: Vec<OutputEvent> = events
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Confirmed(output) => Some(output.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        confirmed.len(),
        1,
        "run 1 must report exactly one Confirmed (the funding output); events: {events:#?}"
    );
    assert_eq!(
        confirmed[0]
            .spend
            .as_ref()
            .map(|spend| spend.txout.script_pubkey.clone()),
        Some(script),
        "the persisted Confirmed event must carry spend material — the reconnect rebuild \
         recovers the script from it"
    );
    let checkpoint = monitor.checkpoint();
    drop(monitor);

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
    let (events, _monitor) = run_monitor(&url, confirmed, checkpoint).await;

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
}

/// N4M companion (the rebuild precondition, pinned loud — contract rule 4,
/// failures are never swallowed): persisted Confirmed material whose event
/// carries NO spend material cannot be re-subscribed (the script is not
/// recoverable), so connect refuses it with a loud consistency fact instead
/// of silently dropping the script.
#[tokio::test]
async fn n4m_reconnect_refuses_confirmed_material_without_spend() {
    let funding = funding_transaction_with_outputs(1).0;
    let ghost = OutputEvent {
        txid: funding.compute_txid(),
        vout: 0,
        block_hash: None,
        confirmation_depth: 1,
        spend: None,
    };
    let url = spawn_fixture(vec![], vec![], 1, false, false).await;
    let (scan_sk, sp_client) = wallet();
    let Err(err) = FrigateMonitor::connect(
        url,
        scan_sk,
        sp_client.receiver(),
        None,
        vec![ghost],
        genesis_checkpoint(),
        Network::Bitcoin,
        None,
    )
    .await
    else {
        panic!("connect must refuse Confirmed material without spend material")
    };
    assert!(
        matches!(err, spdk_core::monitor::ChainError::Consistency { .. }),
        "the refusal must be a loud consistency fact, got: {err:?}"
    );
}
