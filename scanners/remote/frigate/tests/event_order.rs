#![expect(deprecated)] // D-B: exercises the deprecated scanner surface until Dana migrates
//! Event-order contract tests for the frigate scanner's silent-payment
//! notification handling (`FrigateScanner` / `FrigateEvent`).
//!
//! Two orderings are pinned (T1/T2 below). Both currently FAIL against
//! `on_silent_payments`: in the confirmed leg `subscribe_outputs` (which sweeps
//! the script history and emits `Spent`) runs BEFORE `push(Confirmed)`, and in
//! the mempool leg `subscribe_outputs` runs BEFORE
//! `watch.unconfirmed.insert` + `push(Unconfirmed)` — so a tx that confirms
//! between frigate's subscribe response and the scanner's history sweep is
//! marked inspected without ever emitting `Confirmed`, and the consumer is
//! stuck with `Unconfirmed` forever (frigate does not re-notify a mempool tx
//! at confirmation).
//!
//! The tests assert the CONSUMER-VISIBLE event sequence, not internal state,
//! so reordering the two `push` calls (the planned fix) makes them pass
//! without modification:
//!
//! * T1 — same-block spend: the SP-subscribe history carries funding tx F at
//!   block N and F's output script history already shows spending tx S in the
//!   same block N. Contract: `Confirmed(F)` is yielded BEFORE `Spent(X)`
//!   (X = F's outpoint), and `Spent(X)` exactly once.
//! * T2 — confirm-during-subscribe: the SP-subscribe history reports F in the
//!   mempool (height 0), but by the time the scanner sweeps F's output script
//!   the history fetch shows F confirmed at height N (staged deterministically
//!   by the fake server — no timing race). Contract: `Unconfirmed(F)` followed
//!   by `Confirmed(F)`.
//! * T3 — dual-outpoint same-script sweep: one discovery carrying TWO outpoints
//!   on the SAME script (a tx paying twice to the same taproot key), history
//!   showing exactly one of them spent. Contract: ONE `Spent` naming exactly
//!   the spent outpoint; the unspent sibling never appears in any `Spent`.
//! * T4 — fatal subscribe failure: the server refuses
//!   `blockchain.scripthash.subscribe` for the discovered script. Contract:
//!   the stream terminates with `Disconnected` naming the script.
//! * T5 — fatal `get_history` failure: the server refuses
//!   `blockchain.scripthash.get_history`. Contract: the stream terminates with
//!   `Disconnected` naming the script (pre-existing history is only reported
//!   in the subscribe response, so a failed sweep is unrecoverable).
//!
//! The fixture is a scripted fake electrum streaming server on localhost TCP
//! (newline-delimited JSON-RPC 2.0, frigate 1.4/1.6 shapes). The funding tx is
//! the canonical BIP-352 receive vector's transaction (same constants as
//! `vectors.rs`), so the scanner provably discovers F's output as ours.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::time::Duration;

use bitcoin::absolute::{Height, LockTime};
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::serialize as consensus_serialize;
use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use bitcoin::witness::Witness;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use electrum_streaming_client::ElectrumScriptHash;
use frigate::{FrigateEvent, FrigateScanner};
use futures::StreamExt as _;
use serde_json::{Value, json};
use spdk_wallet::client::{SpClient, SpendKey};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, split};
use tokio::net::{TcpListener, TcpStream};

/// BIP-352 `send_and_receive_test_vectors.json`, entry 6 — same provenance as
/// `vectors.rs` (receiving side, taproot-only inputs, no labels).
pub const SCAN_PRIV_KEY_HEX: &str =
    "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c";
pub const SPEND_PRIV_KEY_HEX: &str =
    "9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3";
const INPUT_PUB_KEY_SUM_HEX: &str =
    "038180a2125f9d6dd116e1a6139be4d72fd5057dab6aaabaa5654817c11baeb3ba";
pub const EXPECTED_TWEAK_HEX: &str =
    "02dc59cc8e8873b65c1dd5c416d4fbeb647372c329bd84a70c05b310e222e2c183";
const GIVEN_OUTPUT_XONLY_HEX: &str =
    "de88bea8e7ffc9ce1af30d1132f910323c505185aec8eae361670421e749a1fb";
const VIN_TXIDS: [&str; 2] = [
    "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16",
    "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d",
];

/// The fake chain: tip and the confirmation block for both scenarios.
pub const BLOCK_N: u32 = 800_000;
/// Where the scanner is told to start scanning.
const SCAN_START: u32 = 799_000;

/// Well-known mainnet genesis header (80 bytes) — the client only parses it
/// and derives a hash; no proof-of-work is checked client-side.
const GENESIS_HEADER_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

pub fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex constant"))
        .collect()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String never fails");
    }
    out
}

/// BIP-352 input hash over the lexicographically smallest serialized outpoint
/// and the sum of eligible input pubkeys (same derivation as `vectors.rs`).
fn input_hash_scalar(outpoints: &[OutPoint], a_sum: &PublicKey) -> Scalar {
    let mut serialized: Vec<Vec<u8>> = outpoints.iter().map(consensus_serialize).collect();
    serialized.sort();
    let outpoint_l = &serialized[0];

    let tag = sha256::Hash::hash(b"BIP0352/Inputs");
    let mut preimage = Vec::with_capacity(64 + outpoint_l.len() + 33);
    preimage.extend_from_slice(tag.as_byte_array());
    preimage.extend_from_slice(tag.as_byte_array());
    preimage.extend_from_slice(outpoint_l);
    preimage.extend_from_slice(&a_sum.serialize());
    let hash = sha256::Hash::hash(&preimage);
    Scalar::from_be_bytes(hash.to_byte_array()).expect("vector input_hash is a valid scalar")
}

/// Builds the vector's funding transaction F (one P2TR output that scans as
/// ours under the vector's tweak) and derives the oracle tweak, cross-checked
/// against the vector's `expected.tweak`.
pub fn funding_transaction() -> (Transaction, PublicKey) {
    funding_transaction_with_outputs(1)
}

/// Same as [`funding_transaction`], but the tx carries `outputs` IDENTICAL
/// P2TR outputs (same script pubkey) — T3's dual-outpoint same-script shape.
pub fn funding_transaction_with_outputs(outputs: usize) -> (Transaction, PublicKey) {
    let outpoints: Vec<OutPoint> = VIN_TXIDS
        .iter()
        .map(|txid_hex| OutPoint {
            txid: txid_hex.parse().expect("valid txid constant"),
            vout: 0,
        })
        .collect();
    let inputs: Vec<TxIn> = outpoints
        .iter()
        .map(|op| TxIn {
            previous_output: *op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::default(),
            witness: Witness::default(),
        })
        .collect();

    let mut spk_bytes = Vec::with_capacity(34);
    spk_bytes.extend_from_slice(&[0x51, 0x20]);
    spk_bytes.extend_from_slice(&hex_decode(GIVEN_OUTPUT_XONLY_HEX));

    let tx = Transaction {
        version: Version::non_standard(2),
        lock_time: LockTime::ZERO,
        input: inputs,
        output: (0..outputs)
            .map(|_| TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(spk_bytes.clone()),
            })
            .collect(),
    };

    let secp = Secp256k1::new();
    let a_sum =
        PublicKey::from_slice(&hex_decode(INPUT_PUB_KEY_SUM_HEX)).expect("valid A_sum constant");
    let input_hash = input_hash_scalar(&outpoints, &a_sum);
    let tweak = a_sum
        .mul_tweak(&secp, &input_hash)
        .expect("scalar multiplication of A_sum succeeds");
    assert_eq!(
        tweak,
        PublicKey::from_slice(&hex_decode(EXPECTED_TWEAK_HEX)).expect("valid tweak constant"),
        "derived oracle tweak must equal the vector's expected.tweak"
    );
    (tx, tweak)
}

/// A transaction spending F's output at vout 0. Its outputs pay elsewhere
/// (not a silent-payment output), so frigate only surfaces it through the
/// script history sweep.
pub fn spending_transaction(funding_txid: bitcoin::Txid) -> Transaction {
    Transaction {
        version: Version::non_standard(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: funding_txid,
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::default(),
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([0u8]),
        }],
    }
}

/// Everything the fake server answers with; identical for every connection.
#[derive(Clone)]
pub struct Fixture {
    pub sp_history: Vec<Value>,
    pub script_history: Vec<Value>,
    pub txs: HashMap<String, String>,
    /// `blockchain.scripthash.subscribe` replies with a JSON-RPC error.
    pub fail_scripthash_subscribe: bool,
    /// `blockchain.scripthash.get_history` replies with a JSON-RPC error.
    pub fail_get_history: bool,
}

/// Test-scenario knobs for [`run_scanner_opts`] (everything defaults to the
/// T1/T2 happy path: one funding output, no injected failures).
#[derive(Clone, Copy, Default)]
pub struct FixtureOpts {
    pub fail_scripthash_subscribe: bool,
    pub fail_get_history: bool,
    /// How many identical P2TR outputs the funding tx carries (T3 uses 2:
    /// two outpoints on the SAME script in one discovery).
    pub funding_outputs: usize,
}

/// One `TxTweak` entry for the SP-subscribe notification: `tweak_key` is a
/// compressed-hex string on the wire.
pub fn tweak_entry_hex(height: u32, txid: &bitcoin::Txid, tweak_hex: &str) -> Value {
    json!({
        "height": height,
        "tx_hash": txid.to_string(),
        "tweak_key": tweak_hex,
    })
}

pub fn confirmed_history_entry(txid: &bitcoin::Txid, height: u32) -> Value {
    json!({"tx_hash": txid.to_string(), "height": height})
}

/// Handles one JSON-RPC request; returns `Ok((result, optional trailing
/// notification))` or `Err(json-rpc error object)`. The SP notification is
/// delivered right after the subscribe response, as frigate does.
fn handle(
    fixture: &Fixture,
    method: &str,
    params: &Value,
) -> Result<(Value, Option<Value>), Value> {
    let refused = || {
        json!({
            "code": -1,
            "message": "refused by fixture",
        })
    };
    match method {
        "server.version" => Ok((json!(["FakeFrigate 0.1", "1.4.1"]), None)),
        "blockchain.headers.subscribe" => {
            Ok((json!({"hex": GENESIS_HEADER_HEX, "height": BLOCK_N}), None))
        }
        "blockchain.silentpayments.subscribe" => {
            let response = json!({
                "address": "sp1qfakefixtureaddress000000000000000000000000000000000000000",
                "labels": [0],
                "start_height": SCAN_START,
            });
            let notification = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.silentpayments.subscribe",
                "params": {
                    "subscription": response,
                    "progress": 1.0,
                    "history": fixture.sp_history,
                },
            });
            Ok((response, Some(notification)))
        }
        "blockchain.scripthash.subscribe" if fixture.fail_scripthash_subscribe => Err(refused()),
        "blockchain.scripthash.get_history" if fixture.fail_get_history => Err(refused()),
        "blockchain.scripthash.get_history" => Ok((json!(fixture.script_history), None)),
        "blockchain.transaction.get" => {
            let txid = params[0].as_str().unwrap_or_default().to_owned();
            match fixture.txs.get(&txid) {
                Some(hex) => Ok((json!(hex), None)),
                None => Ok((
                    json!({"code": -1, "message": format!("No such mempool or blockchain transaction: {txid}")}),
                    None,
                )),
            }
        }
        "blockchain.block.header" => Ok((json!(GENESIS_HEADER_HEX), None)),
        _ => Ok((Value::Null, None)),
    }
}

async fn serve(socket: TcpStream, fixture: Fixture) {
    let (reader, mut writer) = split(socket);
    let mut lines = BufReader::new(reader).lines();
    loop {
        let Ok(Some(line)) = lines.next_line().await else {
            return;
        };
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = request["id"].clone();
        let method = request["method"].as_str().unwrap_or_default().to_owned();
        let out = match handle(&fixture, &method, &request["params"]) {
            Ok((result, notification)) => {
                let mut out = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
                out.push('\n');
                if let Some(notification) = notification {
                    out.push_str(&notification.to_string());
                    out.push('\n');
                }
                out
            }
            Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string() + "\n",
        };
        if writer.write_all(out.as_bytes()).await.is_err() {
            return;
        }
        if writer.flush().await.is_err() {
            return;
        }
    }
}

/// Starts the fake server; returns its `127.0.0.1:port` URL.
pub async fn spawn_fake_server(fixture: Fixture) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let address = listener.local_addr().expect("bound address").to_string();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let fixture = fixture.clone();
            tokio::spawn(serve(socket, fixture));
        }
    });
    address
}

/// Drives the stream until `CaughtUp` (end of this notification's events) or
/// stream end; every poll is bounded by a timeout so a wedged scanner fails
/// the test instead of hanging it.
async fn collect_until_caught_up(stream: &mut frigate::FrigateStream) -> Vec<FrigateEvent> {
    let mut events = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(60), stream.next()).await {
            Ok(Some(event)) => {
                let caught_up = matches!(event, FrigateEvent::CaughtUp);
                events.push(event);
                if caught_up {
                    return events;
                }
            }
            Ok(None) => return events,
            Err(elapsed) => {
                panic!("timed out waiting for frigate events ({elapsed}); got {events:#?}")
            }
        }
    }
}

/// Common setup: fake server + scanner over it; returns the collected events
/// plus the funding tx's discovered outpoints (one per P2TR output).
async fn run_scanner_opts(
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
    opts: FixtureOpts,
) -> (Vec<FrigateEvent>, Vec<OutPoint>) {
    let funding_outputs = opts.funding_outputs.max(1);
    let funding_outputs_u32 =
        u32::try_from(funding_outputs).expect("funding output count fits u32");
    let (funding, _tweak) = funding_transaction_with_outputs(funding_outputs);
    let funding_txid = funding.compute_txid();
    let spending = spending_transaction(funding_txid);
    let outpoints: Vec<OutPoint> = (0..funding_outputs_u32)
        .map(|vout| OutPoint {
            txid: funding_txid,
            vout,
        })
        .collect();

    let mut txs = HashMap::new();
    txs.insert(
        funding_txid.to_string(),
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
        fail_scripthash_subscribe: opts.fail_scripthash_subscribe,
        fail_get_history: opts.fail_get_history,
    };
    let url = spawn_fake_server(fixture).await;

    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let sp_client =
        SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Bitcoin).expect("valid wallet");

    let scanner = FrigateScanner::new(url, scan_sk, sp_client.receiver(), None, HashMap::new())
        .await
        .expect("scanner connects to the fake server");
    let mut stream = scanner.start(Height::from_consensus(SCAN_START).expect("valid height"));

    (collect_until_caught_up(&mut stream).await, outpoints)
}

/// T1/T2 shape: one funding output, no injected server failures.
async fn run_scanner(
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
) -> (Vec<FrigateEvent>, OutPoint) {
    let (events, mut outpoints) =
        run_scanner_opts(sp_history, script_history, FixtureOpts::default()).await;
    (events, outpoints.swap_remove(0))
}

const fn tweak_hex() -> &'static str {
    EXPECTED_TWEAK_HEX
}

/// T1: same-block spend. The SP-subscribe history carries funding tx F at
/// block N; F's output script history already contains spending tx S in the
/// same block N. The stream must yield `Confirmed(F)` BEFORE `Spent(X)`
/// (X = F's outpoint), and `Spent(X)` exactly once.
#[tokio::test]
async fn t1_confirmed_reported_before_spent_for_same_block_spend() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let (events, outpoint) = run_scanner(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
    )
    .await;

    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, FrigateEvent::Confirmed(result)
                if result.discovered_outputs.contains_key(&outpoint))
        })
        .unwrap_or_else(|| {
            panic!("Confirmed for outpoint {outpoint} never reported; events: {events:#?}")
        });

    let spent_positions: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(
            |(_, event)| matches!(event, FrigateEvent::Spent(spent) if spent.contains(&outpoint)),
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
         but Spent came first (Spent at index {}, Confirmed at index {}); events: {events:#?}",
        spent_positions[0],
        confirmed_pos
    );
}

/// T2: confirm-during-subscribe. The SP-subscribe history reports funding tx
/// F in the mempool (height 0); by the time the scanner sweeps F's output
/// script, the history fetch shows F confirmed at height N (staged by the
/// fake server — deterministic, no timing race). The stream must yield
/// `Unconfirmed(F)` followed by `Confirmed(F)`.
#[tokio::test]
async fn t2_unconfirmed_followed_by_confirmed_when_tx_confirms_during_subscribe() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let (events, outpoint) = run_scanner(
        vec![tweak_entry_hex(0, &funding_txid, tweak_hex())],
        vec![confirmed_history_entry(&funding_txid, BLOCK_N)],
    )
    .await;

    let unconfirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, FrigateEvent::Unconfirmed { txid, .. } if *txid == funding_txid)
        })
        .unwrap_or_else(|| {
            panic!("Unconfirmed for funding tx {funding_txid} never reported; events: {events:#?}")
        });

    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, FrigateEvent::Confirmed(result)
                if result.discovered_outputs.contains_key(&outpoint))
        })
        .unwrap_or_else(|| {
            panic!(
                "Confirmed never reported for {funding_txid}: a tx confirmed between the \
                 subscribe response and the history sweep stays Unconfirmed forever \
                 (the sweep inspected it without emitting Confirmed); events: {events:#?}"
            )
        });

    assert!(
        unconfirmed_pos < confirmed_pos,
        "wrong event order: Unconfirmed must precede Confirmed \
         (Unconfirmed at index {unconfirmed_pos}, Confirmed at index {confirmed_pos}); \
         events: {events:#?}"
    );
}

/// T3: dual-outpoint same-script sweep. The funding tx pays TWICE to the same
/// taproot output key, so ONE discovery carries two outpoints on ONE script;
/// the script history shows exactly vout 0 spent. Contract: exactly ONE
/// `Spent` event, naming exactly {F:0}; the unspent sibling F:1 never appears
/// in any `Spent` and stays spendable.
#[tokio::test]
async fn t3_dual_outpoint_same_script_sweep_reports_only_the_spent_sibling() {
    let (funding, _tweak) = funding_transaction_with_outputs(2);
    let funding_txid = funding.compute_txid();
    let spending = spending_transaction(funding_txid);
    let spent_outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };
    let sibling_outpoint = OutPoint {
        txid: funding_txid,
        vout: 1,
    };

    let (events, _outpoints) = run_scanner_opts(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending.compute_txid(), BLOCK_N),
        ],
        FixtureOpts {
            funding_outputs: 2,
            ..FixtureOpts::default()
        },
    )
    .await;

    let confirmed = events
        .iter()
        .find_map(|event| match event {
            FrigateEvent::Confirmed(result) => Some(result),
            _ => None,
        })
        .expect("Confirmed reported for the funding tx");
    assert!(
        confirmed.discovered_outputs.contains_key(&spent_outpoint)
            && confirmed.discovered_outputs.contains_key(&sibling_outpoint),
        "fixture sanity: the discovery must carry BOTH same-script siblings; events: {events:#?}"
    );

    let spent_events: Vec<&HashSet<OutPoint>> = events
        .iter()
        .filter_map(|event| match event {
            FrigateEvent::Spent(spent) => Some(spent),
            _ => None,
        })
        .collect();
    assert_eq!(
        spent_events.len(),
        1,
        "exactly one Spent event expected; events: {events:#?}"
    );
    assert_eq!(
        spent_events[0],
        &HashSet::from([spent_outpoint]),
        "Spent must name exactly the spent sibling (not {sibling_outpoint}); events: {events:#?}"
    );
    assert!(
        !spent_events
            .iter()
            .any(|spent| spent.contains(&sibling_outpoint)),
        "the unspent sibling must never be reported spent; events: {events:#?}"
    );
}

/// T4: fatal subscribe failure. The fake server accepts the SP subscribe but
/// errors `blockchain.scripthash.subscribe` for the discovered script. The
/// pre-existing history is only reported in the subscribe response, so a
/// failed subscribe makes the script unrecoverable: the stream must terminate
/// with `Disconnected` naming the script (old code logged and continued,
/// leaving the stream up with a dead script).
#[tokio::test]
async fn t4_scripthash_subscribe_refusal_terminates_stream_with_disconnected() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let script_hash =
        ElectrumScriptHash::from(funding.output[0].script_pubkey.as_script()).to_string();

    let (events, _outpoints) = run_scanner_opts(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        FixtureOpts {
            fail_scripthash_subscribe: true,
            ..FixtureOpts::default()
        },
    )
    .await;

    let message = events
        .iter()
        .find_map(|event| match event {
            FrigateEvent::Disconnected(message) => Some(message.as_str()),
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

/// T5: fatal `get_history` failure. The fake server errors
/// `blockchain.scripthash.get_history` (deterministic error response rather
/// than a hang; the client's own retry/timeout budget then exhausts). A failed
/// sweep can never be repeated (no re-notify), so the stream must terminate
/// with `Disconnected` naming the script instead of silently returning an
/// empty sweep.
#[tokio::test]
async fn t5_get_history_failure_terminates_stream_with_disconnected() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let script_hash =
        ElectrumScriptHash::from(funding.output[0].script_pubkey.as_script()).to_string();

    let (events, _outpoints) = run_scanner_opts(
        vec![tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex())],
        vec![
            confirmed_history_entry(&funding_txid, BLOCK_N),
            confirmed_history_entry(&spending_transaction(funding_txid).compute_txid(), BLOCK_N),
        ],
        FixtureOpts {
            fail_get_history: true,
            ..FixtureOpts::default()
        },
    )
    .await;

    let message = events
        .iter()
        .find_map(|event| match event {
            FrigateEvent::Disconnected(message) => Some(message.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!("stream stayed up after get_history failure; events: {events:#?}")
        });
    assert!(
        message.contains("inspect history") && message.contains(&script_hash),
        "Disconnected must name the failed history inspection for {script_hash}; got: {message}"
    );
}
