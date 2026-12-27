#![expect(deprecated)] // D-B: exercises the deprecated scanner surface until Dana migrates
//! Transaction-fetch recovery tests for the frigate scanner.
//!
//! F-rev1214: a `get_transaction` that exhausts the client's request retries
//! inside `discover()` is skipped with only a `warn!` — the silent-payments
//! path never retries it in-run (`on_silent_payments` hits `else { continue }`
//! on `Ok(None)`), and the broken-connection budget counts only CONSECUTIVE
//! failures (`client.rs` resets the counter on every successful fetch), so an
//! intermittently failing server never crosses it. Confirmed outputs drop
//! silently forever: no event, no `Disconnected`, no retry.
//!
//! Two consumer-visible contracts are pinned (both currently FAIL):
//!
//! * T6 — a skipped fetch is re-requested in-run. The first
//!   `blockchain.transaction.get` CALL for the funding tx fails (all 3
//!   in-call attempts), later calls succeed. Contract: the stream still
//!   yields `Confirmed(F)` (before `CaughtUp`).
//! * T7 — intermittent fetch failures eventually break the connection. Every
//!   OTHER history entry fails all its fetch attempts, interleaved with
//!   successful ones, so the consecutive counter never rises above 1. After
//!   11 cumulative failures the connection must be treated as broken:
//!   `Disconnected` instead of a silent partial scan.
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
pub const INPUT_PUB_KEY_SUM_HEX: &str =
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
pub const SCAN_START: u32 = 799_000;

/// Well-known mainnet genesis header (80 bytes) — the client only parses it
/// and derives a hash; no proof-of-work is checked client-side.
const GENESIS_HEADER_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

/// Per-request attempts the client makes before a call fails
/// (`backend_frigate`'s `REQUEST_ATTEMPTS`); failing this many requests for a
/// txid exhausts exactly one `get_transaction` call.
pub const REQUEST_ATTEMPTS: u32 = 3;

/// A block header at `BLOCK_N + 1` whose parent is the fixture's
/// well-known genesis header (CM-FIX grok F6): pushed as a header
/// notification after the silent-payments subscribe response, it drives the
/// header leg one block past the history height, so a scenario can observe
/// what header-leg checkpoint commits do about a still-queued fetch.
pub fn advanced_header_hex() -> String {
    let genesis: bitcoin::block::Header =
        bitcoin::consensus::deserialize(&hex_decode(GENESIS_HEADER_HEX))
            .expect("well-known genesis header parses");
    let advanced = bitcoin::block::Header {
        prev_blockhash: genesis.block_hash(),
        ..genesis
    };
    hex_encode(&consensus_serialize(&advanced))
}

/// The `blockchain.headers.subscribe` notification params for `hex` at
/// `height` (see [`Fixture::header_push`]).
pub fn header_notification(hex: &str, height: u32) -> Value {
    json!({"hex": hex, "height": height})
}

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
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(spk_bytes),
        }],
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

/// A filler transaction that scans as NOT ours (no silent-payment output).
/// `i` only varies the value, giving each filler a distinct txid.
pub fn filler_transaction(i: u64) -> Transaction {
    Transaction {
        version: Version::non_standard(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: VIN_TXIDS
                    [usize::try_from(i).expect("filler index fits usize") % VIN_TXIDS.len()]
                .parse()
                .expect("valid txid constant"),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(u32::try_from(i).expect("filler index fits u32")),
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(i),
            script_pubkey: ScriptBuf::new_op_return([0u8]),
        }],
    }
}

/// A txid that is not in the fixture's tx map: distinct, well-formed hex.
fn failing_txid(i: u64) -> bitcoin::Txid {
    format!("{i:062x}{i:02x}").parse().expect("valid txid hex")
}

/// Everything the fake server answers with; identical for every connection.
#[derive(Clone)]
pub struct Fixture {
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
    txs: HashMap<String, String>,
    /// Txid → how many `blockchain.transaction.get` REQUESTS fail before the
    /// tx is served. `REQUEST_ATTEMPTS` failures exhaust exactly one call.
    fail_gettx_requests: HashMap<String, u32>,
    /// Txids whose `blockchain.transaction.get` requests fail ALWAYS.
    fail_gettx_always: HashSet<String>,
    /// Raw JSON-RPC notifications pushed right after the silent-payments
    /// subscribe response on EVERY connection (CM-FIX grok F6): lets a
    /// scenario drive the header leg past the history height.
    header_push: Vec<Value>,
}

/// Test-scenario knobs for [`run_scanner_opts`].
#[derive(Clone, Default)]
pub struct FixtureOpts {
    pub fail_gettx_requests: HashMap<String, u32>,
    pub fail_gettx_always: HashSet<String>,
    /// Extra transactions the server serves on `blockchain.transaction.get`.
    pub extra_txs: Vec<Transaction>,
    /// Notifications pushed right after the silent-payments subscribe
    /// response (see [`Fixture::header_push`]).
    pub header_push: Vec<Value>,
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
        "blockchain.scripthash.get_history" => Ok((json!(fixture.script_history), None)),
        "blockchain.transaction.get" => {
            let txid = params[0].as_str().unwrap_or_default().to_owned();
            match fixture.txs.get(&txid) {
                Some(hex) => Ok((json!(hex), None)),
                None => Err(refused()),
            }
        }
        "blockchain.block.header" => Ok((json!(GENESIS_HEADER_HEX), None)),
        _ => Ok((Value::Null, None)),
    }
}

async fn serve(socket: TcpStream, fixture: Fixture) {
    let (reader, mut writer) = split(socket);
    let mut lines = BufReader::new(reader).lines();
    let mut gettx_requests: HashMap<String, u32> = HashMap::new();
    loop {
        let Ok(Some(line)) = lines.next_line().await else {
            return;
        };
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = request["id"].clone();
        let method = request["method"].as_str().unwrap_or_default().to_owned();

        // Injected gettx failures: stateful so the FIRST call (all
        // REQUEST_ATTEMPTS requests) fails while later calls succeed.
        if method == "blockchain.transaction.get" {
            let txid = request["params"][0].as_str().unwrap_or_default().to_owned();
            if !fixture.fail_gettx_always.contains(&txid)
                && let Some(&budget) = fixture.fail_gettx_requests.get(&txid)
            {
                let count = gettx_requests.entry(txid.clone()).or_default();
                *count += 1;
                if *count <= budget {
                    let out = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -1, "message": "refused by fixture (transient)"},
                    })
                    .to_string()
                        + "\n";
                    if writer.write_all(out.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = writer.flush().await;
                    continue;
                }
            }
        }

        let is_sp_subscribe = method == "blockchain.silentpayments.subscribe";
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
        // CM-FIX grok F6: scenario-pushed notifications (header leg) ride
        // right after the silent-payments subscribe response, so a header
        // notification is already queued while the sweep folds the history.
        if is_sp_subscribe {
            for notification in &fixture.header_push {
                // Electrum wire shape: notification params are a one-element
                // positional array; the client's derived deserializer maps
                // element 0 onto `HeaderNotification::param_0`.
                let out = json!({
                    "jsonrpc": "2.0",
                    "method": "blockchain.headers.subscribe",
                    "params": [notification],
                })
                .to_string()
                    + "\n";
                if writer.write_all(out.as_bytes()).await.is_err() {
                    return;
                }
            }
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
/// the test instead of hanging it. After `Disconnected` no further events
/// follow, so the same collector covers the disconnect case.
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

/// Common setup: fake server + scanner over it; returns the collected events.
async fn run_scanner_opts(
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
    opts: FixtureOpts,
) -> Vec<FrigateEvent> {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();

    let mut txs = HashMap::new();
    txs.insert(
        funding_txid.to_string(),
        hex_encode(&consensus_serialize(&funding)),
    );
    for extra in &opts.extra_txs {
        txs.insert(
            extra.compute_txid().to_string(),
            hex_encode(&consensus_serialize(extra)),
        );
    }

    let fixture = Fixture {
        sp_history,
        script_history,
        txs,
        fail_gettx_requests: opts.fail_gettx_requests,
        fail_gettx_always: opts.fail_gettx_always,
        header_push: opts.header_push,
    };
    let _ = env_logger::try_init();
    let url = spawn_fake_server(fixture).await;

    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let sp_client =
        SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Bitcoin).expect("valid wallet");

    let scanner = FrigateScanner::new(url, scan_sk, sp_client.receiver(), None, HashMap::new())
        .await
        .expect("scanner connects to the fake server");
    let mut stream = scanner.start(Height::from_consensus(SCAN_START).expect("valid height"));

    collect_until_caught_up(&mut stream).await
}

pub const fn tweak_hex() -> &'static str {
    EXPECTED_TWEAK_HEX
}

/// Build a [`Fixture`] from scenario parts — shared with the unified-monitor
/// port of t6/t7 in `monitor_tx_fetch_recovery.rs`.
pub fn build_fixture(
    sp_history: Vec<Value>,
    script_history: Vec<Value>,
    txs: HashMap<String, String>,
    opts: FixtureOpts,
) -> Fixture {
    Fixture {
        sp_history,
        script_history,
        txs,
        fail_gettx_requests: opts.fail_gettx_requests,
        fail_gettx_always: opts.fail_gettx_always,
        header_push: opts.header_push,
    }
}

/// T6: a skipped tx fetch is re-requested in-run. The SP-subscribe history
/// carries the funding tx F confirmed at block N; the FIRST
/// `blockchain.transaction.get` call for F fails (all in-call attempts), later
/// calls succeed. Contract: the stream still yields `Confirmed(F)` for F's
/// outpoint, before `CaughtUp`. A single skipped fetch must never drop a
/// confirmed output silently.
#[tokio::test]
async fn t6_skipped_tx_fetch_is_retried_in_run() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();
    let outpoint = OutPoint {
        txid: funding_txid,
        vout: 0,
    };

    let mut fail_gettx_requests = HashMap::new();
    fail_gettx_requests.insert(funding_txid.to_string(), REQUEST_ATTEMPTS);

    let events = run_scanner_opts(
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
            matches!(event, FrigateEvent::Confirmed(result)
                if result.discovered_outputs.contains_key(&outpoint))
        })
        .unwrap_or_else(|| {
            panic!(
                "Confirmed for outpoint {outpoint} never reported: the first fetch call failed \
                 below the broken-connection budget and was skipped without an in-run retry; \
                 events: {events:#?}"
            )
        });

    let caught_up_pos = events
        .iter()
        .position(|event| matches!(event, FrigateEvent::CaughtUp))
        .expect("CaughtUp always emitted");
    assert!(
        confirmed_pos < caught_up_pos,
        "Confirmed must precede CaughtUp (recovered in-run); events: {events:#?}"
    );
}

/// T7: intermittent fetch failures eventually break the connection. Every
/// OTHER confirmed history entry is a tx the server always refuses;
/// interleaved with fetching txids, so a CONSECUTIVE-failure counter never
/// rises above 1 and the old logic kept the stream alive while silently
/// dropping every refused output. After 11 cumulative failed fetch calls the
/// connection must be treated as broken: `Disconnected` instead of a silent
/// partial scan.
#[tokio::test]
async fn t7_intermittent_fetch_failures_eventually_disconnect() {
    let (funding, _tweak) = funding_transaction();
    let funding_txid = funding.compute_txid();

    // 11 always-failing txids, each interleaved with a fetchable filler tx.
    let failing: Vec<bitcoin::Txid> = (1..=11).map(failing_txid).collect();
    let mut sp_history = Vec::new();
    sp_history.push(tweak_entry_hex(BLOCK_N, &funding_txid, tweak_hex()));
    let mut extra_txs = Vec::new();
    for (i, txid) in failing.iter().enumerate() {
        let filler = filler_transaction(i as u64 + 1);
        extra_txs.push(filler.clone());
        sp_history.push(tweak_entry_hex(BLOCK_N, txid, INPUT_PUB_KEY_SUM_HEX));
        // SP history entries are TxTweaks and MUST carry a tweak_key; the
        // filler's tweak scans to nothing because the filler tx has no
        // silent-payment output.
        sp_history.push(tweak_entry_hex(
            BLOCK_N,
            &filler.compute_txid(),
            INPUT_PUB_KEY_SUM_HEX,
        ));
    }

    let events = run_scanner_opts(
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
            FrigateEvent::Disconnected(message) => Some(message.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "stream stayed up through intermittent fetch failures: a consecutive-only \
                 failure budget never trips on a flaky server, so outputs were dropped \
                 silently; events: {events:#?}"
            )
        });

    // The scan must not trip prematurely: the fetchable funding tx (first
    // history entry) was fully delivered before the budget tripped.
    let confirmed_pos = events
        .iter()
        .position(|event| {
            matches!(event, FrigateEvent::Confirmed(result)
            if result.discovered_outputs.contains_key(&OutPoint {
                txid: funding_txid,
                vout: 0,
            }))
        })
        .expect("fetchable txs must still be delivered before the disconnect");
    let disconnected_pos = events
        .iter()
        .position(|event| matches!(event, FrigateEvent::Disconnected(_)))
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
