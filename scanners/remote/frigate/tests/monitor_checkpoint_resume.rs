//! D4 checkpoint-hash verification on the frigate connect path (owner
//! unpark 2026-12-30). Contracts:
//!
//! * With a `BitcoindRpc` cross-check supplied, `FrigateMonitor::connect`
//!   attests the SUPPLIED checkpoint height's hash through the sanctioned
//!   bitcoind cross-check and refuses a mismatch as a loud `Consistency`
//!   fact — no monitor is returned, so no sweep can ever be armed from a
//!   wrong checkpoint (never a silent rescan from 0).
//! * Without a cross-check the wire cannot self-attest an arbitrary
//!   height's hash: connect does NOT claim verification (the
//!   `VerifiedTipWithHash` capability stays undeclared) — the known D4
//!   limitation, never a silent skip documented as verification.
//!
//! The fake electrum streaming server fixture is included verbatim from
//! `event_order.rs` (`#[path]`), so this suite pins the same wire shapes.

#[path = "event_order.rs"]
mod fixture;

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{BlockHash, Network};
use fixture::{Fixture, SCAN_PRIV_KEY_HEX, SPEND_PRIV_KEY_HEX, hex_decode, spawn_fake_server};
use frigate::FrigateMonitor;
use frigate::attest::BitcoindRpc;
use serde_json::Value;
use silentpayments::receiving::{Label, Receiver as SpReceiver};
use silentpayments::{Network as SpNetwork, SpVersion};
use spdk_core::monitor::{Capability, ChainError, ChainMonitor as _};

fn hash(byte: u8) -> BlockHash {
    BlockHash::from_byte_array([byte; 32])
}

fn h(n: u32) -> Height {
    Height::from_consensus(n).expect("valid height")
}

/// Deterministic fixture scan secret + silentpayments receiver.
fn wallet() -> (SecretKey, SpReceiver) {
    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let secp = Secp256k1::signing_only();
    let receiver = SpReceiver::new(
        SpVersion::ZERO,
        scan_sk.public_key(&secp),
        spend_sk.public_key(&secp),
        Label::new(scan_sk, 0),
        SpNetwork::Mainnet,
    )
    .expect("valid receiver");
    (scan_sk, receiver)
}

/// A minimal fake bitcoind JSON-RPC server: answers `getblockhash` from a
/// canned height→hash map (unknown heights get a bitcoind -8 error) and
/// records every requested height.
struct FakeBitcoind {
    url: String,
    requested: Arc<Mutex<Vec<u32>>>,
}

impl FakeBitcoind {
    fn spawn(canned: HashMap<u32, BlockHash>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let requested = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requested);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                let canned = canned.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut pending: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 8192];
                    // Keep-alive safe: read until each request's full body
                    // (per Content-Length) has arrived, then answer it.
                    loop {
                        let Ok(read) = stream.read(&mut tmp) else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&tmp[..read]);
                        while let Some(header_end) =
                            pending.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let headers =
                                String::from_utf8_lossy(&pending[..header_end]).to_lowercase();
                            let content_length: usize = headers
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|len| len.trim().parse().ok())
                                .unwrap_or(0);
                            let total = header_end + 4 + content_length;
                            if pending.len() < total {
                                break;
                            }
                            let body = String::from_utf8_lossy(&pending[header_end + 4..total]);
                            let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                            let height =
                                u32::try_from(request["params"][0].as_u64().unwrap_or_default())
                                    .unwrap_or(0);
                            let id = request["id"].clone();
                            pending.drain(..total);
                            seen.lock().expect("lock").push(height);
                            let payload = match canned.get(&height) {
                                Some(block_hash) => serde_json::json!({
                                    "jsonrpc": "1.0",
                                    "id": id,
                                    "result": block_hash.to_string(),
                                    "error": Value::Null,
                                }),
                                None => serde_json::json!({
                                    "jsonrpc": "1.0",
                                    "id": id,
                                    "result": Value::Null,
                                    "error": {"code": -8, "message": "Block height out of range"},
                                }),
                            };
                            let payload = payload.to_string();
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                                payload.len(),
                            );
                            if stream.write_all(response.as_bytes()).is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            requested,
        }
    }

    fn requested_heights(&self) -> Vec<u32> {
        self.requested.lock().expect("lock").clone()
    }
}

/// Empty wire fixture: the fake frigate serves the handshake plus the
/// identity probe's `blockchain.block.header` (the mainnet genesis header
/// at any height) and nothing else — these tests stop at connect.
fn empty_fixture() -> Fixture {
    Fixture {
        sp_history: vec![],
        script_history: vec![],
        txs: HashMap::new(),
        fail_scripthash_subscribe: false,
        fail_get_history: false,
    }
}

/// The fake bitcoind canned map the identity probe passes against: genesis
/// (the probe's public-network identity proof) and height 1 (the wire
/// serves the mainnet genesis header at every height, so height 1 agrees
/// with the genesis hash).
fn probe_canned() -> HashMap<u32, BlockHash> {
    let genesis = genesis_block(Network::Bitcoin).block_hash();
    HashMap::from([(0, genesis), (1, genesis)])
}

/// D4: with a cross-check supplied, connect attests the SUPPLIED checkpoint
/// height through bitcoind. A matching hash resumes.
#[tokio::test]
async fn connect_with_cross_check_attests_the_supplied_checkpoint_height() {
    let wire = spawn_fake_server(empty_fixture()).await;
    let mut canned = probe_canned();
    canned.insert(8, hash(8));
    let bitcoind = FakeBitcoind::spawn(canned);
    let rpc = BitcoindRpc::new(&bitcoind.url, "user", "pass");
    let (scan_sk, receiver) = wallet();

    let monitor = FrigateMonitor::connect(
        wire,
        scan_sk,
        receiver,
        None,
        Vec::new(),
        (h(8), hash(8)),
        Network::Bitcoin,
        Some(&rpc),
    )
    .await
    .expect("a matching checkpoint hash resumes");

    assert!(
        monitor.capabilities().has(Capability::VerifiedTipWithHash),
        "the attested connect declares VerifiedTipWithHash"
    );
    assert!(
        bitcoind.requested_heights().contains(&8),
        "the SUPPLIED checkpoint height is attested through bitcoind, got {:?}",
        bitcoind.requested_heights()
    );
}

/// D4: a supplied checkpoint hash that disagrees with the bitcoind
/// attestation at its height is a loud `Consistency` fact — connect
/// refuses, no monitor is returned, no sweep can be armed from the wrong
/// checkpoint (never a silent rescan from 0).
#[tokio::test]
async fn connect_with_cross_check_refuses_a_mismatched_checkpoint_hash() {
    let wire = spawn_fake_server(empty_fixture()).await;
    let mut canned = probe_canned();
    canned.insert(8, hash(8)); // bitcoind attests hash(8) at height 8 …
    let bitcoind = FakeBitcoind::spawn(canned);
    let rpc = BitcoindRpc::new(&bitcoind.url, "user", "pass");
    let (scan_sk, receiver) = wallet();

    let Err(err) = FrigateMonitor::connect(
        wire,
        scan_sk,
        receiver,
        None,
        Vec::new(),
        (h(8), hash(9)), // … but the consumer supplies hash(9)
        Network::Bitcoin,
        Some(&rpc),
    )
    .await
    else {
        panic!("a mismatched checkpoint hash must refuse the connect");
    };

    assert!(
        matches!(err, ChainError::Consistency { .. }),
        "mismatch is a Consistency fact, got {err:?}"
    );
    assert!(
        bitcoind.requested_heights().contains(&8),
        "the attestation ran at the supplied checkpoint height, got {:?}",
        bitcoind.requested_heights()
    );
}

/// D4 gap: without a cross-check the wire cannot self-attest an arbitrary
/// height's hash — connect must NOT pretend it verified the supplied hash:
/// the wrong-hash checkpoint still binds (resume works) and the
/// `VerifiedTipWithHash` capability stays undeclared.
#[tokio::test]
async fn connect_without_cross_check_does_not_claim_checkpoint_verification() {
    let wire = spawn_fake_server(empty_fixture()).await;
    let (scan_sk, receiver) = wallet();

    let monitor = FrigateMonitor::connect(
        wire,
        scan_sk,
        receiver,
        None,
        Vec::new(),
        (h(8), hash(9)),
        Network::Bitcoin,
        None,
    )
    .await
    .expect("without a cross-check connect binds (the D4 gap stays open)");

    assert!(
        !monitor.capabilities().has(Capability::VerifiedTipWithHash),
        "the un-attested connect must not declare VerifiedTipWithHash"
    );
}

/// CM-R2: a cross-check bitcoind that is BELOW the supplied checkpoint
/// height answers `getblockhash(checkpoint)` with bitcoind -8 ("Block
/// height out of range"). At an arbitrary checkpoint height that means the
/// node is behind or pruned — a retryable fetch failure, NOT a consistency
/// fact: the dsh-N6 ruling that -8 is consistency was made for the height-1
/// identity probe (where the node is expected to have height 1), not for
/// the checkpoint attestation at arbitrary heights. Classifying it as
/// `Consistency` made a merely-lagging node permanently refuse connect,
/// indistinguishable from a genuinely wrong checkpoint.
#[tokio::test]
async fn connect_with_cross_check_bitcoind_below_checkpoint_height_is_retryable() {
    let wire = spawn_fake_server(empty_fixture()).await;
    // Only the identity probe's heights are canned: bitcoind answers -8 at
    // the checkpoint height, exactly as a lagging or pruned node does.
    let bitcoind = FakeBitcoind::spawn(probe_canned());
    let rpc = BitcoindRpc::new(&bitcoind.url, "user", "pass");
    let (scan_sk, receiver) = wallet();

    let Err(err) = FrigateMonitor::connect(
        wire,
        scan_sk,
        receiver,
        None,
        Vec::new(),
        (h(8), hash(8)),
        Network::Bitcoin,
        Some(&rpc),
    )
    .await
    else {
        panic!("a bitcoind below the checkpoint height must refuse the connect");
    };

    assert!(
        matches!(err, ChainError::FetchFailed { .. }),
        "bitcoind -8 at the checkpoint height is a retryable FetchFailed, got {err:?}"
    );
    if let ChainError::FetchFailed { detail } = &err {
        assert!(
            detail.contains("getblockhash(8)"),
            "the out-of-range height is in the detail, got: {detail}"
        );
    }
    assert!(
        bitcoind.requested_heights().contains(&8),
        "the attestation ran at the supplied checkpoint height, got {:?}",
        bitcoind.requested_heights()
    );
}
