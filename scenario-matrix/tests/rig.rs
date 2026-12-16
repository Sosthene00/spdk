//! RIG LEG (t_66c5e83d) — the scenario matrix wired to the REAL regtest
//! services on the code host: frigate-regtest `127.0.0.1:50003` (LONG-LIVED —
//! never restarted, judged by journal indexing lines; :50002 serves the
//! same instance), bitcoind-regtest
//! `127.0.0.1:18443` JSON-RPC (the ONLY tip authority), electrs-regtest
//! `:60401` (frigate's upstream), blindbit-regtest `:8001`.
//!
//! Scenarios whose failure modes are staged deterministically in fixtures
//! (scripted rewrites, dropped pushes, forked chains, stale-index residue)
//! have no honest rig equivalent on a shared long-lived rig: corrupting the
//! live index or restarting frigate-regtest is forbidden by the lane rig
//! rules. Those stay fixture-only (S1–S5, S9–S11, S13, S14b). The scenarios
//! below are the ones the rig can serve with REAL chain data:
//!
//! | rig test | matrix scenario | what the rig adds |
//! |---|---|---|
//! | `rig_s14_crosscheck_declares_verified_tip` | S14 | real frigate wire `get_block_header(1)` vs real bitcoind `getblockhash(1)` attestation |
//! | `rig_s14c_without_crosscheck_capability_undeclared` | S14c | real frigate connect, capability gating |
//! | `rig_blindbit_tip_and_hash1_agree_with_bitcoind` | S5/S6 | live blindbit tip + hash@1 attestation vs the RPC authority |
//! | `rig_s7_startup_sweep_confirms_real_payment` | S7 | startup sweep over a REAL funded silent payment mined into the live chain |
//! | `rig_s8_mempool_candidate_graduates_on_mining` | S8 + S12 property | mempool candidate never confirms pre-mining; pull-is-truth re-sweep graduates it after mining |
//!
//! Every test is `#[ignore]`d so `cargo test --workspace` never touches the
//! rig. Run explicitly ON the code host:
//!
//! ```sh
//! cargo test -p scenario-matrix --test rig -- --ignored --nocapture
//! ```

use std::process::Command;
use std::time::{Duration, Instant};

use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{BlockHash, Network, Txid};
use frigate::BitcoindRpc;
use futures::{Stream, StreamExt as _};
use silentpayments::SpVersion;
use silentpayments::receiving::{Label, Receiver};
use spdk_core::monitor::{Capability, ChainMonitor as _, MonitorEvent};

/// Scanner-internal progress on stderr (the frigate leg is judged by journal
/// indexing lines client-side too).
struct RigLogger;
impl log::Log for RigLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Debug
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("[scan] {}", record.args());
        }
    }
    fn flush(&self) {}
}

static INIT: std::sync::Once = std::sync::Once::new();
static RIG_LOGGER: RigLogger = RigLogger;
fn init_log() {
    INIT.call_once(|| {
        let _ = log::set_logger(&RIG_LOGGER);
        log::set_max_level(log::LevelFilter::Debug);
    });
}

const BITCOIND_RPC: &str = "http://127.0.0.1:18443";
const FRIGATE_ADDR: &str = "127.0.0.1:50003";
const BLINDBIT_URL: &str = "http://127.0.0.1:8001";
const SPPAY: &str = "/home/hermes/tools/sp-pay/target/release/sp-pay";
const BITCOIND_CONF: &str = "/home/hermes/regtest-frigate/bitcoind/bitcoin.conf";

/// Liveness bound for a single event wait. The real sweep crosses live
/// blocks; a wedged backend must fail the test, not hang it.
const LIVE: Duration = Duration::from_secs(180);

fn height(h: u32) -> Height {
    Height::from_consensus(h).expect("valid height")
}

fn rpc_creds() -> (String, String) {
    let conf = std::fs::read_to_string(BITCOIND_CONF).expect("read bitcoind conf");
    let mut user = String::new();
    let mut pass = String::new();
    for line in conf.lines() {
        if let Some(v) = line.strip_prefix("rpcuser=") {
            user = v.trim().to_owned();
        }
        if let Some(v) = line.strip_prefix("rpcpassword=") {
            pass = v.trim().to_owned();
        }
    }
    assert!(!user.is_empty() && !pass.is_empty(), "rpcuser/rpcpassword missing");
    (user, pass)
}

/// One bitcoind JSON-RPC call via curl (the rig test host has curl; the crate
/// itself stays std-only on this surface). Panics on an RPC error result.
fn btc_rpc(user: &str, pass: &str, method: &str, params: &str, wallet: bool) -> serde_json::Value {
    let url = if wallet {
        format!("{BITCOIND_RPC}/wallet/miner")
    } else {
        BITCOIND_RPC.to_owned()
    };
    let body = format!(
        "{{\"jsonrpc\":\"1.0\",\"id\":\"rig\",\"method\":\"{method}\",\"params\":{params}}}"
    );
    let out = Command::new("curl")
        .args([
            "-s",
            "--user",
            &format!("{user}:{pass}"),
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            &url,
        ])
        .output()
        .expect("curl available on the code host");
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("rpc {method}: {e}"));
    if v.get("error").map_or(false, |e| !e.is_null()) {
        panic!("rpc {method} failed: {v}");
    }
    v["result"].clone()
}

fn btc_tip(user: &str, pass: &str) -> u32 {
    btc_rpc(user, pass, "getblockchaininfo", "[]", false)["blocks"]
        .as_u64()
        .expect("blocks field") as u32
}

fn btc_hash(user: &str, pass: &str, h: u32) -> BlockHash {
    btc_rpc(user, pass, "getblockhash", &format!("[{h}]"), false)
        .as_str()
        .expect("blockhash string")
        .parse()
        .expect("valid block hash")
}

fn mine_one(user: &str, pass: &str) {
    let addr = btc_rpc(user, pass, "getnewaddress", "[\"rig-leg\"]", true)
        .as_str()
        .expect("address string")
        .to_owned();
    btc_rpc(user, pass, "generatetoaddress", &format!("[1,\"{addr}\"]"), false);
}

/// Poll the RPC until `txid` has a block; returns (confirming height, hash).
fn wait_confirmed(
    user: &str,
    pass: &str,
    txid: &Txid,
    deadline: Instant,
) -> (u32, BlockHash) {
    loop {
        let r = btc_rpc(user, pass, "getrawtransaction", &format!("[\"{txid}\",true]"), false);
        if let Some(bh) = r.get("blockhash").and_then(|b| b.as_str()) {
            let hash: BlockHash = bh.parse().expect("valid block hash");
            let info = btc_rpc(user, pass, "getblock", &format!("[\"{bh}\"]"), false);
            let h = info["height"].as_u64().expect("block height") as u32;
            return (h, hash);
        }
        assert!(Instant::now() < deadline, "tx {txid} never confirmed");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Fund `addr` from the miner wallet via the rig's sp-pay helper.
fn sp_pay(addr: &str, amount: &str) -> Txid {
    let out = Command::new(SPPAY)
        .args([addr, amount])
        .output()
        .expect("sp-pay binary present (rig facts)");
    assert!(
        out.status.success(),
        "sp-pay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("sp-pay prints the funding txid")
}

/// Fixed rig keys (same material as the fixture `wallet()`), regtest.
fn rig_receiver() -> (SecretKey, Receiver) {
    let secp = Secp256k1::new();
    let b_scan = SecretKey::from_slice(&[7u8; 32]).expect("sk");
    let b_spend = SecretKey::from_slice(&[9u8; 32]).expect("sk");
    let receiver = Receiver::new(
        SpVersion::ZERO,
        b_scan.public_key(&secp),
        b_spend.public_key(&secp),
        Label::new(b_scan, 0),
        silentpayments::Network::Regtest,
    )
    .expect("receiver");
    (b_scan, receiver)
}

fn rig_address(receiver: &Receiver) -> String {
    receiver.change_code().into()
}

/// A REAL checkpoint below `h`, attested by the only tip authority.
fn real_checkpoint(user: &str, pass: &str, h: u32) -> (Height, BlockHash) {
    if h == 0 {
        (height(0), genesis_block(Network::Regtest).block_hash())
    } else {
        (height(h), btc_hash(user, pass, h))
    }
}

/// Next behavioral event (D1 `Extension` provenance facts skipped), `None`
/// on liveness timeout or stream end.
async fn next_event(
    rx: &mut std::pin::Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>,
    live: Duration,
) -> Option<MonitorEvent> {
    loop {
        let event = tokio::time::timeout(live, rx.next()).await.ok()??;
        if !matches!(event, MonitorEvent::Extension(_)) {
            return Some(event);
        }
    }
}

/// S14 on the real rig — bitcoind-RPC-backed hash attestation. The wire's
/// own `get_block_header(1)` from the LIVE frigate-regtest must agree with
/// the LIVE bitcoind's `getblockhash(1)` or the connect refuses (fail-fast,
/// D4); on agreement `verified_tip_with_hash` is declared.
#[tokio::test]
#[ignore = "rig leg: needs the live regtest services on the code host"]
async fn rig_s14_crosscheck_declares_verified_tip() {
    let (user, pass) = rpc_creds();
    let rpc = BitcoindRpc::new(BITCOIND_RPC, &user, &pass);
    let (b_scan, receiver) = rig_receiver();

    let monitor = frigate::FrigateMonitor::connect(
        FRIGATE_ADDR.to_owned(),
        b_scan,
        receiver,
        None,
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        Some(&rpc),
    )
    .await
    .expect("live rig attestation must agree (same chain)");

    assert!(
        monitor.capabilities().verified_tip_with_hash,
        "attested connect against the live rig must declare verified_tip_with_hash"
    );
    assert!(
        monitor
            .capabilities()
            .requires(Capability::VerifiedTipWithHash)
            .is_ok(),
        "the declared capability must be requestable"
    );
}

/// S14c on the real rig — without a supplied cross-check the live frigate
/// connect succeeds but keeps `verified_tip_with_hash` undeclared.
#[tokio::test]
#[ignore = "rig leg: needs the live regtest services on the code host"]
async fn rig_s14c_without_crosscheck_capability_undeclared() {
    let (b_scan, receiver) = rig_receiver();

    let monitor = frigate::FrigateMonitor::connect(
        FRIGATE_ADDR.to_owned(),
        b_scan,
        receiver,
        None,
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect without cross-check must succeed");

    assert!(
        !monitor.capabilities().verified_tip_with_hash,
        "the wire cannot self-attest: capability stays undeclared"
    );
}

/// S5/S6 rig leg — the LIVE blindbit-regtest serves the SAME chain as the
/// RPC tip authority: tip equality and a hash@1 attestation from the data
/// path (`filter_new_utxos(1)`) that agrees with `getblockhash(1)`.
#[tokio::test]
#[ignore = "rig leg: needs the live regtest services on the code host"]
async fn rig_blindbit_tip_and_hash1_agree_with_bitcoind() {
    let (user, pass) = rpc_creds();
    let client = backend_blindbit_v1::BlindbitClient::new(BLINDBIT_URL).expect("client");

    let btc_before = btc_tip(&user, &pass);
    let bb_tip = client.block_height().await.expect("blindbit tip");
    let btc_after = btc_tip(&user, &pass);
    let bb = bb_tip.to_consensus_u32();
    assert!(
        bb == btc_before || bb == btc_after,
        "blindbit tip {bb} must equal the bitcoind tip (authority: {btc_before}..{btc_after})"
    );

    let filter = client
        .filter_new_utxos(height(1))
        .await
        .expect("height-1 filter on the live oracle");
    assert_eq!(
        filter.block_hash,
        btc_hash(&user, &pass, 1),
        "hash@1 attested in the blindbit data path must agree with bitcoind"
    );
}

/// S7 on the real rig — startup sweep over a REAL funded silent payment:
/// the payment is broadcast, mined into the live chain, and the monitor
/// (real checkpoint, attested connect) sweeps it from the live frigate and
/// reports `Confirmed` with the block hash bitcoind attests.
#[tokio::test]
#[ignore = "rig leg: needs the live regtest services on the code host"]
async fn rig_s7_startup_sweep_confirms_real_payment() {
    init_log();
    let (user, pass) = rpc_creds();
    let rpc = BitcoindRpc::new(BITCOIND_RPC, &user, &pass);
    let (b_scan, receiver) = rig_receiver();
    let addr = rig_address(&receiver);

    let txid = sp_pay(&addr, "0.0005");
    mine_one(&user, &pass);
    let deadline = Instant::now() + Duration::from_secs(240);
    let (conf_h, conf_hash) = wait_confirmed(&user, &pass, &txid, deadline);
    eprintln!("[rig] funding tx {txid} confirmed at {conf_h} ({conf_hash})");

    // Real checkpoint a few blocks below the confirmation block.
    let ckpt_h = conf_h.saturating_sub(5);
    let (ckpt_h, ckpt_hash) = real_checkpoint(&user, &pass, ckpt_h);
    eprintln!("[rig] checkpoint {ckpt_h} ({ckpt_hash}), sweeping to {conf_h}");

    let mut monitor = frigate::FrigateMonitor::connect(
        FRIGATE_ADDR.to_owned(),
        b_scan,
        receiver,
        None,
        (ckpt_h, ckpt_hash),
        Network::Regtest,
        Some(&rpc),
    )
    .await
    .expect("attested connect");
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after sweep");

    let deadline = Instant::now() + LIVE;
    loop {
        let ev = next_event(&mut events, LIVE)
            .await
            .expect("Confirmed event must arrive (liveness)");
        match ev {
            MonitorEvent::Confirmed(c) => {
                assert_eq!(c.txid, txid, "the funded payment is confirmed");
                assert_eq!(
                    c.block_hash,
                    Some(conf_hash),
                    "confirmation carries the block hash bitcoind attests"
                );
                break;
            }
            MonitorEvent::Disconnected(e) => panic!("stream disconnected during sweep: {e:?}"),
            other => eprintln!("[rig] (intermediate) {other:?}"),
        }
        assert!(Instant::now() < deadline, "no Confirmed within the window");
    }
}

/// S8 (+ the S12 pull-is-truth property) on the real rig — a mempool-only
/// payment surfaces as an `Unconfirmed` candidate and NEVER as `Confirmed`;
/// after mining, the consumer reconnects (`events()` re-sweep from the
/// checkpoint — pull, not push) and the candidate graduates with the
/// bitcoind-attested block hash.
#[tokio::test]
#[ignore = "rig leg: needs the live regtest services on the code host"]
async fn rig_s8_mempool_candidate_graduates_on_mining() {
    init_log();
    let (user, pass) = rpc_creds();
    let rpc = BitcoindRpc::new(BITCOIND_RPC, &user, &pass);
    let (b_scan, receiver) = rig_receiver();
    let addr = rig_address(&receiver);

    let txid = sp_pay(&addr, "0.0007");
    // Deliberately NOT mined: the payment sits in the live mempool.
    let tip = btc_tip(&user, &pass);
    let (ckpt_h, ckpt_hash) = real_checkpoint(&user, &pass, tip.saturating_sub(5));

    let mut monitor = frigate::FrigateMonitor::connect(
        FRIGATE_ADDR.to_owned(),
        b_scan,
        receiver,
        None,
        (ckpt_h, ckpt_hash),
        Network::Regtest,
        Some(&rpc),
    )
    .await
    .expect("attested connect");
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after sweep");

    // The mempool row: Unconfirmed, depth 0, no block hash.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ev = next_event(&mut events, Duration::from_secs(30))
            .await
            .expect("Unconfirmed candidate must arrive (liveness)");
        match ev {
            MonitorEvent::Unconfirmed(u) if u.txid == txid => {
                assert!(u.block_hash.is_none(), "mempool candidate has no block hash");
                assert_eq!(u.confirmation_depth, 0, "mempool candidate depth is 0");
                break;
            }
            MonitorEvent::Confirmed(c) if c.txid == txid => {
                panic!("S8 violation: a height-0 mempool row was reported Confirmed pre-mining");
            }
            MonitorEvent::Disconnected(e) => panic!("stream disconnected pre-mining: {e:?}"),
            other => eprintln!("[rig] (pre-mining) {other:?}"),
        }
        assert!(Instant::now() < deadline, "no Unconfirmed within the window");
    }

    // Graduate: mine one block, then reconnect. The re-sweep from the
    // checkpoint is PULL-is-truth (S12 property on the live rig): the
    // confirmation is re-derived from the data path even without a push.
    mine_one(&user, &pass);
    let deadline = Instant::now() + Duration::from_secs(240);
    let (conf_h, conf_hash) = wait_confirmed(&user, &pass, &txid, deadline);
    eprintln!("[rig] funding tx {txid} mined at {conf_h} ({conf_hash})");

    drop(events);
    let mut events = monitor.events().expect("reconnect events stream");
    loop {
        let ev = next_event(&mut events, LIVE)
            .await
            .expect("Confirmed must arrive after mining (liveness)");
        match ev {
            MonitorEvent::Confirmed(c) if c.txid == txid => {
                assert_eq!(
                    c.block_hash,
                    Some(conf_hash),
                    "graduated confirmation carries the bitcoind-attested block hash"
                );
                assert!(c.confirmation_depth >= 1, "confirmed rows have depth >= 1");
                break;
            }
            MonitorEvent::Disconnected(e) => panic!("stream disconnected post-mining: {e:?}"),
            other => eprintln!("[rig] (post-mining) {other:?}"),
        }
        assert!(Instant::now() < deadline, "no Confirmed within the window");
    }
}
