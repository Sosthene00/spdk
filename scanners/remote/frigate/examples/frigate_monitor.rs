//! `ChainMonitor` (the consumer facade) over the frigate remote scanner
//! (the facade consumer path is documented in `MIGRATION.md` at the
//! repository root).
//!
//! Constructs the concrete `ChainMonitor` facade from a
//! `BackendConfig::Frigate` pointed at `127.0.0.1:50001` (plain TCP — or
//! `ssl://host:port` for TLS), then consumes ONE long-lived event stream:
//! opening it starts the catch-up (the pull re-sweep from the checkpoint
//! first, then the adapted push leg) — no `startup_sweep` call, no
//! `checkpoint()` getter.

use std::collections::HashSet;

use bitcoin::Network;
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use futures::StreamExt as _;
use spdk_wallet::client::{SpClient, SpendKey};
use spdk_wallet::monitor::MonitorEvent;
use spdk_wallet::{BackendConfig, ChainMonitor, FrigateConfig};

const NETWORK: Network = Network::Signet;
const FRIGATE_BACKEND_URL: &str = "127.0.0.1:50001";

// scan & spend key bytes, these should be randomly generated,
// but for this example we use simple byte arrays
const SCAN_SK_BYTES: [u8; 32] = [0x01; 32];
const SPEND_SK_BYTES: [u8; 32] = [0x02; 32];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let scan_sk = SecretKey::from_slice(&SCAN_SK_BYTES)?;
    let spend_sk = SecretKey::from_slice(&SPEND_SK_BYTES)?;
    let sp_client = SpClient::new(scan_sk, SpendKey::Secret(spend_sk), NETWORK)?;
    let sp_receiver = sp_client.receiver();

    println!("Receiving code for this key pair + network:");
    println!("{}", sp_client.receiving_code());

    // ONE start point: a hash-backed checkpoint `(height, block_hash)` — the
    // constructor takes no genesis, no birthday, no bind point. A first-run
    // wallet converts its birthday into `(birthday - 1, hash)` (the hash is
    // a wallet-side lookup, e.g. via bitcoind) so the sweep includes the
    // birthday block: a checkpoint AT the birthday height would skip that
    // block. This signet demo keeps the GENESIS checkpoint `(0, genesis
    // hash)` so the sweep covers the full history; a resume passes the last
    // persisted `Checkpoint` pair instead. A real consumer also persists its
    // confirmed_outputs (the still-unspent `Confirmed` events with spend
    // material) and passes them back here (D3/D4: the hash must be the hash
    // AT the checkpoint height).
    let checkpoint = (
        Height::from_consensus(0)?,
        genesis_block(NETWORK).block_hash(),
    );

    // cross_check = None: no bitcoind attestation, so the monitor does not
    // declare VerifiedTipWithHash. Pass Some(bitcoind_rpc) to run the
    // chain-identity probe (attested connect).
    let mut monitor = ChainMonitor::connect(
        scan_sk,
        sp_receiver,
        NETWORK,
        checkpoint,
        HashSet::new(), // owned outpoints (the frigate engine ignores these)
        BackendConfig::Frigate(FrigateConfig {
            url: FRIGATE_BACKEND_URL.to_owned(),
            labels: None,           // labels to scan for
            confirmed_outputs: Vec::new(), // persisted still-unspent `Confirmed` outputs
            bitcoind_rpc: None,
            confirm_depth: None,
        }),
    )
    .await?;

    // The ONE long-lived stream: opening it STARTS the catch-up — the pull
    // re-sweep from the checkpoint, then the adapted push leg (`Extension`
    // facts tag the leg switch). There is no `startup_sweep` call and no
    // re-open: disconnection ends the stream, and reconnecting from the
    // last persisted `Checkpoint` pair is consumer policy.
    let mut events = monitor.events()?;
    while let Some(event) = events.next().await {
        match event {
            // The stream is self-describing: the FIRST fact carries the
            // backend's real declared capability set.
            MonitorEvent::Capabilities(caps) => println!("capabilities: {caps:?}"),
            MonitorEvent::Extension(_) | MonitorEvent::Unconfirmed { .. } => {}
            MonitorEvent::Tip { height, .. } => println!("tip: {height}"),
            MonitorEvent::Checkpoint { height, block_hash } => {
                // The persisted resume point: a real wallet stores this pair
                // and passes it back into the next `ChainMonitor::connect`
                // on reconnect.
                println!("checkpoint: {height} {block_hash}");
            }
            MonitorEvent::CaughtUp => println!("caught up: sweep done, push leg serving"),
            MonitorEvent::Confirmed(output) => {
                println!(
                    "confirmed {}:{} (depth {})",
                    output.txid, output.vout, output.confirmation_depth
                );
            }
            MonitorEvent::Spent(spend) => {
                println!("spent {} by {}", spend.spent_outpoint, spend.spent_by);
            }
            MonitorEvent::Disconnected(err) => {
                println!(
                    "disconnected: {err} — reconnect from the last persisted \
                     Checkpoint pair"
                );
                break;
            }
        }
    }

    Ok(())
}
