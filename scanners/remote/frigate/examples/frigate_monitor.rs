//! `FrigateMonitor`: the unified chain-monitor front end of the frigate
//! remote scanner (the deprecated `FrigateScanner` API is mapped in
//! `MIGRATION.md` at the repository root).
//!
//! Connects to `127.0.0.1:50001` (plain TCP — or `ssl://host:port` for
//! TLS), runs the one-shot startup sweep, then drains the unified
//! `MonitorEvent` stream: the pull re-sweep from the checkpoint first, then
//! the adapted push leg.

use std::collections::HashMap;

use bitcoin::Network;
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use frigate::FrigateMonitor;
use futures::StreamExt as _;
use spdk_core::monitor::{ChainMonitor as _, MonitorEvent};
use spdk_wallet::client::{SpClient, SpendKey};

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

    // A real consumer persists its checkpoint (height, BLOCK HASH) and its
    // tracked outputs (script -> outpoints) and passes both back here. D3/D4:
    // the hash must be the hash AT the checkpoint height — the genesis
    // checkpoint `(0, genesis hash)` is the consistent first run.
    let checkpoint = (
        Height::from_consensus(0)?,
        genesis_block(NETWORK).block_hash(),
    );

    // cross_check = None: no bitcoind attestation, so the monitor does not
    // declare VerifiedTipWithHash. Pass Some(&bitcoind_rpc) to run the
    // chain-identity probe (attested connect).
    let mut monitor = FrigateMonitor::connect(
        FRIGATE_BACKEND_URL.to_owned(),
        scan_sk,
        sp_receiver,
        None,           // labels
        HashMap::new(), // tracked_outputs of earlier runs (persist these)
        checkpoint,
        NETWORK,
        None,
    )
    .await?;

    // One-shot startup sweep gate (contract rule 3): mandatory before
    // events; the sweep itself is the first leg of the events stream.
    monitor.startup_sweep()?;

    // The unified stream: pull re-sweep from the checkpoint, then the
    // adapted push leg (Extension facts tag the leg switch). Disconnection
    // ends the stream; reconnecting from the checkpoint is consumer policy.
    let mut events = monitor.events()?;
    while let Some(event) = events.next().await {
        match event {
            // Facade streams open with Capabilities; Extension tags provenance.
            MonitorEvent::Capabilities(_) | MonitorEvent::Extension(_) | MonitorEvent::Unconfirmed(_) => {}
            MonitorEvent::Tip { height, .. } => println!("tip: {height}"),
            MonitorEvent::Checkpoint { height, block_hash } => {
                // The persisted resume point: a real wallet stores this pair
                // and passes it back to the next ChainMonitor on reconnect.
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
                println!("disconnected: {err} — reconnect from the checkpoint");
                break;
            }
        }
    }

    Ok(())
}
