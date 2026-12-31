//! `ChainMonitor` (the consumer facade) over a BIP-352 blindbit light-client
//! server (bip352 light client spec).
//!
//! Runs against a blindbit server (default 127.0.0.1:8080): constructs the
//! concrete `ChainMonitor` facade from a `BackendConfig::Blindbit`, then
//! consumes ONE long-lived event stream — opening the stream starts the
//! catch-up sweep, and blindbit tip polling lives INSIDE the monitor: no
//! consumer tick loop, no sleep, no `events()` re-open.
//!
//! This example imports ONLY `spdk-wallet` (plus futures/tokio to drive the
//! stream): the consumer surface is re-exported from the crate root.

use std::collections::HashSet;

use futures::StreamExt as _;
use spdk_wallet::{
    bitcoin::{
        Amount, Network,
        absolute::Height,
        blockdata::constants::genesis_block,
        secp256k1::SecretKey,
    },
    client::{SpClient, SpendKey},
    monitor::MonitorEvent,
    {BackendConfig, BlindbitConfig, ChainMonitor},
};

const NETWORK: Network = Network::Signet;
const BLINDBIT_URL: &str = "127.0.0.1:8080";
const DUST_LIMIT_SATS: u64 = 546;

// scan & spend key bytes, these should be randomly generated,
// but for this example we use simple byte arrays
const SCAN_SK_BYTES: [u8; 32] = [0x01; 32];
const SPEND_SK_BYTES: [u8; 32] = [0x02; 32];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let scan_sk = SecretKey::from_slice(&SCAN_SK_BYTES)?;
    let spend_sk = SecretKey::from_slice(&SPEND_SK_BYTES)?;
    let sp_client = SpClient::new(scan_sk, SpendKey::Secret(spend_sk), NETWORK)?;

    println!("Receiving code for this key pair + network:");
    println!("{}", sp_client.receiving_code());

    // ONE start point: a hash-backed checkpoint `(height, block_hash)` — the
    // constructor takes no genesis, no birthday, no bind point. A first-run
    // wallet converts its birthday into `(birthday - 1, hash)` (the hash is
    // a wallet-side lookup — blindbit attests it through its own filter
    // endpoints) so the sweep includes the birthday block: a checkpoint AT
    // the birthday height would skip that block. This signet demo keeps the
    // GENESIS checkpoint `(0, genesis hash)` so the sweep covers the full
    // history; a resume passes the last persisted `Checkpoint` pair instead.
    let checkpoint = (
        Height::from_consensus(0)?,
        genesis_block(NETWORK).block_hash(),
    );

    // Construct the concrete consumer facade from the backend config. After
    // this point the consumer never touches `BlindbitMonitor` or
    // `MonitorSession`: everything arrives on the ONE long-lived stream.
    let mut monitor = ChainMonitor::connect(
        scan_sk,
        sp_client.receiver(),
        NETWORK,
        checkpoint,
        HashSet::new(), // owned outpoints of earlier runs — persist the FULL set
                       // and pass it back on resume (the persistence union)
        // CM-R1: this demo binds the GENESIS checkpoint — a FIRST run. The
        // first-run flag suspends the wrapped engine's D-J zero-match gates
        // for the initial full-history sweep (empty stretches are the
        // expected case; without it the sweep aborts after 500 empty blocks
        // with a `Disconnected` fact) and re-arms them on `CaughtUp`. A
        // RESUME from a persisted Checkpoint pair must NOT set it.
        BackendConfig::Blindbit(BlindbitConfig::new(
            BLINDBIT_URL,
            Amount::from_sat(DUST_LIMIT_SATS),
        )
        .with_first_run(true)),
    )
    .await?;

    // The ONE long-lived stream: opening it STARTS the catch-up (the sweep
    // is the stream's first leg) — there is no `startup_sweep` call, no
    // tick loop, no 10 s sleep (the poll cadence lives INSIDE the monitor,
    // driven by this loop's pending poll) and no `events()` re-open. A
    // `Disconnected` fact ends the stream: recovery is a NEW `ChainMonitor`
    // constructed from the last persisted `Checkpoint` pair.
    let mut events = monitor.events()?;
    while let Some(event) = events.next().await {
        match event {
            // The stream is self-describing: the FIRST fact carries the
            // backend's real declared capability set.
            MonitorEvent::Capabilities(caps) => println!("capabilities: {caps:?}"),
            MonitorEvent::Extension(_) | MonitorEvent::Unconfirmed { .. } => {}
            MonitorEvent::Tip { height, .. } => println!("tip: {height}"),
            MonitorEvent::Checkpoint { height, block_hash } => {
                // The persisted resume point: a real wallet stores this
                // pair and passes it back into `ChainMonitor::connect` on
                // reconnect.
                println!("checkpoint: {height} {block_hash}");
            }
            MonitorEvent::CaughtUp => println!("caught up: sweep done, live leg serving"),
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
                    "disconnected: {err} — reconnect is consumer policy: a new \
                     ChainMonitor from the last persisted Checkpoint pair"
                );
                // Consumer policy (D6): this example stops on a terminal
                // fact; a real wallet reconnects instead.
                return Ok(());
            }
        }
    }

    Ok(())
}
