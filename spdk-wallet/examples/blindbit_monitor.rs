//! `BlindbitMonitor`: the unified chain-monitor surface over a BIP-352
//! blindbit light-client server (bip352 light client spec).
//!
//! Runs against a blindbit server (default 127.0.0.1:8080): probes its
//! capability + chain identity, verifies the tip, binds a `MonitorSession`,
//! then drains the unified `MonitorEvent` stream — the pull sweep first,
//! then live cut-through ticks.
//!
//! This example imports ONLY `spdk-wallet` (plus futures/tokio to drive the
//! stream): the monitor surface is re-exported as `spdk_wallet::monitor`.

use std::collections::HashSet;

use futures::StreamExt as _;
use spdk_wallet::{
    backend_blindbit_v1::{BindPoint, BlindbitClient, BlindbitMonitor},
    bitcoin::{Amount, Network, secp256k1::SecretKey},
    client::{SpClient, SpendKey},
    monitor::{ChainMonitor as _, MonitorEvent},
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

    // Probe capability + chain identity, verify the tip, bind the session
    // as a BIRTH wallet: the sweep covers the FULL history from genesis
    // (pass `BindPoint::Birth(Some(birthday))` to start at the wallet
    // birthday instead). A tip-bind here would skip every payment mined
    // before the bind; an already-caught-up wallet binds with
    // `BindPoint::CaughtUp` or resumes via `connect_and_resume*`. The pull
    // core and the live-delta leg share ONE matching instance (WI-6/WI-7).
    let mut session = BlindbitMonitor::connect_and_bind_with_live(
        BlindbitClient::new(BLINDBIT_URL)?,
        Amount::from_sat(DUST_LIMIT_SATS),
        NETWORK,
        scan_sk,
        sp_client.receiver(),
        HashSet::new(), // owned outpoints of earlier runs (persist these)
        BindPoint::Birth(None),
    )
    .await?;

    // One-shot startup sweep gate (contract rule 3): mandatory before
    // events; the sweep itself is the first leg of the events stream.
    session.startup_sweep()?;

    // The unified stream. On this backend each `events()` call is ONE live
    // tick (consumer-driven cadence, D-H): a quiet tick ends the stream and
    // the consumer calls `events()` again — reconnects re-sweep from
    // `session.checkpoint()` (pull is truth). The OUTER loop keeps ticking
    // (CM-FIX grok F11): draining one stream and exiting would consume a
    // single tick, and every payment mined after this tick would never
    // appear. Later payments surface on a subsequent tick.
    loop {
        let mut events = session.events()?;
        while let Some(event) = events.next().await {
            match event {
                // Facade streams open with Capabilities; Extension tags provenance.
                MonitorEvent::Capabilities(_) | MonitorEvent::Extension(_) | MonitorEvent::Unconfirmed(_) => {}
                MonitorEvent::Tip { height, .. } => println!("tip: {height}"),
                MonitorEvent::Checkpoint { height, block_hash } => {
                    // The persisted resume point: a real wallet stores this
                    // pair and passes it back on reconnect.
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
                    println!("disconnected: {err} — reconnect is consumer policy");
                    // Consumer policy (D6): this example stops on a terminal
                    // fact; a real wallet reconnects instead.
                    return Ok(());
                }
            }
        }
        // D-H is consumer cadence: a quiet tick ends the stream instantly —
        // wait between ticks instead of busy-looping the server (CM-FIX,
        // grok fix-series review 2026-12-27 minors).
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}
