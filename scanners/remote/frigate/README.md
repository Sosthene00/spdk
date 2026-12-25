# frigate — event-driven remote silent-payment scanner

`frigate` is a remote-scanner backend for spdk. It connects to an electrum
server speaking the Frigate silent-payments extension — a full Frigate server
or a single-user `friglet` — subscribes the wallet's scan key, and stays
listening: the server delivers historical catch-up, live blocks, mempool,
tip changes and spends, and `FrigateMonitor` adapts them onto spdk's
UNIFIED monitor surface — one `MonitorEvent` stream, governed by the shared
event contract (`spdk-core/src/monitor/CONTRACT.md`). The wire side is the
`electrum_streaming_client` (ESC, pinned to the frigate ≤ 1.4.1 wire); the
silent-payment scan/tweak math runs locally, only the subscription crosses
the network.

The deprecated raw-scanner API (`FrigateScanner`/`FrigateEvent`) still
exists until Dana migrates (ruling D-B); new code should use
`FrigateMonitor` — see [MIGRATION.md](../../MIGRATION.md).

## Usage

The runnable example `examples/frigate_monitor.rs` (verbatim):

```rust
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
    // tracked outputs (script -> outpoints) and passes both back here; the
    // genesis hash stands in for a first run.
    let checkpoint =
        (Height::from_consensus(1)?, genesis_block(NETWORK).block_hash());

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
            MonitorEvent::Extension(_) | MonitorEvent::Unconfirmed(_) => {}
            MonitorEvent::Tip { height, .. } => println!("tip: {height}"),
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
```

It connects to `127.0.0.1:50001` (plain TCP — or `ssl://host:port` for
TLS). The blindbit-side equivalent of the same unified surface is
`spdk-wallet/examples/blindbit_monitor.rs`.

## The consumer contract (foreground-service usage)

The monitor is a long-lived listener, but it does not manage its own
connection lifetime: the unified stream ends on a terminal fact
(`MonitorEvent::Disconnected`), and a wallet embedding it — e.g. Dana's
foreground service — owns reconnection and persistence. The rules below
are the shared event contract's consumer-facing summary; the binding text
is `spdk-core/src/monitor/CONTRACT.md`.

- **Persist a checkpoint `(height, block_hash)` and the tracked outputs
  (script → outpoints).** On (re)connect, pass both to
  `FrigateMonitor::connect` and read the grown set back from
  `FrigateMonitor::tracked_outputs()`. Checkpoints commit only on hashes
  observed in the backend's own data path — never a bare height.
- **The startup sweep is a one-shot gate.** Call `startup_sweep()` once
  before `events()`; the sweep itself runs as the FIRST leg of every
  `events()` stream: a pull re-sweep from the checkpoint (push is an
  optimization, pull is truth — every reconnect re-sweeps).
- **Dedupe by outpoint.** The reconnect re-sweep re-delivers history from
  the checkpoint, so the same `Confirmed` can arrive more than once across
  streams; treat discoveries as idempotent per outpoint.
- **Event order is total.** Unlike the deprecated scanner (where a `Spent`
  could precede its `Confirmed`), the unified surface guarantees
  Confirmed-before-Spent: a same-block spend of a previously-unconfirmed
  output emits `Confirmed` immediately before its `Spent`. A `CaughtUp`
  fact closes the sweep leg before the push leg's opening `Extension`
  fact.
- **Provenance rides the stream as `Extension` facts.**
  `MonitorEvent::Extension(BackendExtension::Frigate { via_push_stream })`
  tags whether the following events were served by the pull sweep
  (`false`) or by the adapted push leg (`true`).
- **Confirmation depth is 6 by default.** `Confirmed` is emitted when the
  output's block is 6 deep (the scanner confirmed at depth 1); regtest
  fixtures restore depth-1 semantics with `with_confirm_depth(1)`.
- **Spends of tracked outputs surface across restarts.** `tracked_outputs`
  is re-subscribed at stream start and their history re-swept once, so a
  spend that happened while the wallet was offline is reported after the
  reconnect.
- **Reorgs are signalled, not retracted.** The monitor does not retract a
  confirmed output whose block is later reorged; a same-height `Tip` with
  a different hash (or a height drop) is the reorg signal on the unified
  surface — the backend's continuity check purges and re-derives.
- **Failures are facts, never swallowed.** Any sweep/subscribe/fetch
  failure surfaces as `MonitorEvent::Disconnected(ChainError)` and ends
  the stream — a broken leg, not "no outputs". Terminality and recovery
  are consumer policy (D6): restart from the checkpoint.

## Trust model

Read this before pointing the scanner anywhere but localhost.

- **The scan private key is SENT to the server.** This is the Frigate
  remote-scanner model: the server derives the silent-payment tweaks and
  reports matching outputs, so it learns everything the scan key knows. This
  matches the BIP-352 index-server spec: the service is trusted, and a user
  should rotate the wallet after leaving a hosted service.
- **TLS (`ssl://`) is strongly recommended off-LAN.** `FrigateClient::connect`
  speaks plain TCP for `host:port` and verified TLS for `ssl://host:port`; the
  scan key crosses the wire on every subscribe, so anything outside a trusted
  LAN should be reached over `ssl://`.
- **Single-user friglet instances answer with their own wallet snapshot
  regardless of the keys sent** (verified 2026-11-03). A friglet serves the
  wallet it was launched with: point the scanner at the matching wallet or at
  a real Frigate server, or you will scan someone else's snapshot.

## Version support

`FrigateClient::connect` negotiates `server.version` in the range 1.3.2–1.4.1
(the ESC pin's wire). Frigate 1.6-line servers / friglet answering with the
object-shaped subscribe response are not supported yet.
