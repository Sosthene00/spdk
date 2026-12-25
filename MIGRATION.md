# Migrating to the unified chain monitor

The per-backend event APIs are deprecated in favor of ONE unified monitor
surface (`spdk_core::monitor`, re-exported as `spdk_wallet::monitor`;
binding contract: `spdk-core/src/monitor/CONTRACT.md`):

- **Frigate**: `FrigateScanner` + `FrigateEvent` → `FrigateMonitor` +
  `MonitorEvent` (event mapping below).
- **Local/blindbit scanning**: the `Scanner` trait (`scan_blocks` →
  `ScanResult` streams) → `monitor::LocalScanCore` bound through
  `MonitorSession`; blindbit users can go straight to
  `BlindbitMonitor::connect_and_bind_with_live(.., BindPoint::Birth(..))`
  for a birth wallet — the session sweeps the FULL history from genesis
  (or from the wallet birthday: `BindPoint::Birth(Some(birthday))`,
  checkpoint `birthday - 1`). A tip-bind never scans history: a birth
  wallet bound at the tip skips every payment mined before the bind. An
  already-caught-up wallet binds with `BindPoint::CaughtUp` or resumes
  from its persisted checkpoint via `connect_and_resume*`.

Deprecated items are kept until Dana has migrated (ruling D-B) and are
removed afterwards. They no longer receive fixes — every fix goes into the
unified surface.

## Event mapping (`FrigateEvent` → `MonitorEvent`)

| `FrigateEvent` (deprecated)    | `MonitorEvent` (unified)        | Notes                                                                                                                                                                    |
| ------------------------------ | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `Tip { height, hash }`         | `Tip { height, block_hash }`    | Same shape. A same-height fact with a different hash is the reorg signal of the observed view.                                                                            |
| `CaughtUp`                     | `CaughtUp`                      | Once per stream, after the last sweep-derived fact and before the live leg's `Extension` fact.                                                                            |
| `Confirmed(ScanResult)`        | `Confirmed(OutputEvent)`        | Per OUTPUT now (was per block). `OutputEvent` carries `txid`, `vout`, `block_hash`, `confirmation_depth` and `spend` (the `DiscoveredOutput`: `TxOut` + tweak scalar + optional label) — everything needed to spend the output. |
| `Unconfirmed { txid, .. }`     | `Unconfirmed(OutputEvent)`      | Mempool candidates only: never a checkpoint, never a confirmation; only emitted when the backend declares the mempool capability.                                          |
| `Spent(HashSet<OutPoint>)`     | `Spent(SpendEvent)`             | One event PER outpoint now (was a batch set); carries `spent_outpoint`, `spent_by`, `block_hash`, `confirmation_depth`.                                                    |
| `Disconnected(String)`         | `Disconnected(ChainError)`      | Closed, facts-only error enum; terminality is consumer policy (D6).                                                                                                       |
| —                              | `Extension(BackendExtension)`   | New: provenance fact tagging which leg serves the following events (pull sweep vs push stream; `BackendExtension::Frigate { via_push_stream }`).                          |
| —                              | `Tip` / `CaughtUp` everywhere   | New: the unified surface reports tip and caught-up facts on every backend, not just frigate.                                                                              |

## Behavior changes

1. **Event order is now total.** The old contract said "event order is not
   total — a `Spent` for an outpoint can precede its `Confirmed`". The
   unified surface enforces **Confirmed-before-Spent**: a same-block spend
   of a previously-unconfirmed output emits `Confirmed` immediately before
   its `Spent`. Keying state on outpoints remains correct (and stays the
   recommended dedupe).
2. **6-block confirmation delay.** `Confirmed` is emitted when the output's
   block is 6 deep (the shared default confirm depth), where the scanner
   confirmed at depth 1. Balance updates therefore arrive ~5 blocks later
   than before; regtest fixtures restore depth-1 semantics explicitly with
   `with_confirm_depth(1)`.
3. **The startup sweep is a one-shot gate.** `startup_sweep()` must be
   called before `events()` — otherwise `ChainError::ContractViolation`;
   calling it twice is `ChainError::Consistency`. The sweep I/O itself is
   the FIRST leg of every `events()` stream: a pull re-sweep from the
   checkpoint (push is an optimization, pull is truth).
4. **Checkpoints are `(height, block_hash)` pairs**, committed only on
   hashes observed in the backend's own data path — never a bare height.
   Every reconnect re-sweeps from the checkpoint, so treat discoveries as
   idempotent per outpoint.
5. **Spend tracking across restarts** moves from the constructor's
   `previous_outputs` to the monitor-owned `tracked_outputs` set: persist
   `FrigateMonitor::tracked_outputs()` and pass it back to `connect`, so
   outputs confirmed below the checkpoint keep reporting spends.

## Construction (Frigate)

Before (deprecated):

```rust,ignore
let scanner = FrigateScanner::new(
    url, scan_sk, sp_receiver, None, previous_outputs,
).await?;
let mut handle = scanner.start(Height::from_consensus(checkpoint)?);
while let Some(event) = handle.next().await { /* match FrigateEvent */ }
```

After:

```rust,ignore
let mut monitor = FrigateMonitor::connect(
    url,
    scan_sk,
    sp_receiver,
    None,           // labels
    tracked_outputs,
    (checkpoint_height, checkpoint_hash),
    expected_network,
    cross_check,    // Option<&BitcoindRpc>: attested connect (VerifiedTipWithHash)
)
.await?;
monitor.startup_sweep()?;
let mut events = monitor.events()?;
while let Some(event) = events.next().await { /* match MonitorEvent */ }
```

A runnable end-to-end version of the "after" shape is
`scanners/remote/frigate/examples/frigate_monitor.rs`; the blindbit-side
equivalent is `spdk-wallet/examples/blindbit_monitor.rs`.
