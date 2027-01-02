# Migrating to the unified chain monitor

The per-backend consumer APIs are deprecated in favor of ONE unified
consumer surface: the concrete `spdk_wallet::ChainMonitor` facade
(binding contract: `spdk-core/src/monitor/CONTRACT.md`). This document
describes only the facade consumer path — the deprecated items
(`FrigateScanner`/`FrigateEvent`, the `Scanner` trait bound through
`MonitorSession`, `BlindbitMonitor`'s bind-point constructors) are kept
until Dana has migrated (ruling D-B) and removed afterwards. They no
longer receive fixes — every fix goes into the unified surface.

## Transaction signing is removed on this branch (CM-N0)

The CM-N0 dead-surface cleanup deleted the wallet's transaction-signing
implementation: `SpClient::sign_transaction` (with its taproot sighash
helper), `SilentPaymentKeyMaterial::try_from_byte_array_v0`,
`SpClient::client_fingerprint` and the mainnet derivation-path constants.
This branch therefore cannot produce a signed transaction:
`SpClient::finalize_transaction` still builds the unsigned transaction
skeleton, but nothing converts it into a signed, broadcastable
transaction.

If you migrate to this branch today, you lose the ability to spend —
wait for the restored signing surface before switching. The replacement
plan is wallet-side signing built on the kept
`SpClient::partial_secret_for_selected_utxos` (the partial secret is the
signing material a wallet derives per selected UTXO) plus the
`finalize_transaction` skeleton; a later CM-N build card restores a
signing entry point on top of these. Dana itself is unaffected for now:
it pins a frozen rev of the separate `cygnet3/spdk` master lineage, where
the removed surface still exists.

## The facade surface

- **One type.** `spdk_wallet::ChainMonitor`. After construction the
  consumer never touches `BlindbitMonitor`, `FrigateMonitor` or
  `MonitorSession` again.
- **One constructor.**
  `ChainMonitor::connect(b_scan, sp_receiver, expected_network,
  checkpoint, owned_outpoints, config)` — wallet keys, the network, ONE
  hash-backed checkpoint `(Height, BlockHash)` and a `BackendConfig`:
  - `BackendConfig::Blindbit(BlindbitConfig)` — the blindbit oracle
    endpoint URL, a `dust_limit`, and a `poll_interval` (see below).
  - `BackendConfig::Frigate(FrigateConfig)` (feature `frigate`) — the
    electrum/friglet endpoint, `labels`, the persisted still-unspent
    `confirmed_outputs` and an
    optional `BitcoindRpc` cross-check.
- **One output.** After construction the consumer opens
  `ChainMonitor::events()` ONCE and polls that ONE long-lived stream to
  the end. The consumer API has no pull methods: no capabilities getter,
  no checkpoint getter, no sweep gate to call, and no stream re-open.
  Opening the stream STARTS the catch-up — the sweep is the stream's
  first leg (a pull re-sweep from the checkpoint; push is an
  optimization, pull is truth).

## Stream facts

Everything the consumer needs arrives on the stream:

- `Capabilities(CapabilitySet)` — the FIRST fact of every stream, the
  backend's REAL declared set (`mempool_leg`,
  `verified_tip_with_hash`, `push_stream`). Branch on capabilities,
  never on backend identity (D2).
- `Checkpoint { height, block_hash }` — the fold's committed pair: the
  deepest hash-observed height that is already
  `CONFIRMATION_DEPTH` (6) deep. Neither the last scanned block nor
  `tip - CONFIRMATION_DEPTH`.
- `Tip { height, block_hash }` — the observed best block; a
  same-height fact with a different hash is the reorg signal of the
  observed view. NOT the persisted resume point.
- `CaughtUp` — the sweep leg reached the backend's reported completion.
- `Extension(BackendExtension)` — provenance tag for the facts that
  follow (pull sweep vs push stream, cut-through vs full index).
- `Unconfirmed(OutputEvent)` / `Confirmed(OutputEvent)` /
  `Spent(SpendEvent)` — wallet facts. A same-block spend of a
  previously-unconfirmed output emits `Confirmed` immediately before
  its `Spent`. Mempool candidates (`Unconfirmed`) never confirm and
  never move the checkpoint, and are only emitted when the backend
  declares `mempool_leg`.
- `Disconnected(ChainError)` — a failure fact that ENDS the stream.
  Terminality and recovery are consumer policy (D6), but the monitor
  itself never retries (see below). The `ChainError` variant sets
  differ per backend: treat any variant as a fact, not a
  classification.

## The start point: one hash-backed checkpoint

The checkpoint `(height, block_hash)` pair is the ONLY start point.
Genesis is not a start point — a regtest or early-chain wallet still
passes an explicit checkpoint. The wallet supplies the hash itself
(e.g. from bitcoind, or from the backend's own data-path attestation);
`ChainMonitor` does not take a birthday.

- **First run.** The wallet converts its birthday into the checkpoint
  `(birthday - 1, hash)` so the sweep INCLUDES the birthday block. A
  first-run checkpoint at the birthday height itself would skip that
  block.
- **Existing height-only wallets.** Wallets that persisted only a
  height (`lastscan`, no hash) migrate by assumption: trust `lastscan`
  was correct, take the hash the backend attests at that height,
  construct `(lastscan, attested_hash)` and verify from there — no
  forced rescan. If the backend later observes a continuity break at
  or below that height, the existing reorg facts handle it like any
  other fork.
- **Checkpoint-hash verification on resume (D4, owner unpark
  2026-12-30).** Verification is implemented ONLY on the connect paths
  that actually call `verify_resume`:
  - blindbit `connect_and_resume` / `connect_and_resume_with_live`: the
    supplied checkpoint hash is attested at the checkpoint height through
    BOTH filter endpoints (never a bare height) before the session binds.
  - frigate `connect` with a `BitcoindRpc` cross-check: the hash is
    attested through bitcoind at the checkpoint height (the wire cannot
    self-attest an arbitrary height's hash).
  A mismatch is a loud `Consistency` fact and the resume aborts — no
  session, no sweep, and NO forced rescan from 0. Frigate connect WITHOUT
  a cross-check does not verify the supplied hash: the
  `VerifiedTipWithHash` capability stays undeclared and this remains the
  documented D4 limitation (never a silent skip documented as
  verification).

## Persistence and reconnect

- Persist the last `Checkpoint` event's `(height, block_hash)` pair.
- On reconnect, construct a NEW `ChainMonitor` and pass that pair back
  into `connect` as the checkpoint. The new stream re-sweeps
  `checkpoint+1..=tip`, so treat discoveries as idempotent per
  outpoint (the same `Confirmed` can arrive more than once across
  streams).
- A failed poll or sweep failure surfaces as a `Disconnected` fact
  that ends the stream. The monitor never silently retries and never
  re-opens internally: recovery is a new `ChainMonitor` constructed
  from the last persisted checkpoint.
- The persistence union: a consumer persists THREE things — the last
  `Checkpoint` event's `(height, block_hash)` pair, the FULL
  owned-outpoint set, and the still-unspent `Confirmed` events with
  their spend material — and passes all three back into `connect` on
  resume. Which backend consumes which field is a capability detail
  (blindbit resumes from the checkpoint pair plus the owned outpoints,
  frigate from the checkpoint pair plus the `Confirmed` outputs), never
  a reason to persist less than the union.

## Blindbit polling (D-H superseded at the consumer layer)

Blindbit has no push stream, so the tip-poll cadence lives INSIDE the
facade — this deliberately supersedes the earlier D-H ruling
(consumer-driven tick) at the consumer layer:

- `BlindbitConfig::poll_interval` defaults to 10 s. A zero interval is
  refused at construction (it would busy-loop the server). Changing
  the interval requires a new `ChainMonitor` — the config is consumed
  by the constructor.
- The consumer does NOT re-open the stream, wait, or drive ticks: the
  monitor waits `poll_interval` between tip polls as part of the
  driven stream. The consumer's pending poll drives the wait; dropping
  the stream cancels the wait and any in-flight HTTP — no spawned task
  outlives the stream.
- Quiet ticks yield no facts: per-tick repeats of the opening facts
  are collapsed (one `Extension`, one `CaughtUp`, and a `Tip` only
  when the observed tip changes).
- A failed poll is a `Disconnected` fact that ends the stream — no
  silent retry (see Persistence and reconnect).

## Frigate specifics

`BackendConfig::Frigate` carries `confirmed_outputs`: the wallet's
persisted, still-unspent `Confirmed` outputs (the `Confirmed` events whose
outpoints no later persisted `Spent` has consumed — apply `Spent` against
the set before reconnecting). The monitor rebuilds its subscriptions from
them at connect — each script is recovered from the event's spend material
(every production `Confirmed` path is pinned to carry `spend: Some`) —
re-subscribes the rebuilt scripts at stream start and re-sweeps their
history once, so a spend that landed while the wallet was
offline surfaces as `Spent` after reconnect.

This Confirmed-only rebuild is PROVISIONAL (consumer redesign): it
replaced the WI-4 `tracked_outputs` (script → outpoints) argument.
Known gap: outputs that were only `Unconfirmed` at shutdown are absent
from a Confirmed-only rebuild — if such a script is not re-subscribed, a
spend that lands while the wallet is offline can be missed until a later
history sweep of a subscribed script covers it. The optional
`BitcoindRpc` cross-check attests the connect-time tip (without it the
`verified_tip_with_hash` capability stays undeclared).

## Runnable examples

Both migrated examples show the full facade path end to end:

- Blindbit: `spdk-wallet/examples/blindbit_monitor.rs` — constructs the
  facade from `BackendConfig::Blindbit` and consumes the ONE
  long-lived stream.
- Frigate: `scanners/remote/frigate/examples/frigate_monitor.rs` — the
  same shape via `BackendConfig::Frigate` (also embedded in the
  frigate crate README).
