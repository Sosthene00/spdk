# Handler idempotence inventory — CM-S1 deliverable 3, repaired & completed under CM-N1

Every consumer of `MonitorEvent` at `feat/chain_monitor` @ `b71401ee`
(ported from `cm-merge-integration` @ `f79c7386` and reconciled
name-by-name against this tree — CM-N1: every named consumer below was
verified present at that sha with the cited behavior), its replay
behavior, and a pass/fail verdict on whether it satisfies the
at-least-once delivery ruling (owner ruling D3; documented as the
delivery contract at `MIGRATION.md` §Persistence and reconnect: "treat
discoveries as idempotent per outpoint (the same `Confirmed` can arrive
more than once across streams)").

At-least-once means: a consumer may observe the same fact more than once
(across streams, and for provenance/readiness facts within a stream until
collapsed), never less than once for anything the fold committed. A
handler PASSES when duplicate delivery is safe by construction or by
documented, pinned consumer obligation.

## H1. Facade blindbit driven stream — `spdk-wallet/src/chain_monitor.rs` (`blindbit_long_lived_stream` / `step` / `State`)

- Consumes: every `MonitorEvent` from one `MonitorSession` tick.
- Replay behavior: per-stream collapse state — one `Extension`, one
  `CaughtUp`, `Tip` only when `(height, block_hash)` changes; everything
  else passes through. `Disconnected` sets `ended` and the terminal
  `None` is made sticky (`StickyCompletion`). No state mutation depends
  on event identity beyond the collapse flags; a repeated Confirmed /
  Checkpoint / Spent is forwarded untouched.
- At-least-once verdict: **PASS.** Nothing is dropped except provable
  duplicates of stream-opening facts; consumer-facing facts are
  forward-and-persist, which is idempotent under the documented per-
  outpoint obligation. Collapse state resets per stream (per
  `ChainMonitor`), so reconnect re-delivers the opening facts — safe
  (informational facts) and required (each stream is self-describing,
  rule 12).

## H2. Facade frigate tip collapse — `collapse_unchanged_tips`

- Consumes: every `MonitorEvent` of `FrigateMonitor::events`.
- Replay behavior: filters ONLY an unchanged `Tip` `(height, hash)`;
  all other variants pass through unchanged; state is one `last_tip`
  per stream.
- At-least-once verdict: **PASS.** Collapse is provenance-only (CM-R5);
  V3/V4/V8 facts are never filtered.

## H3. The wallet consumer loop — `spdk-wallet/src/lib.rs` doc contract + `MIGRATION.md`

- Consumes: the full stream, as the prescribed match arm set.
- Replay behavior (documented obligation): persist the last
  `Checkpoint` pair, the full owned-outpoint set, and the still-unspent
  `Confirmed` events WITH spend material; apply `Spent` against the
  unspent set; treat discoveries as idempotent per outpoint across
  streams; on `Disconnected`, construct a NEW `ChainMonitor` from the
  persisted pair.
- At-least-once verdict: **PASS** — the handler contract is exactly the
  at-least-once shape, and every pin it relies on exists (fold dedupe =
  exactly-once per stream; `Checkpoint` never regresses; Confirmed
  re-delivery across streams).
  - **Known sub-gap (documented, PROVISIONAL):** frigate reconnect
    rebuilds subscriptions from still-unspent `Confirmed` outputs only
    (`FrigateConfig::confirmed_outputs`); outputs that were only
    `Unconfirmed` at shutdown are absent, so a spend of such an output
    while offline can be missed until a later history sweep of a
    subscribed script covers it (MIGRATION.md §Frigate specifics).
    Verdict for THAT path: **FAIL (accepted, documented gap)** —
    tracked as the Confirmed-only-rebuild provisional state; the
    WI-4 `tracked_outputs` successor must close it. Never delete this
    note when the rebuild is replaced.

## H4. Facade sweep-gate swallow guard — `is_already_swept`

- Consumes: the `Err` of the wrapped engine's `startup_sweep` on stream
  open (a re-open finds the gate armed).
- Replay behavior: swallows ONLY the `"already ran"` one-shot refusal
  (detail-string match); any other `Consistency` propagates (CM-R3).
- At-least-once verdict: **PASS.** A repeated stream-open is safe by
  construction. Coupling note (carried in TEST-PORTABILITY.md): the
  discriminator is the error detail string, not a typed marker — a retype
  of the gate message would silently change behavior; the negative side
  is pinned by `swallow_guard_tests`.

## H5. Deprecated `FrigateScanner` consumers — `scanners/remote/frigate` (README:172 "treat discoveries as idempotent per outpoint"; scanner.rs:813 B3.4 dedupe)

- Consumes: `FrigateEvent` streams (legacy surface, D-B).
- Replay behavior: same per-outpoint idempotence obligation, documented
  in the frigate README.
- At-least-once verdict: **PASS (legacy).** Removed only after Dana's
  migration (D-B); never deleted silently.

## H6. FRB / Dana downstream mirror (out of this repo)

- Consumes: `MonitorEvent` mirrored over the FRB boundary (closed enum,
  per DESIGN notes).
- Replay behavior: NOT verifiable in this repository — no Dart/FRB
  consumer code lives here.
- At-least-once verdict: **PASS by contract obligation only**
  (MIGRATION.md is the pin; the bridge must not dedupe, drop, or reorder
  V3/V4/V8 facts, and must forward `Disconnected` as terminal). This
  row is an unverifiable-in-repo obligation record, not a tested claim.

## H7. Engine-internal consumers (not consumer-facing, listed for completeness)

| Consumer | Replay behavior | Verdict |
|---|---|---|
| `MonitorFold.confirmed_seen` dedupe memo | exactly-once `Confirmed` per `(txid, vout)` per stream; per-stream (reconnect re-delivers — by design, H3) | PASS |
| `fold_block` Spent anchored-row dedupe | exactly-once `Spent` per outpoint per stream | PASS |
| `on_spends` hold-dedupe (CM-FIX grok F4) | a re-delivered spend of a held output holds once — no double `Spent` on release | PASS |
| `commit_pair` / `commit_on_observed` | checkpoint never regresses; a repeated commit fires no `Checkpoint` fact | PASS |
| `events_for_block` | same-block candidate spend → Confirmed immediately before Spent; re-derivation is pure given the same inputs | PASS |
| `scenario-matrix` / examples / doc tests | test+doc consumers only, no production state | N/A (not handlers) |
| `spdk-core/src/monitor/tests.rs`, `fold.rs` tests, `spend_material_pin.rs`, `chain/blindbit-v1/src/monitor.rs` tests, `scanners/local/tests/*` (CM-N1: enumerated for completeness) | test consumers only; each asserts facts against a fresh fold/session per test — replay-unsafe constructs (shared mutable state) appear nowhere | N/A (not handlers; portability of each suite is ruled in TEST-PORTABILITY.md §4–§9) |

## Verdict summary

| Handler | Verdict |
|---|---|
| H1 facade blindbit driven stream | PASS |
| H2 facade frigate tip collapse | PASS |
| H3 wallet consumer contract | PASS — with the documented FAIL sub-gap on the frigate Unconfirmed-at-shutdown rebuild path (accepted, provisional) |
| H4 swallow guard | PASS (detail-string coupling noted) |
| H5 legacy FrigateScanner consumers | PASS (legacy, D-B-gated removal) |
| H6 FRB/Dana mirror | PASS by documented obligation; unverifiable in-repo |
| H7 engine-internal dedupe/commit paths | PASS |

The single FAIL in the inventory is the documented, owner-accepted
Confirmed-only rebuild gap — it is a delivery-coverage gap for a narrow
reconnect path, not an idempotence defect: no handler mishandles a
duplicate; the gap is that one fact class can fail to arrive at all.

CM-N1 reconciliation: the sub-gap's named mechanism
(`FrigateConfig::confirmed_outputs` rebuild from still-unspent Confirmed
outputs) was verified present at `b71401ee`
(`validate_confirmed_spend_material` is defined in
`spdk-core/src/monitor/events.rs:49` and called from
`spdk-wallet/src/chain_monitor.rs:226` (`ChainMonitor::validated`);
`scanners/remote/frigate/src/adapter.rs:247` only carries the
`confirmed_outputs` parameter into the wallet), so the FAIL verdict and its
"never delete this note" obligation carry over unchanged. The delivery
ruling for the whole surface remains D3 at-least-once; the
`spender_unattested()` zero-marker `Spent` (amended D2) is a DELIVERED
fact under this inventory, not a lost one (see SCENARIO-MATRIX.md §5).
