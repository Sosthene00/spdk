# Monitor scenario matrix — CM-S1 deliverable 1, repaired & completed under CM-N1

Enumerated scenario matrix for the unified monitor surface at
`feat/chain_monitor` @ `b71401ee` (ported from `cm-merge-integration` @
`f79c7386` and reconciled against this tree — CM-N1). Derived by ENUMERATION — the
`MonitorEvent` variants of `spdk-core/src/monitor/events.rs` crossed with
every fold state transition actually present in
`spdk-core/src/monitor/fold.rs` and the session tick in
`spdk-core/src/monitor/core.rs` — not by hand-picking interesting cases.
Every cell specifies the expected event sequence. Binding context:
`spdk-core/src/monitor/CONTRACT.md` (rules 1–13) at the same sha.

Status: **specification, not yet test coverage.** Cells marked ⚠ in
§7 are specified here but have no red/green test pinning them yet; they
seed the CM-S series scenario cards.

## 1. Enumerated event alphabet

| ID | Variant / shape | Distinguishing fields |
|----|-----------------|-----------------------|
| V1 | `Unconfirmed` — mempool candidate | `output.block_hash = None`, `output.confirmation_depth = 0`, `height = 0` |
| V2 | `Unconfirmed` — shallow mined fact (CM-R8) | `output.block_hash = Some`, `height` = confirming height, `output.confirmation_depth = tip − height + 1` |
| V3 | `Confirmed(OutputEvent)` | `block_hash = Some`, truthful re-measured depth, `spend: Some` on every production path |
| V4 | `Spent(SpendEvent)` | `spent_outpoint`, `spent_by`, own-block hash, own-block depth |
| V5 | `Disconnected(ChainError)` | terminal for the stream (D6: terminality is consumer policy) |
| V6 | `Extension(BackendExtension)` | provenance tag; never duplicated while provenance is unchanged |
| V7 | `Tip { height, block_hash }` | observed best block; same-height different-hash = reorg of the observed view |
| V8 | `Checkpoint { height, block_hash }` | the resume pair; fires exactly when the committed pair moves forward |
| V9 | `Capabilities(CapabilitySet)` | first fact of every facade stream only |
| V10 | `CaughtUp` | once per stream, after the last sweep-derived fact |

## 2. Enumerated fold transitions

Entry points of `MonitorFold` (fold.rs) and the session glue
(`core.rs::session_legs` / `fold_session_bundle`), in source order.
"Sweep" = history-sweep surface (`on_sweep_discovery`,
`on_candidate_confirmation`); per CONTRACT rule 2 it is the ONLY place an
unconfirmed candidate converts.

| ID | Transition | Trigger |
|----|-----------|---------|
| T1 | `on_sweep_discovery`, height-0 batch | mempool candidate batch (height-0 / None-hash sentinel) |
| T2 | `on_sweep_discovery`, confirmed height without hash | `block_hash = None` at `height > 0` |
| T3 | `on_sweep_discovery`, invalid height | `Height::from_consensus` fails |
| T4 | `on_sweep_discovery`, below checkpoint | `height < checkpoint.height` |
| T5 | `on_sweep_discovery`, re-observed height, different hash | fork of the observed view |
| T6 | `on_sweep_discovery`, deep batch | `confirms(height)` true |
| T7 | `on_sweep_discovery`, shallow batch | `confirms(height)` false |
| T8 | `on_confirmed_block`, below checkpoint | bundle height < checkpoint |
| T9 | `on_confirmed_block`, held height, LIVE leg | duplicate delivery of a held height, live |
| T10 | `on_confirmed_block`, held height, PULL leg | duplicate delivery of a held height, pull (merge) |
| T11 | `on_confirmed_block`, deep, new height | deep bundle folds immediately |
| T12 | `on_confirmed_block`, shallow, new height | bundle held whole |
| T13 | `fold_block` (drain path) | a held bundle drains deep |
| T14 | `on_candidate_confirmation` | mempool candidate tx confirmed (history inspection) |
| T15 | `on_spends` | push-leg confirmed spend facts |
| T16 | `drain_deep` | tip advance makes held facts deep |
| T17 | `release_held_spends` | after every fold entry point / drain |
| T18 | `settle_connect_tip` | connect tip settles after sweep completion |
| T19 | `observe_block` | header/history continuity observation |
| T20 | `observe_tip` | connect-time tip report (no depth advance) |
| T21 | `commit_deep_observed` | header-leg checkpoint progress |
| T22 | `commit_deep_observed_capped(min_queued)` | capped behind a queued fetch |
| T23 | `invalidate_from(fork)` | reorg purge |
| T24 | `record_spend` | Spent row anchoring |
| T25 | `fold_session_bundle` | session-leg bundle fold + checkpoint sync |
| T26 | `session_legs` tick | Refresh → Pull → Drain → SweepReport → Live legs |

## 3. The matrix: transition × expected event sequence

`∅` = no event of that variant is structurally possible from this
transition (with the stated reason). Sequences are ordered left-to-right
as the consumer observes them.

| Transition | V1 mempool cand. | V2 mined fact | V3 Confirmed | V4 Spent | V5 Disconnected | V6 Extension | V7 Tip | V8 Checkpoint |
|---|---|---|---|---|---|---|---|---|
| T1 | `Unconfirmed{h=0,hash=None,depth=0}` ×each NEW candidate, discovery order; repeats → ∅ | ∅ (height-0 carries no hash) | ∅ (rule 2: candidates confirm only in a history sweep) | ∅ | ∅ | ∅ | ∅ | ∅ (mempool never commits, rule 6) |
| T2 | ∅ | ∅ | ∅ | ∅ | `Disconnected(SweepFailed "confirmed discovery at height H has no backend-attested block hash")`, alone, nothing else for the batch | ∅ | ∅ | ∅ |
| T3 | ∅ | ∅ | ∅ | ∅ | `Disconnected(Consistency "invalid block height …")` | ∅ | ∅ | ∅ |
| T4 | ∅ | ∅ | ∅ (suppressed: already reflected in the checkpoint) | ∅ | ∅ | ∅ | ∅ | ∅ (never regresses) |
| T5 | ∅ (no event — and per the owner ruling below, mempool candidates are NOT purged by a reorg: they sit untouched, see G-1) | held pre-fork facts die; re-derivation only via later sweeps | re-derived later under post-fork hash only | held spends on dead chain dropped | fork ≤ checkpoint → `Disconnected(Consistency)` from the integrity fact (ReorgAcrossCheckpoint), stream ends | ∅ | ∅ | ∅ (checkpoint survives; never regresses) |
| T6 | ∅ | ∅ | `Confirmed{hash=Some,depth=tip−h+1,spend=Some}` ×each NEW output; dedupe memo → repeats ∅ | held spends of these outputs release AFTER the Confirmed (D-G) | ∅ | ∅ | ∅ | `Checkpoint{h,hash}` iff the committed pair moved forward |
| T7 | ∅ | `Unconfirmed{hash=Some,height,depth=tip−h+1}` ×each not-yet-held output, exactly once per delivery | ∅ (held in `pending_confirms`) | ∅ (spends of held outputs hold with them) | ∅ | ∅ | ∅ | ∅ (nothing commits while shallow) |
| T8 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ |
| T9 | ∅ | ∅ | only what `drain_deep` releases (live never grows the holder) | idem | ∅ | ∅ | ∅ | only via drained folds |
| T10 | ∅ | ∅ | union-merged facts surface at the drain (pull may GROW the holder, never shrink) | idem, merged by outpoint | ∅ | ∅ | ∅ | only via drained folds |
| T11 | (if a candidate spends here: its Confirmed comes first, see T13) | ∅ | `Confirmed` ×each new output via `events_for_block`; same-block spend of a candidate → `Confirmed` immediately before its `Spent` | `Spent{own-block hash, re-measured depth}` after the Confirmed; already-anchored outpoint → ∅ | ∅ | ∅ | ∅ | `Checkpoint{h,hash}` iff moved |
| T12 | ∅ | `Unconfirmed{hash=Some}` ×each matched output not already held, once | ∅ (bundle held WHOLE) | ∅ | ∅ | ∅ | ∅ | ∅ |
| T13 | candidate drained if converted | ∅ | held bundle's Confirmed facts, ascending height | held bundle's Spent facts; a held output's own same-block Spent is SWAPPED behind its Confirmed (D-G) | ∅ | ∅ | ∅ | `Checkpoint` per drained fold if moved |
| T14 | candidate consumed (drained from `unconfirmed`) | ∅ | `Confirmed{hash=Some,depth}` ×every candidate vout of the tx (deep); below-checkpoint conversion still emits Confirmed, never re-commits | held spends release after | ∅ | ∅ | ∅ | ∅ (never moves the checkpoint backward) |
| T15 | ∅ | ∅ | ∅ | `Spent` when output confirmed AND own block observed+deep; held once (exactly-once) otherwise; FAIL-CLOSED: unobserved own-block hash is HELD, never emitted at depth 1 | ∅ | ∅ | ∅ | ∅ |
| T16 | held candidates drain on conversion | ∅ | `Confirmed` for drained `pending_confirms`, ascending height, under their OWN hash | released held spends appended after | ∅ | ∅ | ∅ | `Checkpoint` after each drained confirm if moved |
| T17 | ∅ | ∅ | ∅ | `Spent{re-measured depth}` for holds whose output is confirmed AND own block deep, hold order preserved | ∅ | ∅ | ∅ | ∅ |
| T18 | ∅ | ∅ | drained by T16 | released by T17 | ∅ | ∅ | ∅ | via drained folds |
| T19 | ∅ | ∅ | ∅ | ∅ | ∅ (errors surface at the folding entry point) | ∅ | ∅ | ∅ (advances the depth tip only) |
| T20 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ (deliberately no depth advance mid-sweep) |
| T21 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | `Checkpoint{deepest OBSERVED height ≤ tip−(depth−1)}` iff > committed; unobserved window / quiet repeat → ∅ |
| T22 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | capped: never commits at/above `min_queued`'s confirming height; `None` → T21 |
| T23 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ (pure state: purge rows ≥ fork, drop dead-chain holds, clamp depth tip, retain observed < fork; the unconfirmed candidate set is UNTOUCHED — owner ruling CM-N1, pinned by the fold test a_reorg_keeps_mempool_candidates) |
| T24 | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ | ∅ (appends the Spent owned row) |
| T25 | ∅ | ∅ | as T9–T12 | idem | fork-check failure → `Disconnected(integrity)` and the tick STOPS (rule 4); unbacked checkpoint advance → `Disconnected(Consistency)` and stop | ∅ | ∅ | via fold advance, synced only through `commit_on_observed` |
| T26 | ∅ | ∅ | pull/live fold facts, in leg order | idem | refresh/poll error → `Disconnected`, stream ends | `Extension` once at live open (rule 10) | `Tip` (pull-observed) in SweepReport; `Tip` at LiveTip only when the tip advanced; facade collapses unchanged repeats | via folds; then `CaughtUp` AFTER the last sweep fact and BEFORE `Extension` (rule 11) |

V9 (`Capabilities`) never appears in this table by construction: it is a
facade-level fact (`spdk-wallet/src/chain_monitor.rs`), the FIRST fact of
every facade stream, never emitted by a fold or session transition.
V10 (`CaughtUp`) appears only in T26's SweepReport and is collapsed to
once per facade stream.

## 4. Crash-timeline cells (restart between two checkpoint commits)

Fixture: a block sequence B(a+1)…B(b) producing two checkpoint commits
C1 = `Checkpoint{h_a}` and C2 = `Checkpoint{h_b}` (h_a < h_b), with
discoveries and a spend between them. A crash/restart = a NEW
`ChainMonitor` constructed from the consumer's last PERSISTED pair
(MIGRATION.md §Persistence and reconnect). Enumerated restart points:

| Restart point | Expected event sequence on the new stream |
|---|---|
| R0 — before C1 (nothing persisted past the old checkpoint) | `Capabilities` → sweep `cp+1..=tip` re-derives EVERYTHING: the same V2/V3/V4 facts re-emitted (at-least-once across streams; the fold dedupe memo is per-stream) → `Checkpoint{h_a}` again → … → `Checkpoint{h_b}`. No fact may be skipped; no `Confirmed` dedupes against the dead stream's memo. |
| R1 — C1 emitted, consumer persisted C1, crash before C2 | `Capabilities` → sweep starts at h_a+1 (never re-sweeps ≤ h_a; checkpoint never regresses) → facts for blocks > h_a only → `Checkpoint{h_b}`. Already-persisted Confirmed outputs re-delivered: consumer dedupes per outpoint (documented obligation). |
| R2 — mid-catch-up between C1 and C2 (some post-C1 Confirmed delivered, not persisted as a checkpoint) | same as R1 for the sweep range; the re-delivered Confirmed facts MUST re-arrive (the consumer's outpoint set, not the checkpoint, is the dedupe truth). The shallow tail (held discoveries below h_b's depth window) re-derives and confirms under the same hashes. |
| R3 — C2 persisted, crash during the live leg | `Capabilities` → sweep `h_b+1..=tip` (usually empty or short) → `CaughtUp` → live facts. A quiet wallet may emit no V3 at all before `CaughtUp` (D-K: quiet progress is checkpoint-only). |
| R4 — crash while a spend is HELD (D-G gate, not yet released) | the held spend does NOT survive the restart (fold state is in-memory): the re-sweep re-derives it from history and re-emits `Confirmed` (if not persisted) then `Spent` — Confirmed-before-Spent holds again on the new stream. Never a `Spent` without its `Confirmed` across a restart. |
| R5 — crash after a Checkpoint whose height sits ABOVE an un-persisted Confirmed | forbidden by construction: `Checkpoint{h}` commits only when h is deep, and every output at ≤ h has already emitted its `Confirmed` (T11/T13 commit after the fold). If a consumer persists a checkpoint whose earlier Confirmed events it dropped, the gap is consumer error — the monitor re-delivers nothing below the checkpoint (T4). |

Cross-cutting invariants pinned for every restart: `Checkpoint` never
regresses (T21); `Confirmed` is at-least-once across streams and
exactly-once within a stream (fold memo); `Spent` is exactly-once per
outpoint per stream (anchored-row dedupe, T24/fold_block) and at-least-once
across streams until the consumer applies it against its unspent set.

## 5. spent_by-erasure cells (identical block sequence ± witness data)

AMENDED D2 (owner ruling, CM-N1): `spent_by` may be the ZERO MARKER —
`spender_unattested()`, the all-zeros Txid already emitted by the
blindbit /utxos-mapping data path (`chain/blindbit-v1/src/monitor.rs`).
An unknown spender is ACCEPTABLE DEGRADED UX; the server-side fix is
deferred. A zero-marker `Spent` is a DELIVERED fact, not a lost one.

Same block sequence B1…Bn containing a spend S of a tracked outpoint O,
run twice under the SAME zero-marker policy: once with the spending
transaction's witness/tx data available to the backend, once without
(erased). The fold sees only what the backend's data path derives
(`matched_inputs{outpoint, spent_by}`).

| Run | Expected event sequence |
|---|---|
| W1 — witness data present, full-attribution backend | `Confirmed(O)` (at depth) → `Spent{spent_outpoint: O, spent_by: txid(S), block_hash: Bk, depth}` once O's own confirmation and Bk are deep. `spent_by` is the real spending txid. |
| W2 — witness data erased at Bk, zero-marker policy | the backend still attributes the spend by outpoint mapping and emits `Spent{spent_by: spender_unattested() (all-zeros), block_hash: Bk, depth}` — the fact is DELIVERED with an unattested spender (degraded UX per amended D2), never silently dropped. The wallet applies the spend against its unspent set exactly as in W1; only the `spent_by` bytes differ. |
| W3 — witness data erased at Bk, later re-delivered WITH data (same stream, full-attribution backend) | the re-delivered block folds through T9/T10 merge semantics: while Bk is still held the pull leg may grow the holder; once Bk has drained and the outpoint row is anchored, a duplicate `Spent` dedupes away (exactly-once). If Bk was never delivered with data on this stream, the with-data delivery yields the W1 sequence (late `Spent`, truthful re-measured depth). |
| W4 — witness data erased, spend of a HELD (shallow) output | no `Spent` now and no hold is created (nothing to hold: no spend fact exists); when the attribution arrives later, the T15/T17 release rules apply with Confirmed-before-Spent preserved. A zero-marker backend reports the spend as soon as its mapping sees it, regardless of witness data. |

Erasure invariance (amended D2): GIVEN the same zero-marker policy, the
wallet state (owned outpoint set, unspent set, applied spends) and the
checkpoint bytes are IDENTICAL with and without witness data — erasure
may only degrade `spent_by` attribution (real txid → zero marker), never
delivery, ordering, or checkpoint semantics. Two standing invariants are
unchanged: erasure may never FABRICATE a spend — `spent_by` is only ever
emitted from backend-derived data, and the all-zeros marker is the
documented NOT-ATTESTED sentinel, never a guessed txid; and a backend
that cannot attribute spends at all declares no spend attribution it
cannot attest.

## 6. Enumerated gaps found by the enumeration (no transition exists)

| Gap | Enumeration result | Consequence |
|---|---|---|
| G-1: **unconfirmed aging does not exist — and a reorg does not purge candidates.** The card names "unconfirmed aging" as a transition to cross; `fold.rs` has NONE — `unconfirmed`/`unconfirmed_material` entries live until a history sweep converts them (T14) or the stream ends. OWNER RULING (CM-N1, founder): a reorg does NOT purge mempool candidates either — `invalidate_from` (T23) touches owned rows, the `pending_*` buffers, observed blocks and the depth tip, NEVER `unconfirmed`; a mempool transaction is unaffected by a reorg of the confirmed chain and sits until mined. | No transition T-aging; T23 leaves the candidate set in place. | Both behaviors are the DESIRED behavior, asserted as CURRENT behavior by the green fold test `a_reorg_keeps_mempool_candidates` (spdk-core/src/monitor/fold.rs): candidates are candidate-only (rule 6) and reorg-immune. If the owner ever wants eviction or reorg-purge, that is a new ruling, not a bug fix. |
| G-2: **`Tip` has no erasure/rollback event.** A reorg of the observed view surfaces only as a different-hash fact at the same height (T19/T25 fork check) — there is no `Tip` "unwind" variant. | Consumers see the new hash, never an explicit undo. | Owned-row purge (T23) is the recovery; consumers must treat a hash change at a persisted height as reorg-of-view. |
| G-3: **V9/V10 have no session-layer transition.** `Capabilities` is facade-only; `CaughtUp` is session-only (T26). | A raw `MonitorSession` stream never opens with `Capabilities`. | Consumers must not expect V9 below the facade. |

## 7. Coverage map (matrix cell → existing test pin)

| Cell group | Pinned by (existing, green) | Unpinned (⚠ seeds for CM-S scenarios) |
|---|---|---|
| T1, T4, T6, T7 (sweep folds) | `fold.rs` unit tests; `monitor_event_order.rs` t1m–t3m; wallet facade tests | ⚠ T1 repeat-candidate idempotence across two sweeps in ONE stream |
| T2 (None-hash sentinel) | `fold.rs` (no-hash → SweepFailed path) | ⚠ end-to-end: backend serves a confirmed height with `hash=null` |
| T5, T23 (reorg purge) | `fold.rs` cm_r8_reorg tests + `a_reorg_keeps_mempool_candidates` (reorg keeps mempool candidates) | ⚠ cross-checkpoint reorg end-to-end (ReorgAcrossCheckpoint through the facade) |
| T9/T10 (held-height merge, pull vs live) | `fold.rs` + session tests | ⚠ live-then-pull merge visible on ONE facade stream |
| T13 (D-G swap on drain) | `fold.rs` shared_fold_confirms_before_spent_across_the_gate | — |
| T15/T17 (spend gates, fail-closed) | `fold.rs` unobserved-block hold tests | ⚠ W2/W3 erasure cells (§5) |
| T18 (settle_connect_tip) | `fold.rs` connect_tip / stale-tip tests | — |
| T21/T22 (header commits, cap) | `fold.rs` header_commit / capped_commit tests | ⚠ capped commit releasing after the queue drains, on the facade stream |
| T26 (tick order) | `core.rs` session tests; wallet `one_stream_spans_quiet_ticks…`, `failed_poll…` | — |
| §4 restart cells | wallet `persisted_checkpoint_payload_drives_the_reconnect` (R1 shape only) | ⚠ R0/R2/R4/R5 as scenario tests |
| §5 erasure cells | none end-to-end (zero-marker `spent_by` path pinned by `chain/blindbit-v1/src/monitor.rs` `pin_blindbit_confirmed_events_carry_spend_material`) | ⚠ W1–W4 |
