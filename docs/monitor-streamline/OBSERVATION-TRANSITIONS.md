# Observation transition table — CM-N2 deliverable

Every transition T1-T26 of the monitor scenario matrix
(`docs/monitor-streamline/SCENARIO-MATRIX.md`) names the `Observation`
variant (`spdk-core/src/monitor/observation.rs`) that drives it and the
`MonitorFold` method the seam maps it onto — **no gaps**. Binding context:
`spdk-core/src/monitor/CONTRACT.md` (rules 1-13) and the owner rulings
summarized on the CM-N2 card (mempool candidates survive reorgs; mempool
spend is never a confirmed `Spent`, S11; at-least-once delivery).

The seam entry point is `MonitorFold::observe(&Observation) ->
(Vec<MonitorEvent>, Stop)`. The fold methods themselves are UNCHANGED
(D1 expand phase: nothing is deleted); the mapping is pure composition.
Final variant naming may differ from the card draft where noted.

## T1-T26 → Observation variant → fold method

| ID | Transition | Observation variant | Fold method | Notes |
|----|-----------|---------------------|-------------|-------|
| T1 | `on_sweep_discovery`, height-0 batch | `SweepDiscoveries { batch: height-0 }` (or the single-output legacy `Output { origin: Mempool }`) | `on_sweep_discovery` | mempool candidates: never commit (rule 6), survive reorg purges (T23 owner ruling) |
| T2 | `on_sweep_discovery`, confirmed height without hash | `SweepDiscoveries` (mined, `block_hash: None` at `height > 0`) | `on_sweep_discovery` | loud alone-`Disconnected(SweepFailed)` fact; graded stop ends the stream |
| T3 | `on_sweep_discovery`, invalid height | `SweepDiscoveries` | `on_sweep_discovery` | `Disconnected(Consistency)` |
| T4 | `on_sweep_discovery`, below checkpoint | `SweepDiscoveries` | `on_sweep_discovery` | suppressed; the checkpoint never regresses |
| T5 | `on_sweep_discovery`, re-observed height, different hash | `SweepDiscoveries` | `on_sweep_discovery` → `invalidate_from` (T23) | fork ≤ checkpoint → `Disconnected(Consistency)`; mempool candidates NOT purged (owner ruling) |
| T6 | `on_sweep_discovery`, deep batch | `SweepDiscoveries` | `on_sweep_discovery` | `Confirmed` ×new outputs, held spends release after (D-G), `Checkpoint` iff moved |
| T7 | `on_sweep_discovery`, shallow batch | `SweepDiscoveries` | `on_sweep_discovery` | hash-attested `Unconfirmed` facts held in the depth buffer |
| T8 | `on_confirmed_block`, below checkpoint | `ConfirmedBlock { leg, block, spends }` | `on_confirmed_block` | ∅ |
| T9 | `on_confirmed_block`, held height, LIVE leg | `ConfirmedBlock { leg: Live, .. }` | `on_confirmed_block` | dedupes away; live NEVER grows the canonical holder |
| T10 | `on_confirmed_block`, held height, PULL leg | `ConfirmedBlock { leg: Pull, .. }` | `on_confirmed_block` | union MERGE into the holder (may grow, never shrink); surfaces at the drain |
| T11 | `on_confirmed_block`, deep, new height | `ConfirmedBlock` | `on_confirmed_block` (→ `fold_block` commit) | `Confirmed` then `Spent` (same-block D-G swap); `Checkpoint` iff moved |
| T12 | `on_confirmed_block`, shallow, new height | `ConfirmedBlock` | `on_confirmed_block` | bundle held whole |
| T13 | `fold_block` (drain path) | `ConnectTipSettle` (and `CatchUpComplete`) | `settle_connect_tip` → `drain_deep` | `fold_block` itself is session glue (T25); the seam's drain path is the settle |
| T14 | `on_candidate_confirmation` | `CandidateConfirmation { txid, height, hash }` | `on_candidate_confirmation` | candidate consumed; `Confirmed` under the confirming hash; held spends release after |
| T15 | `on_spends` | `Spend { outpoint, spent_by, origin }` | `observe_tip` (own-block attestation) → `on_spends` | fail-closed: unobserved/shallow own block is HELD; a `Mempool` origin is never folded (S11) |
| T16 | `drain_deep` | `ConnectTipSettle` / `CatchUpComplete` (after a `BlockHeader` tip advance) | `drain_deep` | held facts drain ascending under their OWN hashes |
| T17 | `release_held_spends` | internal — reached via `ConnectTipSettle` / `CatchUpComplete` / every fold entry | `release_held_spends` | after every drain; Spent appended after its Confirmed (D-G) |
| T18 | `settle_connect_tip` | `ConnectTipSettle { height, hash }` | `settle_connect_tip` | only after sweep completion; stale tip (observed hash differs) settles nothing |
| T19 | `observe_block` | `BlockHeader { height, hash, parent_hash }` | `observe_block` | continuity fork-check + purge (T23); emits nothing by itself |
| T20 | `observe_tip` | `Tip { height, hash }` | `observe_tip` → `MonitorEvent::Tip` | does NOT advance the depth tip (D5) |
| T21 | `commit_deep_observed` | `CheckpointCap { min_queued: None }` (also inside `CatchUpComplete`) | `commit_deep_observed_capped(None)` → `commit_deep_observed` | deepest OBSERVED deep height commits (D3/D-K) |
| T22 | `commit_deep_observed_capped(min_queued)` | `CheckpointCap { min_queued: Some(h) }` | `commit_deep_observed_capped` | grok F6 cap: never commits at/above the queued fetch's confirming height; deferred, not dropped |
| T23 | `invalidate_from(fork)` | internal — triggered by `Tip` / `BlockHeader` / `SweepDiscoveries` / `ConfirmedBlock` fork detection | `invalidate_from` | purge rows ≥ fork, drop dead-chain holds; mempool candidate set UNTOUCHED (owner ruling CM-N1) |
| T24 | `record_spend` | internal — reached via `Spend` / `ConfirmedBlock` spend anchoring | `record_spend` | appends the Spent owned row (anchored-row dedupe) |
| T25 | `fold_session_bundle` | session glue (`core.rs`), pending D1 deletion; fold reach = `ConfirmedBlock` | `fold_session_bundle` | the seam equivalent is `ConfirmedBlock` + the B3 gate below |
| T26 | `session_legs` tick | session glue (`core.rs`), pending D1 deletion; seam composition order: `Tip` → `SweepDiscoveries` → `ConnectTipSettle` → `CatchUpComplete` → `ConfirmedBlock { Live }` | `session_legs` | `CaughtUp` AFTER the last sweep fact, BEFORE `Extension` (rule 11) |

## grok B3 — the rule-7 gate has ONE owner in the seam

`MonitorFold::observe` is the single owner of the commit-on-observed gate:
after EVERY observation it verifies that any checkpoint advance that
observation produced is hash-backed by the seam's own observations
(`observed_blocks`), through `integrity::commit_on_observed` — the same
verification the session's `fold_session_bundle` performs today. The
session-layer copy is LEGACY pending D1 deletion; new ingest paths MUST go
through `observe`, never around the gate. The gate is stateless: it
compares the fold's checkpoint before and after the single observation, so
an unmoved checkpoint re-verifies harmlessly. An unbacked advance is a loud
`Disconnected(Consistency)` fact and ends the stream (rule 4).

## Graded stop

`Stop::Ended` fires exactly when the observation produced a
`MonitorEvent::Disconnected` fact — a terminal `Observation::Disconnected`
/ `Observation::Failed`, a fold-surfaced failure (T2/T3/T5, rule 4), or the
B3 gate failing. Every other observation returns `Stop::Continue`.
Terminality and recovery remain consumer policy (D6).
