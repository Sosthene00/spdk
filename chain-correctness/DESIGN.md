# B1 — chain-correctness primitives (design notes)

Card t_a2556249 (frigate-restart, LOCAL lane). Ruling source:
`Obsidian/0 Inbox/G-unified-chain-monitor-grill.md`, D1–D6 binding.

## Self-containment and the G1 contract

`chain-correctness` depends only on `bitcoin` and `serde`. It has **no**
dependency on `scanners/`, `backends/`, `spdk-core`, or the unified trait
layer (lane G1 does not exist yet). The API is shaped so G1 can adopt it by
calling these functions from trait default methods — every primitive is a
pure function over plain data (`ObservedBlock`, `BlockLink`, `OwnedOutputRow`,
`ChainCheckpoint`), never over backend handles, so either backend
(`backends/blindbit-v1`, `scanners/remote/frigate`, `scanners/local`) feeds it
from its own data path without inversion of control.

## Deliverable → ruling mapping

| Deliverable | Ruling | Implementation |
|---|---|---|
| Chain identity probe, refuse-to-scan | D4 | `identity::probe_identity` — public networks: self-reported network + known genesis (`bitcoin` crate chain params); regtest: genesis proves nothing, so identity requires a hash-at-height-1 attestation from the backend's own data path, cross-checked against the configured bitcoind when provided (sanctioned cross-check, fail-fast). All mismatches are typed errors, never warnings. |
| Checkpoint `{height, block_hash}` committed only on a hash from the backend's own data path; never a bare height from an external URL | D3+D4 | `checkpoint::commit_checkpoint(offered_height, offered_hash, &ObservedBlock)` — refuses unless height+hash exactly match a block the backend itself delivered. |
| Hash verification = mandatory first step of every resume; mismatch = loud abort, not rescan from 0 | D4 | `checkpoint::verify_resume(&ChainCheckpoint, &ObservedBlock)` → `CheckpointMismatch` typed error. |
| Hash-continuity validator, break = typed error | D5 | `continuity::validate_continuity` / `validate_chain` → `HashContinuityBreak` / `NonConsecutiveHeights`. |
| Depth-buffer confirm rule, default 6, pure, shared by both backends | D5 | `depth::is_confirmed(tip, block, depth)` + `CONFIRMATION_DEPTH = 6`; height-0 (mempool sentinel, D2) never confirms. |
| `OwnedOutputState` rows `(txid, vout, block_hash, state)` + purge/invalidation path | D5 | `owned::OwnedOutputRow` (+ `block_height` reorg anchor), `owned::plan_reorg_invalidation`, `owned::partition_for_purge`. |
| Zero-match graded signal | D6 | `zero_match::ZeroMatchTracker::record_empty` → `Warn`, escalating to `ZeroMatchHardFail` once consecutive empty ranges cover more than `ZERO_MATCH_TIP_DELTA_LIMIT` (144) blocks of tip movement. |

## Reorg-below / across-checkpoint semantics (documented per D5)

* Fork **strictly above** the checkpoint: purge rows with
  `block_height >= fork_height`; the checkpoint survives; resume from it.
  Exactly-once dedupe stays intact — purging only removes rows, and the
  re-scan re-observes the same `(txid, vout)` identities.
* Fork **at or below** the checkpoint (reorg-across-checkpoint): the
  checkpoint is on the dead fork → `ReorgAcrossCheckpoint` typed error; the
  consumer invalidates the checkpoint and follows its own recovery policy.
  Never a silent rescan from 0 (D4).

## Schema-only parts (documented reason)

No D3–D5 ruling is schema-only here: every rule ships as executable code with
unit tests, including reorg-across-checkpoint semantics. Persistence of
`OwnedOutputRow` / `ChainCheckpoint` rows is deliberately left to consumers
(serde derives are provided); this crate owns the rules, not the storage.
