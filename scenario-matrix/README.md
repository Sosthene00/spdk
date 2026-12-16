# scenario-matrix — B2 wire-level regtest scenario matrix harness (D6)

The executable spec for the unified chain-monitor contract (rulings D1–D6 in
`Obsidian/0 Inbox/G-unified-chain-monitor-grill.md`): fake servers with
scriptable per-block/per-request responses, driven by the REAL wire clients
(`backend-blindbit-v1` over HTTP, `frigate` scanner over electrum JSON-RPC),
asserting CONSUMER-VISIBLE behavior only — event sequences and checkpoint
safety. It depends on `chain-correctness` (B1 primitives) but on **no** trait
layer: the integration card runs the same scenarios against the unified
backends.

Determinism: every race is staged in a fixture script (queued responses,
staged drops, staged rewrites). No real timing anywhere; the `LIVE` timeout
in tests is a liveness bound so a broken fixture fails instead of hanging.

## Fixtures

| Fixture | Wire surface | Staged failure modes |
|---|---|---|
| `BlindbitFixture` (`src/blindbit_fixture.rs`) | blindbit-oracle HTTP: `block-height`, `tweak-index/{h}`, `tweaks/{h}` (cut-through), `filter/new-utxos/{h}`, `filter/spent/{h}`, `spent-index/{h}`, `utxos/{h}`, `info` | flavor misconfiguration (empty-but-valid `[]`), stale instance with old-chain residue above the new tip, re-pointed chain (free-form hash attestation, incl. hash@1), correct full + cut-through flavors |
| `ElectrumFixture` (`src/electrum_fixture.rs`) | line-delimited JSON-RPC over TCP: `server.version`, `blockchain.silentpayments.subscribe` (+ push), `blockchain.block.header`, `blockchain.transaction.get`, `blockchain.scripthash.subscribe` (+ push), `blockchain.scripthash.get_history` | history rewrite/reorg (second query returns rewritten history), dropped push (notification suppressed), subscribe-time sweep failure (error response), height-0 mempool entries, mid-sweep connection drop |

## Scenario matrix

| # | Scenario (test name) | Contract clause | Observable |
|---|---|---|---|
| S1 | `s1_repoint_above_committed_checkpoint_resumes_safely` | D3, D4, D5 | Checkpoint survives a fork above it: resume verifies the checkpoint hash against a block from the backend's own data path, delivered fork blocks pass hash continuity, new checkpoint commits only on an observed hash. |
| S2 | `s2_reorg_across_checkpoint_is_a_loud_abort` | D4, D5 | Fork at/below the checkpoint: `verify_resume` → typed `CheckpointMismatch` (loud abort, never a silent rescan from 0); reserved invalidation path → `ReorgAcrossCheckpoint`; fork strictly above → purge plan, checkpoint survives. |
| S3 | `s3_stale_instance_old_chain_residue_refuses_resume` | D4, D5 | Stale instance serves old-chain residue above the new tip: residue fails checkpoint verification, and residue hashes contradict the live chain's parent links → `HashContinuityBreak`, scan aborted. |
| S4 | `s4_flavor_misconfig_empty_but_valid_is_a_graded_zero_match` | D6 | Empty-but-valid data (advertised full flavor, empty indexes): zero match grades `Warn` first; after consecutive empty ranges cover more tip movement than the limit → `ZeroMatchHardFail`. |
| S5 | `s5_flavor_routing_full_vs_cut_through` | blindbit flavor rule (D1/D4 context) | Full flavor hits `/tweak-index` only, cut-through hits `/tweaks` only; cut-through returns the dust-filtered tweak set. |
| S6 | `s6_identity_probe_refusal` | D4 | Regtest identity requires a hash@1 attestation from the data path; mismatch with the bitcoind cross-check, missing attestation, or wrong self-reported network → typed refusal, no scan. Matching attestation → probe passes. |
| S7 | `s7_startup_sweep_delivers_confirmed_events_then_closes` | D1, D2 | Mandatory one-shot startup sweep over a real fabricated silent payment: confirmed event with the block hash from the header path, then the scan stream closes at progress 1.0. |
| S8 | `s8_height_0_mempool_rows_never_confirm` | D2 | Height-0 (mempool) rows in the subscription history produce NO scan event — mempool is never a confirmation. |
| S9 | `s9_subscribe_time_sweep_failure_is_terminal` | D2 | Subscribe-time sweep failure: event stream closes with no partial data (terminal fact; recovery is consumer policy). |
| S10 | `s10_connection_loss_surfaces_as_closed_stream` | D6 | Mid-sweep connection drop (staged): the stream closes after the already-delivered events — connection loss is reported as a fact, not hidden. |
| S11 | `s11_history_rewrite_recomputed_on_resweep` | D2, D5 | Staged history rewrite: a mempool spender (height 0) in the script history is not reported as a confirmed spend; only confirmed history rows produce spends. |
| S12 | `s12_dropped_push_is_recovered_by_pull_truth` | **D2** (push is an optimization, pull is truth) | A dropped push (the scripthash.subscribe notification is swallowed) never leaves the consumer stale: FrigateMonitor re-sweeps from the checkpoint on every `events()` call/reconnect and the sweep inspects the script-history pull surface itself — the spend is re-derived from pull alone. |
| S13 | `s13_history_reorg_same_txid_new_height_is_reprocessed` | **D5** (reorg reserved schema + invalidation path) | A reorg moves a confirmed transaction to a different block (same txid, new anchor), served on the in-stream re-inspection: the owned rows and the inspected-txid memo are purged from the stale anchor and the spend is re-derived with the new (height, block_hash) — the pre-reorg view is never frozen. |

Expected-failure scenarios are pinned with `#[ignore = "<violated clause>"]`
so `cargo test --workspace` stays green while keeping them enumerated as the
integration card's checklist. Run them explicitly with
`cargo test -p scenario-matrix -- --ignored`.
| S14 | `s14_frigate_bitcoind_crosscheck_declares_verified_tip` | **D4** (checkpoints and identity; D3 tip capability) | The electrum wire cannot self-attest a hash for a height, so FrigateMonitor declares `verified_tip_with_hash` only when a bitcoind RPC cross-check is supplied at connect and its hash-at-height-1 attestation agrees with the wire's own data path (`get_block_header(1)`), via `probe_chain_identity` plus a direct wire-vs-bitcoind hash agreement check enforced on every network — checkpoints can then commit hash-backed on the frigate leg. |
| S14b | `s14b_frigate_crosscheck_mismatch_refuses_to_scan` | **D4** | A bitcoind cross-check that disagrees with the wire's hash-at-height-1 attestation is a loud `Consistency` fact: fail-fast, refuse to scan — never scan on a mis-attested chain. |
| S14c | `s14c_frigate_without_crosscheck_keeps_capability_undeclared` | **D4/D2** | Without a supplied bitcoind cross-check, connect succeeds but `verified_tip_with_hash` stays undeclared (the wire cannot self-attest); consumers branch on the capability, never on backend identity. |
