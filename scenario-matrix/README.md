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

The matrix is the executed spec of the unified surface: every scenario runs
green on `cargo test -p scenario-matrix`, one row per scenario per backend —
there are no `#[ignore]`d placeholders left. Where the contract is shared the
scenario is backend-parametric (S1–S6 exist as blindbit data-path rows S1–S6
and blindbit session rows S1b–S6b; S7–S11 exist as FrigateMonitor rows and
`legacy_`-prefixed scanner rows). No scenario drives the raw `FrigateScanner`
unless it is explicitly `legacy_`-prefixed (deprecated scanner, D-B).

| # | Backend | Scenario (test name) | Contract clause | Observable |
|---|---|---|---|---|
| S1 | blindbit (data path) | `s1_repoint_above_committed_checkpoint_resumes_safely` | D3, D4, D5 | Checkpoint survives a fork above it: resume verifies the checkpoint hash against a block from the backend's own data path, delivered fork blocks pass hash continuity, new checkpoint commits only on an observed hash. |
| S2 | blindbit (data path) | `s2_reorg_across_checkpoint_is_a_loud_abort` | D4, D5 | Fork at/below the checkpoint: `verify_resume` → typed `CheckpointMismatch` (loud abort, never a silent rescan from 0); reserved invalidation path → `ReorgAcrossCheckpoint`; fork strictly above → purge plan, checkpoint survives. |
| S3 | blindbit (data path) | `s3_stale_instance_old_chain_residue_refuses_resume` | D4, D5 | Stale instance serves old-chain residue above the new tip: residue fails checkpoint verification, and residue hashes contradict the live chain's parent links → `HashContinuityBreak`, scan aborted. |
| S4 | blindbit (data path) | `s4_flavor_misconfig_empty_but_valid_is_a_graded_zero_match` | D6 | Empty-but-valid data (advertised full flavor, empty indexes): zero match grades `Warn` first; after consecutive empty ranges cover more tip movement than the limit → `ZeroMatchHardFail`. |
| S5 | blindbit (data path) | `s5_flavor_routing_full_vs_cut_through` | blindbit flavor rule (D1/D4 context) | Full flavor hits `/tweak-index` only, cut-through hits `/tweaks` only; cut-through returns the dust-filtered tweak set. |
| S6 | blindbit (data path) | `s6_identity_probe_refusal` | D4 | Regtest identity requires a hash@1 attestation from the data path; mismatch with the bitcoind cross-check, missing attestation, or wrong self-reported network → typed refusal, no scan. Matching attestation → probe passes. |
| S1b | blindbit (session) | `s1b_blindbit_session_repoint_above_checkpoint_resumes_safely` | D3, D4, D5, D-K | The session checkpoint commits on observed hashes (deep EMPTY heights included, D-K); a repoint ABOVE the checkpoint survives: the mandatory resume verification reads the checkpoint height from the backend's own data path and the pull leg re-sweeps through the shared fold, re-committing hash-backed. |
| S2b | blindbit (session) | `s2b_blindbit_session_reorg_across_checkpoint_is_a_loud_abort` | D4, D5 | A repoint AT/BELOW the session checkpoint (a reorg across it) is a LOUD abort: the resume verification reads the checkpoint height from the backend's own data path and the hash mismatch is a typed failure — never a silent rescan from 0. |
| S3b | blindbit (session) | `s3b_blindbit_session_stale_residue_refuses_resume` | D4, D5 | Stale-instance residue: connect attests the residue tip as a FACT (the residue is internally consistent); bare checkpoint-hash verification alone PASSES (the trap — the residue still carries the committed hash), but the residue contradicts the live chain's parent links → `HashContinuityBreak`, loud abort. |
| S4b | blindbit (session) | `s4b_empty_stretches_carry_no_special_casing_on_the_session_surface` | CM-R2 (owner ruling 2026-12-31) | The D-J session zero-match gate is REMOVED: empty stretches carry no special-casing on the unified surface (long empty sweeps reach `CaughtUp`; pinned by the engine/facade/session unit tests — the scenario anchors the ruling). |
| S5b | blindbit (session) | `s5b_blindbit_session_flavor_routing_pull_index_live_cut_through` | D1 (flavor routing) | The session pull leg drives the FULL `/tweak-index` only; the live tick drives `/tweaks` only: live deltas never touch the full index and history never touches cut-through; the advanced tip is reported as a fact. |
| S6b | blindbit (session) | `s6b_blindbit_session_identity_probe_refusal` | D4, D6 | Identity and flavor refusals are the monitor's CONNECT-TIME probe: wrong self-reported network, no usable tweak flavor, or genesis contradiction refuse to scan with typed errors; a matching identity probes clean and the session binds. |
| S7 | frigate (monitor) | `s7_startup_sweep_delivers_confirmed_events_then_stays_live` | D1, D2, D-E | The mandatory startup sweep on `FrigateMonitor` delivers the confirmed payment with the block hash of the header path (D3/D4); the D-E `CaughtUp` fact ends the sweep BEFORE the live leg opens (the pull→push leg-switch `Extension` fact, D1); the stream STAYS OPEN after catch-up. |
| S8 | frigate (facade) | `s8_height_0_mempool_rows_never_confirm_on_the_monitor` | D2 | Height-0 (mempool) rows in the silent-payments history are confined to candidates — `Unconfirmed` events (the backend declares `mempool_leg`), never `Confirmed`. |
| S9 | frigate (facade) | `s9_subscribe_time_sweep_failure_is_a_disconnected_fact` | D2 | A subscribe-time sweep failure delivers no scan data — ONE terminal `Disconnected(ChainError)` fact and the stream ends (no retry, no partial data). |
| S10 | frigate (monitor) | `s10_connection_loss_surfaces_as_disconnected_then_closed_stream` | D6 | A mid-sweep connection loss delivers the block-5 `Confirmed`, then ONE `Disconnected` fact ends the stream — block 6 is never confirmed. Facts only; terminality is consumer policy. |
| S11 | frigate (monitor) | `s11_history_rewrite_mempool_spender_is_not_a_confirmed_spend` | D2, D5 | A mempool spender (height-0 row in the script history) is NOT a confirmed spend — only confirmed history rows produce spends. |
| S12 | frigate (monitor) | `s12_dropped_push_is_recovered_by_pull_truth` | D2 (push is an optimization, pull is truth) | A dropped push (the scripthash.subscribe notification is swallowed) never leaves the consumer stale: FrigateMonitor re-sweeps from the checkpoint on every `events()` call/reconnect and the sweep inspects the script-history pull surface itself — the spend is re-derived from pull alone. |
| S13 | frigate (monitor) | `s13_history_reorg_same_txid_new_height_is_reprocessed` | D5 (reorg reserved schema + invalidation path) | A reorg moves a confirmed transaction to a different block (same txid, new anchor), served on the in-stream re-inspection: the owned rows and the inspected-txid memo are purged from the stale anchor and the spend is re-derived with the new (height, block_hash) — the pre-reorg view is never frozen. |
| S14 | frigate (monitor) | `s14_frigate_bitcoind_crosscheck_declares_verified_tip` | D4 (checkpoints and identity; D3 tip capability) | The electrum wire cannot self-attest a hash for a height, so FrigateMonitor declares `verified_tip_with_hash` only when a bitcoind RPC cross-check is supplied at connect and its hash-at-height-1 attestation agrees with the wire's own data path (`get_block_header(1)`), via `probe_chain_identity` plus a direct wire-vs-bitcoind hash agreement check enforced on every network — checkpoints can then commit hash-backed on the frigate leg. |
| S14b | frigate (monitor) | `s14b_frigate_crosscheck_mismatch_refuses_to_scan` | D4 | A bitcoind cross-check that disagrees with the wire's hash-at-height-1 attestation is a loud `Consistency` fact: fail-fast, refuse to scan — never scan on a mis-attested chain. |
| S14c | frigate (facade) | `s14c_frigate_without_crosscheck_keeps_capability_undeclared` | D4/D2 | Without a supplied bitcoind cross-check, connect succeeds but `verified_tip_with_hash` stays undeclared (the wire cannot self-attest); consumers branch on the capability, never on backend identity. |
| S15 | frigate (monitor) | `s15_depth_buffer_holds_shallow_confirmations_until_deep` | D5 (depth-buffer confirm rule), D-E (Tip/CaughtUp facts), N7 (checkpoint progress on headers), D3/D4 (hash-attested anchors) | Shallow confirmations are HELD in the depth buffer until deep; the header leg is a data-path observation (N7/D3), so the checkpoint commits onto the deepest OBSERVED height the tip makes deep — under its OWN block hash with the truthful count. |
| S16 | frigate (monitor) | `s16_shallow_output_spend_never_precedes_confirmed` | D2, D5 | Spend ordering through the depth buffer: the drain delivers `Confirmed` before any `Spent`, and the re-derived spend carries the REAL confirmation depth of its block (7 at tip 12), never a hardcoded 1. |
| S17 | frigate (facade) | `s17_quiet_wallet_checkpoint_advances_on_headers_and_reconnect_resweeps_near_tip` | N7, D3, D-K, D-E | A quiet wallet still advances: header observations are data-path facts, so once the observed tip makes an OBSERVED height deep the checkpoint commits onto that height and hash (empty heights commit, D-K); the reconnect re-sweep subscribes from that checkpoint — near the tip, never from the birth height; `Tip` and `CaughtUp` facts asserted explicitly. |
| S18 | frigate (monitor) | `s18_header_reorg_same_height_different_hash_invalidates_and_rederives` | D5 | A same-height/different-hash header reorg is a loud invalidation: the held discovery anchored on the DEAD block is purged (it can never confirm under it), no `Confirmed` ever carries the dead hash, and the re-derivation confirms under the LIVE block once the pushed headers make it deep. |
| S7L | frigate (scanner, `legacy_`) | `legacy_s7_startup_sweep_delivers_confirmed_events_then_closes` | D1, D2 (pre-unification, deprecated `FrigateScanner`) | The legacy scanner's own startup-sweep behavior, kept green behind the `legacy_` prefix only (D-B keeps the deprecated scanner until consumers migrate). |
| S8L | frigate (scanner, `legacy_`) | `legacy_s8_height_0_mempool_rows_never_confirm` | D2 (pre-unification) | Legacy scanner: height-0 mempool rows never confirm. |
| S9L | frigate (scanner, `legacy_`) | `legacy_s9_subscribe_time_sweep_failure_is_terminal` | D2 (pre-unification) | Legacy scanner: a subscribe-time sweep failure is terminal. |
| S10L | frigate (scanner, `legacy_`) | `legacy_s10_connection_loss_surfaces_as_closed_stream` | D6 (pre-unification) | Legacy scanner: a mid-sweep connection loss surfaces as a closed stream. |
| S11L | frigate (scanner, `legacy_`) | `legacy_s11_history_rewrite_recomputed_on_resweep` | D2, D5 (pre-unification) | Legacy scanner: a history rewrite is recomputed on re-sweep. |
