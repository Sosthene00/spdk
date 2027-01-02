# Test-suite portability classification — CM-S1 deliverable 2, repaired & completed under CM-N1

Per-test portability ruling for the existing monitor suites, one written
ruling per test, at `feat/chain_monitor` @ `b71401ee` (ported from
`cm-merge-integration` @ `f79c7386` and reconciled name-by-name against
this tree — CM-N1; every test below was enumerated from the tree at that
sha). The public seam
is: `spdk_wallet::ChainMonitor` (+ `BackendConfig`/`BlindbitConfig`/
`FrigateConfig`) and the inherent engine surfaces
(`MonitorSession`, `frigate::FrigateMonitor`) serving
`spdk_core::monitor::MonitorEvent` streams.

Classification:

- **portable** — runs against the public seam with no backend fixture;
  survives the monitor-streamline series unchanged.
- **portable-with-fixture** — runs against the public seam but needs a
  test fixture (fake electrum server, bitcoind probe, blindbit HTTP
  fixture); survives if the fixture keeps matching the wire.
- **implementation-coupled** — pinned to a surface the series replaces or
  to internal behavior the public seam does not promise; must be
  RE-EXPRESSED against the public seam later, NEVER deleted silently.

## 1. `spdk-wallet/tests/chain_monitor.rs` (facade suite)

All tests here drive `spdk_wallet::ChainMonitor` — the facade IS the
public seam — so none are implementation-coupled. Two carry couplings
worth naming inside their ruling.

| Test | Ruling |
|---|---|
| `blindbit_variant_binds_the_supplied_checkpoint` | **portable-with-fixture** (`scenario_matrix::BlindbitFixture` HTTP mock). Pins checkpoint binding through the facade; moves with the seam as-is. |
| `first_run_facade_sweep_survives_a_long_empty_stretch` | **portable-with-fixture** (BlindbitFixture). Pins that a birth sweep survives a long empty stretch: the graded zero-match signal stays SUSPENDED for it. The zero-match gate itself is still LIVE on this branch (CM-R2's removal is NOT in this tree — reconcile this row again if it lands). |
| `resume_facade_sweep_still_trips_the_zero_match_gate` | **portable-with-fixture** (BlindbitFixture). Pins the zero-match gate tripping on a resume sweep over an empty stretch — same branch caveat as the row above. |
| `frigate_variant_binds_the_supplied_checkpoint` | **portable-with-fixture** (fake electrum fixture). |
| `default_is_ten_seconds_and_non_zero_override_is_accepted` | **portable** — config-only, no backend. |
| `zero_poll_interval_is_refused` | **portable** — config-only. |
| `one_stream_spans_quiet_ticks_and_serves_a_later_tip` | **portable-with-fixture**. Pins the long-lived blindbit stream shape (rule 8). |
| `dropping_the_stream_cancels_the_internal_polling` | **portable-with-fixture**. Pins drop-cancellation (no spawned task); stays valid as long as the facade owns the wait. |
| `failed_poll_yields_disconnected_and_ends_the_stream` | **portable-with-fixture**. Pins rule 4 at the seam. |
| `blindbit_stream_opens_with_the_real_capability_set` | **portable-with-fixture**. Pins rule 12. |
| `frigate_stream_opens_with_capabilities_without_crosscheck` | **portable-with-fixture**. Pins rule 12 + the D4 no-cross-check limitation. |
| `frigate_stream_capabilities_add_verified_tip_with_agreeing_crosscheck` | **portable-with-fixture** (bitcoind probe fixture). |
| `stream_opens_catch_up_without_a_sweep_call_and_serves_the_checkpoint_fact` | **portable-with-fixture**. Pins rule 3 (events-only consumer API). |
| `persisted_checkpoint_payload_drives_the_reconnect` | **portable-with-fixture**. Pins rule 5/7 reconnect round-trip. |
| `unparsable_blindbit_url_is_a_contract_violation` | **portable** — config-classification only (CM-R3). |
| `reopening_events_finds_the_gate_already_armed_not_an_error` | **portable-with-fixture**, with a named coupling: the facade swallows by ERROR-DETAIL STRING (`is_already_swept` matches `"already ran"`). The behavior is seam-public, but the discriminator is the message text — re-express as a typed marker if the swallow guard is ever retyped. Pinned today by `swallow_guard_tests` in `chain_monitor.rs`. |
| `unchanged_tip_repeats_collapse_on_the_frigate_stream` | **portable-with-fixture**. Pins CM-R5 tip-collapse parity at the seam. |
| `validated_refuses_a_spend_less_confirmed_output` | **portable** — config validation only (CM-R6). |
| `validated_accepts_spend_carrying_outputs` | **portable**. |
| `confirm_depth_one_confirms_a_tip_payment` (blindbit mod) | **portable-with-fixture**. Pins CM-R6 depth forwarding. |
| `default_depth_holds_a_tip_payment` (blindbit mod) | **portable-with-fixture**. Pins rule 13 at the seam. |
| `confirm_depth_one_confirms_a_tip_payment` (frigate mod) | **portable-with-fixture**. |
| `default_depth_holds_a_tip_payment` (frigate mod) | **portable-with-fixture**. |

Summary: 4 portable, 19 portable-with-fixture, 0 implementation-coupled.

## 2. `scanners/remote/frigate/tests/` — legacy scanner suite

`event_order.rs` (t1–t5) and `tx_fetch_recovery.rs` (t6–t7) drive the
DEPRECATED `FrigateScanner` / `FrigateEvent` surface. Their assertions
are public to that engine, but the engine itself is the implementation
the monitor-streamline series supersedes (D-B: deprecate, remove after
Dana migrates). They are ALSO the shared fixture modules the monitor
tests `#[path]`-include — deleting them breaks the monitor suites.

| Test | Ruling |
|---|---|
| `t1_confirmed_reported_before_spent_for_same_block_spend` | **implementation-coupled** (legacy `FrigateScanner` surface). Re-expressed against the seam as `t1m_*`. Keep until D-B removal; parity already exists. |
| `t2_unconfirmed_followed_by_confirmed_when_tx_confirms_during_subscribe` | **implementation-coupled** (legacy surface). Monitor parity: `t2m_*`. |
| `t3_dual_outpoint_same_script_sweep_reports_only_the_spent_sibling` | **implementation-coupled** (legacy surface). Monitor parity: `t3m_*` (must hold unchanged per WI-4). |
| `t4_scripthash_subscribe_refusal_terminates_stream_with_disconnected` | **implementation-coupled** (legacy surface). Monitor parity: `t4m_*`. |
| `t5_get_history_failure_terminates_stream_with_disconnected` | **implementation-coupled** (legacy surface). Monitor parity: `t5m_*`. |
| `t6_skipped_tx_fetch_is_retried_in_run` | **implementation-coupled** (legacy surface). Monitor parity: `t6m_*`. |
| `t7_intermittent_fetch_failures_eventually_disconnect` | **implementation-coupled** (legacy surface). Monitor parity: `t7m_*`. |

Note: t1–t5/t6–t7 also serve as the fixture layer for the monitor suites
(`#[path = "event_order.rs"] mod fixture;`). When D-B finally removes the
scanner, strip the scanner-driving tests but KEEP the fixture functions
(`spawn_fake_server`, `funding_transaction`, `spending_transaction`,
`tweak_entry_hex`, `confirmed_history_entry`, `header_notification`) —
they are the wire model every portable ruling above depends on.

## 3. `scanners/remote/frigate/tests/` — monitor (unified-surface) suite

| Test | Ruling |
|---|---|
| `monitor_event_order::t1m_confirmed_reported_before_spent_for_same_block_spend` | **portable-with-fixture** (fake electrum). Pins rule 1 at the seam. |
| `t2m_unconfirmed_then_confirmed_when_tx_confirms_during_subscribe` | **portable-with-fixture**. Pins rule 2 (conversion in the history sweep). |
| `t3m_dual_outpoint_same_script_sweep_reports_only_the_spent_sibling` | **portable-with-fixture**. |
| `t4m_scripthash_subscribe_refusal_terminates_stream_with_disconnected` | **portable-with-fixture**. Pins rule 4. |
| `t5m_get_history_failure_terminates_stream_with_disconnected` | **portable-with-fixture**. |
| `n4m_output_confirmed_below_checkpoint_spent_while_offline_reports_spent_after_reconnect` | **portable-with-fixture**. Pins N4 reconnect spend recovery. |
| `n4m_reconnect_refuses_confirmed_material_without_spend` | **portable-with-fixture**. Pins CM-R6/`validate_confirmed_spend_material`. |
| `monitor_tx_fetch_recovery::t6m_monitor_retries_skipped_tx_fetch_in_run` | **portable-with-fixture**. Pins rule 4's fetch-budget policy on the monitor. |
| `t7m_monitor_intermittent_fetch_failures_disconnect` | **portable-with-fixture**. |
| `f6m_failed_in_run_retry_withholds_caughtup_and_freezes_checkpoint_below_queued_fetch` | **portable-with-fixture**. Pins rule 11's readiness withhold + the commit cap, observable on the stream. |
| `f6s_same_stream_queue_drain_releases_caughtup_before_the_live_leg` | **portable-with-fixture**. Pins the queue-drain → `CaughtUp` → live-leg order. |
| `monitor_checkpoint_resume::connect_with_cross_check_attests_the_supplied_checkpoint_height` | **portable-with-fixture** (fake bitcoind probe). Pins D4 verification. |
| `connect_with_cross_check_refuses_a_mismatched_checkpoint_hash` | **portable-with-fixture**. |
| `connect_without_cross_check_does_not_claim_checkpoint_verification` | **portable-with-fixture**. Pins the D4 documented limitation (capability stays undeclared). |
| `connect_with_cross_check_bitcoind_below_checkpoint_height_is_retryable` | **portable-with-fixture**. |
Summary: 0 portable, 15 portable-with-fixture, 0 implementation-coupled.
(The `inherent_surface` compile/surface pin from the source tree does not
exist on this branch — DEGEN-3 is not a ruling here; re-express it if the
no-trait-in-scope guarantee ever needs pinning.)

## 4. `spdk-core/src/monitor/tests.rs` — session unit suite (CM-N1)

All 21 tests drive `MonitorSession` with an in-file mock
`ChainMonitorCore` (`MockCore`) — the public session seam with NO backend
fixture — so all are **portable**: they survive the series unchanged and
pin the session contract (sweep gate, pull-leg facts, zero-match gate
escalation/suspension/re-arm, live-leg extension tagging, exactly-once
re-pull, tail confirm, `Tip`/`CaughtUp` order, held-height re-serve).

| Test | Ruling |
|---|---|
| `confirmed_before_spent_on_same_block_spend` | **portable**. Pins rule 1 at the session seam. |
| `spend_of_confirmed_output_emits_spent_only` | **portable**. |
| `terminal_failure_surfaces_as_fact` | **portable**. Pins rule 4. |
| `undeclared_capability_is_refused` | **portable**. |
| `startup_sweep_is_mandatory_and_one_shot` | **portable**. Pins the D-D gate semantics. |
| `live_source_events_are_extension_tagged_then_forwarded` | **portable**. Pins rule 10. |
| `live_source_error_is_a_terminal_disconnected_fact` | **portable**. |
| `session_sweeps_the_core_and_emits_confirmed_events` | **portable**. Pins WI-5's inverted session test. |
| `session_pull_leg_emits_checkpoint_when_the_committed_pair_moves` | **portable**. |
| `session_pull_failure_surfaces_as_disconnected_fact` | **portable**. |
| `session_pull_leg_escalates_zero_match_stretches_to_a_fact` | **portable**. Pins the zero-match gate, which is still LIVE on this branch. |
| `session_with_suspended_zero_match_gate_survives_long_empty_sweeps` | **portable**. |
| `session_birth_suspension_re_arms_after_the_sweep_reaches_the_tip` | **portable**. |
| `session_pull_leg_zero_match_signal_resets_on_a_match` | **portable**. |
| `live_source_still_refused_before_startup_sweep` | **portable**. |
| `events_reopens_with_the_extension_fact` | **portable**. |
| `session_tail_confirms_after_the_tip_re_attests` | **portable**. |
| `session_re_pull_of_the_same_bundle_emits_each_fact_exactly_once` | **portable**. |
| `session_pull_leg_reports_tip_then_caughtup_stream_facts` | **portable**. |
| `session_quiet_tick_reports_caughtup_before_the_live_leg` | **portable**. |
| `pull_re_serve_of_a_live_held_height_completes_the_held_bundle` | **portable**. |

Summary: 21 portable, 0 portable-with-fixture, 0 implementation-coupled.

## 5. `spdk-core/src/monitor/fold.rs` — fold unit tests (CM-N1)

Unit tests of the INTERNAL `MonitorFold` engine: they assert
`pub(crate)` state (`owned_rows`, `confirmed_seen`, `pending_*`,
`unconfirmed`) that the public seam does not promise. They are
**implementation-coupled** by the classification above — re-expressed at
the session seam where a session-level twin exists, NEVER deleted
silently. The fold itself is the series' shared engine (kept), so the
coupling is to internals, not to a surface being removed.

| Test | Ruling |
|---|---|
| `header_commit_emits_checkpoint_at_the_deepest_deep_observed_height` | **implementation-coupled** (fold-internal commit arithmetic). |
| `deep_window_without_observed_heights_commits_nothing` | **implementation-coupled**. |
| `checkpoint_event_never_regresses` | **implementation-coupled**; seam twin: wallet `persisted_checkpoint_payload_drives_the_reconnect`. |
| `capped_commit_never_passes_a_queued_fetch_height` | **implementation-coupled**; seam twin: frigate `f6m_*`. |
| `a_spend_whose_block_is_unobserved_is_held_until_its_block_is_observed_and_deep` | **implementation-coupled**; seam twin: scenario `s16c_*`. |
| `shared_fold_holds_shallow_batch_until_deep` | **implementation-coupled**; seam twin: scenario `s15_*`. |
| `cm_r8_shallow_mined_discovery_surfaces_unconfirmed_then_confirmed` | **implementation-coupled**. |
| `cm_r8_shallow_redelivery_never_duplicates_unconfirmed` | **implementation-coupled**. |
| `cm_r8_shallow_bundle_surfaces_unconfirmed_per_output` | **implementation-coupled**. |
| `cm_r8_reorg_deeper_than_depth_purges_and_resweeps` | **implementation-coupled**; seam twin: scenario `s18_*`. |
| `shared_fold_confirms_before_spent_across_the_gate` | **implementation-coupled**; seam twins: frigate `t1m_*`, scenario `s16_*`. |
| `connect_tip_settles_the_depth_buffer_once_the_sweep_completes` | **implementation-coupled**. |
| `a_stale_connect_tip_neither_drains_nor_invalidates` | **implementation-coupled**. |
| `shared_fold_purges_owned_rows_above_fork` | **implementation-coupled**. |
| `a_deep_outputs_shallow_spend_is_held_until_its_own_block_deepens` | **implementation-coupled**; seam twin: frigate `t2m_*` shape. |
| `a_reorg_purges_held_spends_anchored_on_the_dead_chain` | **implementation-coupled** (grok F7 pin). |
| `a_reorg_drops_held_spends_whose_outpoint_lost_its_anchor` | **implementation-coupled** (grok F7 pin). |
| `a_reorg_keeps_mempool_candidates` | **implementation-coupled** (CM-N1 owner-ruling pin: T23 never touches `unconfirmed`; matrix G-1). Session-level re-expression (a reorged tip advance leaves candidates convertible by a later history sweep) is the reserved follow-up. |

Summary: 0 portable, 0 portable-with-fixture, 18 implementation-coupled.

## 6. `spdk-core/src/monitor/spend_material_pin.rs` (CM-N1)

Pins the D-C spend-material invariant (every production `Confirmed`
carries the `DiscoveredOutput` a wallet needs to spend) directly against
`MonitorFold`. **implementation-coupled** (fold-internal); the seam-level
twin is `pin_blindbit_confirmed_events_carry_spend_material` in
`chain/blindbit-v1/src/monitor.rs`.

| Test | Ruling |
|---|---|
| `pin_direct_sweep_confirm_carries_spend_material` | **implementation-coupled**. |
| `pin_depth_buffer_drain_carries_spend_material` | **implementation-coupled**. |
| `pin_wi4_candidate_confirmation_carries_spend_material` | **implementation-coupled**. |
| `pin_wi4_held_candidate_conversion_drains_with_spend_material` | **implementation-coupled**. |
| `pin_events_for_block_passthrough_carries_spend_material` | **implementation-coupled**. Pins the bundle passthrough `events_for_block` (both the plain-confirm and confirm-first-before-spend branches of a same-block spend). |
| `pin_confirmed_block_glue_carries_spend_material` | **implementation-coupled**. Pins the `on_confirmed_block` glue path used by every backend adapter. |

Summary: 0 portable, 0 portable-with-fixture, 6 implementation-coupled.

## 7. `chain/blindbit-v1/src/monitor.rs` — monitor tests (CM-N1)

All tests drive `BlindbitMonitor` / `MonitorSession` against an in-file
HTTP mock server (routes: `/tweaks/`, filters, `/utxos`, spent index,
delta cut-through): the public monitor seam plus a fixture that models
the blindbit wire. **portable-with-fixture** throughout; they survive as
long as the fixture keeps matching the wire.

| Test | Ruling |
|---|---|
| `pull_core_uses_full_tweak_index` | **portable-with-fixture**. Pins rule 2's no-shortcut history pull. |
| `resume_session_rebinds_at_consumer_checkpoint_and_resweeps` | **portable-with-fixture**. Pins rules 5/7 reconnect. |
| `connect_and_resume_at_genesis_without_block0_attestation_resumes_on_genesis_only` | **portable-with-fixture**. |
| `connect_and_resume_attests_checkpoint_hash_through_filter_endpoints` | **portable-with-fixture**. Pins the hash attestation (self-consistent cross-endpoint check; D-F trust caveat stands). |
| `connect_and_resume_with_mismatched_checkpoint_hash_is_consistency_and_does_not_sweep` | **portable-with-fixture**. |
| `birth_session_from_genesis_confirms_pre_bind_payment` | **portable-with-fixture**. |
| `pin_blindbit_confirmed_events_carry_spend_material` | **portable-with-fixture**. Seam twin of `spend_material_pin.rs`; pins the D-C material at the seam. |
| `birth_sweep_over_a_long_empty_stretch_suspends_the_graded_empty_signal` | **portable-with-fixture**. |
| `birth_session_at_birthday_binds_at_birthday_minus_one_and_suspends_zero_match` | **portable-with-fixture**. |
| `caught_up_bind_binds_at_the_verified_tip` | **portable-with-fixture**. |
| `refuses_to_scan_without_usable_flavor` | **portable-with-fixture**. |
| `verified_tip_attests_block_hash` | **portable-with-fixture**. |
| `per_block_failure_is_a_chain_error_fact` | **portable-with-fixture**. Pins rule 4. |
| `graded_empty_signal_hard_fails_below_tip` | **portable-with-fixture**. |
| `chain_identity_mismatch_refuses` | **portable-with-fixture**. |
| `bundle_depth_is_truthful_against_the_verified_tip` | **portable-with-fixture**. |
| `shallow_bundle_reports_partial_depth` | **portable-with-fixture**. |
| `utxos_and_spent_index_fetched_only_on_filter_matched_blocks` | **portable-with-fixture**. Pins the filter-gated fetch efficiency (route log assertion). |
| `live_tip_advance_emits_cut_through_delta` | **portable-with-fixture**. Pins the WI-7 live delta path. |
| `live_source_reports_reorg_observation` | **portable-with-fixture**. |

Summary: 0 portable, 20 portable-with-fixture, 0 implementation-coupled.

## 8. `scanners/local/tests/local_core.rs` (CM-N1)

Drives `LocalScanCore` (the internal matching core over the internal
`ChainBackend` data trait) with an in-file mock backend — NOT the public
seam. **implementation-coupled**: re-expression is the blindbit monitor
suite and the scanner-parity tests in `test.rs`; never delete silently.

| Test | Ruling |
|---|---|
| `local_core_matches_scanner_outputs` | **implementation-coupled**. Parity pin vs `SpScanner` outputs. |
| `local_core_matches_scanner_inputs` | **implementation-coupled**. Parity pin vs `SpScanner` inputs. |
| `receive_and_spend_within_one_sweep_emits_confirmed_then_spent` | **implementation-coupled**. Pins the same-sweep Confirmed→Spent ordering below the seam. |

Summary: 0 portable, 0 portable-with-fixture, 3 implementation-coupled.

## 9. `scenario-matrix/tests/scenarios.rs` (CM-N1)

| Test | Ruling |
|---|---|
| `s1_repoint_above_committed_checkpoint_resumes_safely` | **implementation-coupled** (raw `BlindbitBackend`/`ChainBackend` data path below the seam). Re-expressed as `s1b_*`. |
| `s2_reorg_across_checkpoint_is_a_loud_abort` | **implementation-coupled**; re-expressed as `s2b_*`. |
| `s3_stale_instance_old_chain_residue_refuses_resume` | **implementation-coupled**; re-expressed as `s3b_*`. |
| `s4_flavor_misconfig_empty_but_valid_is_a_graded_zero_match` | **implementation-coupled**; re-expressed as `s4b_*`. |
| `s5_flavor_routing_full_vs_cut_through` | **implementation-coupled**; re-expressed as `s5b_*`. |
| `s6_identity_probe_refusal` | **implementation-coupled**; re-expressed as `s6b_*`. |
| `legacy_s7_startup_sweep_delivers_confirmed_events_then_closes` | **implementation-coupled** (deprecated `FrigateScanner` surface, D-B). Monitor twins: `s7_*`, `s7b_*`. |
| `legacy_s8_height_0_mempool_rows_never_confirm` | **implementation-coupled** (legacy surface). Twin: `s8_*`. |
| `legacy_s9_subscribe_time_sweep_failure_is_terminal` | **implementation-coupled** (legacy surface). Twin: `s9_*`. |
| `legacy_s10_connection_loss_surfaces_as_closed_stream` | **implementation-coupled** (legacy surface). Twin: `s10_*`. |
| `legacy_s11_history_rewrite_recomputed_on_resweep` | **implementation-coupled** (legacy surface). Twin: `s11_*`. |
| `s1b_blindbit_session_repoint_above_checkpoint_resumes_safely` | **portable-with-fixture** (blindbit HTTP fixture). |
| `s2b_blindbit_session_reorg_across_checkpoint_is_a_loud_abort` | **portable-with-fixture**. |
| `s3b_blindbit_session_stale_residue_refuses_resume` | **portable-with-fixture**. |
| `s4b_blindbit_session_empty_but_valid_is_a_graded_zero_match` | **portable-with-fixture**. |
| `s4c_blindbit_live_session_dj_hard_fail_ends_the_tick` | **portable-with-fixture**. |
| `s5b_blindbit_session_flavor_routing_pull_index_live_cut_through` | **portable-with-fixture**. |
| `s6b_blindbit_session_identity_probe_refusal` | **portable-with-fixture**. |
| `s7b_blindbit_session_tail_confirms_on_the_same_session` | **portable-with-fixture**. |
| `s7_startup_sweep_delivers_confirmed_events_then_stays_live` | **portable-with-fixture** (fake electrum fixture, `FrigateMonitor` seam). |
| `s8_height_0_mempool_rows_never_confirm_on_the_monitor` | **portable-with-fixture**. |
| `s9_subscribe_time_sweep_failure_is_a_disconnected_fact` | **portable-with-fixture**. |
| `s10_connection_loss_surfaces_as_disconnected_then_closed_stream` | **portable-with-fixture**. |
| `s11_history_rewrite_mempool_spender_is_not_a_confirmed_spend` | **portable-with-fixture**. |
| `s12_dropped_push_is_recovered_by_pull_truth` | **portable-with-fixture**. |
| `s13_history_reorg_same_txid_new_height_is_reprocessed` | **portable-with-fixture**. |
| `s14_frigate_bitcoind_crosscheck_declares_verified_tip` | **portable-with-fixture** (bitcoind probe fixture). |
| `s14b_frigate_crosscheck_mismatch_refuses_to_scan` | **portable-with-fixture**. |
| `s14c_frigate_without_crosscheck_keeps_capability_undeclared` | **portable-with-fixture**. |
| `s15_depth_buffer_holds_shallow_confirmations_until_deep` | **portable-with-fixture**. |
| `s15b_caught_up_wallet_confirms_from_the_connect_tip_on_a_quiet_chain` | **portable-with-fixture**. |
| `s16_shallow_output_spend_never_precedes_confirmed` | **portable-with-fixture**. |
| `s16b_deep_live_header_releases_the_held_spent_without_a_resweep` | **portable-with-fixture**. |
| `s16c_deep_output_shallow_spend_held_until_the_spend_block_deepens` | **portable-with-fixture**. |
| `s17_quiet_wallet_checkpoint_advances_on_headers_and_reconnect_resweeps_near_tip` | **portable-with-fixture**. |
| `s18_header_reorg_same_height_different_hash_invalidates_and_rederives` | **portable-with-fixture**. |
| `s19_spend_inspection_fetch_failure_defers_and_retries` | **portable-with-fixture**. |
| `s19b_spend_path_fetch_budget_exhaustion_is_a_terminal_fact` | **portable-with-fixture**. |

Summary: 0 portable, 27 portable-with-fixture, 11 implementation-coupled
(6 raw-backend + 5 legacy-scanner; 38 tests total; every one has a named monitor-seam twin
or is re-expressed by one — nothing deleted silently).

## 10. Series-level ruling

Every legacy-scanner test (7) already has a monitor-surface parity twin;
the re-expression work the card reserves for "implementation-coupled"
tests is DONE for t1–t7 — what remains is deletion, and that is gated on
D-B (Dana's migration), never silent. The two named soft couplings to
carry into review: (a) the `"already ran"` detail-string swallow guard,
(b) the fixture modules living inside the legacy test files they serve.
