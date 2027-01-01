# Test-suite portability classification — CM-S1 deliverable 2

Per-test portability ruling for the existing monitor suites, one written
ruling per test, at `cm-merge-integration` @ `9abcd880`. The public seam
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
| `long_empty_facade_sweep_reaches_caught_up_with_no_special_casing` | **portable-with-fixture** (BlindbitFixture). Pins CM-R2 (no zero-match gate) at the seam. |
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

Summary: 4 portable, 18 portable-with-fixture, 0 implementation-coupled.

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
| `inherent_surface::inherent_surface_serves_the_unified_methods_without_the_trait_in_scope` | **portable** — compile/surface check, no backend; pins DEGEN-3 (no trait). |

Summary: 1 portable, 15 portable-with-fixture, 0 implementation-coupled.

## 4. Series-level ruling

Every legacy-scanner test (7) already has a monitor-surface parity twin;
the re-expression work the card reserves for "implementation-coupled"
tests is DONE for t1–t7 — what remains is deletion, and that is gated on
D-B (Dana's migration), never silent. The two named soft couplings to
carry into review: (a) the `"already ran"` detail-string swallow guard,
(b) the fixture modules living inside the legacy test files they serve.
