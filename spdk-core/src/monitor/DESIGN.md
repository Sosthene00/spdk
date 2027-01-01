# DESIGN — G1 unified chain-monitor trait layer → rulings

- Deliverable 1 (module + `ChainMonitorCore` + inherent engine surface/`MonitorEvent`; DEGEN-3 deleted the `ChainMonitor` trait): **D1** — pull-shaped core with the push stream adapted down later; one unified event stream over FRB, no second surface.
- Deliverable 2 (`CONTRACT.md` + trait doc comments): **D2** — frigate's contract is the shared contract (Confirmed-before-Spent, one-shot mandatory sweep, terminal-on-sweep-failure as fact, pull is truth, mempool candidates only).
- Deliverable 3 (`CapabilitySet`): **D2** — consumers branch on capability, never backend identity; capabilities are never faked.
- Deliverable 4 (`ChainError`, closed, facts-only): **D6** — terminality is consumer policy; the trait never decides recovery.
- Deliverable 5 (`BackendExtension`): **D1** — backend-tagged variants ride the single FRB surface.
- Deliverable 6 (mock tests): executable proof of D2 ordering rules and D6 facts-only errors.
- Deliverable 7 (this file): traceability.
- Schema reservation: `(block_hash, confirmation_depth)` on every event/bundle = **D5** (reorg deferred, purge path before data accumulates).
- Fold point (follow-up t_cc55a304): `MonitorEvent::Extension` + `MonitorSession::with_live_source`/`LiveEventSource` = **D1** — the stream-integration point backend-tagged extension variants ride; the session folds a live-event source under its declared extension fact, and FrigateMonitor's legs are tagged on the unified surface (pull sweep `via_push_stream = false`, push leg `true`).
- Real sweep in `MonitorSession` (WI-5b): the startup sweep is a gate and the sweep is the FIRST leg of `events()` — a pull leg over `checkpoint+1..=verified_tip` (`ChainMonitorCore::verified_tip`) through the shared `MonitorFold` before any live source = **D-D**; session checkpoints commit only through `commit_on_observed` = **D3/rule 7**; the pull leg grades empty stretches through `ZeroMatchGate` = **D-J**; a sync-attested tip is required for a session pull leg = **D-F**.
