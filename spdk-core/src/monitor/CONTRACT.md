# Shared Event Contract — spdk-core/src/monitor

Binding rules for every backend engine serving the unified surface — the
inherent methods on `MonitorSession` / `FrigateMonitor` (DEGEN-3: there is no
`ChainMonitor` trait) — and every `ChainMonitorCore`. Mirrored as doc comments
on those inherent surfaces. Sources: grill rulings D1, D2 (D5/D6
where noted). Backends conform in cards G2/G3; this layer pins the contract.

1. **Confirmed-before-Spent.** A same-block spend of a previously-unconfirmed
   output emits `MonitorEvent::Confirmed` immediately before its
   `MonitorEvent::Spent`. Enforced by `events::events_for_block`.
2. **Unconfirmed→Confirmed only in a history sweep.** Conversion of a mempool
   candidate to a confirmation happens exclusively while sweeping history;
   live events never confirm retroactively.
3. **The sweep is the first leg of `events()`; catch-up starts when the
   consumer stream opens.** The engine/session layer keeps a one-shot gate:
   `MonitorSession` (and the frigate engine) arm it through `startup_sweep`,
   consuming their `events` before it is refused with
   `ChainError::ContractViolation`, a second sweep with
   `ChainError::Consistency` — INTERNAL machinery, never a consumer step
   (consumer redesign): `spdk_wallet::ChainMonitor` exposes NO
   `startup_sweep`; opening its long-lived stream arms the wrapped engine's
   gate internally and the catch-up runs as the stream's FIRST leg — the
   sweep itself is a pull leg over the bound `checkpoint+1..=verified_tip`
   (`ChainMonitorCore::verified_tip`, D-F) through the shared fold
   (`MonitorFold`) before any live source is folded (pull is truth, rule 5).
   A backend that cannot attest a verified tip synchronously yields no pull
   leg (its sweep wiring stays in the backend until it can attest). The
   session checkpoint commits only through `commit_on_observed` (rule 7), and
   the pull leg grades empty stretches through `ZeroMatchGate` (D-J): a
   hard-fail surfaces as a `Disconnected` fact, never swallowed. On
   pull-shaped backends the sweep is synthesized from the full tweak index.
   A session bound at a BIRTH checkpoint (genesis or wallet birthday)
   suspends the cumulative gate for its sweeps: empty history is the
   expected case there, and emptiness alone cannot detect a censored index
   over full history — the backend's per-block capability cross-check still
   refuses a lying backend. Resume sessions keep the gate armed.
4. **Failures are facts, never swallowed.** Any sweep/subscribe/pull failure
   surfaces as `MonitorEvent::Disconnected(ChainError)` or an `Err` item on
   the stream. The monitor never silently retries. On the consumer facade's
   long-lived blindbit stream (`spdk_wallet::ChainMonitor`) a failed tip poll
   surfaces as a `Disconnected` fact that ENDS the stream: the facade never
   re-opens it internally and never silently retries — recovery is a new
   `ChainMonitor` constructed from the last checkpoint (D6). The transaction-fetch
   failure budget (N5) is ONE policy for every `get_transaction` surface
   WHERE a per-item fetch exists — the history fold and the script-history
   spend inspection alike (CM-FIX grok F10); blindbit has no per-item
   fetch and never defers: a fetch that exhausts the client's request retries is skipped
   and queued for in-run re-inspection (its memo is never recorded, so later
   history legs re-inspect it; readiness/`CaughtUp` stays withheld while the
   queue is non-empty), and past the cumulative budget the stream reports its
   terminal fact. What is never done is ending one surface's stream with an
   immediate `FetchFailed` for a failure another surface would defer.
5. **Push is an optimization, pull is truth.** Every reconnect re-sweeps
   from the last persisted `MonitorEvent::Checkpoint` payload: the consumer
   persists the last `Checkpoint` event's `(height, block_hash)` pair and
   passes it back into the `ChainMonitor` constructor on reconnect (events-only
   consumer redesign — there is no `checkpoint()` getter to read); a push
   stream (when declared, `push_stream` capability) only accelerates delivery.
6. **Mempool (height-0) discoveries are candidates only.** They never move the
   checkpoint, never confirm, and are only emitted when the backend declares
   `mempool_leg`. Consumers branch on that capability, never on backend
   identity (D2).
7. **Checkpoints commit on hash, and surface as `Checkpoint` events.** The
   committed pair `(height, block_hash)` reaches the consumer as a
   `MonitorEvent::Checkpoint` fact on the stream (events-only consumer
   redesign — the consumer type has no `checkpoint()` getter); the hash must
   have been seen in the active backend's own data path — never
   a bare height from an external URL (D3/D4). The consumer persists the last
   `Checkpoint` event and passes its pair back into the constructor on
   reconnect (rule 5); mempool candidates never move it.
8. **Facts only; terminality is consumer policy (D6).** `ChainError` and
   `Disconnected` report facts. Deciding that a failure is terminal, and any
   recovery/retry policy, belongs to the consumer (Dana).
   **D-H superseded at the consumer layer (consumer redesign):** the
   consumer facade's blindbit stream is LONG-LIVED — blindbit polling lives
   INSIDE the facade, which waits `BackendConfig::Blindbit.poll_interval`
   between tip polls. The wait is part of the driven stream: the consumer's
   pending poll drives it, dropping the stream cancels the wait and any
   in-flight HTTP, and no spawned task outlives the stream. The backend and
   session layers keep the consumer-driven tick (rule 10's fold point); the
   facade collapses per-tick repeats of the opening facts — one `Extension`
   (rule 10), one `CaughtUp` (rule 11) and a `Tip` only when the observed
   tip changes — so a quiet tick yields no facts on the long-lived stream.
   `Disconnected` ends the facade stream; the monitor never retries.
9. **Reorg: deferred handling, reserved schema (D5).** Every event and every
   `BlockDataBundle` carries `(block_hash, confirmation_depth)`; a mined
   discovery's `Confirmed` fact is gated at `CONFIRMATION_DEPTH` by the
   shared fold (rule 13), never by the consumer. Purge/invalidation paths
   for owned-output rows are defined before data accumulates (G2/G3).
10. **Extension facts ride the unified surface (D1).** `MonitorEvent::Extension`
   tags the provenance of the events that follow it — until the next
   `Extension` fact — with a backend-tagged `BackendExtension` variant
   (push leg vs pull path, cut-through vs full index). One FRB surface
   carries backend-specific payloads; a second event surface is forbidden.
   `MonitorSession::with_live_source` is the fold point: it opens its live
   stream with the session's declared extension fact and folds a
   `LiveEventSource` under it; a source failure surfaces as `Disconnected`
   and ends the stream. The session owns the stream's opening fact; a source
   that re-tags emits `Extension` only when its provenance changes, never a
   duplicate opening fact. A frigate-style backend re-tags when its leg
   switches (pull sweep → `via_push_stream = false`, push leg →
   `via_push_stream = true`).
11. **Tip and CaughtUp are stream facts (D-E, WI-3).** `MonitorEvent::Tip`
   reports the chain tip observed in the backend's own data path — once with
   the connect-time tip report and again on every later header notification;
   a same-height fact with a different hash is a reorg of the observed view,
   and the backend's continuity check purges and re-derives (rule 9).
   `MonitorEvent::CaughtUp` reports that the pull sweep reached the
   backend's reported completion — emitted once per stream, after the last
   sweep-derived fact, before the live leg's opening `Extension` fact. A
   backend whose readiness gate withholds `CaughtUp` while a re-fetch or
   deferral queue is non-empty (rule 4) keeps its sweep phase open until
   that queue drains or the failure budget trips: the live leg opens only
   after `CaughtUp`, and header/script-hash notifications keep triggering
   the queued re-requests while the withhold holds. Both
   are readiness facts only: terminality and recovery stay consumer policy
   (D6). Header notifications are data-path observations: they advance the
   observed tip and may commit the checkpoint onto deep observed heights
   (rule 7, D3/D-K) — a quiet stretch still makes progress, and the
   reconnect re-sweep starts from that checkpoint (rule 5).

12. **The consumer facade's stream is self-describing (consumer redesign).**
   Every `spdk_wallet::ChainMonitor` long-lived stream opens with
   `MonitorEvent::Capabilities(CapabilitySet)` as its FIRST fact — before
   the sweep's opening `Extension`/`Tip`/`Checkpoint` facts — carrying the
   wrapped backend's REAL declared set (D2: capabilities are never faked;
   blindbit declares `verified_tip_with_hash`, frigate declares it only
   after a passed `BitcoindRpc` cross-check). Backend and session streams
   are unchanged: the facade adds the fact at its stream boundary, and the
   events-only consumer API has NO `capabilities()` getter — capabilities
   arrive ONLY as this opening fact.

13. **CONFIRMATION_DEPTH is a confirmation threshold, never a scan horizon
    and never a reorg assumption (CM-R8 owner ruling 2026-12-31).** Scanning
    ALWAYS reaches the verified tip — depth never truncates the pull leg
    (`checkpoint+1..=verified_tip`, rule 3). Depth gates only WHEN a mined
    discovery's `Confirmed` fact releases: a shallow MINED discovery
    surfaces immediately as `MonitorEvent::Unconfirmed` carrying
    `(height, block_hash)` — a hash-attested mined fact, distinct from the
    height-0 mempool shape of rule 6 (`block_hash: None`, depth 0, height 0)
    — and converts to `Confirmed` at depth through the fold's EXISTING
    depth buffer (`pending_confirms`/`drain_deep`); no second state machine.
    The wallet can therefore show a 1-confirmation mined payment instead of
    it being invisible until it graduates. **Spendability is consumer policy
    (D6):** the monitor reports facts, the wallet decides what to spend on;
    `Unconfirmed` is informational. **Depth delays the `Confirmed` fact; it
    does not certify finality beyond it.** A reorg deeper than
    `CONFIRMATION_DEPTH` is handled by the EXISTING mechanism, not by the
    threshold: `observed_blocks` hash-continuity validation + `owned_rows`
    purge on discontinuity + re-sweep from the checkpoint (pull is truth,
    rules 5/9). The `confirm_depth` knob (CM-R6) tunes the threshold only —
    it changes nothing about the scan horizon or reorg handling.
