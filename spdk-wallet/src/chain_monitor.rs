//! The concrete consumer chain-monitor facade (consumer redesign): ONE
//! concrete [`ChainMonitor`] type constructed from a [`BackendConfig`]
//! enum, wrapping the existing per-backend engines. After construction the
//! consumer talks to this one type; it never touches `BlindbitMonitor` /
//! `FrigateMonitor` / `MonitorSession` again.
//!
//! # Start point
//!
//! The constructor takes exactly ONE start point: the hash-backed
//! checkpoint `(height, block_hash)`. Genesis and birthday are NOT monitor
//! arguments — a first-run wallet converts its birthday into the
//! checkpoint `(birthday - 1, hash)` itself and passes that pair (the hash
//! source is wallet-side, e.g. the backend's own attestation or bitcoind).
//! A resume passes the last persisted checkpoint. Construction VERIFIES
//! the supplied hash on the connect paths that call
//! `VerifiedCheckpoint::verify_resume` (D4, owner unpark 2026-12-30):
//! blindbit attests it at the checkpoint height through BOTH filter
//! endpoints (never a bare height); frigate attests it through the
//! optional [`frigate::BitcoindRpc`] cross-check. A mismatch is a loud
//! `Consistency` fact and the resume aborts — no session, no sweep. A
//! frigate connect WITHOUT a cross-check does not verify the supplied
//! hash: the documented D4 limitation (the `VerifiedTipWithHash`
//! capability stays undeclared, never a silent skip documented as
//! verification).
//!
//! # Backend configs
//!
//! Construction still names the backend through [`BackendConfig`]:
//!
//! - [`BackendConfig::Blindbit`]: URL, `dust_limit` and a `poll_interval` (default 10 s; zero is
//!   refused at construction — a zero interval busy-loops the server).
//! - [`BackendConfig::Frigate`] (feature `"frigate"`): URL, `labels`, the persisted
//!   still-unspent `Confirmed` outputs (the monitor rebuilds its subscriptions from them at
//!   connect — PROVISIONAL) and an optional [`frigate::BitcoindRpc`]
//!   cross-check.
//!
//! The facade WRAPS the existing engines (blindbit via a live-folded
//! resume session, frigate via [`frigate::FrigateMonitor`]); it does not
//! merge catch-up, D5 depth, reorg facts or live delivery into one
//! internal driver.
//!
//! # The ONE long-lived event stream (events-only consumer API)
//!
//! After construction the consumer opens [`ChainMonitor::events`] ONCE and
//! keeps polling it — for BOTH backends (this supersedes the D-H
//! consumer-driven tick at the consumer layer). The consumer API has NO
//! pull methods: no `capabilities()`, no `checkpoint()`, no
//! `startup_sweep()`. Opening the stream STARTS the catch-up (the facade
//! arms the wrapped engine's one-shot sweep gate internally; the sweep is
//! the stream's first leg), and everything the consumer used to pull
//! arrives as facts on the stream:
//!
//! - the opening `Capabilities` fact carries the backend's REAL declared set
//!   (rule 12, D2: capabilities are never faked);
//! - checkpoint commits arrive as `MonitorEvent::Checkpoint` facts — the
//!   consumer persists the last one and passes its `(height, block_hash)`
//!   pair back into [`ChainMonitor::connect`] on reconnect;
//! - readiness arrives as `CaughtUp`.
//!
//! - blindbit: the polling lives INSIDE the facade. Each wrapped session tick is followed by an
//!   in-monitor wait of [`BlindbitConfig::poll_interval`]; the wait is part of the driven stream
//!   (the consumer's pending poll drives it; dropping the stream drops the wait and cancels any
//!   in-flight HTTP — no spawned task outlives the stream). Per-tick repeats of the opening facts
//!   are collapsed: one `Extension`, one `CaughtUp`, and a `Tip` only when the observed tip
//!   actually changes. A failed poll is a `Disconnected` fact that ENDS the stream — the facade
//!   never silently retries; recovery is a new `ChainMonitor` from the last persisted
//!   `Checkpoint` pair.
//! - frigate: [`frigate::FrigateMonitor::events`] is already long-lived and is served through
//!   with ONE facade-level collapse (CM-R5, tip-collapse parity): an unchanged `Tip` is not
//!   re-reported — the same stream shape as the blindbit arm. The wrapped engine's own facts
//!   (the per-leg-switch `Extension`, `CaughtUp`, `Checkpoint` commits) pass through unchanged.

use std::collections::HashSet;
use std::pin::Pin;
use std::time::Duration;

#[cfg(feature = "backend-blindbit-v1")]
use backend_blindbit_v1::{BlindbitClient, BlindbitMonitor};
use bitcoin::absolute::Height;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint};
#[cfg(feature = "frigate")]
use frigate::{BitcoindRpc, FrigateMonitor};
use futures::{Stream, StreamExt as _};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::monitor::{
    BackendExtension, ChainError, ChainMonitor as BackendSurface, MonitorEvent, MonitorSession,
};
#[cfg(feature = "frigate")]
use spdk_core::monitor::OutputEvent;

/// Blindbit backend configuration (consumer redesign): the oracle
/// endpoint, the dust limit and the live poll cadence.
///
/// The `poll_interval` defaults to 10 s; it cannot be constructed as zero
/// ([`BlindbitConfig::with_poll_interval`] refuses it) — a zero interval
/// busy-loops the server. The facade waits this long INSIDE its long-lived
/// stream between blindbit tip polls (the wait is part of the driven
/// stream — dropping the stream cancels it); changing the interval
/// requires a new [`ChainMonitor`].
#[cfg(feature = "backend-blindbit-v1")]
pub struct BlindbitConfig {
    /// The blindbit oracle endpoint (`host:port`, or an `http://` /
    /// `https://` URL). Parsed when [`ChainMonitor::connect`] builds the
    /// client.
    pub url: String,
    /// Dust threshold for the dust-filtered endpoints (D6).
    pub dust_limit: Amount,
    /// CM-R1: `true` when the checkpoint this wallet is binding is its
    /// FIRST (a birth bind — the genesis or `(birthday - 1, hash)` pair a
    /// first-run wallet hands the facade). The wrapped engine then suspends
    /// the D-J graded zero-match gate for the FIRST sweep (empty stretches
    /// are the expected case in full history) and re-arms it when the sweep
    /// reports `CaughtUp`. A resume from a persisted checkpoint MUST leave
    /// this `false` (the default): a persisted checkpoint was already
    /// caught up once, so its empty stretches are graded again.
    first_run: bool,
    poll_interval: Duration,
    confirm_depth: Option<u32>,
}

#[cfg(feature = "backend-blindbit-v1")]
impl BlindbitConfig {
    /// A config with the 10 s default `poll_interval`, NOT a first run.
    pub fn new(url: impl Into<String>, dust_limit: Amount) -> Self {
        Self {
            url: url.into(),
            dust_limit,
            first_run: false,
            poll_interval: Duration::from_secs(10),
            confirm_depth: None,
        }
    }

    /// Override the D5 confirm depth of the wrapped session's fold (CM-R6
    /// facade knob; regtest fixtures). Production paths keep the default
    /// of 6.
    #[must_use]
    pub const fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.confirm_depth = Some(depth);
        self
    }

    /// The configured confirm-depth override, if any.
    #[must_use]
    pub const fn confirm_depth(&self) -> Option<u32> {
        self.confirm_depth
    }

    /// Mark the bind as the wallet's FIRST run (birth bind — see the
    /// [`BlindbitConfig`] docs for the gate semantics).
    #[must_use]
    pub const fn with_first_run(mut self, first_run: bool) -> Self {
        self.first_run = first_run;
        self
    }

    /// Whether the bind is a first run (birth) bind (default `false`).
    #[must_use]
    pub const fn first_run(&self) -> bool {
        self.first_run
    }

    /// Override the live poll interval. Zero is refused at construction: a
    /// zero interval busy-loops the server.
    ///
    /// # Errors
    ///
    /// [`ChainError::Consistency`] when `poll_interval` is zero.
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Result<Self, ChainError> {
        if poll_interval.is_zero() {
            return Err(ChainError::Consistency {
                detail: "blindbit poll_interval must be non-zero (a zero interval busy-loops \
                         the server)"
                    .to_owned(),
            });
        }
        self.poll_interval = poll_interval;
        Ok(self)
    }

    /// The live poll interval (10 s unless overridden).
    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }
}

/// Frigate backend configuration (consumer redesign): the electrum/friglet
/// endpoint, the labels, the persisted still-unspent `Confirmed` outputs of
/// earlier runs of this wallet and the optional bitcoind cross-check.
#[cfg(feature = "frigate")]
pub struct FrigateConfig {
    /// The frigate electrum endpoint (`host:port`).
    pub url: String,
    /// Label derivations to scan for (`None` = unlabeled only).
    pub labels: Option<Vec<u32>>,
    /// The wallet's persisted, still-unspent `Confirmed` outputs (the
    /// `Confirmed` events whose outpoints no later persisted `Spent` has
    /// consumed — apply `Spent` against the set before reconnecting). The
    /// monitor rebuilds its subscriptions from them at connect, so offline
    /// spends surface as `Spent` after a reconnect (N4). PROVISIONAL: the
    /// Confirmed-only rebuild replaced the WI-4 `tracked_outputs` argument;
    /// the Unconfirmed reconnect gap is recorded in MIGRATION.md.
    pub confirmed_outputs: Vec<OutputEvent>,
    /// Optional bitcoind cross-check for the connect-time chain-identity
    /// probe (D4 — without it the `VerifiedTipWithHash` capability stays
    /// undeclared).
    pub bitcoind_rpc: Option<BitcoindRpc>,
    /// Optional D5 confirm-depth override for the wrapped engine's fold
    /// (CM-R6 facade knob; regtest fixtures). `None` keeps the fold default
    /// (6). Forwarded to the wrapped engine in BOTH `connect` arms.
    pub confirm_depth: Option<u32>,
}

#[cfg(feature = "frigate")]
impl FrigateConfig {
    /// CM-R6 config symmetry: validate the config BEFORE connect — the
    /// `BlindbitConfig` constructors fail fast, this config validated
    /// nothing. Every persisted still-unspent `Confirmed` output must carry
    /// spend material: a spend-less event cannot be re-subscribed on
    /// reconnect, and [`ChainMonitor::connect`] refuses it with the same
    /// [`ChainError::Consistency`] the adapter's subscription rebuild uses
    /// (surfaced here at the config boundary instead of deep inside
    /// `FrigateMonitor::connect`).
    ///
    /// # Errors
    ///
    /// [`ChainError::Consistency`] naming the first spend-less output.
    pub fn validated(self) -> Result<Self, ChainError> {
        use spdk_core::monitor::validate_confirmed_spend_material;
        validate_confirmed_spend_material(&self.confirmed_outputs)?;
        Ok(self)
    }

    /// Override the D5 confirm depth of the wrapped engine's fold (regtest
    /// fixtures). Production paths keep the default of 6.
    #[must_use]
    pub const fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.confirm_depth = Some(depth);
        self
    }

    /// The configured confirm-depth override, if any.
    #[must_use]
    pub const fn confirm_depth(&self) -> Option<u32> {
        self.confirm_depth
    }
}

/// The backend configuration the facade is constructed from: the consumer
/// is backend-agnostic only AFTER the [`ChainMonitor`] exists.
pub enum BackendConfig {
    /// The blindbit oracle backend (feature `backend-blindbit-v1`, on by
    /// default).
    #[cfg(feature = "backend-blindbit-v1")]
    Blindbit(BlindbitConfig),
    /// The frigate remote-scanner backend (feature `"frigate"`).
    #[cfg(feature = "frigate")]
    Frigate(FrigateConfig),
}

/// The wrapped engine: the existing per-backend machinery, untouched — the
/// facade owns exactly one of these after construction.
enum Engine {
    /// The blindbit live-folded resume session
    /// (`connect_and_resume_with_live`-equivalent binding; first-run birth
    /// binds per [`BlindbitConfig::first_run`] use
    /// `connect_and_resume_first_run_with_live`) and the in-monitor wait
    /// between its tip polls (the facade's long-lived stream drives the
    /// ticks back to back).
    #[cfg(feature = "backend-blindbit-v1")]
    Blindbit {
        session: Box<MonitorSession<BlindbitMonitor>>,
        poll_interval: Duration,
    },
    /// The frigate monitor (`FrigateMonitor::connect`).
    #[cfg(feature = "frigate")]
    Frigate(Box<FrigateMonitor>),
}

/// The concrete consumer chain monitor: constructed once from wallet keys,
/// a network, a hash-backed checkpoint and a [`BackendConfig`]. After
/// construction the consumer ONLY reads the long-lived [`ChainMonitor::events`]
/// stream — the consumer API has no `capabilities`, `checkpoint` or
/// `startup_sweep` pull methods (events-only consumer redesign): capabilities
/// arrive as the opening `Capabilities` fact, checkpoint commits as
/// `MonitorEvent::Checkpoint` facts, readiness as `CaughtUp`, and the
/// reconnect input is the last persisted `Checkpoint` pair passed back into
/// [`ChainMonitor::connect`].
pub struct ChainMonitor {
    engine: Engine,
}

impl ChainMonitor {
    /// Probe/connect the configured backend and bind the wrapped engine to
    /// the supplied hash-backed checkpoint `(height, block_hash)`.
    ///
    /// The pair is the ONLY start point: no genesis, no birthday, no
    /// `BindPoint`. A first-run wallet passes `(birthday - 1, hash)`; a
    /// resume passes the last persisted checkpoint. The supplied hash is
    /// verified on the connect paths that call `verify_resume` (D4):
    /// blindbit attests it at the checkpoint height through BOTH filter
    /// endpoints; frigate through the optional `BitcoindRpc` cross-check —
    /// a mismatch aborts the resume with a loud `Consistency` fact. A
    /// frigate connect WITHOUT a cross-check does not verify it (the
    /// documented D4 limitation, never presented as verification).
    ///
    /// `owned_outpoints` are the wallet's owned outputs, needed by the
    /// blindbit engine on reconnect (the frigate engine rebuilds its
    /// subscriptions from the persisted `Confirmed` outputs on its config
    /// and ignores this argument).
    ///
    /// # Errors
    ///
    /// Backend connect/identity failures surface as [`ChainError`] facts —
    /// the monitor never scans on a mis-attested chain. An unparsable
    /// blindbit URL is a [`ChainError::ContractViolation`] fact: a config
    /// typo is a request-side violation, not a backend-data check (CM-R3).
    /// Frigate asymmetry: the frigate URL is parsed inside the electrum
    /// client, so an unparsable frigate URL does NOT fail here — it
    /// surfaces later on the stream as `ConnectionLost`.
    pub async fn connect(
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        expected_network: Network,
        checkpoint: (Height, BlockHash),
        owned_outpoints: HashSet<OutPoint>,
        config: BackendConfig,
    ) -> Result<Self, ChainError> {
        let engine = match config {
            #[cfg(feature = "backend-blindbit-v1")]
            BackendConfig::Blindbit(cfg) => {
                // CM-R3: a config typo never touched backend data —
                // `Consistency` is documented as backend-data checks, so the
                // URL-parse failure is classified as the request-side
                // violation it is. (Frigate asymmetry: the frigate URL is
                // parsed inside the electrum client, surfacing there as
                // `ConnectionLost` — see the `connect` doc.)
                let client = BlindbitClient::new(&cfg.url).map_err(|err| {
                    ChainError::ContractViolation {
                        detail: format!("invalid blindbit url '{}': {err}", cfg.url),
                    }
                })?;
                // CM-R1: a first-run (birth) bind suspends the wrapped
                // session's D-J zero-match gate for the first sweep (the
                // engine re-arms it on `CaughtUp`); a resume keeps the gate
                // armed — unchanged behavior.
                let session = if cfg.first_run {
                    BlindbitMonitor::connect_and_resume_first_run_with_live(
                        client,
                        cfg.dust_limit,
                        expected_network,
                        b_scan,
                        sp_receiver,
                        owned_outpoints,
                        checkpoint,
                    )
                    .await?
                } else {
                    BlindbitMonitor::connect_and_resume_with_live(
                        client,
                        cfg.dust_limit,
                        expected_network,
                        b_scan,
                        sp_receiver,
                        owned_outpoints,
                        checkpoint,
                    )
                    .await?
                };
                // CM-R6 facade knob: forward the confirm-depth override to
                // the wrapped session's fold (regtest fixtures on the facade).
                let session = match cfg.confirm_depth {
                    Some(depth) => session.with_confirm_depth(depth),
                    None => session,
                };
                Engine::Blindbit {
                    session: Box::new(session),
                    poll_interval: cfg.poll_interval,
                }
            }
            #[cfg(feature = "frigate")]
            BackendConfig::Frigate(cfg) => {
                // CM-R6 config symmetry: the config fails fast BEFORE any
                // backend I/O — a spend-less persisted Confirmed output is
                // the same `Consistency` fact the adapter's subscription
                // rebuild refuses with, now surfaced at connect's front door
                // (and available standalone via `FrigateConfig::validated`).
                let cfg = cfg.validated()?;
                let monitor = FrigateMonitor::connect(
                    cfg.url,
                    b_scan,
                    sp_receiver,
                    cfg.labels,
                    cfg.confirmed_outputs,
                    checkpoint,
                    expected_network,
                    cfg.bitcoind_rpc.as_ref(),
                )
                .await?;
                // CM-R6 facade knob: forward the confirm-depth override to
                // the wrapped monitor's fold (regtest fixtures on the facade).
                Engine::Frigate(Box::new(match cfg.confirm_depth {
                    Some(depth) => monitor.with_confirm_depth(depth),
                    None => monitor,
                }))
            }
        };
        Ok(Self { engine })
    }

    /// The ONE long-lived event stream (events-only consumer API): opening
    /// the stream STARTS the catch-up — the consumer never calls a
    /// `startup_sweep` gate. The facade arms the wrapped engine's one-shot
    /// sweep gate INTERNALLY here and the sweep runs as the stream's first
    /// leg (pull is truth, CONTRACT rule 3/5): catch-up facts, the fold's
    /// `MonitorEvent::Checkpoint` commits and `CaughtUp` all arrive on this
    /// one stream. Re-opening on the same instance finds the engine gate
    /// already armed — that is not an error: the swallow is pinned to the
    /// engine's "already ran" one-shot gate refusal, and any OTHER
    /// `Consistency` fact propagates (CM-R3, rule 4).
    ///
    /// The stream is SELF-DESCRIBING (CONTRACT rule 12): its FIRST fact is
    /// `MonitorEvent::Capabilities` carrying the wrapped backend's REAL
    /// declared set (D2: capabilities are never faked) — the consumer type
    /// has no `capabilities()` getter.
    ///
    /// The consumer persists the last `MonitorEvent::Checkpoint` payload and
    /// passes that `(height, block_hash)` pair back into
    /// [`ChainMonitor::connect`] on reconnect. A failed poll surfaces as a
    /// `Disconnected` fact that ENDS the stream — recovery is a new
    /// [`ChainMonitor`] constructed from the last persisted `Checkpoint`
    /// pair; the monitor never retries.
    ///
    /// # Errors
    ///
    /// Backend stream-open failures surface as [`ChainError`] — the monitor
    /// never scans on a mis-attested chain.
    pub fn events(
        &mut self,
    ) -> Result<Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>, ChainError> {
        match &mut self.engine {
            #[cfg(feature = "backend-blindbit-v1")]
            Engine::Blindbit {
                session,
                poll_interval,
            } => {
                // Catch-up starts when the stream is opened: arm the
                // wrapped session's one-shot gate HERE (internal engine
                // machinery — the consumer API has no startup_sweep). A
                // re-open on the same instance finds the gate already
                // armed (the engine's one-shot `Consistency`) — not an
                // error.
                match (**session).startup_sweep() {
                    Ok(()) => {}
                    // CM-R3: swallow ONLY the one-shot gate's "already ran"
                    // refusal (a re-open is not an error) — any OTHER
                    // `Consistency` fact is a real backend-data problem and
                    // propagates (rule 4: failures are facts, never
                    // swallowed).
                    Err(err) if is_already_swept(&err) => {}
                    Err(fact) => return Err(fact),
                }
                // The stream is SELF-DESCRIBING (consumer redesign): the
                // FIRST fact carries the wrapped backend's REAL declared
                // set (D2: capabilities are never faked).
                let caps = *BackendSurface::capabilities(&**session);
                Ok(Box::pin(
                    futures::stream::iter([MonitorEvent::Capabilities(caps)]).chain(
                        blindbit_long_lived_stream(session, *poll_interval),
                    ),
                ))
            }
            #[cfg(feature = "frigate")]
            Engine::Frigate(monitor) => {
                // Catch-up starts when the stream is opened (see the
                // blindbit arm): the wrapped engine's one-shot gate is
                // armed internally, never by the consumer.
                match (**monitor).startup_sweep() {
                    Ok(()) => {}
                    // CM-R3: same tightened guard as the blindbit arm —
                    // only the "already ran" refusal is swallowable.
                    Err(err) if is_already_swept(&err) => {}
                    Err(fact) => return Err(fact),
                }
                let caps = *BackendSurface::capabilities(&**monitor);
                Ok(Box::pin(
                    futures::stream::iter([MonitorEvent::Capabilities(caps)]).chain(
                        collapse_unchanged_tips((**monitor).events()?),
                    ),
                ))
            }
        }
    }
}

/// The ONE long-lived blindbit facade stream (consumer redesign —
/// supersedes the D-H consumer-driven tick at the consumer layer): the
/// facade drives the wrapped session's per-tick streams back to back.
/// Between ticks the facade waits `poll_interval` INSIDE the driven
/// stream: the consumer's pending poll drives the wait, and dropping the
/// stream drops the wait and cancels any in-flight HTTP — no spawned task
/// outlives the stream.
///
/// A quiet tick yields no facts: per-tick repeats of the opening facts are
/// collapsed (rule 10 forbids a duplicate opening `Extension`; rule 11
/// emits `CaughtUp` once per stream; an unchanged `Tip` is not
/// re-reported) — the stream simply stays open across quiet ticks.
///
/// A failed poll is a `Disconnected` fact that ENDS the stream (rule 4):
/// the facade never silently retries and never re-opens after a
/// `Disconnected` fact — recovery is a new [`ChainMonitor`] constructed
/// from the last checkpoint (D6).
///
/// Mechanics: ONE unfold step drives one full session tick to completion
/// and buffers its facts, so the session's `&mut` borrow lives and dies
/// INSIDE the step and returns with the state for the next tick — no
/// borrowed tick stream is ever stored across steps, and no spawned task
/// exists. Facts of a tick are served when the tick completes; the
/// in-monitor wait precedes the next tick and is cancelled by a drop.
#[cfg(feature = "backend-blindbit-v1")]
/// The driven stream's state. The session borrow returns with the
/// state after every step; no borrow is held across steps.
struct State<'a> {
    session: &'a mut MonitorSession<BlindbitMonitor>,
    poll_interval: Duration,
    /// The first tick opens without a wait; every later tick follows
    /// the in-monitor wait.
    awaited: bool,
    /// A `Disconnected` fact was served: the stream is over (D6 — the
    /// monitor never retries).
    ended: bool,
    /// Per-stream fact collapse: the opening `Extension` (rule 10),
    /// `CaughtUp` (rule 11) and the last reported `Tip` are emitted
    /// once.
    extension: Option<BackendExtension>,
    caught_up: bool,
    last_tip: Option<(Height, BlockHash)>,
}

/// One unfold step: the in-monitor wait (after the first tick), then
/// one full session tick driven to completion and buffered. The tick
/// stream's borrow of the session lives and dies INSIDE the step, so
/// the borrow returns with the state for the next step.
async fn step(mut state: State<'_>) -> (Vec<MonitorEvent>, State<'_>) {
    if state.awaited {
        // The in-monitor wait precedes every tick after the first:
        // part of the driven stream — the consumer's pending poll
        // drives it, and dropping the stream cancels it (no spawned
        // task outlives the stream).
        tokio::time::sleep(state.poll_interval).await;
    }
    state.awaited = true;

    let mut batch = Vec::new();
    match state.session.events() {
        Ok(mut tick) => {
            while let Some(event) = tick.next().await {
                let emit = match &event {
                    MonitorEvent::Extension(ext) => {
                        if state.extension.as_ref() == Some(ext) {
                            false
                        } else {
                            state.extension = Some(ext.clone());
                            true
                        }
                    }
                    MonitorEvent::CaughtUp => {
                        if state.caught_up {
                            false
                        } else {
                            state.caught_up = true;
                            true
                        }
                    }
                    MonitorEvent::Tip { height, block_hash } => {
                        if state.last_tip == Some((*height, *block_hash)) {
                            false
                        } else {
                            state.last_tip = Some((*height, *block_hash));
                            true
                        }
                    }
                    // A failed poll is a `Disconnected` fact that ends
                    // the stream — never a silent retry.
                    MonitorEvent::Disconnected(_) => {
                        state.ended = true;
                        true
                    }
                    _ => true,
                };
                if emit {
                    batch.push(event);
                }
            }
        }
        Err(fact) => {
            state.ended = true;
            batch.push(MonitorEvent::Disconnected(fact));
        }
    }
    (batch, state)
}

/// `futures::stream::unfold` panics when polled after completion; a
/// consumer may legitimately poll an ended stream again — make the
/// terminal `None` sticky.
struct StickyCompletion<'a> {
    inner: Pin<Box<dyn Stream<Item = Vec<MonitorEvent>> + Send + 'a>>,
    done: bool,
}

impl Stream for StickyCompletion<'_> {
    type Item = Vec<MonitorEvent>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Vec<MonitorEvent>>> {
        let this = self.get_mut();
        if this.done {
            return std::task::Poll::Ready(None);
        }
        match this.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(None) => {
                this.done = true;
                std::task::Poll::Ready(None)
            }
            poll => poll,
        }
    }
}

fn blindbit_long_lived_stream<'a>(
    session: &'a mut MonitorSession<BlindbitMonitor>,
    poll_interval: Duration,
) -> Pin<Box<dyn Stream<Item = MonitorEvent> + Send + 'a>> {
    Box::pin(
        StickyCompletion {
            done: false,
            inner: Box::pin(futures::stream::unfold(
                State {
                    session,
                    poll_interval,
                    awaited: false,
                    ended: false,
                    extension: None,
                    caught_up: false,
                    last_tip: None,
                },
                |state| async move {
                    if state.ended {
                        return None;
                    }
                    let (batch, returned) = step(state).await;
                    Some((batch, returned))
                },
            )),
        }
        .flat_map(futures::stream::iter),
    )
}


/// CM-R5 (tip-collapse parity): the frigate arm's per-stream `Tip` collapse
/// — the same rule the blindbit arm's driven stream applies (an unchanged
/// `Tip` is not re-reported), so a consumer sees the same stream shape on
/// both backends. The wrapped push engine MAY repeat an unchanged tip on
/// every header notification; the facade collapses the repeats at the
/// stream edge. CONTRACT rule 11's letter is untouched: this is a
/// facade-level stream collapse, never a contract amendment (amending
/// rule 11 to let push backends repeat was rejected as bigger).
#[cfg(feature = "frigate")]
fn collapse_unchanged_tips<'a>(
    stream: Pin<Box<dyn Stream<Item = MonitorEvent> + Send + 'a>>,
) -> Pin<Box<dyn Stream<Item = MonitorEvent> + Send + 'a>> {
    let mut last_tip: Option<(Height, BlockHash)> = None;
    Box::pin(stream.filter_map(move |event| {
        let emit = match &event {
            MonitorEvent::Tip { height, block_hash } => {
                let changed = last_tip != Some((*height, *block_hash));
                if changed {
                    last_tip = Some((*height, *block_hash));
                }
                changed
            }
            _ => true,
        };
        std::future::ready(if emit { Some(event) } else { None })
    }))
}

/// The ONLY swallowable `startup_sweep` refusal: the engine's one-shot gate
/// reporting "already ran" (re-opening the facade stream finds the gate
/// armed — not an error). Any OTHER `Consistency` fact is a real
/// backend-data problem and must propagate — failures are facts, never
/// swallowed (CONTRACT rule 4; CM-R3: the previous blanket
/// `Err(ChainError::Consistency { .. })` arm swallowed every backend-data
/// check failure as "already swept").
fn is_already_swept(err: &ChainError) -> bool {
    matches!(
        err,
        ChainError::Consistency { detail } if detail.contains("already ran")
    )
}

#[cfg(test)]
mod swallow_guard_tests {
    //! CM-R3: the negative side of the swallow guard is only observable at
    //! this helper — the wrapped engines' `startup_sweep` refuse ONLY with
    //! the "already ran" detail, so a facade-level test cannot distinguish
    //! the old blanket arm from the tightened one.

    use super::is_already_swept;
    use spdk_core::monitor::ChainError;

    /// The facade swallows ONLY the one-shot gate refusal; a foreign
    /// `Consistency` detail (a real backend-data check failure) must
    /// propagate, and non-`Consistency` facts never match.
    #[test]
    fn only_the_already_ran_gate_refusal_is_swallowed() {
        let gate = ChainError::Consistency {
            detail: "startup sweep is one-shot and already ran".to_owned(),
        };
        assert!(
            is_already_swept(&gate),
            "the gate's own 'already ran' refusal is swallowed (a re-open is not an error)"
        );
        let foreign = ChainError::Consistency {
            detail: "hash mismatch at height 42".to_owned(),
        };
        assert!(
            !is_already_swept(&foreign),
            "a foreign Consistency fact is a backend-data problem — it propagates"
        );
        assert!(
            !is_already_swept(&ChainError::ConnectionLost {
                detail: "startup sweep is one-shot and already ran".to_owned(),
            }),
            "non-Consistency facts are never swallowable"
        );
    }
}
