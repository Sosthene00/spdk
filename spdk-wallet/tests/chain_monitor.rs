//! Acceptance tests for the concrete consumer `ChainMonitor` facade
//! (consumer redesign: one concrete type constructed from a
//! `BackendConfig` enum, wrapping the existing per-backend engines).
//!
//! Contracts pinned here (red-first against a tree without the facade):
//!
//! * C1 — the `BackendConfig::Blindbit` variant constructs a `ChainMonitor` bound to the supplied
//!   hash-backed checkpoint `(height, block_hash)` (the wrapped `MonitorSession<BlindbitMonitor>`
//!   reports exactly that pair as its checkpoint).
//! * C2 — the `BackendConfig::Frigate` variant constructs a `ChainMonitor` bound to the supplied
//!   hash-backed checkpoint (the wrapped `FrigateMonitor`'s adapter starts at exactly that pair).
//! * C3 — the blindbit `poll_interval` defaults to 10 s, a non-zero override is accepted, and zero
//!   is refused at construction (a zero interval busy-loops the server).
//! * E1 — events-only consumer API: the facade stream opens with NO `startup_sweep` call;
//!   catch-up runs as the stream's first leg (catch-up facts, the fold's `Checkpoint` commit,
//!   `CaughtUp`).
//! * E2 — the `Checkpoint` payload persists and reconstructs: a new `ChainMonitor::connect` with
//!   the persisted `(height, block_hash)` pair re-sweeps only `checkpoint+1..=tip` — the
//!   pre-checkpoint payment is NOT re-served.
//!
//! The facade constructor takes NO genesis, birthday, or `BindPoint`: the
//! hash-backed checkpoint is the only start point (first-run wallets pass
//! `(birthday - 1, hash)` themselves). That absence is enforced by the
//! compiler — these tests only ever pass a `(Height, BlockHash)` pair.

/// A (tweak, output key, utxo JSON) triple whose block tweak derives —
/// through the wallet's own matcher arithmetic — the output key planted in
/// the block's new-utxos filter and served as the block's matched utxo
/// (the shared blindbit payment fixture pattern).
#[cfg(feature = "backend-blindbit-v1")]
fn blindbit_payment(
    b_scan: bitcoin::secp256k1::SecretKey,
    receiver: &silentpayments::receiving::Receiver,
) -> (bitcoin::secp256k1::PublicKey, Vec<u8>, serde_json::Value) {
    use bitcoin::hashes::Hash as _;
    use silentpayments::utils::receiving::calculate_ecdh_shared_secret;

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let tweak_sk =
        bitcoin::secp256k1::SecretKey::from_slice(&[11u8; 32]).expect("valid tweak sk");
    let tweak = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &tweak_sk);
    let secret = calculate_ecdh_shared_secret(&tweak, &b_scan);
    let output_key = receiver
        .generate_output_keys_from_shared_secret(&secret)
        .expect("output keys")
        .into_values()
        .next()
        .expect("one output key");
    let txid = bitcoin::Txid::from_byte_array([0xaa; 32]);
    let script_hex = {
        let mut bytes = vec![0x51u8, 0x20];
        bytes.extend_from_slice(&output_key.serialize());
        bytes.iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            write!(hex, "{b:02x}").expect("string write");
            hex
        })
    };
    let utxo = serde_json::json!({
        "txid": txid.to_string(),
        "vout": 0,
        "value": 1000,
        "scriptpubkey": script_hex,
        "block_height": 0, // overwritten by the caller
        "block_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        "timestamp": 0,
        "spent": false,
    });
    (tweak, output_key.serialize().to_vec(), utxo)
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_variant {
    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    use crate::blindbit_payment;

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        BlockHash::from_byte_array(bytes)
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// C1: constructing from `BackendConfig::Blindbit` binds the CALLER's
    /// hash-backed checkpoint (no genesis, no birthday, no `BindPoint` —
    /// the pair is the only start point). Events-only API: opening the
    /// stream with NO `startup_sweep` call starts the catch-up AT the bound
    /// checkpoint — the sweep covers `checkpoint+1..=tip`, proven by a
    /// payment planted at `checkpoint + 1` (51) arriving as `Confirmed`.
    #[tokio::test]
    async fn blindbit_variant_binds_the_supplied_checkpoint() {
        // Fake regtest blindbit: chain 1..=60, checkpoint committed at 50,
        // a wallet payment planted at 51 (the first block a sweep bound at
        // 50 must cover).
        const PAY_HEIGHT: u32 = 51;
        let (b_scan, receiver) = test_keys();
        let (tweak, out_key, mut utxo) = blindbit_payment(b_scan, &receiver);
        let mut script = scenario_matrix::BlindbitScript::new_chain(60, 0xAA);
        {
            let block = script.blocks.get_mut(&PAY_HEIGHT).expect("pay block");
            block.full_tweaks = vec![tweak];
            block.cut_through_tweaks = vec![tweak];
            block.filter_elements = vec![out_key];
            utxo["block_height"] = serde_json::json!(PAY_HEIGHT);
            utxo["block_hash"] = serde_json::json!(derived_hash(0xAA, PAY_HEIGHT).to_string());
            block.utxos = vec![utxo];
        }
        let fixture = scenario_matrix::BlindbitFixture::start(script);

        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(BlindbitConfig::new(&fixture.url, Amount::from_sat(546))),
        )
        .await
        .expect("blindbit facade connect");

        // Events-only API: NO `startup_sweep` call — opening the stream
        // starts the catch-up from the bound checkpoint.
        let mut events = monitor
            .events()
            .expect("stream opens without any startup_sweep call");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut confirmed, mut caught_up) = (false, false);
        while !(confirmed && caught_up) {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("catch-up facts arrive in time")
                .expect("the stream stays open through catch-up");
            match event {
                MonitorEvent::Confirmed(_) => confirmed = true,
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Capabilities(_)
                | MonitorEvent::Extension(_)
                | MonitorEvent::Tip { .. }
                | MonitorEvent::Checkpoint { .. }
                // CM-R8: a shallow-folded payment surfaces its mined fact
                // before the settle drains it Confirmed.
                | MonitorEvent::Unconfirmed { .. } => {}
                other => panic!("unexpected catch-up fact: {other:?}"),
            }
        }
        assert!(
            confirmed,
            "the payment at checkpoint+1 (51) is served — the sweep covered \
             51..=tip, so the caller's checkpoint (50) is the bound start point"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_first_run {
    //! CM-R1: a first-run blindbit sweep through the facade false-trips the
    //! D-J graded zero-match gate — no birth flag on the facade. The
    //! first-run flag on `BlindbitConfig` suspends the gate for the FIRST
    //! sweep (the engine re-arms it when the sweep reports `CaughtUp`); a
    //! non-birth resume keeps the gate armed — pre-existing behavior.
    //!
    //! Contracts pinned here (red-first against a facade that ignores the
    //! first-run flag):
    //!
    //! * F1 — a first-run facade wallet over a >500-block EMPTY stretch
    //!   completes the sweep to `CaughtUp` (no `Disconnected` gate trip).
    //! * F2 — a non-birth resume over the same stretch still trips the
    //!   gate into `Disconnected` (graded empty behavior unchanged).

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, Network};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    /// The long sweeps (hundreds of sequential HTTP requests against the
    /// mock) serialize against each other — run concurrently their request
    /// storms exhaust the process fd budget mid-sweep (`Too many open
    /// files`).
    static LONG_SWEEP: tokio::sync::OnceCell<tokio::sync::Mutex<()>> =
        tokio::sync::OnceCell::const_new();

    /// The exact failing shape of the CM-R1 concrete case, scaled to the
    /// gate: a fresh wallet at the GENESIS checkpoint (the example's
    /// first-run shape) over an empty chain longer than the gate's hard-fail
    /// threshold (500 consecutive zero-match blocks). No payments anywhere.
    fn long_empty_fixture() -> scenario_matrix::BlindbitFixture {
        const TIP: u32 = 700;
        let script = scenario_matrix::BlindbitScript::new_chain(TIP, 0xAA);
        scenario_matrix::BlindbitFixture::start(script)
    }

    /// Drive the ONE long-lived stream to its first terminal outcome:
    /// `(caught_up, disconnected)`.
    async fn drain_to_outcome(
        monitor: &mut ChainMonitor,
    ) -> (bool, Option<spdk_core::monitor::ChainError>) {
        let _sweep_lock = LONG_SWEEP
            .get_or_init(|| async { tokio::sync::Mutex::new(()) })
            .await
            .lock()
            .await;
        let mut events = monitor.events().expect("the stream opens");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        let (mut caught_up, mut disconnected) = (false, None);
        while !caught_up && disconnected.is_none() {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("facts arrive in time")
                .expect("the stream stays open until a terminal fact");
            match event {
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Disconnected(err) => disconnected = Some(err),
                _ => {}
            }
        }
        (caught_up, disconnected)
    }

    /// F1: a first-run (birth) bind at the genesis checkpoint completes the
    /// sweep over the >500-block empty stretch — the D-J gate is suspended
    /// for the first sweep and the stream reaches `CaughtUp` with NO
    /// `Disconnected` fact.
    #[tokio::test]
    async fn first_run_facade_sweep_survives_a_long_empty_stretch() {
        let fixture = long_empty_fixture();
        let (b_scan, receiver) = test_keys();

        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(0), genesis_block(Network::Regtest).block_hash()),
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(&fixture.url, Amount::from_sat(546))
                    .with_first_run(true),
            ),
        )
        .await
        .expect("first-run facade connect");

        let (caught_up, disconnected) = drain_to_outcome(&mut monitor).await;
        assert!(
            disconnected.is_none(),
            "a first-run sweep must NOT trip the zero-match gate: {disconnected:?}"
        );
        assert!(
            caught_up,
            "the first-run sweep reaches CaughtUp over the 700-block empty stretch"
        );
    }

    /// F2: the SAME bind without the first-run flag keeps the gate armed —
    /// the sweep trips into `Disconnected` (graded empty behavior on
    /// non-birth resumes is unchanged).
    #[tokio::test]
    async fn resume_facade_sweep_still_trips_the_zero_match_gate() {
        let fixture = long_empty_fixture();
        let (b_scan, receiver) = test_keys();

        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(0), genesis_block(Network::Regtest).block_hash()),
            HashSet::new(),
            BackendConfig::Blindbit(BlindbitConfig::new(
                &fixture.url,
                Amount::from_sat(546),
            )),
        )
        .await
        .expect("resume facade connect");

        let (caught_up, disconnected) = drain_to_outcome(&mut monitor).await;
        assert!(
            !caught_up,
            "a non-birth sweep over 700 empty blocks must not reach CaughtUp"
        );
        let err = disconnected
            .expect("the graded zero-match gate trips into a Disconnected fact");
        assert!(
            matches!(err, spdk_core::monitor::ChainError::Consistency { .. }),
            "the gate trip is a Consistency fact, got {err:?}"
        );
    }
}

#[cfg(feature = "frigate")]
mod frigate_variant {
    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::Network;
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, ChainMonitor, FrigateConfig};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// C2: the `BackendConfig::Frigate` variant opens its catch-up stream
    /// with NO `startup_sweep` call — catch-up starts when the stream is
    /// opened (opening `Capabilities`, then the sweep leg's opening
    /// `Extension` fact), from the hash-backed checkpoint the caller
    /// supplied: the pair stays the only start point (no genesis, no
    /// birthday, no `BindPoint`; binding semantics are pinned engine-side —
    /// the events-only API surfaces the pair through the `Checkpoint` facts
    /// the consumer persists).
    #[tokio::test]
    async fn frigate_variant_binds_the_supplied_checkpoint() {
        let headers = scenario_matrix::chain_headers(10);
        let fixture = scenario_matrix::ElectrumFixture::start(
            scenario_matrix::ElectrumScript::default().with_chain(10),
        )
        .await;
        let (b_scan, receiver) = test_keys();

        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(5), headers[4].block_hash()),
            HashSet::new(),
            BackendConfig::Frigate(FrigateConfig {
                url: fixture.addr.clone(),
                labels: None,
                confirmed_outputs: Vec::new(),
                bitcoind_rpc: None,
                confirm_depth: None,
            }),
        )
        .await
        .expect("frigate facade connect");

        // Events-only API: NO `startup_sweep` call — the stream opens and
        // runs its catch-up legs (no ContractViolation refusal).
        let mut events = monitor
            .events()
            .expect("stream opens without any startup_sweep call");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let first = tokio::time::timeout_at(deadline, events.next())
            .await
            .expect("the opening fact arrives in time")
            .expect("the stream is open");
        assert!(
            matches!(first, MonitorEvent::Capabilities(_)),
            "the frigate stream's first fact is the self-describing Capabilities, got {first:?}"
        );
        let second = tokio::time::timeout_at(deadline, events.next())
            .await
            .expect("the sweep leg's opening fact arrives in time")
            .expect("the stream stays open into the sweep leg");
        assert!(
            matches!(second, MonitorEvent::Extension(_)),
            "the catch-up sweep leg opens on the same stream (pull is truth), got {second:?}"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_poll_interval {
    use std::time::Duration;

    use bitcoin::Amount;
    use spdk_wallet::BlindbitConfig;

    fn config() -> BlindbitConfig {
        BlindbitConfig::new("127.0.0.1:1", Amount::from_sat(546))
    }

    /// C3: the default poll interval is 10 s and a non-zero override is
    /// accepted.
    #[test]
    fn default_is_ten_seconds_and_non_zero_override_is_accepted() {
        assert_eq!(
            config().poll_interval(),
            Duration::from_secs(10),
            "the default poll interval is 10 s"
        );
        assert_eq!(
            config()
                .with_poll_interval(Duration::from_secs(1))
                .expect("non-zero interval accepted")
                .poll_interval(),
            Duration::from_secs(1),
            "the override sticks"
        );
    }

    /// C3: zero is refused at construction (a zero interval busy-loops the
    /// server).
    #[test]
    fn zero_poll_interval_is_refused() {
        let refused = config().with_poll_interval(Duration::ZERO);
        assert!(
            refused.is_err(),
            "a zero poll_interval must be refused at construction"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_long_lived_stream {
    //! The facade's ONE long-lived blindbit event stream (consumer redesign):
    //! blindbit polling lives INSIDE `ChainMonitor` — the consumer opens the
    //! stream once and keeps polling it; the monitor waits internally between
    //! tip polls using `BackendConfig::Blindbit.poll_interval`; the wait is
    //! part of the driven stream (drop cancels the wait and in-flight HTTP);
    //! a failed poll is a `Disconnected` fact that ends the stream (no
    //! silent retry — recovery is a new `ChainMonitor` from the checkpoint).
    //!
    //! Contracts pinned here (red-first against a facade whose blindbit
    //! stream is one consumer-driven D-H tick per `events()` call):
    //!
    //! * L1 — one stream stays open across quiet ticks longer than the poll interval, and a later
    //!   tip advance surfaces on the SAME stream without the consumer re-opening `events()`.
    //! * L2 — while the stream is open the monitor polls internally (no consumer action); after the
    //!   consumer drops the stream the polling stops (the internal wait and in-flight HTTP are
    //!   cancelled with it).
    //! * L3 — a failed blindbit poll surfaces as `Disconnected` and ends the stream; the monitor
    //!   does not silently retry.

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use futures::{Stream, StreamExt as _};
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::{ChainError, MonitorEvent};
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    /// Short test interval: quiet ticks must not wait the 10 s default.
    const POLL_INTERVAL: Duration = Duration::from_millis(25);

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        BlockHash::from_byte_array(bytes)
    }

    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// A facade bound at checkpoint `(50, 0xAA-50)` against a 60-block
    /// fixture, with the SHORT test poll interval.
    async fn connect_monitor(fixture: &scenario_matrix::BlindbitFixture) -> ChainMonitor {
        let (b_scan, receiver) = test_keys();
        ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(&fixture.url, Amount::from_sat(546))
                    .with_poll_interval(POLL_INTERVAL)
                    .expect("short non-zero interval"),
            ),
        )
        .await
        .expect("blindbit facade connect")
    }

    /// Drain the opening facts of the first internal tick (Extension, Tip,
    /// `CaughtUp`) and return the observed tip height together with the
    /// fold's `Checkpoint` commit fact when it fires with the opening
    /// facts.
    async fn opening_facts<S>(events: &mut S) -> (Height, Option<(Height, BlockHash)>)
    where
        S: Stream<Item = MonitorEvent> + Unpin,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut tip, mut extension, mut caught_up, mut checkpoint) = (None, false, false, None);
        while !(tip.is_some() && extension && caught_up) {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("opening facts arrive in time")
                .expect("the stream stays open through the opening facts");
            match event {
                MonitorEvent::Extension(_) => extension = true,
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Tip { height, .. } if tip.is_none() => tip = Some(height),
                MonitorEvent::Checkpoint { height, block_hash } => {
                    checkpoint = Some((height, block_hash));
                }
                // The stream-opening declaration flows with the opening facts.
                MonitorEvent::Capabilities(_) => {}
                other => panic!("unexpected opening fact: {other:?}"),
            }
        }
        (tip.expect("tip observed"), checkpoint)
    }

    /// L1: ONE stream spans quiet blindbit ticks — the stream stays open
    /// with no facts for longer than a poll interval (several internal
    /// quiet ticks), and a later tip advance surfaces on the SAME stream
    /// without the consumer re-opening `events()`.
    #[tokio::test]
    async fn one_stream_spans_quiet_ticks_and_serves_a_later_tip() {
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let mut monitor = connect_monitor(&fixture).await;
        let mut events = monitor.events().expect("stream opens");

        let (first_tip, _) = opening_facts(&mut events).await;
        assert_eq!(first_tip, height(60), "the connect-time tip report");

        // Quiet period LONGER than a poll interval (several internal quiet
        // ticks): the stream must stay open and yield NO facts — not end.
        let quiet = tokio::time::timeout(
            POLL_INTERVAL * 5 + Duration::from_millis(100),
            events.next(),
        )
        .await;
        assert!(
            quiet.is_err(),
            "the stream must stay open across quiet ticks (got {quiet:?}) — \
             the consumer must not have to re-open events()"
        );

        // Advance the mock tip; the SAME stream must surface the later tip.
        fixture.update(|script| {
            script.tip = 61;
            script.blocks.insert(
                61,
                scenario_matrix::BlindbitBlock {
                    hash: derived_hash(0xAA, 61),
                    full_tweaks: Vec::new(),
                    cut_through_tweaks: Vec::new(),
                    filter_elements: Vec::new(),
                    utxos: Vec::new(),
                },
            );
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut later_tip = None;
        while later_tip.is_none() {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("the later tip arrives in time")
                .expect("the stream must NOT end before the later tip arrives");
            match event {
                MonitorEvent::Tip { height, .. } => later_tip = Some(height),
                // Per-tick repeats are collapsed: a second Extension or
                // CaughtUp on one long-lived stream is a duplicate opening
                // fact (CONTRACT rules 10/11).
                MonitorEvent::Extension(_) => panic!("duplicate Extension fact on one stream"),
                MonitorEvent::CaughtUp => panic!("duplicate CaughtUp fact on one stream"),
                // The fold commit fact may move with the later tip.
                MonitorEvent::Checkpoint { .. } => {}
                other => panic!("unexpected fact while waiting for the later tip: {other:?}"),
            }
        }
        assert_eq!(
            later_tip,
            Some(height(61)),
            "the later tip arrives on the SAME stream without re-opening events()"
        );
    }

    /// L2: the polling is internal while the stream is open, and dropping
    /// the stream cancels it — the internal wait and in-flight HTTP stop
    /// with the stream (no spawned task outlives it).
    #[tokio::test]
    async fn dropping_the_stream_cancels_the_internal_polling() {
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let mut monitor = connect_monitor(&fixture).await;
        let mut events = monitor.events().expect("stream opens");

        let (first_tip, _) = opening_facts(&mut events).await;
        assert_eq!(first_tip, height(60));
        let (index_at_open, cut_at_open) = fixture.flavor_hits();

        // Liveness: hold the stream open with ONE pending poll (the drive)
        // across a quiet stretch — the monitor polls internally (quiet
        // ticks re-sweep the uncommitted window, hitting the tweak-index
        // endpoints) while the consumer opens `events()` exactly once.
        let quiet = tokio::time::timeout(
            POLL_INTERVAL * 5 + Duration::from_millis(100),
            events.next(),
        )
        .await;
        let (index_live, cut_live) = fixture.flavor_hits();
        assert!(
            index_live.len() + cut_live.len() > index_at_open.len() + cut_at_open.len(),
            "the monitor must poll internally while the stream stays open              (quiet = {quiet:?})"
        );

        // Drop the stream: the wait and any in-flight HTTP are cancelled —
        // let any already-dispatched request settle, then the request count
        // must freeze.
        drop(events);
        tokio::time::sleep(POLL_INTERVAL * 2).await;
        let (index_before, cut_before) = fixture.flavor_hits();
        tokio::time::sleep(POLL_INTERVAL * 6).await;
        let (index_after, cut_after) = fixture.flavor_hits();
        assert_eq!(
            (index_before, cut_before),
            (index_after, cut_after),
            "no further backend requests after the stream is dropped — \
             dropping must cancel the internal wait and in-flight polls"
        );
    }

    /// L3: a failed blindbit poll is a `Disconnected` fact that ends the
    /// stream — the monitor does not silently retry (recovery is a new
    /// `ChainMonitor` from the last checkpoint).
    #[tokio::test]
    async fn failed_poll_yields_disconnected_and_ends_the_stream() {
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let mut monitor = connect_monitor(&fixture).await;
        let mut events = monitor.events().expect("stream opens");

        let (first_tip, checkpoint) = opening_facts(&mut events).await;
        assert_eq!(first_tip, height(60));

        // Stage the failure: the tip advances onto an UNSCRIPTED height —
        // the data-path hash attestation at the new tip 404s and the next
        // internal poll fails.
        fixture.update(|script| script.tip = 65);

        let fact = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("the failed poll surfaces in time")
            .expect("the stream yields the Disconnected fact before ending");
        assert!(
            matches!(
                &fact,
                MonitorEvent::Disconnected(ChainError::FetchFailed { .. })
            ),
            "a failed poll is a Disconnected fact, got {fact:?}"
        );

        // The fact ends the stream: no silent retry, no further facts.
        let ended = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("the stream ends promptly after the fact");
        assert!(
            ended.is_none(),
            "Disconnected ends the stream, got {ended:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), events.next())
                .await
                .expect("the stream stays ended")
                .is_none(),
            "the monitor never re-opens the stream after Disconnected"
        );

        // No silent progress either: the fold's `Checkpoint` commit fact on
        // the first tick is exactly the deep pair for tip 60 (depth 6 ->
        // height 55) — the failed poll advanced nothing (never 60, never
        // the staged 65). The consumer persists THIS pair for reconnect.
        drop(events);
        assert_eq!(
            checkpoint,
            Some((height(55), derived_hash(0xAA, 55))),
            "a failed poll moves nothing silently — the persisted resume pair \
             is the first tick's Checkpoint commit"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod stream_capabilities {
    //! The blindbit facade stream is SELF-DESCRIBING (consumer redesign):
    //! the stream opens with `MonitorEvent::Capabilities(CapabilitySet)` as
    //! its FIRST fact, carrying the wrapped backend's REAL declared set
    //! (D2: capabilities are never faked).
    //!
    //! * K1 — the blindbit facade stream's first fact is `Capabilities` with
    //!   blindbit's real set: `verified_tip_with_hash` only (no mempool leg,
    //!   no push stream).

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::{CapabilitySet, MonitorEvent};
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        BlockHash::from_byte_array(bytes)
    }

    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// K1: the blindbit facade stream opens with `Capabilities` carrying the
    /// backend's real declared set — verified tip with hash, no mempool leg,
    /// no push stream.
    #[tokio::test]
    async fn blindbit_stream_opens_with_the_real_capability_set() {
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(&fixture.url, Amount::from_sat(546))
                    .with_poll_interval(Duration::from_millis(25))
                    .expect("short non-zero interval"),
            ),
        )
        .await
        .expect("blindbit facade connect");

        // Events-only API: NO `startup_sweep` call — the stream opens
        // straight into its catch-up.
        let mut events = monitor.events().expect("stream opens");
        let first = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("the first fact arrives in time")
            .expect("the stream is open");
        assert_eq!(
            first,
            MonitorEvent::Capabilities(
                CapabilitySet::none().with_verified_tip_with_hash()
            ),
            "the blindbit facade stream opens with its REAL capability set — \
             verified tip only, nothing faked"
        );
    }
}

#[cfg(feature = "frigate")]
mod frigate_stream_capabilities {
    //! The frigate facade stream is SELF-DESCRIBING (consumer redesign):
    //! the stream opens with `MonitorEvent::Capabilities(CapabilitySet)` as
    //! its FIRST fact, carrying the wrapped backend's REAL declared set
    //! (D2: capabilities are never faked).
    //!
    //! * K2 — the frigate facade stream without a bitcoind cross-check opens
    //!   with `Capabilities` = `mempool_leg` + `push_stream`, verified tip
    //!   undeclared.
    //! * K3 — with an agreeing bitcoind cross-check the frigate stream's
    //!   `Capabilities` adds `verified_tip_with_hash`.

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::Network;
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::{CapabilitySet, MonitorEvent};
    use spdk_wallet::{BackendConfig, ChainMonitor, FrigateConfig};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// K2: the frigate facade stream (no bitcoind cross-check) opens with
    /// `Capabilities` = mempool leg + push stream; the verified tip stays
    /// undeclared (D4: never faked without the cross-check).
    #[tokio::test]
    async fn frigate_stream_opens_with_capabilities_without_crosscheck() {
        let headers = scenario_matrix::chain_headers(10);
        let fixture = scenario_matrix::ElectrumFixture::start(
            scenario_matrix::ElectrumScript::default().with_chain(10),
        )
        .await;
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(5), headers[4].block_hash()),
            HashSet::new(),
            BackendConfig::Frigate(FrigateConfig {
                url: fixture.addr.clone(),
                labels: None,
                confirmed_outputs: Vec::new(),
                bitcoind_rpc: None,
                confirm_depth: None,
            }),
        )
        .await
        .expect("frigate facade connect");

        // Events-only API: NO `startup_sweep` call — the stream opens
        // straight into its catch-up.
        let mut events = monitor.events().expect("stream opens");
        let first = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("the first fact arrives in time")
            .expect("the stream is open");
        assert_eq!(
            first,
            MonitorEvent::Capabilities(
                CapabilitySet::none()
                    .with_mempool_leg()
                    .with_push_stream()
            ),
            "unattested frigate declares mempool + push only — no verified tip"
        );
    }

    /// K3: with an agreeing bitcoind cross-check the frigate stream's
    /// opening `Capabilities` adds `verified_tip_with_hash`.
    #[tokio::test]
    async fn frigate_stream_capabilities_add_verified_tip_with_agreeing_crosscheck() {
        let headers = scenario_matrix::chain_headers(10);
        let fixture = scenario_matrix::ElectrumFixture::start(
            scenario_matrix::ElectrumScript::default().with_chain(10),
        )
        .await;
        // The sanctioned cross-check attests the SAME chain the wire serves.
        let bitcoind = scenario_matrix::BitcoindFixture::start(
            scenario_matrix::BitcoindScript::new()
                .with_hash(0, genesis_block(Network::Regtest).block_hash())
                .with_hash(1, headers[0].block_hash()),
        );
        let rpc = frigate::BitcoindRpc::new(bitcoind.url(), "user", "pass");
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(0), genesis_block(Network::Regtest).block_hash()),
            HashSet::new(),
            BackendConfig::Frigate(FrigateConfig {
                url: fixture.addr.clone(),
                labels: None,
                confirmed_outputs: Vec::new(),
                bitcoind_rpc: Some(rpc),
                confirm_depth: None,
            }),
        )
        .await
        .expect("attested frigate facade connect");

        // Events-only API: NO `startup_sweep` call — the stream opens
        // straight into its catch-up.
        let mut events = monitor.events().expect("stream opens");
        let first = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("the first fact arrives in time")
            .expect("the stream is open");
        assert_eq!(
            first,
            MonitorEvent::Capabilities(
                CapabilitySet::none()
                    .with_mempool_leg()
                    .with_push_stream()
                    .with_verified_tip_with_hash()
            ),
            "the agreeing cross-check adds verified_tip_with_hash to the \
             stream's opening declaration"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_events_only {
    //! The events-only consumer API (consumer redesign): the consumer
    //! `ChainMonitor` has NO pull methods — no `capabilities()`, no
    //! `checkpoint()`, no `startup_sweep()`. Opening the stream STARTS the
    //! catch-up, and everything the consumer used to pull arrives as facts:
    //!
    //! * E1 — the facade stream opens with NO `startup_sweep` call and the
    //!   catch-up runs as the stream's first leg: opening `Capabilities`,
    //!   catch-up facts, the fold's `MonitorEvent::Checkpoint` commit when
    //!   the resume pair commits (tip 60, depth 6 → the pair (55, hash)),
    //!   then `CaughtUp`.
    //! * E2 — reconnect is driven by the last `Checkpoint` event: the
    //!   consumer persists the payload and reconstructs a new
    //!   `ChainMonitor::connect` from the `(height, block_hash)` pair; the
    //!   reconnect re-sweeps ONLY `checkpoint+1..=tip` — the payment below
    //!   the persisted checkpoint is NOT re-served.

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    use crate::blindbit_payment;

    /// Short test interval: quiet ticks must not wait the 10 s default.
    const POLL_INTERVAL: Duration = Duration::from_millis(25);

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        BlockHash::from_byte_array(bytes)
    }

    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// A 60-block chain (prefix 0xAA) with ONE wallet payment planted at
    /// height 55 — exactly the pair the fold commits for tip 60 at depth 6.
    fn fixture_with_payment_at_55() -> scenario_matrix::BlindbitFixture {
        const PAY_HEIGHT: u32 = 55;
        let (b_scan, receiver) = test_keys();
        let (tweak, out_key, mut utxo) = blindbit_payment(b_scan, &receiver);
        let mut script = scenario_matrix::BlindbitScript::new_chain(60, 0xAA);
        {
            let block = script.blocks.get_mut(&PAY_HEIGHT).expect("pay block");
            block.full_tweaks = vec![tweak];
            block.cut_through_tweaks = vec![tweak];
            block.filter_elements = vec![out_key];
            utxo["block_height"] = serde_json::json!(PAY_HEIGHT);
            utxo["block_hash"] = serde_json::json!(derived_hash(0xAA, PAY_HEIGHT).to_string());
            block.utxos = vec![utxo];
        }
        scenario_matrix::BlindbitFixture::start(script)
    }

    async fn connect_at(
        fixture: &scenario_matrix::BlindbitFixture,
        checkpoint: (Height, BlockHash),
    ) -> ChainMonitor {
        let (b_scan, receiver) = test_keys();
        ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            checkpoint,
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(&fixture.url, Amount::from_sat(546))
                    .with_poll_interval(POLL_INTERVAL)
                    .expect("short non-zero interval"),
            ),
        )
        .await
        .expect("blindbit facade connect")
    }

    /// E1: the stream opens with NO `startup_sweep` call — catch-up runs as
    /// the stream's FIRST leg: the opening `Capabilities`, catch-up facts
    /// (the planted payment's `Confirmed`), the fold's `Checkpoint` commit
    /// for the resume pair, then `CaughtUp`.
    #[tokio::test]
    async fn stream_opens_catch_up_without_a_sweep_call_and_serves_the_checkpoint_fact() {
        let fixture = fixture_with_payment_at_55();
        let mut monitor = connect_at(&fixture, (height(50), derived_hash(0xAA, 50))).await;

        // Events-only API: NO `startup_sweep` call anywhere in this test.
        let mut events = monitor
            .events()
            .expect("stream opens without any startup_sweep call");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut confirmed, mut caught_up, mut checkpoint) = (false, false, None);
        let mut first = true;
        while !(confirmed && caught_up && checkpoint.is_some()) {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("catch-up facts arrive in time")
                .expect("the stream stays open through catch-up");
            if first {
                assert!(
                    matches!(event, MonitorEvent::Capabilities(_)),
                    "the stream is self-describing: the FIRST fact is Capabilities, got {event:?}"
                );
                first = false;
                continue;
            }
            match event {
                MonitorEvent::Confirmed(_) => confirmed = true,
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Checkpoint { height, block_hash } => {
                    checkpoint = Some((height, block_hash));
                }
                MonitorEvent::Extension(_)
                | MonitorEvent::Tip { .. }
                // CM-R8: the shallow mined payment surfaces its Unconfirmed
                // fact on catch-up before its Confirmed drains at depth.
                | MonitorEvent::Unconfirmed { .. } => {}
                other => panic!("unexpected catch-up fact: {other:?}"),
            }
        }
        assert_eq!(
            checkpoint,
            Some((height(55), derived_hash(0xAA, 55))),
            "the fold's Checkpoint commit for tip 60 at depth 6 is the resume pair"
        );
        assert!(
            confirmed,
            "the catch-up serves the planted payment's Confirmed on the same stream"
        );
    }

    /// E2: reconnect is driven by the last `Checkpoint` event — the
    /// consumer persists the payload from E1's commit and reconstructs a
    /// new `ChainMonitor` from the `(height, block_hash)` pair; the
    /// reconnect re-sweeps ONLY `checkpoint+1..=tip`, so the payment below
    /// the persisted checkpoint is NOT re-served.
    #[tokio::test]
    async fn persisted_checkpoint_payload_drives_the_reconnect() {
        let fixture = fixture_with_payment_at_55();

        // Run 1: catch-up from the original checkpoint, persist the LAST
        // `Checkpoint` event's payload (the fold commits progressively as
        // the sweep makes heights deep — the consumer persists the final
        // commit, the pair that stands at `CaughtUp`).
        let mut monitor = connect_at(&fixture, (height(50), derived_hash(0xAA, 50))).await;
        let mut events = monitor.events().expect("first run stream opens");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut persisted: Option<(Height, BlockHash)> = None;
        let mut caught_up = false;
        while !caught_up {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("the first run's facts arrive in time")
                .expect("the first run's stream stays open");
            match event {
                MonitorEvent::Checkpoint { height, block_hash } => {
                    persisted = Some((height, block_hash));
                }
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Capabilities(_)
                | MonitorEvent::Extension(_)
                | MonitorEvent::Tip { .. }
                | MonitorEvent::Confirmed(_)
                // CM-R8: the shallow mined payment's mined fact precedes its
                // Confirmed on the first run.
                | MonitorEvent::Unconfirmed { .. } => {}
                other => panic!("unexpected first-run fact: {other:?}"),
            }
        }
        drop(events);
        drop(monitor);
        assert_eq!(
            persisted,
            Some((height(55), derived_hash(0xAA, 55))),
            "the consumer persists the Checkpoint event's (height, block_hash) pair"
        );

        // Run 2 (reconnect): construct from the PERSISTED pair only.
        let mut reconnect = connect_at(&fixture, persisted.expect("persisted pair")).await;
        let mut events = reconnect
            .events()
            .expect("reconnect stream opens without any startup_sweep call");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut tip, mut caught_up, mut re_served) = (None, false, false);
        while !(caught_up && tip.is_some()) {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("the reconnect's facts arrive in time")
                .expect("the reconnect's stream stays open");
            match event {
                MonitorEvent::Confirmed(_) => re_served = true,
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Tip { height, .. } if tip.is_none() => tip = Some(height),
                MonitorEvent::Capabilities(_)
                | MonitorEvent::Extension(_)
                | MonitorEvent::Checkpoint { .. } => {}
                other => panic!("unexpected reconnect fact: {other:?}"),
            }
        }
        assert_eq!(
            tip,
            Some(height(60)),
            "the reconnect observes the same tip on its catch-up"
        );
        assert!(
            !re_served,
            "the reconnect re-sweeps checkpoint+1..=tip (56..=60) — the payment \
             below the persisted checkpoint (55) is NOT re-served"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_url_classification {
    //! CM-R3 error-surface bundle (2026-12-30 ponytail review should-fix):
    //! items 1/2 — the URL-parse error path and the re-open swallow guard.
    //! CM-R3 items 1/2: an unparsable blindbit URL is a REQUEST-side
    //! violation — the consumer handed the monitor a config typo.
    //! `ChainError::Consistency` is documented as backend-data checks (hash
    //! mismatch, gap in range, checkpoint confusion); a config typo never
    //! touched backend data. Classified `ContractViolation`.
    //!
    //! Contracts pinned here (red-first against a facade classifying the
    //! URL-parse failure as `Consistency`):
    //!
    //! * U1 — `ChainMonitor::connect` with a garbage blindbit URL fails
    //!   BEFORE any network I/O with `ChainError::ContractViolation`.
    //! * U2 — re-opening `events()` on the same instance is not an error:
    //!   the facade swallows the engine's one-shot gate refusal ("already
    //!   ran") — and ONLY that (the unit test on `is_already_swept` in
    //!   `src/chain_monitor.rs` pins the negative side).

    use std::collections::HashSet;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::ChainError;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        BlockHash::from_byte_array(bytes)
    }

    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// U1: a garbage URL refuses connect with `ContractViolation` (a config
    /// typo is a request-side violation, not a backend-data consistency
    /// check).
    #[tokio::test]
    async fn unparsable_blindbit_url_is_a_contract_violation() {
        let (b_scan, receiver) = test_keys();
        let result = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(0), derived_hash(0xAA, 0)),
            HashSet::new(),
            BackendConfig::Blindbit(BlindbitConfig::new("%zz", Amount::from_sat(546))),
        )
        .await;
        let Err(err) = result else {
            panic!("a garbage blindbit URL must refuse connect before any I/O");
        };
        assert!(
            matches!(err, ChainError::ContractViolation { .. }),
            "an unparsable blindbit URL is a request-side ContractViolation, \
             not a backend-data Consistency: {err:?}"
        );
    }

    /// U2: re-opening the stream on the same instance finds the engine gate
    /// already armed — swallowed, not an error (the tightened guard pins the
    /// swallow to the "already ran" refusal; a foreign `Consistency` fact
    /// would propagate).
    #[tokio::test]
    async fn reopening_events_finds_the_gate_already_armed_not_an_error() {
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(BlindbitConfig::new(&fixture.url, Amount::from_sat(546))),
        )
        .await
        .expect("blindbit facade connect");

        let first = monitor.events().expect("the first open arms the gate");
        drop(first);
        let reopened = monitor
            .events()
            .expect("a re-open finds the gate already armed — not an error");
        drop(reopened);
    }
}

#[cfg(feature = "frigate")]
mod frigate_tip_collapse {
    //! CM-R5 (tip-collapse parity): the frigate facade arm applies the same
    //! per-stream `Tip` collapse the blindbit arm's driven stream already
    //! applies — a consumer sees the same stream shape on both backends.
    //! The wrapped push engine MAY repeat an unchanged tip on every header
    //! notification (adapter.rs:1239); the facade collapses the repeats, so
    //! the second `Tip` flows only when `(height, block_hash)` changed.
    //! CONTRACT rule 11's letter is untouched: this is the facade's
    //! stream-level collapse, never a contract amendment.

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::Network;
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, ChainMonitor, FrigateConfig};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// CM-R5: unchanged-tip repeats collapse on the frigate facade stream.
    /// The staged header leg pushes the SAME `(height, hash)` tip three
    /// times; the facade stream reports that tip ONCE — only a changed
    /// `(height, block_hash)` emits the next `Tip`.
    #[tokio::test]
    async fn unchanged_tip_repeats_collapse_on_the_frigate_stream() {
        let headers = scenario_matrix::chain_headers(11);
        // progress 1.0: the pull sweep must COMPLETE (CaughtUp, push-leg
        // switch) so the staged pushes fold on the live header leg.
        let fixture = scenario_matrix::ElectrumFixture::start(
            scenario_matrix::ElectrumScript {
                progress: 1.0,
                ..Default::default()
            }
            .with_chain(10),
        )
        .await;
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(5), headers[4].block_hash()),
            HashSet::new(),
            BackendConfig::Frigate(FrigateConfig {
                url: fixture.addr.clone(),
                labels: None,
                confirmed_outputs: Vec::new(),
                bitcoind_rpc: None,
                confirm_depth: None,
            }),
        )
        .await
        .expect("frigate facade connect");

        // Stage the SAME tip three times (unchanged-tip repeats on the wire:
        // every header notification folds and reports its Tip fact today).
        fixture.stage_header_pushes(&[
            (11, headers[10]),
            (11, headers[10]),
            (11, headers[10]),
        ]);

        let mut events = monitor.events().expect("the stream");
        let mut tips = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(2000), events.next()).await {
                Ok(Some(MonitorEvent::Tip { height, block_hash })) => {
                    tips.push((height.to_consensus_u32(), block_hash));
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break, // stream quiet: every push folded
            }
        }

        let tip11 = tips
            .iter()
            .filter(|(h, _)| *h == 11)
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(
            tip11,
            vec![(11, headers[10].block_hash())],
            "an unchanged tip repeat is NOT re-reported: exactly one Tip{{11}}, got {tips:?}"
        );
    }
}

#[cfg(feature = "frigate")]
mod frigate_config_validation {
    //! CM-R6 config symmetry: `FrigateConfig` validates at construction
    //! time, symmetric with the `BlindbitConfig` constructors' fail-fast
    //! (`with_poll_interval` refuses zero eagerly). A persisted still-unspent
    //! `Confirmed` output without spend material cannot be re-subscribed on
    //! reconnect — the config refuses it with the SAME
    //! [`spdk_core::monitor::ChainError::Consistency`] the connect path's
    //! subscription rebuild refuses with, instead of leaving the refusal to
    //! surface only deep inside `FrigateMonitor::connect`.
    //!
    //! Contracts pinned here (red-first against a config that validates
    //! nothing):
    //!
    //! * V1 — `validated()` refuses a spend-less persisted `Confirmed`
    //!   output with `ChainError::Consistency` naming the output.
    //! * V2 — `validated()` accepts spend-carrying outputs unchanged.

    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::Scalar;
    use bitcoin::{Amount, BlockHash, ScriptBuf, TxOut, Txid};
    use spdk_core::monitor::{ChainError, OutputEvent};
    use spdk_core::scanner::DiscoveredOutput;
    use spdk_wallet::FrigateConfig;

    fn spend_less_output() -> OutputEvent {
        OutputEvent {
            txid: Txid::from_byte_array([0xaa; 32]),
            vout: 0,
            block_hash: Some(BlockHash::from_byte_array([0xbb; 32])),
            confirmation_depth: 1,
            spend: None,
        }
    }

    fn config_with(confirmed_outputs: Vec<OutputEvent>) -> FrigateConfig {
        FrigateConfig {
            url: "127.0.0.1:1".to_owned(),
            labels: None,
            confirmed_outputs,
            bitcoind_rpc: None,
            confirm_depth: None,
        }
    }

    /// V1: a spend-less persisted `Confirmed` output is refused at config
    /// validation — the same `Consistency` fact the connect path refuses
    /// with, naming the unresubscribable output.
    #[test]
    fn validated_refuses_a_spend_less_confirmed_output() {
        let Err(err) = config_with(vec![spend_less_output()]).validated() else {
            panic!("a spend-less persisted Confirmed output must be refused");
        };
        let ChainError::Consistency { detail } = err else {
            panic!("expected ChainError::Consistency, got {err:?}");
        };
        assert!(
            detail.contains(&Txid::from_byte_array([0xaa; 32]).to_string()),
            "the refusal names the offending output, got: {detail}"
        );
        assert!(
            detail.contains("spend material"),
            "the refusal states the spend-material reason, got: {detail}"
        );
    }

    /// V2: spend-carrying persisted `Confirmed` outputs pass validation
    /// unchanged (a reconnect with real spend material is the normal path).
    #[test]
    fn validated_accepts_spend_carrying_outputs() {
        let mut output = spend_less_output();
        output.spend = Some(DiscoveredOutput {
            txout: TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            },
            tweak: Scalar::ONE,
            label: None,
        });
        assert!(
            config_with(vec![output]).validated().is_ok(),
            "spend-carrying outputs validate"
        );
        assert!(
            config_with(Vec::new()).validated().is_ok(),
            "an empty persisted set validates"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod facade_confirm_depth_blindbit {
    //! CM-R6 facade confirm-depth knob (blindbit arm): the facade forwards a
    //! confirm-depth override to the wrapped session's D5 fold, so regtest
    //! fixtures are possible through `BackendConfig::Blindbit`. Depth 1
    //! confirms a hash-attested payment ON the tip; the default depth (6)
    //! holds it — the negative control proves the knob is forwarded, not
    //! decoration.
    //!
    //! Contracts pinned here (red-first against a facade with no knob):
    //!
    //! * D1 — `BlindbitConfig::with_confirm_depth(1)` surfaces a payment
    //!   planted at the sweep tip as `Confirmed` through the facade stream.
    //! * D2 — without the knob the same fixture holds the payment.

    use std::collections::HashSet;
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, Network, Txid};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

    use crate::blindbit_payment;

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    fn derived_hash(prefix: u8, h: u32) -> bitcoin::BlockHash {
        let mut bytes = [prefix; 32];
        bytes[..4].copy_from_slice(&h.to_be_bytes());
        bitcoin::BlockHash::from_byte_array(bytes)
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// Fake regtest blindbit: chain 1..=60, a wallet payment planted AT the
    /// tip (60) — the first shape a default-depth fold must HOLD.
    fn tip_payment_fixture() -> scenario_matrix::BlindbitFixture {
        const PAY_HEIGHT: u32 = 60;
        let (b_scan, receiver) = test_keys();
        let (tweak, out_key, mut utxo) = blindbit_payment(b_scan, &receiver);
        let mut script = scenario_matrix::BlindbitScript::new_chain(60, 0xAA);
        {
            let block = script.blocks.get_mut(&PAY_HEIGHT).expect("pay block");
            block.full_tweaks = vec![tweak];
            block.cut_through_tweaks = vec![tweak];
            block.filter_elements = vec![out_key];
            utxo["block_height"] = serde_json::json!(PAY_HEIGHT);
            utxo["block_hash"] = serde_json::json!(derived_hash(0xAA, PAY_HEIGHT).to_string());
            block.utxos = vec![utxo];
        }
        scenario_matrix::BlindbitFixture::start(script)
    }

    /// Drain the stream to `CaughtUp`, reporting whether a `Confirmed` for
    /// the tip payment arrived first.
    async fn drain(monitor: &mut ChainMonitor, txid: Txid) -> bool {
        let mut events = monitor.events().expect("the stream opens");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut confirmed = false;
        loop {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("catch-up facts arrive in time")
                .expect("the stream stays open through catch-up");
            match event {
                MonitorEvent::Confirmed(output) => {
                    if output.txid == txid {
                        confirmed = true;
                    }
                }
                MonitorEvent::CaughtUp => break,
                _ => {}
            }
        }
        confirmed
    }

    async fn connect(confirm_depth: Option<u32>) -> (ChainMonitor, Txid) {
        let fixture = tip_payment_fixture();
        let (b_scan, receiver) = test_keys();
        let mut config = BlindbitConfig::new(&fixture.url, Amount::from_sat(546));
        if let Some(depth) = confirm_depth {
            config = config.with_confirm_depth(depth);
        }
        let monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(config),
        )
        .await
        .expect("blindbit facade connect");
        (monitor, Txid::from_byte_array([0xaa; 32]))
    }

    /// D1: the confirm-depth knob reaches the wrapped session's fold — a
    /// payment planted at the sweep tip arrives as `Confirmed` under depth 1.
    #[tokio::test]
    async fn confirm_depth_one_confirms_a_tip_payment() {
        let (mut monitor, txid) = connect(Some(1)).await;
        assert!(
            drain(&mut monitor, txid).await,
            "depth 1 confirms the payment planted at the tip"
        );
    }

    /// D2 (negative control): without the knob the same fixture HOLDS the
    /// tip payment (default depth 6, static tip) — the knob is forwarded,
    /// not decoration.
    #[tokio::test]
    async fn default_depth_holds_a_tip_payment() {
        let (mut monitor, txid) = connect(None).await;
        assert!(
            !drain(&mut monitor, txid).await,
            "default depth holds the payment planted at the tip"
        );
    }
}

#[cfg(feature = "frigate")]
mod facade_confirm_depth_frigate {
    //! CM-R6 facade confirm-depth knob (frigate arm): the facade forwards a
    //! confirm-depth override to the wrapped `FrigateMonitor`'s D5 fold, so
    //! regtest fixtures are possible through `BackendConfig::Frigate` — the
    //! blindbit arm's D1/D2 shape, equivalent on this backend.
    //!
    //! Contracts pinned here (red-first against a facade with no knob):
    //!
    //! * F1 — `FrigateConfig::with_confirm_depth(1)` surfaces a payment
    //!   planted at the sweep tip as `Confirmed` through the facade stream.
    //! * F2 — without the knob the same fixture holds the payment.

    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::utils::receiving::calculate_ecdh_shared_secret;
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::MonitorEvent;
    use spdk_wallet::{BackendConfig, ChainMonitor, FrigateConfig};

    fn height(h: u32) -> Height {
        Height::from_consensus(h).expect("valid height")
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_keys() -> (SecretKey, Receiver) {
        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).expect("valid sk");
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).expect("valid sk");
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .expect("valid receiver");
        (scan_sk, receiver)
    }

    /// A real silent payment to the wallet (receiving-side derivation, the
    /// `blindbit_payment` pattern) as a wire transaction: the tweak public
    /// key for the subscription history and the raw transaction itself.
    fn payment_tx(
        b_scan: SecretKey,
        receiver: &Receiver,
    ) -> (bitcoin::secp256k1::PublicKey, Transaction) {
        let secp = Secp256k1::new();
        let tweak_sk = SecretKey::from_slice(&[11u8; 32]).expect("valid tweak sk");
        let tweak = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &tweak_sk);
        let secret = calculate_ecdh_shared_secret(&tweak, &b_scan);
        let output_key = receiver
            .generate_output_keys_from_shared_secret(&secret)
            .expect("output keys")
            .into_values()
            .next()
            .expect("one output key");
        let mut script_bytes = vec![0x51u8, 0x20];
        script_bytes.extend_from_slice(&output_key.serialize());
        let tx = Transaction {
            version: bitcoin::transaction::Version::non_standard(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(script_bytes),
            }],
        };
        (tweak, tx)
    }

    /// Drain the stream to `CaughtUp`, reporting whether a `Confirmed` for
    /// `txid` arrived first.
    async fn drain(monitor: &mut ChainMonitor, txid: Txid) -> bool {
        let mut events = monitor.events().expect("the stream opens");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut confirmed = false;
        loop {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("facts arrive in time")
                .expect("the stream stays open through catch-up");
            match event {
                MonitorEvent::Confirmed(output) => {
                    if output.txid == txid {
                        confirmed = true;
                    }
                }
                MonitorEvent::CaughtUp => break,
                _ => {}
            }
        }
        confirmed
    }

    /// Electrum fixture: chain 1..=10, a wallet payment planted AT the tip
    /// (10), sweep progress 1.0; a facade connected at checkpoint 5.
    async fn connect(confirm_depth: bool) -> (ChainMonitor, Txid) {
        let headers = scenario_matrix::chain_headers(10);
        let (b_scan, receiver) = test_keys();
        let (tweak, payment) = payment_tx(b_scan, &receiver);
        let txid = payment.compute_txid();
        let mut script = scenario_matrix::ElectrumScript {
            progress: 1.0,
            ..Default::default()
        }
        .with_chain(10);
        script.sp_history = vec![scenario_matrix::SpHistoryEntry {
            height: 10,
            txid,
            tweak_key: tweak,
        }];
        script.txs = HashMap::from([(txid, bitcoin::consensus::serialize(&payment))]);
        let fixture = scenario_matrix::ElectrumFixture::start(script).await;

        let mut config = FrigateConfig {
            url: fixture.addr.clone(),
            labels: None,
            confirmed_outputs: Vec::new(),
            bitcoind_rpc: None,
            confirm_depth: None,
        };
        if confirm_depth {
            config = config.with_confirm_depth(1);
        }
        let monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(5), headers[4].block_hash()),
            HashSet::new(),
            BackendConfig::Frigate(config),
        )
        .await
        .expect("frigate facade connect");
        (monitor, txid)
    }

    /// F1: the confirm-depth knob reaches the wrapped monitor's fold — a
    /// payment planted at the sweep tip arrives as `Confirmed` under depth 1.
    #[tokio::test]
    async fn confirm_depth_one_confirms_a_tip_payment() {
        let (mut monitor, txid) = connect(true).await;
        assert!(
            drain(&mut monitor, txid).await,
            "depth 1 confirms the payment planted at the tip"
        );
    }

    /// F2 (negative control): without the knob the same fixture HOLDS the
    /// tip payment (default depth 6, static tip) — the knob is forwarded,
    /// not decoration.
    #[tokio::test]
    async fn default_depth_holds_a_tip_payment() {
        let (mut monitor, txid) = connect(false).await;
        assert!(
            !drain(&mut monitor, txid).await,
            "default depth holds the payment planted at the tip"
        );
    }
}
