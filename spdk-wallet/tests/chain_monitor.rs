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
//!
//! The facade constructor takes NO genesis, birthday, or `BindPoint`: the
//! hash-backed checkpoint is the only start point (first-run wallets pass
//! `(birthday - 1, hash)` themselves). That absence is enforced by the
//! compiler — these tests only ever pass a `(Height, BlockHash)` pair.

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_variant {
    use std::collections::HashSet;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Amount, BlockHash, Network};
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::ChainMonitor as _;
    use spdk_wallet::backend_blindbit_v1::BlindbitClient;
    use spdk_wallet::{BackendConfig, BlindbitConfig, ChainMonitor};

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

    /// C1: constructing from `BackendConfig::Blindbit` binds the wrapped
    /// session to the CALLER's hash-backed checkpoint (no genesis, no
    /// birthday, no `BindPoint` — the pair is the only start point).
    #[tokio::test]
    async fn blindbit_variant_binds_the_supplied_checkpoint() {
        // Fake regtest blindbit: chain 1..=60, checkpoint committed at 50.
        let fixture = scenario_matrix::BlindbitFixture::start(
            scenario_matrix::BlindbitScript::new_chain(60, 0xAA),
        );
        let client = BlindbitClient::new(&fixture.url).expect("client");
        let (b_scan, receiver) = test_keys();
        let checkpoint = (height(50), derived_hash(0xAA, 50));

        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            checkpoint,
            HashSet::new(),
            BackendConfig::Blindbit(BlindbitConfig::new(client, Amount::from_sat(546))),
        )
        .await
        .expect("blindbit facade connect");

        assert_eq!(
            monitor.checkpoint(),
            checkpoint,
            "the wrapped engine is bound to the supplied hash-backed pair"
        );
        // The wrapped engine answers through the facade: the one-shot
        // startup sweep gate arms and a second sweep is refused.
        monitor.startup_sweep().expect("first sweep arms");
        assert!(
            monitor.startup_sweep().is_err(),
            "a second startup sweep is refused through the facade"
        );
    }
}

#[cfg(feature = "frigate")]
mod frigate_variant {
    use std::collections::{HashMap, HashSet};

    use bitcoin::absolute::Height;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Network, ScriptBuf};
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::ChainMonitor as _;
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

    /// C2: constructing from `BackendConfig::Frigate` binds the wrapped
    /// `FrigateMonitor`'s adapter to the CALLER's hash-backed checkpoint.
    #[tokio::test]
    async fn frigate_variant_binds_the_supplied_checkpoint() {
        let headers = scenario_matrix::chain_headers(10);
        let fixture = scenario_matrix::ElectrumFixture::start(
            scenario_matrix::ElectrumScript::default().with_chain(10),
        )
        .await;
        let (b_scan, receiver) = test_keys();
        let checkpoint = (height(5), headers[4].block_hash());

        let monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            checkpoint,
            HashSet::new(),
            BackendConfig::Frigate(FrigateConfig {
                url: fixture.addr.clone(),
                labels: None,
                tracked_outputs: HashMap::<ScriptBuf, _>::new(),
                bitcoind_rpc: None,
            }),
        )
        .await
        .expect("frigate facade connect");

        assert_eq!(
            monitor.checkpoint(),
            checkpoint,
            "the wrapped engine is bound to the supplied hash-backed pair"
        );
    }
}

#[cfg(feature = "backend-blindbit-v1")]
mod blindbit_poll_interval {
    use std::time::Duration;

    use bitcoin::Amount;
    use spdk_wallet::BlindbitConfig;
    use spdk_wallet::backend_blindbit_v1::BlindbitClient;

    fn config() -> BlindbitConfig {
        let client = BlindbitClient::new("127.0.0.1:1").expect("client");
        BlindbitConfig::new(client, Amount::from_sat(546))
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
    use spdk_core::monitor::{ChainError, ChainMonitor as _, MonitorEvent};
    use spdk_wallet::backend_blindbit_v1::BlindbitClient;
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
        let client = BlindbitClient::new(&fixture.url).expect("client");
        let (b_scan, receiver) = test_keys();
        ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(client, Amount::from_sat(546))
                    .with_poll_interval(POLL_INTERVAL)
                    .expect("short non-zero interval"),
            ),
        )
        .await
        .expect("blindbit facade connect")
    }

    /// Drain the opening facts of the first internal tick (Extension, Tip,
    /// `CaughtUp`) and return the observed tip height.
    async fn opening_facts<S>(events: &mut S) -> Height
    where
        S: Stream<Item = MonitorEvent> + Unpin,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut tip, mut extension, mut caught_up) = (None, false, false);
        while !(tip.is_some() && extension && caught_up) {
            let event = tokio::time::timeout_at(deadline, events.next())
                .await
                .expect("opening facts arrive in time")
                .expect("the stream stays open through the opening facts");
            match event {
                MonitorEvent::Extension(_) => extension = true,
                MonitorEvent::CaughtUp => caught_up = true,
                MonitorEvent::Tip { height, .. } if tip.is_none() => tip = Some(height),
                // The stream-opening declaration and the fold commit fact
                // flow with the opening facts.
                MonitorEvent::Capabilities(_) | MonitorEvent::Checkpoint { .. } => {}
                other => panic!("unexpected opening fact: {other:?}"),
            }
        }
        tip.expect("tip observed")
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
        monitor.startup_sweep().expect("sweep arms");
        let mut events = monitor.events().expect("stream opens");

        let first_tip = opening_facts(&mut events).await;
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
        monitor.startup_sweep().expect("sweep arms");
        let mut events = monitor.events().expect("stream opens");

        let first_tip = opening_facts(&mut events).await;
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
        monitor.startup_sweep().expect("sweep arms");
        let mut events = monitor.events().expect("stream opens");

        let first_tip = opening_facts(&mut events).await;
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

        // No silent progress either: the checkpoint is exactly the pair
        // tick 1 committed (tip 60, depth 6 -> height 55) — the failed
        // poll advanced nothing (never 60, never the staged 65).
        drop(events);
        assert_eq!(
            monitor.checkpoint(),
            (height(55), derived_hash(0xAA, 55)),
            "a failed poll moves nothing silently"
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
    use spdk_core::monitor::{CapabilitySet, ChainMonitor as _, MonitorEvent};
    use spdk_wallet::backend_blindbit_v1::BlindbitClient;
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
        let client = BlindbitClient::new(&fixture.url).expect("client");
        let (b_scan, receiver) = test_keys();
        let mut monitor = ChainMonitor::connect(
            b_scan,
            receiver,
            Network::Regtest,
            (height(50), derived_hash(0xAA, 50)),
            HashSet::new(),
            BackendConfig::Blindbit(
                BlindbitConfig::new(client, Amount::from_sat(546))
                    .with_poll_interval(Duration::from_millis(25))
                    .expect("short non-zero interval"),
            ),
        )
        .await
        .expect("blindbit facade connect");
        monitor.startup_sweep().expect("sweep arms");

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

    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    use bitcoin::absolute::Height;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Network, ScriptBuf};
    use futures::StreamExt as _;
    use silentpayments::receiving::{Label, Receiver};
    use silentpayments::{Network as SpNetwork, SpVersion};
    use spdk_core::monitor::{CapabilitySet, ChainMonitor as _, MonitorEvent};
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
                tracked_outputs: HashMap::new(),
                bitcoind_rpc: None,
            }),
        )
        .await
        .expect("frigate facade connect");
        monitor.startup_sweep().expect("sweep arms");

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
                tracked_outputs: HashMap::<ScriptBuf, _>::new(),
                bitcoind_rpc: Some(rpc),
            }),
        )
        .await
        .expect("attested frigate facade connect");
        monitor.startup_sweep().expect("sweep arms");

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
