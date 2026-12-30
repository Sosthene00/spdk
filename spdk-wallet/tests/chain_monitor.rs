//! Acceptance tests for the concrete consumer `ChainMonitor` facade
//! (consumer redesign: one concrete type constructed from a
//! `BackendConfig` enum, wrapping the existing per-backend engines).
//!
//! Contracts pinned here (red-first against a tree without the facade):
//!
//! * C1 — the `BackendConfig::Blindbit` variant constructs a `ChainMonitor`
//!   bound to the supplied hash-backed checkpoint `(height, block_hash)`
//!   (the wrapped `MonitorSession<BlindbitMonitor>` reports exactly that
//!   pair as its checkpoint).
//! * C2 — the `BackendConfig::Frigate` variant constructs a `ChainMonitor`
//!   bound to the supplied hash-backed checkpoint (the wrapped
//!   `FrigateMonitor`'s adapter starts at exactly that pair).
//! * C3 — the blindbit `poll_interval` defaults to 10 s, a non-zero
//!   override is accepted, and zero is refused at construction (a zero
//!   interval busy-loops the server).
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
