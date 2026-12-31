//! DEGEN-2: the frigate unified surface (`capabilities`, `checkpoint`,
//! `startup_sweep`, `events`) is served by INHERENT methods on
//! [`FrigateMonitor`] — callable WITHOUT the `ChainMonitor` trait in scope.
//! The trait impl remains as one-line forwards, so
//! `impl ChainMonitor for FrigateMonitor` still exists and trait-generic
//! consumers keep working. This file deliberately does NOT import
//! `ChainMonitor`: against a base where the methods are trait-only, the
//! probe below fails to resolve (the red state of the DEGEN-2 refactor).

#[path = "event_order.rs"]
mod fixture;

use std::collections::HashMap;

use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{BlockHash, Network};
use fixture::{Fixture, SCAN_PRIV_KEY_HEX, SPEND_PRIV_KEY_HEX, hex_decode, spawn_fake_server};
use frigate::FrigateMonitor;
use silentpayments::receiving::{Label, Receiver as SpReceiver};
use silentpayments::{Network as SpNetwork, SpVersion};
use spdk_core::monitor::Capability;

fn hash(byte: u8) -> BlockHash {
    BlockHash::from_byte_array([byte; 32])
}

fn h(n: u32) -> Height {
    Height::from_consensus(n).expect("valid height")
}

/// Deterministic fixture scan secret + silentpayments receiver.
fn wallet() -> (SecretKey, SpReceiver) {
    let scan_sk = SecretKey::from_slice(&hex_decode(SCAN_PRIV_KEY_HEX)).expect("valid scan key");
    let spend_sk = SecretKey::from_slice(&hex_decode(SPEND_PRIV_KEY_HEX)).expect("valid spend key");
    let secp = Secp256k1::signing_only();
    let receiver = SpReceiver::new(
        SpVersion::ZERO,
        scan_sk.public_key(&secp),
        spend_sk.public_key(&secp),
        Label::new(scan_sk, 0),
        SpNetwork::Mainnet,
    )
    .expect("valid receiver");
    (scan_sk, receiver)
}

/// Empty wire fixture: the fake frigate serves the handshake plus the
/// identity probe's `blockchain.block.header` and nothing else — these
/// probes stop at the surface resolution, no event is polled.
fn empty_fixture() -> Fixture {
    Fixture {
        sp_history: vec![],
        script_history: vec![],
        txs: HashMap::new(),
        fail_scripthash_subscribe: false,
        fail_get_history: false,
    }
}

/// The unified surface resolves as INHERENT methods: no `ChainMonitor`
/// import in this file, yet capabilities, checkpoint, the sweep-before-
/// events gate, the one-shot sweep gate and `events` itself are all
/// reachable on the concrete type with unchanged semantics.
#[tokio::test]
async fn inherent_surface_serves_the_unified_methods_without_the_trait_in_scope() {
    let wire = spawn_fake_server(empty_fixture()).await;
    let (scan_sk, receiver) = wallet();

    let mut monitor = FrigateMonitor::connect(
        wire,
        scan_sk,
        receiver,
        None,
        Vec::new(),
        (h(8), hash(8)),
        Network::Bitcoin,
        None,
    )
    .await
    .expect("un-attested connect binds (the D4 gap stays open)");

    assert!(
        !monitor.capabilities().has(Capability::VerifiedTipWithHash),
        "the un-attested connect must not declare VerifiedTipWithHash"
    );
    assert_eq!(
        monitor.checkpoint(),
        (h(8), hash(8)),
        "checkpoint round-trips the bound (height, hash)"
    );

    assert!(
        monitor.events().is_err(),
        "events before the mandatory startup sweep is a ContractViolation fact"
    );
    monitor.startup_sweep().expect("the first startup sweep arms");
    assert!(
        monitor.startup_sweep().is_err(),
        "the startup sweep is one-shot"
    );
    let stream = monitor.events().expect("events after the sweep");
    drop(stream);
}
