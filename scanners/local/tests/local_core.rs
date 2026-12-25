#![expect(deprecated)] // D-B: legacy Scanner surface, kept until Dana migrates
//! WI-6 acceptance tests (card CM6): ONE matching implementation —
//! `LocalScanCore` must produce the same results as `SpScanner`, and an
//! output received and spent within one sweep must emit `Confirmed` then
//! `Spent` (D-G ordering).

use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;

use anyhow::Result;
use async_trait::async_trait;
use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{Amount, BlockHash, OutPoint, Txid};
use futures::{Stream, StreamExt as _, stream};
use local_scanner::SpScanner;
use silentpayments::receiving::{Label, Receiver as SpReceiver};
use silentpayments::utils::receiving::{
    calculate_ecdh_shared_secret, generate_script_pubkey_from_output_key,
};
use silentpayments::{Network as SpNetwork, SpVersion};
use spdk_core::chain::{BlockData, BoxedBlockData, ChainBackend, UtxoData};
use spdk_core::monitor::{
    ChainMonitor as _, ChainMonitorCore as _, LocalScanCore, MonitorEvent, MonitorSession,
};
use spdk_core::scanner::DiscoveredOutput;
use spdk_core::scanner::Scanner as _;

use crate::mock::chain::MockChainBackend;

mod mock;

const DUST_LIMIT: Amount = Amount::from_sat(546);

static KEEP_SCANNING: AtomicBool = AtomicBool::new(true);

const OUTPOINT_STR: &str = "93a9b81f81244f8e6be29d8d6b0a9dbe6d6de6d2d4b018001ebf855bc870be88:0";

fn sp_receiver(scan_sk: SecretKey, spend_sk: SecretKey) -> SpReceiver {
    let secp = Secp256k1::signing_only();
    SpReceiver::new(
        SpVersion::ZERO,
        scan_sk.public_key(&secp),
        spend_sk.public_key(&secp),
        Label::new(scan_sk, 0),
        SpNetwork::Testnet,
    )
    .expect("receiver")
}

/// WI-6 acceptance: the local scan core produces the SAME discovered outputs
/// as the scanner through the same mock backend (one matching implementation).
#[tokio::test]
async fn local_core_matches_scanner_outputs() {
    let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let receiver = sp_receiver(scan_sk, spend_sk);
    let outpoint: OutPoint = OUTPOINT_STR.parse().unwrap();
    let height = Height::from_consensus(295_125).unwrap();

    let scanner = SpScanner::new(
        Box::new(MockChainBackend {}),
        scan_sk,
        receiver.clone(),
        HashSet::new(),
        DUST_LIMIT,
        true,
        &KEEP_SCANNING,
    );
    let updates: Vec<_> = scanner.scan_blocks(height..=height).collect().await;
    assert_eq!(updates.len(), 1);
    let scan_outs = updates[0].as_ref().expect("scan ok").discovered_outputs.clone();
    assert_eq!(scan_outs.len(), 1, "fixture discovers one output");
    assert!(scan_outs.contains_key(&outpoint));

    let core = LocalScanCore::new(MockChainBackend {}, scan_sk, receiver, HashSet::new(), DUST_LIMIT, true);
    let bundles: Vec<_> = core.block_data_stream(height..=height).collect().await;
    let bundle = bundles.into_iter().next().expect("one bundle").expect("bundle ok");
    let core_outs: HashMap<OutPoint, DiscoveredOutput> = bundle
        .matched_outputs
        .into_iter()
        .map(|matched| {
            let spend = matched
                .spend
                .expect("the shared matcher carries spend material on the local path");
            (OutPoint::new(matched.txid, matched.vout), spend)
        })
        .collect();
    assert_eq!(scan_outs, core_outs, "same matching implementation");
}

/// WI-6 acceptance: the local scan core produces the SAME discovered inputs
/// as the scanner through the same mock backend.
#[tokio::test]
async fn local_core_matches_scanner_inputs() {
    let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let receiver = sp_receiver(scan_sk, spend_sk);
    let owned_outpoint: OutPoint = OUTPOINT_STR.parse().unwrap();
    let height = Height::from_consensus(295_147).unwrap();

    let scanner = SpScanner::new(
        Box::new(MockChainBackend {}),
        scan_sk,
        receiver.clone(),
        HashSet::from([owned_outpoint]),
        DUST_LIMIT,
        true,
        &KEEP_SCANNING,
    );
    let updates: Vec<_> = scanner.scan_blocks(height..=height).collect().await;
    assert_eq!(updates.len(), 1);
    let scan_ins = updates[0].as_ref().expect("scan ok").discovered_inputs.clone();
    assert_eq!(scan_ins, HashSet::from([owned_outpoint]));

    let core = LocalScanCore::new(
        MockChainBackend {},
        scan_sk,
        receiver,
        HashSet::from([owned_outpoint]),
        DUST_LIMIT,
        true,
    );
    let bundles: Vec<_> = core.block_data_stream(height..=height).collect().await;
    let bundle = bundles.into_iter().next().expect("one bundle").expect("bundle ok");
    let core_ins: HashSet<OutPoint> = bundle
        .matched_inputs
        .into_iter()
        .map(|input| input.outpoint)
        .collect();
    assert_eq!(scan_ins, core_ins, "same matching implementation");
}

/// Two-block chain: block 100 pays us, block 101 spends the output.
struct ReceiveThenSpendBackend {
    tweak: PublicKey,
    output_key: XOnlyPublicKey,
    txid: Txid,
}

struct SynthBlock {
    height: Height,
    hash: BlockHash,
    tweak: Option<PublicKey>,
    spends: bool,
}

impl BlockData for SynthBlock {
    fn blkheight(&self) -> Height {
        self.height
    }

    fn blkhash(&self) -> BlockHash {
        self.hash
    }

    fn tweaks(&self) -> Vec<PublicKey> {
        self.tweak.iter().copied().collect()
    }

    fn check_match_outputs(&self, candidate_keys: Vec<XOnlyPublicKey>) -> Result<bool> {
        Ok(self.tweak.is_some() && !candidate_keys.is_empty())
    }

    fn check_match_inputs(&self, owned_outpoints: &HashSet<OutPoint>) -> Result<bool> {
        Ok(self.spends && !owned_outpoints.is_empty())
    }
}

#[async_trait]
impl ChainBackend for ReceiveThenSpendBackend {
    fn get_block_data_for_range(
        &self,
        range: RangeInclusive<Height>,
        _dust_limit: Amount,
        _with_cutthrough: bool,
    ) -> Pin<Box<dyn Stream<Item = Result<BoxedBlockData>> + Send>> {
        let start = range.start().to_consensus_u32();
        let end = range.end().to_consensus_u32();
        let tweak = self.tweak;
        let items = (start..=end).map(move |h| {
            Ok(Box::new(SynthBlock {
                height: Height::from_consensus(h).expect("valid height"),
                hash: if h == 100 {
                    BlockHash::from_byte_array([0x11; 32])
                } else {
                    BlockHash::from_byte_array([0x22; 32])
                },
                tweak: (h == 100).then_some(tweak),
                spends: h == 101,
            }) as BoxedBlockData)
        });
        Box::pin(stream::iter(items))
    }

    async fn detect_spent_outpoints(
        &self,
        _block_height: Height,
        _block_hash: BlockHash,
        outpoints: HashSet<OutPoint>,
    ) -> Result<HashSet<OutPoint>> {
        Ok(outpoints)
    }

    async fn utxos(&self, block_height: Height) -> Result<Vec<UtxoData>> {
        if block_height.to_consensus_u32() == 100 {
            Ok(vec![UtxoData {
                txid: self.txid,
                vout: 0,
                value: Amount::from_sat(1_000),
                output_key: self.output_key,
                spent: false,
            }])
        } else {
            Ok(Vec::new())
        }
    }
}

/// WI-6 acceptance: an output received and spent within one sweep emits
/// `Confirmed` and then `Spent` (D-G ordering) through a
/// `MonitorSession<LocalScanCore<_>>`.
#[tokio::test]
async fn receive_and_spend_within_one_sweep_emits_confirmed_then_spent() {
    let secp = Secp256k1::signing_only();
    let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let receiver = sp_receiver(scan_sk, spend_sk);

    let tweak_sk = SecretKey::from_slice(&[0x07; 32]).unwrap();
    let tweak = tweak_sk.public_key(&secp);
    let secret = calculate_ecdh_shared_secret(&tweak, &scan_sk);
    let output_key = receiver
        .generate_output_keys_from_shared_secret(&secret)
        .expect("output keys")
        .into_values()
        .next()
        .expect("one output key");
    // Sanity: the synthetic utxo's output key is the one our receiver derives.
    let spk = generate_script_pubkey_from_output_key(output_key);
    assert_eq!(&spk[..2], &[0x51, 0x20]);

    let txid = Txid::from_byte_array([0xaa; 32]);
    let outpoint = OutPoint::new(txid, 0);
    let tip_hash = BlockHash::from_byte_array([0x22; 32]);

    let backend = ReceiveThenSpendBackend {
        tweak,
        output_key,
        txid,
    };
    let core = LocalScanCore::new(backend, scan_sk, receiver, HashSet::new(), DUST_LIMIT, true)
        .with_verified_tip((Height::from_consensus(101).unwrap(), tip_hash));
    let mut session = MonitorSession::new(
        core,
        (Height::from_consensus(99).unwrap(), BlockHash::from_byte_array([0x33; 32])),
    )
    .with_confirm_depth(1);
    session.startup_sweep().expect("one-shot sweep");

    let events: Vec<MonitorEvent> = session.events().expect("events after sweep").collect().await;

    let confirmed = events
        .iter()
        .position(|event| {
            matches!(event, MonitorEvent::Confirmed(output) if (output.txid, output.vout) == (txid, 0))
        })
        .expect("Confirmed within the sweep");
    let spent = events
        .iter()
        .position(|event| matches!(event, MonitorEvent::Spent(s) if s.spent_outpoint == outpoint))
        .expect("Spent within the sweep");
    assert!(confirmed < spent, "Confirmed-before-Spent, got {events:?}");
    match &events[confirmed] {
        MonitorEvent::Confirmed(output) => {
            assert!(output.spend.is_some(), "spend material rides the event");
        }
        _ => unreachable!(),
    }
}
