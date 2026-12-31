#![expect(deprecated)] // D-B: legacy_ S7-S11 exercise FrigateScanner until Dana migrates
//! D6 scenario matrix — the executable contract spec.
//!
//! Each named scenario asserts a CONSUMER-VISIBLE contract (event
//! sequences, checkpoint safety) over the real wire clients against the fake
//! servers. The matrix is fully green (WI-9): every scenario runs on the
//! unified surface — backend-parametric where the contract is shared — and
//! the ONLY scanner-driven scenarios are the `legacy_`-prefixed S7–S11
//! counterparts (deprecated `FrigateScanner`, D-B).
//!
//! Events-only consumer migration: the consumer-facing scenario paths (S8,
//! S9, S14c, S17) construct the concrete `spdk_wallet::ChainMonitor` facade
//! from a `BackendConfig` and consume ONE stream — no `startup_sweep`,
//! `capabilities()` or `checkpoint()` calls. The remaining scenarios are
//! ENGINE-level pins (fold/live/adapter internals: resume verification,
//! depth buffering, reorg reprocessing, zero-match grading, budget) and
//! keep driving the wrapped engines directly.
//!
//! See README.md for the scenario → backend → clause → observable matrix.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::time::Duration;

use bitcoin::Network;
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::TxMerkleNode;
use bitcoin::{Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use chain_correctness::checkpoint::{
    ChainCheckpoint, ObservedBlock, commit_checkpoint, verify_resume,
};
use chain_correctness::continuity::{BlockLink, validate_chain};
use chain_correctness::error::ChainIntegrityError;
use chain_correctness::identity::{ObservedChainIdentity, probe_identity};
use chain_correctness::zero_match::ZeroMatchTracker;
use frigate::BitcoindRpc;
use futures::Stream;
use futures::StreamExt as _;
use scenario_matrix::{
    BitcoindFixture, BitcoindScript, BlindbitFixture, BlindbitScript, ElectrumFixture,
    ElectrumScript, HistoryEntry, SpHistoryEntry, chain_headers,
};
use spdk_core::chain::ChainBackend as _;
use spdk_core::monitor::{Capability, ChainError, ChainMonitor as _, MonitorEvent};
/// Minimal stderr logger so scanner behavior is observable under `--nocapture`.
struct StderrLogger;
impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Debug
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("[{}] {}", record.level(), record.args());
        }
    }
    fn flush(&self) {}
}
static LOGGER: StderrLogger = StderrLogger;

/// Liveness bound only — every race is staged in the fixtures; this timeout
/// exists so a broken fixture fails the test instead of hanging it.
const LIVE: Duration = Duration::from_secs(20);

fn height(h: u32) -> Height {
    Height::from_consensus(h).expect("valid height")
}

fn derived_hash(prefix: u8, h: u32) -> BlockHash {
    let mut bytes = [prefix; 32];
    bytes[..4].copy_from_slice(&h.to_be_bytes());
    BlockHash::from_byte_array(bytes)
}

// ---------------------------------------------------------------------------
// Scenarios 1–6: blindbit side (pull core), wire client + D3–D6 primitives.
// ---------------------------------------------------------------------------

/// S1 — repoint ABOVE a committed checkpoint: resume verified against the
/// backend's own data path, new checkpoint committed only on an observed
/// hash. Contract: D4 (hash verification first), D3 (hash-backed commits).
#[tokio::test]
async fn s1_repoint_above_committed_checkpoint_resumes_safely() {
    // Old chain 1..=60 (prefix 0xAA), checkpoint committed at 50.
    let script = BlindbitScript::new_chain(60, 0xAA);
    let fixture = BlindbitFixture::start(script);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let backend = backend_blindbit_v1::BlindbitBackend::new(client.clone());

    // Consumer observes block 50 in the backend's own data path and commits.
    let stream =
        backend.get_block_data_for_range(height(50)..=height(50), Amount::from_sat(0), false);
    let mut stream = stream;
    let block = stream.next().await.expect("block data").expect("ok");
    let observed = ObservedBlock {
        height: block.blkheight().to_consensus_u32(),
        hash: block.blkhash(),
    };
    assert_eq!(
        observed.hash,
        derived_hash(0xAA, 50),
        "hash comes from the data path"
    );
    let checkpoint = commit_checkpoint(50, observed.hash, &observed).expect("hash-backed commit");

    // The instance is re-pointed: new chain forks ABOVE the checkpoint at 61.
    let mut repointed = BlindbitScript::new_chain(70, 0xBB);
    // Preserve the shared prefix 1..=60 (fork at 61 → blocks 1..=60 identical).
    for h in 1..=60u32 {
        repointed.blocks.insert(
            h,
            scenario_matrix::BlindbitBlock {
                hash: derived_hash(0xAA, h),
                full_tweaks: vec![],
                cut_through_tweaks: vec![],
                utxos: Vec::new(),
                filter_elements: Vec::new(),
            },
        );
    }
    let fixture = BlindbitFixture::start(repointed);
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );

    // MANDATORY first step of every resume (D4): verify the checkpoint hash
    // against a block observed in the backend's own data path.
    let stream =
        backend.get_block_data_for_range(height(50)..=height(50), Amount::from_sat(0), false);
    let mut stream = stream;
    let block = stream.next().await.expect("block data").expect("ok");
    let resumed = ObservedBlock {
        height: block.blkheight().to_consensus_u32(),
        hash: block.blkhash(),
    };
    verify_resume(&checkpoint, &resumed).expect("shared prefix survives repoint above");

    // Continue the scan into the forked segment; continuity must hold.
    let stream =
        backend.get_block_data_for_range(height(60)..=height(62), Amount::from_sat(0), false);
    let mut stream = stream;
    let mut collected: Vec<(u32, BlockHash)> = Vec::new();
    while let Some(item) = stream.next().await {
        let b = item.expect("block data");
        collected.push((b.blkheight().to_consensus_u32(), b.blkhash()));
    }
    // Continuity across the repoint boundary: block 60 (AA) parents the
    // forked block 61 (BB); the parent links must hold.
    let mut links: Vec<BlockLink> = Vec::new();
    let mut prev_hash = derived_hash(0xAA, 59);
    for (h, hash) in &collected {
        links.push(BlockLink {
            height: *h,
            hash: *hash,
            parent_hash: prev_hash,
        });
        prev_hash = *hash;
    }
    validate_chain(&links).expect("fork above checkpoint stays continuous");

    // New checkpoint commits only on a hash seen in the data path (D3).
    let (h62, hash62) = collected.last().expect("collected");
    let observed = ObservedBlock {
        height: *h62,
        hash: *hash62,
    };
    let cp = commit_checkpoint(*h62, *hash62, &observed).expect("hash-backed");
    assert_eq!(
        cp,
        ChainCheckpoint {
            height: 62,
            block_hash: derived_hash(0xBB, 62)
        }
    );
}

/// S2 — repoint AT/BELOW a committed checkpoint (reorg across checkpoint):
/// hash verification fails LOUDLY and the consumer aborts; never a silent
/// rescan from 0. Contract: D4, D5.
#[tokio::test]
async fn s2_reorg_across_checkpoint_is_a_loud_abort() {
    let checkpoint = ChainCheckpoint {
        height: 50,
        block_hash: derived_hash(0xAA, 50),
    };

    // Re-pointed chain diverges at 40 (below the checkpoint): the block the
    // backend now delivers at height 50 carries the NEW chain's hash.
    let observed = ObservedBlock {
        height: 50,
        hash: derived_hash(0xBB, 50),
    };
    let err = verify_resume(&checkpoint, &observed)
        .expect_err("fork below checkpoint must fail verification");
    assert!(
        matches!(err, ChainIntegrityError::CheckpointMismatch { .. }),
        "typed loud abort, got: {err:?}"
    );

    // The reserved invalidation path (D5): fork at or below the checkpoint is
    // ReorgAcrossCheckpoint — the consumer invalidates and follows its own
    // recovery policy.
    let plan = chain_correctness::owned::plan_reorg_invalidation(&checkpoint, 40);
    assert!(matches!(
        plan,
        Err(ChainIntegrityError::ReorgAcrossCheckpoint { .. })
    ));
    // Fork strictly above the checkpoint survives with a purge plan.
    let plan = chain_correctness::owned::plan_reorg_invalidation(&checkpoint, 55);
    assert!(plan.is_ok(), "fork above checkpoint survives");
}

/// S3 — stale instance serving old-chain residue above the new tip: the
/// backend delivers blocks whose hashes no longer match the committed
/// checkpoint → loud typed abort; and the delivered residue itself breaks
/// hash continuity → typed error. Contract: D4, D5.
#[tokio::test]
async fn s3_stale_instance_old_chain_residue_refuses_resume() {
    // The consumer committed (50, AA-50) on the old chain.
    let checkpoint = ChainCheckpoint {
        height: 50,
        block_hash: derived_hash(0xAA, 50),
    };
    // The instance was re-pointed to the BB chain; its residue above the tip
    // still serves OLD-chain (AA) blocks for 55..=70.
    let mut script = BlindbitScript::new_chain(70, 0xBB);
    for h in 55..=70u32 {
        script.blocks.insert(
            h,
            scenario_matrix::BlindbitBlock {
                hash: derived_hash(0xAA, h), // stale residue
                full_tweaks: vec![],
                cut_through_tweaks: vec![],
                utxos: Vec::new(),
                filter_elements: Vec::new(),
            },
        );
    }
    let fixture = BlindbitFixture::start(script);
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );

    let stream =
        backend.get_block_data_for_range(height(55)..=height(58), Amount::from_sat(0), false);
    let mut stream = stream;
    let mut collected: Vec<(u32, BlockHash)> = Vec::new();
    while let Some(item) = stream.next().await {
        let b = item.expect("block data");
        collected.push((b.blkheight().to_consensus_u32(), b.blkhash()));
    }
    let (h55, hash55) = collected.first().expect("collected");

    // Consumer-visible: the residue does not match the committed checkpoint
    // → mandatory hash verification fails → loud abort, no rescan from 0.
    let observed = ObservedBlock {
        height: *h55,
        hash: *hash55,
    };
    assert!(verify_resume(&checkpoint, &observed).is_err());

    // The residue also contradicts the live chain's own parent pointers
    // (live chain says the parent of 56 is BB-55, residue says AA-...):
    // hash continuity breaks, typed error, scan aborted.
    let links: Vec<BlockLink> = collected
        .iter()
        .map(|(h, hash)| BlockLink {
            height: *h,
            hash: *hash,
            parent_hash: derived_hash(0xBB, h - 1),
        })
        .collect();
    assert!(matches!(
        validate_chain(&links),
        Err(ChainIntegrityError::HashContinuityBreak { .. })
    ));
}

/// S4 — flavor misconfiguration: `/info` advertises full flavor but the
/// index endpoints answer empty-but-valid `[]`. Zero matches over a range is
/// a GRADED signal (D6): warn first, hard-fail only after the covered tip
/// movement exceeds the limit.
#[tokio::test]
async fn s4_flavor_misconfig_empty_but_valid_is_a_graded_zero_match() {
    let mut script = BlindbitScript::new_chain(600, 0xCC);
    script.empty_but_valid = true;
    let fixture = BlindbitFixture::start(script);
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );

    // First range: 10 blocks, all empty-but-valid.
    let stream =
        backend.get_block_data_for_range(height(1)..=height(10), Amount::from_sat(0), false);
    let mut stream = stream;
    let mut zero_match = ZeroMatchTracker::new();
    let mut scanned = 0u32;
    while let Some(item) = stream.next().await {
        let b = item.expect("block data");
        assert!(b.tweaks().is_empty(), "empty-but-valid misconfiguration");
        scanned += 1;
    }
    // Warn: consumer keeps scanning.
    let grade = zero_match.record_empty(scanned, 0).expect("within limit");
    assert!(matches!(
        grade,
        chain_correctness::zero_match::ZeroMatchGrade::Warn
    ));

    // Consecutive empty ranges eventually cover more tip movement than the
    // limit (144): escalate to a loud hard-fail.
    let mut err = None;
    for _ in 0..15 {
        match zero_match.record_empty(10, 0) {
            Ok(_) => {}
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    let err = err.expect("must escalate");
    assert!(
        matches!(err, ChainIntegrityError::ZeroMatchHardFail { .. }),
        "graded escalation to hard fail, got: {err:?}"
    );
}

/// S5 — cut-through flavor targets the live-delta endpoint; full flavor
/// targets the index endpoint. Birth/recovery scans use the full tweak
/// index, cut-through for live deltas only (agreed blindbit-side rule).
#[tokio::test]
async fn s5_flavor_routing_full_vs_cut_through() {
    use bitcoin::secp256k1::PublicKey;

    let tweak_a = PublicKey::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[1u8; 32]).expect("sk"),
    );
    let tweak_b = PublicKey::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[2u8; 32]).expect("sk"),
    );

    let mut script = BlindbitScript::new_chain(10, 0xDD);
    let block = script.blocks.get_mut(&5).expect("block 5");
    block.full_tweaks = vec![tweak_a, tweak_b];
    block.cut_through_tweaks = vec![tweak_a]; // dust-filtered cut-through

    let fixture = BlindbitFixture::start(script);

    // Full flavor (birth/recovery): /tweak-index only.
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );
    let stream =
        backend.get_block_data_for_range(height(5)..=height(5), Amount::from_sat(0), false);
    let mut stream = stream;
    let b = stream.next().await.expect("block data").expect("ok");
    assert_eq!(b.tweaks(), vec![tweak_a, tweak_b]);

    // Cut-through flavor (live deltas): /tweaks only.
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );
    let stream = backend.get_block_data_for_range(height(5)..=height(5), Amount::from_sat(0), true);
    let mut stream = stream;
    let b = stream.next().await.expect("block data").expect("ok");
    assert_eq!(b.tweaks(), vec![tweak_a]);

    let (index_hits, cut_hits) = fixture.flavor_hits();
    assert_eq!(index_hits, vec![5], "full flavor never hits /tweaks");
    assert_eq!(cut_hits, vec![5], "cut-through never hits /tweak-index");
}

/// S6 — identity probe refusal (D4): on regtest, identity requires a
/// hash-at-height-1 attestation from the backend's own data path; a
/// mismatch against the sanctioned bitcoind cross-check — or a missing
/// attestation — is a loud typed error and the scan is refused.
#[tokio::test]
async fn s6_identity_probe_refusal() {
    let attested = derived_hash(0xEE, 1);

    // (a) attestation matches the cross-check → probe passes, scan may start.
    let ok_probe = probe_identity(
        Network::Regtest,
        &ObservedChainIdentity {
            network: Network::Regtest,
            genesis_hash: genesis_block(Network::Regtest).block_hash(),
            hash_at_height_1: Some(attested),
        },
        Some(attested),
    );
    assert!(ok_probe.is_ok());

    // (b) attestation disagrees with bitcoind → fail-fast, refuse to scan.
    let mismatch = probe_identity(
        Network::Regtest,
        &ObservedChainIdentity {
            network: Network::Regtest,
            genesis_hash: genesis_block(Network::Regtest).block_hash(),
            hash_at_height_1: Some(attested),
        },
        Some(derived_hash(0xFF, 1)),
    );
    assert!(matches!(
        mismatch,
        Err(ChainIntegrityError::IdentityCrossCheckMismatch { .. })
    ));

    // (c) no attestation at all → regtest identity is unprovable → refuse.
    let unprovable = probe_identity(
        Network::Regtest,
        &ObservedChainIdentity {
            network: Network::Regtest,
            genesis_hash: genesis_block(Network::Regtest).block_hash(),
            hash_at_height_1: None,
        },
        None,
    );
    assert!(matches!(
        unprovable,
        Err(ChainIntegrityError::IdentityUnprovable { .. })
    ));

    // (d) wrong self-reported network → refuse.
    let wrong_net = probe_identity(
        Network::Regtest,
        &ObservedChainIdentity {
            network: Network::Bitcoin,
            genesis_hash: genesis_block(Network::Bitcoin).block_hash(),
            hash_at_height_1: Some(attested),
        },
        None,
    );
    assert!(matches!(
        wrong_net,
        Err(ChainIntegrityError::IdentityMismatch { .. })
    ));

    // Wire-level attestation path: the probe reads hash@1 from the backend's
    // own data path (filter response at height 1).
    let mut script = BlindbitScript::new_chain(10, 0xEE);
    script.hash_at_height_1 = Some(attested);
    let fixture = BlindbitFixture::start(script);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let filter = client.filter_new_utxos(height(1)).await.expect("filter");
    assert_eq!(
        filter.block_hash, attested,
        "hash@1 attested in the data path"
    );
}

// ---------------------------------------------------------------------------
// Scenarios 7–12: electrum/frigate side (push stream), real wire clients
// against the fake electrum server. `legacy_*` scenarios drive the raw
// FrigateScanner (kept behind the prefix per D-B until Dana migrates); the
// unprefixed unified scenarios drive `FrigateMonitor`.
// ---------------------------------------------------------------------------

struct Wallet {
    b_scan: SecretKey,
    b_spend: SecretKey,
    sp_receiver: silentpayments::receiving::Receiver,
}

fn wallet() -> Wallet {
    let secp = Secp256k1::new();
    let b_scan = SecretKey::from_slice(&[7u8; 32]).expect("sk");
    let b_spend = SecretKey::from_slice(&[9u8; 32]).expect("sk");
    let receiver = silentpayments::receiving::Receiver::new(
        silentpayments::SpVersion::ZERO,
        b_scan.public_key(&secp),
        b_spend.public_key(&secp),
        silentpayments::receiving::Label::new(b_scan, 0),
        silentpayments::Network::Regtest,
    )
    .expect("receiver");
    Wallet {
        b_scan,
        b_spend,
        sp_receiver: receiver,
    }
}

/// Fabricate a real silent payment to the wallet: returns
/// (tweak secret key, payment tx, outpoint, output script).
fn fabricate_payment(
    b_scan: &SecretKey,
    b_spend: &SecretKey,
) -> (SecretKey, Transaction, OutPoint, ScriptBuf) {
    let secp = Secp256k1::new();
    let tweak = SecretKey::from_slice(&[11u8; 32]).expect("sk");
    let partial = silentpayments::utils::sending::PartialSecret::from_slice(&tweak.secret_bytes())
        .expect("partial");
    let material = silentpayments::SilentPaymentKeyMaterial::new(
        silentpayments::SpVersion::ZERO,
        b_scan.public_key(&secp),
        b_spend.public_key(&secp),
    );
    let mut outputs =
        silentpayments::sending::generate_recipient_pubkeys([material], partial).expect("outputs");
    let out_key = outputs.remove(&material).expect("output").remove(0);
    // Raw P2TR-looking script: OP_1 <32-byte output key>. (Not
    // `new_p2tr`, which would apply an extra BIP-86 tweak to the key.)
    let mut script_bytes = vec![0x51u8, 0x20];
    script_bytes.extend_from_slice(&out_key.serialize());
    let script = ScriptBuf::from_bytes(script_bytes);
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
            script_pubkey: script.clone(),
        }],
    };
    let outpoint = OutPoint {
        txid: tx.compute_txid(),
        vout: 0,
    };
    (tweak, tx, outpoint, script)
}

fn spend_tx(spent: OutPoint) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::non_standard(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: spent,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(900),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

async fn start_scan(addr: String, wallet: Wallet) -> frigate::FrigateStream {
    frigate::FrigateScanner::new(
        addr,
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        HashMap::new(),
    )
    .await
    .expect("connect")
    .start(height(1))
}

async fn next_frigate_event(stream: &mut frigate::FrigateStream) -> Option<frigate::FrigateEvent> {
    tokio::time::timeout(LIVE, futures::StreamExt::next(stream))
        .await
        .expect("liveness timeout (fixture misbehaved)")
}

/// Read the historical phase: `CaughtUp` ends a finished sweep, `Disconnected`
/// ends a failed one. The scanner stays open after catch-up, so this does not
/// wait for the stream to close.
async fn until_settled(stream: &mut frigate::FrigateStream) -> Vec<frigate::FrigateEvent> {
    let mut events = Vec::new();
    loop {
        let Some(event) = next_frigate_event(stream).await else {
            break;
        };
        let settled = matches!(
            event,
            frigate::FrigateEvent::CaughtUp | frigate::FrigateEvent::Disconnected(_)
        );
        events.push(event);
        if settled {
            break;
        }
    }
    events
}

async fn next_monitor_event(
    rx: &mut Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>,
) -> Option<MonitorEvent> {
    // D1 provenance (replay reconciliation): the unified surface opens with —
    // and re-tags on pull→push leg switches with — backend `Extension` facts.
    // D-E (WI-3): `Tip` and `CaughtUp` are stream FACTS, not output behavior.
    // Scenario assertions target the behavioral events, so stream facts are
    // skipped here rather than assumed away. The facade streams (events-only
    // consumer migration) open with the self-describing `Capabilities` fact
    // — a stream fact too.
    loop {
        let event = tokio::time::timeout(LIVE, futures::StreamExt::next(rx))
            .await
            .expect("liveness timeout (fixture misbehaved)")?;
        if !matches!(
            event,
            MonitorEvent::Capabilities(_)
                | MonitorEvent::Extension(_)
                | MonitorEvent::Tip { .. }
                | MonitorEvent::CaughtUp
                | MonitorEvent::Checkpoint { .. }
        ) {
            return Some(event);
        }
    }
}

/// Read one raw stream item (no fact skipping) with the liveness bound — for
/// scenarios that assert the D-E `Tip`/`CaughtUp` facts themselves.
async fn next_stream_event(
    rx: &mut Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>,
) -> MonitorEvent {
    tokio::time::timeout(LIVE, futures::StreamExt::next(rx))
        .await
        .expect("liveness timeout (fixture misbehaved)")
        .expect("stream ended unexpectedly")
}

/// A regtest header extending `prev` (deterministic per `(height, salt)`) —
/// builds fork chains `chain_headers` cannot express (S18).
fn extend_header(prev: BlockHash, height: u32, salt: u32) -> Header {
    let genesis = genesis_block(Network::Regtest).header;
    let mut merkle_bytes = [0u8; 32];
    merkle_bytes[..4].copy_from_slice(&(height * 1_000 + salt).to_be_bytes());
    Header {
        version: Version::from_consensus(1),
        prev_blockhash: prev,
        merkle_root: TxMerkleNode::from_byte_array(merkle_bytes),
        time: genesis.time + height,
        bits: genesis.bits,
        nonce: 0,
    }
}

/// LEGACY S7 — the pre-unification scanner surface (D-B keeps
/// `FrigateScanner` until Dana migrates): mandatory startup sweep delivers
/// confirmed scan events with the block hash of the header path, then
/// [`frigate::FrigateEvent::CaughtUp`] at progress 1.0. The stream stays
/// open after catch-up. Contract: D2 (one-shot mandatory startup sweep),
/// D1 (single event stream shape). The UNIFIED version is `s7_` below.
#[tokio::test]
async fn legacy_s7_startup_sweep_delivers_confirmed_events_then_closes() {
    let wallet = wallet();
    let (tweak, payment, _outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let headers = chain_headers(10);
    let tip_hash = headers[4].block_hash();
    let confirmed_height = 5u32;

    let mut script_map: HashMap<Txid, Vec<u8>> = HashMap::new();
    script_map.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    let sp_history = vec![SpHistoryEntry {
        height: confirmed_height,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&Secp256k1::new()),
    }];
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.sp_history = sp_history;
    script.progress = 1.0;
    script.txs = script_map;

    let fixture = ElectrumFixture::start(script).await;
    let mut events = start_scan(fixture.addr.clone(), wallet).await;
    let settled = until_settled(&mut events).await;

    let confirmed: Vec<_> = settled
        .iter()
        .filter_map(|event| match event {
            frigate::FrigateEvent::Confirmed(result) => Some(result),
            _ => None,
        })
        .collect();
    assert_eq!(confirmed.len(), 1, "exactly one confirmed payment");
    assert_eq!(confirmed[0].blkheight, height(confirmed_height));
    assert_eq!(
        confirmed[0].blkhash, tip_hash,
        "block hash from the header path"
    );
    assert_eq!(confirmed[0].discovered_inputs.len(), 0);
    assert_eq!(
        confirmed[0].discovered_outputs.len(),
        1,
        "exactly our payment output"
    );
    assert!(
        settled
            .iter()
            .any(|event| matches!(event, frigate::FrigateEvent::CaughtUp)),
        "progress 1.0 ends the historical phase with CaughtUp, got {settled:?}"
    );
}

/// LEGACY S8 — scanner surface (D-B): height-0 (mempool) rows in the
/// subscription history are confined to candidates: they NEVER produce
/// confirmed scan events. Contract: D2. The UNIFIED version is `s8_` below.
#[tokio::test]
async fn legacy_s8_height_0_mempool_rows_never_confirm() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, _outpoint, _script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let mempool_entry = SpHistoryEntry {
        height: 0,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    };

    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.sp_history = vec![mempool_entry];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut events = start_scan(fixture.addr.clone(), wallet).await;
    let settled = until_settled(&mut events).await;

    // A mempool row is a candidate (`Unconfirmed`), never a confirmation.
    assert!(
        settled
            .iter()
            .all(|event| !matches!(event, frigate::FrigateEvent::Confirmed(_))),
        "height-0 mempool rows must not produce confirmed events, got {settled:?}"
    );
    assert!(
        settled
            .iter()
            .any(|event| matches!(event, frigate::FrigateEvent::Unconfirmed { .. })),
        "the mempool row is still reported as a candidate, got {settled:?}"
    );
    assert!(
        settled
            .iter()
            .any(|event| matches!(event, frigate::FrigateEvent::CaughtUp)),
        "the sweep still finishes, got {settled:?}"
    );
}

/// LEGACY S9 — scanner surface (D-B): subscribe-time sweep failure is
/// terminal: the consumer sees the event stream close with no partial data.
/// Contract: D2. The UNIFIED version is `s9_` below.
#[tokio::test]
async fn legacy_s9_subscribe_time_sweep_failure_is_terminal() {
    let wallet = wallet();
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.fail_subscribe = true;

    let fixture = ElectrumFixture::start(script).await;
    let mut events = start_scan(fixture.addr.clone(), wallet).await;
    let settled = until_settled(&mut events).await;

    assert!(
        settled.iter().all(|event| {
            matches!(
                event,
                frigate::FrigateEvent::Tip { .. } | frigate::FrigateEvent::Disconnected(_)
            )
        }),
        "a refused subscribe delivers no scan data, got {settled:?}"
    );
    assert!(
        settled
            .iter()
            .any(|event| matches!(event, frigate::FrigateEvent::Disconnected(_))),
        "the refusal is a terminal Disconnected fact, got {settled:?}"
    );
    assert!(
        next_frigate_event(&mut events).await.is_none(),
        "no events follow Disconnected"
    );
}

/// LEGACY S10 — scanner surface (D-B): mid-sweep connection loss surfaces
/// as a closed event stream (the trait reports facts; terminality is
/// consumer policy). Contract: D6. The UNIFIED version is `s10_` below.
#[tokio::test]
async fn legacy_s10_connection_loss_surfaces_as_closed_stream() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, _outpoint, _script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    // Two confirmed payments, one in each of blocks 5 and 6; the fixture
    // drops the connection when the header for block 6 is requested.
    script.drop_header_at = Some(6);
    script.sp_history = vec![
        SpHistoryEntry {
            height: 5,
            txid: payment.compute_txid(),
            tweak_key: tweak.public_key(&secp),
        },
        SpHistoryEntry {
            height: 6,
            txid: payment.compute_txid(),
            tweak_key: tweak.public_key(&secp),
        },
    ];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut events = start_scan(fixture.addr.clone(), wallet).await;
    let settled = until_settled(&mut events).await;

    let confirmed: Vec<_> = settled
        .iter()
        .filter_map(|event| match event {
            frigate::FrigateEvent::Confirmed(result) => Some(result.blkheight),
            _ => None,
        })
        .collect();
    assert_eq!(
        confirmed,
        [height(5)],
        "block 5 is delivered before the drop, got {settled:?}"
    );
    assert!(
        settled
            .iter()
            .any(|event| matches!(event, frigate::FrigateEvent::Disconnected(_))),
        "connection loss is a Disconnected fact, got {settled:?}"
    );
    assert!(
        next_frigate_event(&mut events).await.is_none(),
        "no events follow Disconnected"
    );
}

/// LEGACY S11 — scanner surface (D-B): history rewrite/reorg on a script
/// hash: when the server's history for a script changes between queries
/// (staged rewrite: mempool → confirmed), the consumer's re-sweep recomputes
/// from the new truth. Contract: D2 (unconfirmed→confirmed only in the
/// history sweep), D5. The UNIFIED version is `s11_` below.
#[tokio::test]
async fn legacy_s11_history_rewrite_recomputed_on_resweep() {
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(log::LevelFilter::Debug));
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);
    let spender_txid = spender.compute_txid();

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();

    // First query: the spender is in the mempool (height 0) → NOT a spend.
    // Second query (staged rewrite after the reorg resolved): confirmed.
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(spender_txid, bitcoin::consensus::serialize(&spender));
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    script.script_history.insert(
        script_hash.clone(),
        vec![HistoryEntry {
            txid: spender_txid,
            height: 0, // mempool: confirmed_inputs, height 0
        }],
    );
    script.rewritten_history.insert(
        script_hash.clone(),
        vec![HistoryEntry {
            txid: spender_txid,
            height: 7, // confirmed after the rewrite
        }],
    );

    let fixture = ElectrumFixture::start(script).await;
    let mut events = start_scan(fixture.addr.clone(), wallet).await;
    // Stop at catch-up. A later poll would consume the scripthash notification
    // and the staged second history (the confirmed rewrite); that re-query is
    // S13. This scenario only pins the first, mempool, history.
    let settled = until_settled(&mut events).await;

    let confirmed: Vec<_> = settled
        .iter()
        .filter_map(|event| match event {
            frigate::FrigateEvent::Confirmed(result) => Some(result.blkheight),
            _ => None,
        })
        .collect();
    assert_eq!(
        confirmed,
        [height(5)],
        "the payment confirms, got {settled:?}"
    );
    assert!(
        settled
            .iter()
            .all(|event| !matches!(event, frigate::FrigateEvent::Spent(_))),
        "a height-0 history row is not a confirmed spend, got {settled:?}"
    );
    assert_eq!(fixture.history_queries(), 1);
}

/// S12 — dropped push recovered by pull truth, on the unified monitor. A
/// dropped push (the scripthash.subscribe notification is swallowed) must
/// not leave the consumer stale: [`frigate::FrigateMonitor`] re-sweeps from
/// the checkpoint on every `events()` call/reconnect, and the sweep inspects
/// the script-history pull surface itself instead of waiting for a push to
/// trigger the inspection (push is an optimization, pull is truth —
/// CONTRACT rule 5). Clause proven: D2 (pull-is-truth), unified backend.
#[tokio::test]
async fn s12_dropped_push_is_recovered_by_pull_truth() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(10);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(
        spender.compute_txid(),
        bitcoin::consensus::serialize(&spender),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    // The truth already includes the confirmed spend, but the push is dropped.
    script.suppress_script_notification = true;
    let spend_history = vec![HistoryEntry {
        txid: spender.compute_txid(),
        height: 6,
    }];
    script
        .script_history
        .insert(script_hash.clone(), spend_history.clone());
    // No rewrite staged: the truth is unchanged, so the reconnect re-sweep
    // must re-derive the same spend from the second history query.
    script.rewritten_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // The pull sweep confirms the payment from the silent-payments history
    // (the push leg is not involved in confirmations).
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("sweep emits the payment confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the payment, got {confirmed:?}");
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert!(
        confirmed.block_hash.is_some(),
        "hash-attested confirmation (D3/D4)"
    );

    // CONTRACT: even with the push dropped, the consumer must learn the
    // spend — the sweep itself inspects script history (pull-is-truth).
    let spent = next_monitor_event(&mut events)
        .await
        .expect("contract: pull-is-truth must surface the spend");
    let MonitorEvent::Spent(spent) = spent else {
        panic!("expected Spent for the payment, got {spent:?}");
    };
    assert_eq!(spent.spent_outpoint, outpoint);
    assert_eq!(spent.spent_by, spender.compute_txid());
    assert!(
        spent.block_hash.is_some(),
        "spend carries the confirming block hash"
    );
    assert!(
        fixture.history_queries() >= 1,
        "the sweep must inspect script history itself (pull, not push)"
    );
    drop(events);

    // Reconnect (consumer policy, D6): a fresh events() re-sweeps from the
    // checkpoint — history is re-queried and the spend is re-derived from
    // pull alone, with no push ever delivered.
    let mut events = monitor.events().expect("reconnect events stream");
    let reswept = next_monitor_event(&mut events)
        .await
        .expect("re-sweep re-derives the spend");
    let MonitorEvent::Spent(reswept) = reswept else {
        panic!("expected the re-sweep to re-derive the Spent fact, got {reswept:?}");
    };
    assert_eq!(reswept.spent_outpoint, outpoint);
    assert!(
        fixture.history_queries() >= 2,
        "consumer must re-query history on reconnect"
    );
}

/// S13 — reorg reprocessing on the unified monitor (D5). A confirmed
/// transaction that a reorg moves between blocks (same txid, new height,
/// new anchor) must be RE-PROCESSED: the inspected-txid memo must not
/// freeze the pre-reorg view. Proven here: the purge/invalidation path —
/// the in-stream re-inspection of script history observes the txid at a
/// different height, purges the owned rows (and the memo) from the stale
/// anchor, and re-derives the (txid, vout, `block_hash`, state) row with
/// the new anchor. The OTHER D5 wiring — parent-hash continuity per
/// history batch (`chain_correctness::continuity::BlockLink` in
/// `fold_history -> observe_block`) — is NOT exercised by this scenario
/// (the fixture's silent-payments history is static); it is covered by
/// the adapter unit tests. The purge internals (`owned_rows` is private)
/// are likewise unit-tested at the adapter level; this scenario proves
/// the consumer-observable re-derivation. Clauses: D5 (reorg reserved
/// schema + invalidation path), D4 (hash verification of confirmed
/// events).
#[tokio::test]
async fn s13_history_reorg_same_txid_new_height_is_reprocessed() {
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(log::LevelFilter::Debug));
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);
    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();

    let mut script = ElectrumScript::default().with_chain(10);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(
        spender.compute_txid(),
        bitcoin::consensus::serialize(&spender),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    script.script_history.insert(
        script_hash.clone(),
        vec![HistoryEntry {
            txid: spender.compute_txid(),
            height: 6,
        }],
    );
    // Staged reorg: the spender re-lands in block 8 with a different block
    // hash. The fixture serves the rewritten truth from the SECOND
    // `get_history` (the in-stream re-inspection of script history), so
    // the reorg lands INSIDE one stream — exactly where the
    // inspected-txid memo used to freeze the pre-reorg view.
    script.rewritten_history.insert(
        script_hash,
        vec![HistoryEntry {
            txid: spender.compute_txid(),
            height: 8,
        }],
    );
    // The expected anchors come from the fixture's own header chain, so the
    // hash assertions stay honest (D4).
    let headers = script.headers.clone();
    let hash_at = move |h: u32| headers[&h].block_hash();

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Pull sweep confirms the payment at height 5 with its backend-attested
    // hash (D3/D4).
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("sweep emits the payment confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the payment, got {confirmed:?}");
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(confirmed.block_hash, Some(hash_at(5)));

    // First inspection (the sweep's script-history spend pass): the spender
    // sits at height 6 — the pre-reorg view.
    let spent_pre = next_monitor_event(&mut events)
        .await
        .expect("contract: the sweep derives the spend from script history");
    let MonitorEvent::Spent(spent_pre) = spent_pre else {
        panic!("expected Spent for the payment, got {spent_pre:?}");
    };
    assert_eq!(spent_pre.spent_outpoint, outpoint);
    assert_eq!(spent_pre.spent_by, spender.compute_txid());
    assert_eq!(spent_pre.block_hash, Some(hash_at(6)), "pre-reorg anchor");

    // Live leg: the script-hash notification triggers a re-inspection, which
    // now sees the spender re-landed at height 8. D5: the owned row is
    // purged and the spend re-derived with the NEW anchor — the memo must
    // not freeze the pre-reorg view.
    let spent_post = tokio::time::timeout(LIVE, next_monitor_event(&mut events))
        .await
        .expect("liveness: the reorg must be re-processed, not memoized away")
        .expect("reorg-aware monitor re-derives the spend");
    let MonitorEvent::Spent(spent_post) = spent_post else {
        panic!("expected the re-derived Spent fact, got {spent_post:?}");
    };
    assert_eq!(spent_post.spent_outpoint, outpoint);
    assert_eq!(spent_post.spent_by, spender.compute_txid());
    assert_eq!(
        spent_post.block_hash,
        Some(hash_at(8)),
        "D5: the (txid, vout, block_hash, state) row is re-derived with the new anchor"
    );
    assert!(
        fixture.history_queries() >= 2,
        "the reorg was observed through a re-inspection of script history"
    );
}

/// S14 — bitcoind-RPC-backed hash attestation on the frigate leg (D4). The
/// electrum/friglet wire cannot self-attest a block hash for a height, so
/// [`frigate::FrigateMonitor`] may only declare
/// `verified_tip_with_hash` when a configured bitcoind (the only tip
/// authority per D4) is supplied at connect and its attestation of the
/// hash-at-height-1 agrees with the wire's own data path
/// ([`spdk_core::monitor::probe_chain_identity`], fail-fast on mismatch).
/// Clauses: D4 (checkpoints and identity), D3 (tip is a trait capability —
/// declared, never faked).
#[tokio::test]
async fn s14_frigate_bitcoind_crosscheck_declares_verified_tip() {
    let wallet = wallet();
    let chain = chain_headers(10);
    let fixture = ElectrumFixture::start(ElectrumScript::default().with_chain(10)).await;
    // The sanctioned cross-check attests the SAME chain the wire serves.
    let bitcoind = BitcoindFixture::start(
        BitcoindScript::new()
            .with_hash(0, genesis_block(Network::Regtest).block_hash())
            .with_hash(1, chain[0].block_hash()),
    );
    let rpc = BitcoindRpc::new(bitcoind.url(), "user", "pass");

    let monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        Some(&rpc),
    )
    .await
    .expect("matching cross-check must not refuse the scan");

    assert!(
        monitor.capabilities().verified_tip_with_hash,
        "attested connect must declare verified_tip_with_hash"
    );
    assert!(
        monitor
            .capabilities()
            .requires(Capability::VerifiedTipWithHash)
            .is_ok(),
        "the declared capability must be requestable"
    );
}

/// S14b — a bitcoind cross-check that DISAGREES with the wire's own
/// hash-at-height-1 attestation is a loud refusal: fail-fast, never scan on
/// a mis-attested chain (D4).
#[tokio::test]
async fn s14b_frigate_crosscheck_mismatch_refuses_to_scan() {
    let wallet = wallet();
    let fixture = ElectrumFixture::start(ElectrumScript::default().with_chain(10)).await;
    let bitcoind = BitcoindFixture::start(
        BitcoindScript::new()
            .with_hash(0, genesis_block(Network::Regtest).block_hash())
            .with_hash(1, derived_hash(0xAB, 1)),
    );
    let rpc = BitcoindRpc::new(bitcoind.url(), "user", "pass");

    let Err(err) = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        Some(&rpc),
    )
    .await
    else {
        panic!("a disagreeing cross-check must refuse to scan")
    };
    assert!(
        matches!(err, ChainError::Consistency { .. }),
        "mismatch must surface as a Consistency fact, got {err:?}"
    );
}

/// S14c — without a supplied bitcoind cross-check the frigate leg keeps the
/// CURRENT contract: connect succeeds, `verified_tip_with_hash` stays
/// undeclared (the wire cannot self-attest), consumers branch on the
/// capability read from the stream's opening `Capabilities` fact (D4/D2) —
/// the consumer-facing events-only path (concrete `ChainMonitor` facade).
#[tokio::test]
async fn s14c_frigate_without_crosscheck_keeps_capability_undeclared() {
    let wallet = wallet();
    let fixture = ElectrumFixture::start(ElectrumScript::default().with_chain(10)).await;

    let mut monitor = spdk_wallet::ChainMonitor::connect(
        wallet.b_scan,
        wallet.sp_receiver,
        Network::Regtest,
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        HashSet::new(),
        spdk_wallet::BackendConfig::Frigate(spdk_wallet::FrigateConfig {
            url: fixture.addr.clone(),
            labels: None,
            confirmed_outputs: Vec::new(),
            bitcoind_rpc: None,
            confirm_depth: None,
        }),
    )
    .await
    .expect("unattested connect keeps working");

    let mut events = monitor.events().expect("stream opens");
    let MonitorEvent::Capabilities(caps) = next_stream_event(&mut events).await else {
        panic!("the facade stream opens with the Capabilities fact");
    };
    assert!(!caps.verified_tip_with_hash);
    assert!(matches!(
        caps.requires(Capability::VerifiedTipWithHash),
        Err(ChainError::CapabilityRefused { capability }) if capability == "verified_tip_with_hash"
    ));
}

/// S15 — depth-buffer confirmation driven by the header leg (N3, N7; plan
/// WI-3). The payment sits at height 5 with the connect-time tip at 6: 2
/// confs, inside the DEFAULT depth-6 buffer — HELD: no Confirmed event, no
/// checkpoint commit. The chain then grows by FIVE PUSHED HEADER
/// notifications (no reconnect-time history re-injection — the fake
/// height-12 history entry of the pre-WI-3 scenario is gone, and a real
/// chain never re-reports the same txid at a new height): each header
/// observation advances the D5 depth tip and drains what becomes deep, so
/// the payment confirms ON THE LIVE STREAM once the pushed headers make it
/// deep — under its OWN block hash with the truthful count. The header leg
/// also commits the checkpoint onto the deepest OBSERVED height the tip
/// makes deep (N7, D3: a header notification is a data-path observation).
/// Contract: D5 (depth-buffer confirm rule), D-E (Tip/CaughtUp facts), N7
/// (checkpoint progress on headers), D3/D4 (hash-attested anchors).
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: hold, grow by pushed headers, confirm on the live stream, checkpoint on deep observed headers; splitting would obscure the header-leg narrative"
)]
#[tokio::test]
async fn s15_depth_buffer_holds_shallow_confirmations_until_deep() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);

    let mut script = ElectrumScript::default().with_chain(6);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Hold window: the payment is 2 confs shallow at the connect tip (6).
    // The stream's open facts — pull-leg Extension, connect-tip `Tip`,
    // `CaughtUp` at progress 1.0, push-leg Extension — are stream facts, not
    // output behavior; within this window no BEHAVIORAL event may flow and
    // nothing checkpoints.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(
                event,
                MonitorEvent::Extension(_)
                    | MonitorEvent::Tip { .. }
                    | MonitorEvent::CaughtUp
                    // CM-R8: a held shallow discovery surfaces its mined fact
                    // while held; the CONFIRMED fact must still not flow.
                    | MonitorEvent::Unconfirmed { .. }
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "D5: a 2-conf discovery must be held, got {nothing:?}"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint().0,
        height(0),
        "the checkpoint never commits onto a shallow height"
    );

    // The chain grows by pushed headers (7..=11), staged before the
    // reconnect so the fixture delivers them on the live leg. NO history is
    // re-injected: the confirmation must come from the header leg alone
    // (N3 fixed — header notifications are no longer dropped).
    let headers = chain_headers(11);
    let pushed: Vec<(u32, Header)> = (7..=11).map(|h| (h, headers[h as usize - 1])).collect();
    fixture.stage_header_pushes(&pushed);

    let mut events = monitor.events().expect("reconnect events stream");
    // Skip the stream's opening facts: pull-leg Extension, connect-tip Tip,
    // CaughtUp, then the pull→push leg-switch Extension ends the sweep.
    let mut caught_up = false;
    loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } if !caught_up => {}
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Extension(_) => break,
            other => panic!(
                "the held discovery must not confirm before pushed headers, got {other:?}"
            ),
        }
    }
    assert!(caught_up, "CaughtUp must precede the live leg");

    // Live header leg: tips 7, 8, 9 flow as Tip facts; on header 10 the
    // payment at height 5 becomes 6-deep and drains under its OWN hash —
    // on the SAME stream, with no reconnect in between.
    let mut tips = Vec::new();
    let confirmed = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Tip { height, .. } => tips.push(height.to_consensus_u32()),
            MonitorEvent::Confirmed(confirmed) => break confirmed,
            other => panic!("expected held tips then the drained Confirmed, got {other:?}"),
        }
    };
    assert_eq!(
        tips,
        vec![7, 8, 9],
        "each pushed header reports its Tip fact before the drain"
    );
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 6,
        "truthful D5 depth: block 5 at tip 10 is 6 deep"
    );
    assert_eq!(
        confirmed.block_hash,
        Some(headers[4].block_hash()),
        "confirms under its own block hash, never a tip block"
    );

    // The remaining pushed headers flow; the deepest OBSERVED height the
    // final tip (11) makes deep is height 6 — the header leg commits it
    // (N7: a quiet stretch still advances the checkpoint, D3).
    let mut last_tip = None;
    loop {
        match tokio::time::timeout(Duration::from_millis(500), futures::StreamExt::next(&mut events))
            .await
        {
            Ok(Some(MonitorEvent::Tip { height, .. })) => {
                last_tip = Some(height.to_consensus_u32());
            }
            Ok(Some(
                MonitorEvent::Extension(_) | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. },
            )) => {}
            Ok(Some(other)) => panic!("unexpected event after the drain: {other:?}"),
            Ok(None) | Err(_) => break, // stream quiet: every push processed
        }
    }
    assert_eq!(last_tip, Some(11), "every staged header push was observed");
    drop(events);
    assert_eq!(
        monitor.checkpoint(),
        (height(6), headers[5].block_hash()),
        "N7: the header leg commits the deep OBSERVED height 6 under its own hash"
    );
}

/// S16 — depth-gated spends on the unified monitor (N2, D-G; plan WI-2). A
/// spend of an output whose confirmation is still held in the depth buffer
/// is held WITH the output: no `Spent` may reach the consumer before the
/// output's `Confirmed`, and on the drain the order holds. The payment
/// confirms at height 5; the spender sits at height 6 and the sweep derives
/// its spend fact while the output is still held, so both are held. The
/// sweep completes at the connect tip 12 — CM-FIX (grok F3): the connect
/// tip is a data-path fact after `CaughtUp` and settles the buffer, and the
/// payment is ALREADY 8 deep against it, so the drain needs NO further
/// header, NO re-sweep and NO reconnect (the old hold window here asserted
/// the F3 lag itself). On that drain `Confirmed` precedes the released
/// `Spent`, and the spend carries its block's REAL confirmation depth
/// re-measured against the settling tip (7 at tip 12), never the
/// hardcoded 1 it was derived with at the shallower sweep tip.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: hold, settle-at-CaughtUp drain, confirm-before-spend, truthful re-measure"
)]
#[tokio::test]
async fn s16_shallow_output_spend_never_precedes_confirmed() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(12);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(
        spender.compute_txid(),
        bitcoin::consensus::serialize(&spender),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    let spend_history = vec![HistoryEntry {
        txid: spender.compute_txid(),
        height: 6,
    }];
    script
        .script_history
        .insert(script_hash.clone(), spend_history.clone());
    // No rewrite staged: the truth is unchanged — the drain below comes
    // from the sweep's own derivations, not from a re-sweep.
    script.rewritten_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    // DEFAULT depth 6 — the depth gate is the point of the scenario.
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Stream facts first: the pull-leg Extension, the connect-tip Tip (12),
    // then `CaughtUp` — the sweep is complete.
    let mut seen_caught_up = false;
    let confirmed = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Unconfirmed { .. } => {}
            MonitorEvent::CaughtUp => seen_caught_up = true,
            MonitorEvent::Confirmed(confirmed) => {
                assert!(
                    seen_caught_up,
                    "the drain follows `CaughtUp`, got {confirmed:?}"
                );
                break confirmed;
            }
            other => panic!("expected stream facts then the drained `Confirmed`, got {other:?}"),
        }
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 8,
        "truthful D5 depth: block 5 at the connect tip 12 is 8 deep"
    );
    assert_eq!(
        confirmed.block_hash,
        Some(chain_headers(12)[4].block_hash()),
        "confirms under its own block hash, never the tip block"
    );

    // D-G: the held spend releases right behind the `Confirmed` it gated on —
    // `Confirmed`-before-`Spent` across the drain.
    let spent = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Checkpoint { .. } => {}
            MonitorEvent::Spent(spent) => break spent,
            other => panic!("expected the released `Spent` after the `Confirmed`, got {other:?}"),
        }
    };
    assert_eq!(spent.spent_outpoint, outpoint, "the payment's outpoint");
    // Real depth, not the hardcoded 1: the spend was derived at the sweep's
    // shallower depth tip (block 6, 1 conf), but the release re-measures it
    // against the settling tip — 7 deep at tip 12, under its own hash.
    assert_eq!(
        spent.confirmation_depth, 7,
        "the spend carries its block's REAL confirmation depth"
    );
    assert_eq!(
        spent.block_hash,
        Some(chain_headers(12)[5].block_hash()),
        "the spend anchors under its own block hash"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint(),
        (height(5), chain_headers(12)[4].block_hash()),
        "the drain commits the confirmed height under its own hash"
    );
}

/// S15b — CM-FIX (grok review 2026-12-25 finding 3) acceptance: the
/// caught-up wallet on a quiet chain. The payment at height 5 is ALREADY
/// exactly 6 deep against the connect tip (10); the sweep holds it inside
/// the D5 buffer (while the sweep is in flight the connect tip deliberately
/// does not advance the depth tip), but once the sweep completes the
/// observed connect tip is a data-path fact: the buffer drains from the
/// connect tip alone — NO further header is staged, NO history is
/// re-injected, NO reconnect happens. Before the fix an already-deep output
/// stayed held until a NEW header arrived (S15 needed pushed headers
/// 7..=11 to confirm).
#[tokio::test]
async fn s15b_caught_up_wallet_confirms_from_the_connect_tip_on_a_quiet_chain() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);

    // Quiet chain at tip 10: the payment at height 5 is exactly 6 deep.
    let mut script = ElectrumScript::default().with_chain(10);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let headers = chain_headers(10);
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Stream facts in order: pull-leg Extension, connect-tip Tip (10),
    // CaughtUp — then, with NOTHING else staged, the held payment drains
    // from the connect tip alone.
    let opening = next_stream_event(&mut events).await;
    assert!(
        matches!(opening, MonitorEvent::Extension(_)),
        "the stream opens with the pull-leg fact, got {opening:?}"
    );
    let tip = next_stream_event(&mut events).await;
    let MonitorEvent::Tip { height: tip_height, .. } = &tip else {
        panic!("expected the connect-tip fact, got {tip:?}");
    };
    assert_eq!(tip_height.to_consensus_u32(), 10, "the connect tip is 10");
    // CM-R8: the payment folded SHALLOW inside the sweep (the depth tip had
    // not settled yet), so its mined fact surfaces before the settle drains
    // it Confirmed.
    let unconfirmed = next_stream_event(&mut events).await;
    assert!(
        matches!(
            &unconfirmed,
            MonitorEvent::Unconfirmed { height, output }
                if *height == 5 && output.block_hash == Some(headers[4].block_hash())
        ),
        "the shallow-folded payment surfaces its mined fact, got {unconfirmed:?}"
    );
    let caught = next_stream_event(&mut events).await;
    assert!(
        matches!(caught, MonitorEvent::CaughtUp),
        "the sweep completes with CaughtUp, got {caught:?}"
    );
    let confirmed = next_stream_event(&mut events).await;
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!(
            "an already-deep payment must confirm from the connect tip alone \
             (no further headers, no re-sweep), got {confirmed:?}"
        )
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 6,
        "truthful D5 depth: block 5 at the connect tip 10 is 6 deep"
    );
    assert_eq!(
        confirmed.block_hash,
        Some(headers[4].block_hash()),
        "confirms under its own block hash, never a tip block"
    );
    // The chain is quiet: after the drained Confirmed only stream facts may
    // flow — the pull→push leg switch and the fold's Checkpoint commit.
    let next = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events).await;
            if !matches!(
                event,
                Some(MonitorEvent::Extension(_) | MonitorEvent::Checkpoint { .. })
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        matches!(next, Err(_) | Ok(None)),
        "a quiet chain emits nothing after the drained Confirmed, got {next:?}"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint(),
        (height(5), headers[4].block_hash()),
        "the drain commits the confirmed height under its own hash"
    );
}

/// S16b — CM-FIX (grok review 2026-12-25 finding 4) acceptance: the
/// live-header variant of S16. The spend held WITH its output is released
/// by a DEEP HEADER on the live leg — no re-sweep, no history
/// re-injection, no scripthash notification: the header leg's drain
/// confirms the held output and the same fold releases its held spend
/// (Confirmed-before-Spent). Before the fix `release_held_spends` ran only
/// on the history/scripthash/pull surfaces, so a header-leg `Confirmed`
/// left the spend sitting until ANOTHER notification arrived (S16 only
/// passed because its reconnect re-sweep re-derived the spend on the pull
/// path).
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: hold window, reconnect, live-header drain releasing the held spend"
)]
#[tokio::test]
async fn s16b_deep_live_header_releases_the_held_spent_without_a_resweep() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(6);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(
        spender.compute_txid(),
        bitcoin::consensus::serialize(&spender),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    let spend_history = vec![HistoryEntry {
        txid: spender.compute_txid(),
        height: 6,
    }];
    script
        .script_history
        .insert(script_hash.clone(), spend_history.clone());
    // The truth is unchanged across streams (the spend re-derives on the
    // reconnect sweep, like S16); the RELEASE asserted below must come from
    // the header leg's own drain, not from this pull-path re-derivation.
    script.rewritten_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    // DEFAULT depth 6 — the shallow case is the point of the scenario.
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Hold window (same as S16): the payment is 1-conf shallow at the
    // connect tip 6; its spend fact is derived by the sweep and held with
    // it. No behavioral event may flow.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(
                event,
                MonitorEvent::Extension(_)
                    | MonitorEvent::Tip { .. }
                    | MonitorEvent::CaughtUp
                    // CM-R8: a held shallow discovery surfaces its mined fact
                    // while held; the CONFIRMED fact must still not flow.
                    | MonitorEvent::Unconfirmed { .. }
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "D-G: a spend of a still-held output must be held with it, got {nothing:?}"
    );
    drop(events);

    // The chain grows by pushed headers ONLY (7..=11) — no sp_history
    // append, no rewritten history, no scripthash push: the release must
    // come from the header leg's own drain.
    let headers = chain_headers(11);
    let pushed: Vec<(u32, Header)> = (7..=11).map(|h| (h, headers[h as usize - 1])).collect();
    fixture.stage_header_pushes(&pushed);

    let mut events = monitor.events().expect("reconnect events stream");
    // Skip the opening facts through CaughtUp; the leg-switch fact ends the
    // sweep. The held facts must not flow before the live header leg.
    let mut caught_up = false;
    loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } if !caught_up => {}
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Extension(_) => break,
            other => panic!(
                "the held facts must not flow before the live header leg, got {other:?}"
            ),
        }
    }
    assert!(caught_up, "CaughtUp must precede the live leg");

    // Header leg: tips 7, 8, 9 flow as Tip facts; on header 10 the payment
    // at height 5 becomes 6 deep and drains under its OWN hash.
    let mut tips = Vec::new();
    let confirmed = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Tip { height, .. } => tips.push(height.to_consensus_u32()),
            MonitorEvent::Confirmed(confirmed) => break confirmed,
            other => panic!("expected held tips then the drained Confirmed, got {other:?}"),
        }
    };
    assert_eq!(tips, vec![7, 8, 9], "each pushed header reports its Tip fact");
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 6,
        "truthful D5 depth: block 5 at live tip 10 is 6 deep"
    );
    assert_eq!(
        confirmed.block_hash,
        Some(headers[4].block_hash()),
        "confirms under its own block hash, never a tip block"
    );

    // F4: the held spend releases in the SAME drain — no re-sweep, no
    // scripthash notification, nothing but the remaining header tips.
    let spent = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Tip { .. } | MonitorEvent::Checkpoint { .. } => {} // headers 10/11 + the header-leg commit fact
            MonitorEvent::Spent(spent) => break spent,
            other => panic!(
                "the held spend must release with the header-leg Confirmed, got {other:?}"
            ),
        }
    };
    assert_eq!(spent.spent_outpoint, outpoint, "the payment's outpoint");

    // The remaining pushed headers flow; the header leg commits the deepest
    // OBSERVED height (6 — the spender's block) under its own hash.
    let mut last_tip = None;
    loop {
        match tokio::time::timeout(Duration::from_millis(500), futures::StreamExt::next(&mut events))
            .await
        {
            Ok(Some(MonitorEvent::Tip { height, .. })) => {
                last_tip = Some(height.to_consensus_u32());
            }
            Ok(Some(
                MonitorEvent::Extension(_) | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. },
            )) => {}
            Ok(Some(other)) => panic!("unexpected event after the release: {other:?}"),
            Ok(None) | Err(_) => break, // stream quiet: every push processed
        }
    }
    assert_eq!(last_tip, Some(11), "every staged header push was observed");
    drop(events);
    assert_eq!(
        monitor.checkpoint(),
        (height(6), headers[5].block_hash()),
        "the header leg commits the deep OBSERVED height 6 under its own hash"
    );
}

/// S17 — the quiet wallet's checkpoint advances on the header leg (N7; plan
/// WI-3). NO silent-payment history at all: the sweep finds nothing, yet the
/// connect-time tip observation and the pushed headers are data-path
/// observations (D3), so once the observed tip makes an OBSERVED height
/// deep, the checkpoint commits onto that height and hash (D-K: empty
/// heights commit — that is the quiet-wallet case). The reconnect re-sweep
/// then subscribes from that checkpoint — near the tip, never from the
/// birth height. The D-E `Tip` and `CaughtUp` facts are asserted explicitly.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: connect facts, header-driven checkpoint commit, reconnect resweep pinned near the tip; splitting would obscure the quiet-wallet narrative"
)]
#[tokio::test]
async fn s17_quiet_wallet_checkpoint_advances_on_headers_and_reconnect_resweeps_near_tip() {
    let wallet = wallet();
    // A quiet wallet: no sp_history entries at all.
    let script = ElectrumScript::default().with_chain(12);
    let script = ElectrumScript {
        progress: 1.0,
        ..script
    };
    let fixture = ElectrumFixture::start(script).await;

    // Consumer-facing path (events-only migration): the concrete
    // `ChainMonitor` facade constructed from a `BackendConfig::Frigate`.
    let mut monitor = spdk_wallet::ChainMonitor::connect(
        wallet.b_scan,
        wallet.sp_receiver,
        Network::Regtest,
        (height(0), genesis_block(Network::Regtest).block_hash()),
        HashSet::new(),
        spdk_wallet::BackendConfig::Frigate(spdk_wallet::FrigateConfig {
            url: fixture.addr.clone(),
            labels: None,
            confirmed_outputs: Vec::new(),
            bitcoind_rpc: None,
            confirm_depth: None,
        }),
    )
    .await
    .expect("facade connect");

    // Stage the header growth 13..=17 up front: the fixture delivers staged
    // pushes after the next response (the sweep's silent-payments subscribe).
    let headers = chain_headers(17);
    let pushed: Vec<(u32, Header)> =
        (13..=17).map(|h| (h, headers[h as usize - 1])).collect();
    fixture.stage_header_pushes(&pushed);

    // Events-only API: NO `startup_sweep` call — opening the stream starts
    // the catch-up.
    let mut events = monitor.events().expect("events stream opens without any sweep call");

    // Stream open: the self-describing opening `Capabilities` fact, the
    // pull-leg Extension fact, then the D-E connect-tip `Tip` fact, then
    // `CaughtUp` at progress 1.0 (the sweep found nothing).
    let opening = next_stream_event(&mut events).await;
    assert!(
        matches!(opening, MonitorEvent::Capabilities(_)),
        "the facade stream opens with the Capabilities fact, got {opening:?}"
    );
    let opening = next_stream_event(&mut events).await;
    assert!(
        matches!(opening, MonitorEvent::Extension(_)),
        "the stream opens with the pull-leg fact, got {opening:?}"
    );
    let MonitorEvent::Tip {
        height: tip_height,
        block_hash: tip_hash,
    } = next_stream_event(&mut events).await
    else {
        panic!("expected the D-E connect-tip Tip fact");
    };
    assert_eq!(tip_height.to_consensus_u32(), 12, "connect-time tip");
    assert_eq!(
        tip_hash,
        headers[11].block_hash(),
        "the tip hash is the backend-observed header"
    );
    let caught = next_stream_event(&mut events).await;
    assert!(
        matches!(caught, MonitorEvent::CaughtUp),
        "the sweep ends with CaughtUp at progress 1.0, got {caught:?}"
    );
    let leg_switch = next_stream_event(&mut events).await;
    assert!(
        matches!(leg_switch, MonitorEvent::Extension(_)),
        "the pull→push leg switch ends the sweep, got {leg_switch:?}"
    );

    // Live header leg: one Tip fact per pushed header. The checkpoint may
    // only commit onto an OBSERVED height the tip makes deep — height 12
    // (the connect tip) becomes 6-deep at header 17.
    let mut committed = None;
    for expected in 13..=17 {
        match next_stream_event(&mut events).await {
            MonitorEvent::Tip {
                height: tip_height,
                block_hash: tip_hash,
            } => {
                assert_eq!(tip_height.to_consensus_u32(), expected);
                assert_eq!(tip_hash, headers[expected as usize - 1].block_hash());
            }
            MonitorEvent::Checkpoint { height, block_hash } => {
                committed = Some((height, block_hash));
            }
            other => panic!("expected a Tip fact for pushed header {expected}, got {other:?}"),
        }
    }
    assert_eq!(
        committed,
        Some((height(12), headers[11].block_hash())),
        "the header leg fires the Checkpoint event at the deep OBSERVED height 12"
    );
    drop(events);
    // Events-only API: there is no `checkpoint()` getter — the consumer
    // persists the `Checkpoint` EVENT's payload, asserted above from the
    // `committed` fact (N7/D3: the header leg commits the deep OBSERVED
    // height 12).

    // Re-open (consumer policy, D6): on the facade the re-open finds the
    // one-shot gate already armed (not an error) and re-serves the opening
    // `Capabilities` fact. The re-sweep subscribes from the header-committed
    // checkpoint — near the tip, NOT from the birth height. `events()` is
    // lazy: the subscribe is served on the first poll, so the pin is
    // asserted after the re-sweep's facts have been consumed.
    let mut events = monitor.events().expect("reconnect events stream");
    // The re-sweep finds nothing (quiet) and still reports CaughtUp; no
    // behavioral output event ever flows for a quiet wallet.
    let mut caught_up = false;
    loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) if !caught_up => {}
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Capabilities(_) | MonitorEvent::Tip { .. } => {}
            MonitorEvent::Extension(_) => break,
            other => panic!("a quiet wallet must emit no output events, got {other:?}"),
        }
    }
    assert_eq!(
        fixture.sp_starts(),
        vec![0, 12],
        "the re-sweep starts from the committed checkpoint 12, never from birth"
    );
    // Drain the remaining live leg quietly (already-observed heights commit
    // nothing new); the stream stays open.
    let quiet = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended");
            if !matches!(
                event,
                MonitorEvent::Extension(_)
                    | MonitorEvent::Tip { .. }
                    | MonitorEvent::CaughtUp
                    // CM-R8: a held shallow discovery surfaces its mined fact
                    // while held; the CONFIRMED fact must still not flow.
                    | MonitorEvent::Unconfirmed { .. }
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        quiet.is_err(),
        "a quiet wallet's live leg emits no output events, got {quiet:?}"
    );
}

/// S18 — a header reorg (same height, different hash) invalidates and
/// re-derives (N3, D5; plan WI-3). The payment sits at height 13 with the
/// connect-time tip at 14 — 2 confs, HELD inside the depth buffer anchored
/// on canonical block A13. The server then reorgs height 13 (same height,
/// different hash B13): the re-sweep's header observation at 13 no longer
/// matches the observed A13, so the continuity check invalidates from the
/// fork — the held discovery anchored on the DEAD block is purged (it can
/// never confirm under A13) — and the re-derived discovery confirms under
/// the LIVE block B13 once the pushed headers make it deep. Consumer
/// visible: no Confirmed ever carries the dead hash; the re-derivation
/// carries B13 and the checkpoint commits onto it.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: hold on chain A, same-height reorg, re-derive on chain B, confirm under the live hash; splitting would obscure the reorg narrative"
)]
#[tokio::test]
async fn s18_header_reorg_same_height_different_hash_invalidates_and_rederives() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);

    // Chain A: 1..=12 base, 13 = A13, 14 = A14 (tip). Chain B replaces
    // height 13 with B13 and grows 14..=18 above it.
    let base = chain_headers(12);
    let a13 = extend_header(base[11].block_hash(), 13, 0xDEAD);
    let a14 = extend_header(a13.block_hash(), 14, 0xBEEF);
    let b13 = extend_header(base[11].block_hash(), 13, 0xFACE);
    assert_ne!(
        a13.block_hash(),
        b13.block_hash(),
        "same height, different hash — the staged reorg"
    );
    let mut headers: HashMap<u32, Header> = HashMap::new();
    for (idx, header) in base.iter().enumerate() {
        headers.insert(u32::try_from(idx + 1).expect("fits"), *header);
    }
    headers.insert(13, a13);
    headers.insert(14, a14);

    let mut script = ElectrumScript {
        headers,
        progress: 1.0,
        sp_history: vec![SpHistoryEntry {
            height: 13,
            txid: payment.compute_txid(),
            tweak_key: tweak.public_key(&secp),
        }],
        ..ElectrumScript::default()
    };
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Phase 1 (chain A): the sweep holds the 2-conf discovery anchored on
    // A13; nothing behavioral flows and nothing checkpoints.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(
                event,
                MonitorEvent::Extension(_)
                    | MonitorEvent::Tip { .. }
                    | MonitorEvent::CaughtUp
                    // CM-R8: a held shallow discovery surfaces its mined fact
                    // while held; the CONFIRMED fact must still not flow.
                    | MonitorEvent::Unconfirmed { .. }
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "the 2-conf discovery must stay held on chain A, got {nothing:?}"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint().0,
        height(0),
        "nothing deep was observed on chain A"
    );

    // Stage the reorg: the server's heights 13..=18 become chain B, and the
    // header pushes B14..B18 (delivered on the reconnect's live leg) grow
    // the new chain past the depth buffer.
    let mut b_chain = vec![(13u32, b13)];
    let mut prev = b13.block_hash();
    for h in 14..=18u32 {
        let header = extend_header(prev, h, h);
        prev = header.block_hash();
        b_chain.push((h, header));
    }
    fixture.rewrite_headers(&b_chain);
    let pushes: Vec<(u32, Header)> = b_chain[1..].to_vec();
    fixture.stage_header_pushes(&pushes);

    // Phase 2 (chain B): the re-sweep re-observes height 13 — the header
    // fetch now returns B13, which differs from the observed A13 at the SAME
    // height → invalidate_from(13): the held A13-anchored discovery is
    // purged and re-derived under B13.
    let mut events = monitor.events().expect("reconnect events stream");
    // Stream facts through `CaughtUp` — CM-FIX (grok F3): the re-sweep
    // completes at the re-derived connect tip 18, and the re-derived
    // discovery at 13 is ALREADY 6 deep against it, so the connect tip
    // settles the buffer at `CaughtUp` (the old loop here demanded pushed
    // headers first — it asserted the F3 lag itself). The reorg-correctness
    // point stands unchanged: the drain confirms under the LIVE hash B13,
    // never under the dead A13.
    let mut caught_up = false;
    let confirmed = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Unconfirmed { .. } => {}
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Confirmed(confirmed) => {
                assert!(
                    caught_up,
                    "the drain follows `CaughtUp`, got {confirmed:?}"
                );
                break confirmed;
            }
            other => panic!("expected stream facts then the re-derived Confirmed, got {other:?}"),
        }
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.block_hash,
        Some(b13.block_hash()),
        "the re-derivation confirms under the LIVE block B13, never the dead A13"
    );
    assert_eq!(
        confirmed.confirmation_depth, 6,
        "truthful D5 depth: block 13 at tip 18 is 6 deep"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint(),
        (height(13), b13.block_hash()),
        "the checkpoint commits onto the re-derived height under the live hash"
    );
}

// ---------------------------------------------------------------------------
// WI-9: the unified surface. S1–S6 gain BlindbitMonitor/session variants
// (`s*b`), S7–S11 are ported to `FrigateMonitor` (unprefixed), and the raw
// `FrigateScanner` versions stay behind the `legacy_` prefix above (D-B:
// the scanner is kept until Dana migrates). Where the contract is SHARED
// across backends, the assertion lives in ONE backend-parametric helper
// over the unified `MonitorEvent` stream.
// ---------------------------------------------------------------------------

/// The failure-facts clause (CONTRACT rules 4/8), backend-parametric: the
/// failure fact surfaces as ONE terminal `Disconnected(ChainError)` stream
/// item and the stream ends — no events follow, no silent retry. Both the
/// blindbit session scenarios (`s4b`) and the `FrigateMonitor` scenarios
/// (`s9`, `s10`) drive this helper, so the shared clause cannot drift.
async fn assert_disconnected_fact_then_stream_end(
    events: &mut Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>,
) -> ChainError {
    loop {
        let event = next_monitor_event(events)
            .await
            .expect("stream ended without the failure fact");
        if let MonitorEvent::Disconnected(err) = event {
            assert!(
                next_monitor_event(events).await.is_none(),
                "no events may follow the terminal failure fact (CONTRACT rule 4)"
            );
            return err;
        }
    }
}

/// The blindbit session constructor shared by the `s*b` variants: a
/// [`backend_blindbit_v1::BlindbitMonitor`] session re-bound from a
/// consumer checkpoint (WI-9 rule-5 reconnect surface).
async fn blindbit_resume_session(
    url: &str,
    wallet: &Wallet,
    checkpoint: (Height, BlockHash),
) -> Result<
    spdk_core::monitor::MonitorSession<backend_blindbit_v1::BlindbitMonitor>,
    spdk_core::monitor::ChainError,
> {
    backend_blindbit_v1::BlindbitMonitor::connect_and_resume(
        backend_blindbit_v1::BlindbitClient::new(url).expect("client"),
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver.clone(),
        HashSet::new(),
        checkpoint,
    )
    .await
}

/// Drain one session's pull leg to completion (liveness-bounded reads; the
/// stream ends when the sweep is done — no live source is bound).
async fn drain_pull_leg(session_events: &mut Pin<Box<dyn Stream<Item = MonitorEvent> + Send + '_>>) {
    while next_monitor_event(session_events).await.is_some() {}
}

/// S1b — blindbit SESSION variant of S1 (D3/D4/D5/D-K on the unified
/// surface): the consumer's session checkpoint commits on observed hashes
/// (deep EMPTY heights included, D-K); a repoint ABOVE the checkpoint
/// survives: the mandatory resume verification reads the checkpoint height
/// from the backend's own data path, the re-bound session re-attests the
/// repointed tip, and the live tick reports the new tip as a FACT — no
/// abort, no silent rescan from 0.
#[tokio::test]
async fn s1b_blindbit_session_repoint_above_checkpoint_resumes_safely() {
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();

    // Session 1: sweep AA 1..=60 from the genesis checkpoint.
    let fixture = BlindbitFixture::start(BlindbitScript::new_chain(60, 0xAA));
    let mut session = blindbit_resume_session(&fixture.url, &wallet, (height(0), genesis))
        .await
        .expect("resume session bound");
    session.startup_sweep().expect("one-shot startup sweep gate");
    {
        let mut events = session.events().expect("events stream after sweep");
        drain_pull_leg(&mut events).await;
    }
    let checkpoint = session.checkpoint();
    assert!(
        checkpoint.0 > height(0),
        "deep empty heights commit (D-K), got {checkpoint:?}"
    );
    assert_eq!(
        checkpoint.1,
        derived_hash(0xAA, checkpoint.0.to_consensus_u32()),
        "hash-backed commits on the AA chain (D3), got {checkpoint:?}"
    );
    drop(session);

    // The instance is re-pointed: BB chain forking ABOVE the checkpoint at
    // 61; the shared prefix 1..=60 is identical.
    let mut repointed = BlindbitScript::new_chain(70, 0xBB);
    for h in 1..=60u32 {
        repointed.blocks.insert(
            h,
            scenario_matrix::BlindbitBlock {
                hash: derived_hash(0xAA, h),
                full_tweaks: vec![],
                cut_through_tweaks: vec![],
                utxos: Vec::new(),
                filter_elements: Vec::new(),
            },
        );
    }
    let fixture = BlindbitFixture::start(repointed);

    // MANDATORY first step of every resume (D4): verify the checkpoint hash
    // against a block observed in the backend's own data path.
    {
        let backend = backend_blindbit_v1::BlindbitBackend::new(
            backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
        );
        let mut stream = backend
            .get_block_data_for_range(checkpoint.0..=checkpoint.0, Amount::from_sat(0), false);
        let block = stream.next().await.expect("block data").expect("ok");
        let observed = ObservedBlock {
            height: block.blkheight().to_consensus_u32(),
            hash: block.blkhash(),
        };
        verify_resume(
            &ChainCheckpoint {
                height: checkpoint.0.to_consensus_u32(),
                block_hash: checkpoint.1,
            },
            &observed,
        )
        .expect("shared prefix survives a repoint above the checkpoint");
    }

    // Re-bind (rule 5): the SAME consumer checkpoint, the repointed tip
    // re-attested, the live leg folded in; the live tick reports the new
    // tip as a fact.
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let mut live = backend_blindbit_v1::BlindbitMonitor::connect_and_resume_with_live(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver,
        HashSet::new(),
        checkpoint,
    )
    .await
    .expect("re-bind on the repointed chain");
    assert_eq!(
        live.checkpoint(),
        checkpoint,
        "the re-bound session resumes from the consumer checkpoint"
    );
    live.startup_sweep().expect("one-shot gate");
    let mut events = live.events().expect("events stream after sweep");
    // The pull leg re-sweeps the forked segment (quiet), then the live
    // tick's first observation is the connect-time tip report (rule 11).
    let tip_fact = loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::Tip { height, block_hash } => break (height, block_hash),
            MonitorEvent::Extension(_) | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. } => {}
            other => panic!("no abort on a repoint above the checkpoint, got {other:?}"),
        }
    };
    assert_eq!(
        tip_fact,
        (height(70), derived_hash(0xBB, 70)),
        "the repointed tip is attested in the data path and reported as a fact"
    );
    // A quiet tick ends the stream — never an abort, never a rescan from 0.
    assert!(
        next_monitor_event(&mut events).await.is_none(),
        "the quiet tick ends the stream without facts"
    );
}

/// S2b — blindbit SESSION variant of S2: a repoint AT/BELOW the consumer's
/// session checkpoint (a reorg across the checkpoint) is a LOUD abort: the
/// mandatory resume verification reads the checkpoint height from the
/// backend's own data path and the hash mismatch is a typed failure —
/// never a silent rescan from 0 (D4/D5).
#[tokio::test]
async fn s2b_blindbit_session_reorg_across_checkpoint_is_a_loud_abort() {
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();

    // Session 1 on the AA chain 1..=60; the consumer persists its
    // hash-backed session checkpoint.
    let fixture = BlindbitFixture::start(BlindbitScript::new_chain(60, 0xAA));
    let mut session = blindbit_resume_session(&fixture.url, &wallet, (height(0), genesis))
        .await
        .expect("resume session bound");
    session.startup_sweep().expect("one-shot gate");
    {
        let mut events = session.events().expect("events stream");
        drain_pull_leg(&mut events).await;
    }
    let checkpoint = session.checkpoint();
    assert!(checkpoint.0 > height(0), "hash-backed commits (D-K)");
    drop(session);

    // The instance is re-pointed to the BB chain forking at 30 — BELOW the
    // checkpoint. The checkpoint height is re-landed under a different hash.
    let mut repointed = BlindbitScript::new_chain(70, 0xBB);
    for h in 1..=29u32 {
        repointed.blocks.insert(
            h,
            scenario_matrix::BlindbitBlock {
                hash: derived_hash(0xAA, h),
                full_tweaks: vec![],
                cut_through_tweaks: vec![],
                utxos: Vec::new(),
                filter_elements: Vec::new(),
            },
        );
    }
    let fixture = BlindbitFixture::start(repointed);

    // Mandatory resume verification (D4): the data-path observation of the
    // checkpoint height no longer matches the committed hash.
    let backend = backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client"),
    );
    let mut stream = backend
        .get_block_data_for_range(checkpoint.0..=checkpoint.0, Amount::from_sat(0), false);
    let block = stream.next().await.expect("block data").expect("ok");
    let observed = ObservedBlock {
        height: block.blkheight().to_consensus_u32(),
        hash: block.blkhash(),
    };
    let err = verify_resume(
        &ChainCheckpoint {
            height: checkpoint.0.to_consensus_u32(),
            block_hash: checkpoint.1,
        },
        &observed,
    )
    .expect_err("a reorg across the checkpoint must abort loudly");
    assert!(
        matches!(err, ChainIntegrityError::CheckpointMismatch { .. }),
        "typed loud abort, never a silent rescan from 0, got {err:?}"
    );
}

/// S3b — blindbit SESSION variant of S3: a stale instance serves old-chain
/// residue above the new tip. The monitor reports FACTS only: connect-time
/// `verified_tip` attests the residue tip (the residue is internally
/// consistent — the filter endpoints agree), so the LOUD gate is the
/// consumer's mandatory resume verification cross-checked against the live
/// chain's parent links → `HashContinuityBreak`, scan aborted (D4/D5).
#[tokio::test]
async fn s3b_blindbit_session_stale_residue_refuses_resume() {
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();

    // Consumer checkpoint on the AA chain 1..=50 (deep commits, D-K).
    let fixture = BlindbitFixture::start(BlindbitScript::new_chain(50, 0xAA));
    let mut session = blindbit_resume_session(&fixture.url, &wallet, (height(0), genesis))
        .await
        .expect("resume session bound");
    session.startup_sweep().expect("one-shot gate");
    {
        let mut events = session.events().expect("events stream");
        drain_pull_leg(&mut events).await;
    }
    let checkpoint = session.checkpoint();
    assert_eq!(
        checkpoint.1,
        derived_hash(0xAA, checkpoint.0.to_consensus_u32()),
        "hash-backed commits on the AA chain, got {checkpoint:?}"
    );
    drop(session);
    let cp = checkpoint.0.to_consensus_u32();

    // Stale instance: BB chain tip 70 whose {cp}..=70 — the checkpoint height
    // INCLUDED — are OLD-chain (AA) residue. That inclusion is the trap:
    // the checkpoint hash itself still verifies against the residue.
    let mut stale = BlindbitScript::new_chain(70, 0xBB);
    for h in cp..=70u32 {
        stale.blocks.insert(
            h,
            scenario_matrix::BlindbitBlock {
                hash: derived_hash(0xAA, h), // stale residue
                full_tweaks: vec![],
                cut_through_tweaks: vec![],
                utxos: Vec::new(),
                filter_elements: Vec::new(),
            },
        );
    }
    let fixture = BlindbitFixture::start(stale);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let monitor = backend_blindbit_v1::BlindbitMonitor::connect(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver,
        HashSet::new(),
    )
    .await
    .expect("facts only: connect attests what the data path serves");
    let (tip, hash) = monitor.verified_tip().await.expect("attested tip");
    assert_eq!(
        (tip, hash),
        (height(70), derived_hash(0xAA, 70)),
        "the residue tip is internally consistent: the monitor reports the fact, the consumer verifies"
    );

    // The residue continues the OLD chain: hash verification of the
    // checkpoint height alone PASSES (the trap)…
    let backend = monitor_data_path(&fixture.url);
    let mut stream =
        backend.get_block_data_for_range(height(cp)..=height(cp), Amount::from_sat(0), false);
    let block = stream.next().await.expect("block data").expect("ok");
    let observed = ObservedBlock {
        height: block.blkheight().to_consensus_u32(),
        hash: block.blkhash(),
    };
    assert_eq!(observed.hash, derived_hash(0xAA, cp));
    assert!(
        verify_resume(
            &ChainCheckpoint {
                height: checkpoint.0.to_consensus_u32(),
                block_hash: checkpoint.1,
            },
            &observed,
        )
        .is_ok(),
        "the residue continues the old chain — bare hash verification alone passes"
    );

    // …but the residue contradicts the live chain's own parent links
    // (live chain says the parent of 56 is BB-55): hash continuity breaks,
    // typed error, scan aborted.
    let mut stream =
        backend.get_block_data_for_range(height(55)..=height(58), Amount::from_sat(0), false);
    let mut collected: Vec<(u32, BlockHash)> = Vec::new();
    while let Some(item) = stream.next().await {
        let b = item.expect("block data");
        collected.push((b.blkheight().to_consensus_u32(), b.blkhash()));
    }
    let links: Vec<BlockLink> = collected
        .iter()
        .map(|(h, hash)| BlockLink {
            height: *h,
            hash: *hash,
            parent_hash: derived_hash(0xBB, h - 1),
        })
        .collect();
    assert!(
        matches!(
            validate_chain(&links),
            Err(ChainIntegrityError::HashContinuityBreak { .. })
        ),
        "the residue contradicts the live chain's parent links — loud abort"
    );
}

/// The backend data-path handle used by the `s*b` resume verifications.
fn monitor_data_path(url: &str) -> backend_blindbit_v1::BlindbitBackend {
    backend_blindbit_v1::BlindbitBackend::new(
        backend_blindbit_v1::BlindbitClient::new(url).expect("client"),
    )
}

/// S4b — blindbit SESSION variant of S4 (D-J on the unified surface):
/// empty-but-valid index data grades through the SESSION pull leg's shared
/// [`spdk_core::monitor::ZeroMatchGate`] — the consumer keeps scanning
/// through the warn range, then the hard-fail surfaces as ONE loud
/// `Disconnected(Consistency)` fact and the stream ends; never silently
/// swallowed as "no payments". Shared failure-fact assertion:
/// [`assert_disconnected_fact_then_stream_end`] (backend-parametric).
#[tokio::test]
async fn s4b_blindbit_session_empty_but_valid_is_a_graded_zero_match() {
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();
    let mut script = BlindbitScript::new_chain(400, 0xCC);
    script.empty_but_valid = true;
    let fixture = BlindbitFixture::start(script);

    let mut session = blindbit_resume_session(&fixture.url, &wallet, (height(0), genesis))
        .await
        .expect("resume session bound");
    session.startup_sweep().expect("one-shot gate");
    let mut events = session.events().expect("events stream after sweep");
    // The pull leg sweeps 1..=400 through the shared fold: warn first
    // (the consumer keeps scanning), then hard-fail past the tip-movement
    // limit (144) — mid-sweep, before the mis-configured tail is silently
    // reported empty.
    let err = assert_disconnected_fact_then_stream_end(&mut events).await;
    eprintln!("S4B-DEBUG fact: {err:?}");
    let (index_hits, _) = fixture.flavor_hits();
    eprintln!("S4B-DEBUG index_hits: {}", index_hits.len());
    assert!(
        index_hits.len() < 400,
        "the graded signal aborted the sweep at {} served blocks, never reaching the mis-configured tail",
        index_hits.len()
    );
}

/// S4c — CM-FIX (grok fix-series review 2026-12-27 Major 3): a graded D-J
/// hard-fail on a LIVE-bound session ends the tick. S4b binds
/// `connect_and_resume` with no live source, so the disconnect path was
/// never exercised through Drain's live-leg re-open: after the ONE terminal
/// `Disconnected` fact the stream must end — no `Extension`, no
/// `Confirmed`/`Tip` may follow the disconnect (CONTRACT rule 4).
#[tokio::test]
async fn s4c_blindbit_live_session_dj_hard_fail_ends_the_tick() {
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();
    let mut script = BlindbitScript::new_chain(400, 0xCE);
    script.empty_but_valid = true;
    let fixture = BlindbitFixture::start(script);

    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let mut live = backend_blindbit_v1::BlindbitMonitor::connect_and_resume_with_live(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver,
        HashSet::new(),
        (height(0), genesis),
    )
    .await
    .expect("live resume session bound");
    live.startup_sweep().expect("one-shot gate");
    let mut events = live.events().expect("events stream after sweep");
    // The pull leg sweeps 1..=400 through the shared fold; the D-J gate
    // hard-fails mid-sweep and the tick must end on the fact — the live
    // leg must never open after the disconnect. RAW stream items: the
    // re-opened live leg announces itself with an `Extension` fact, which
    // the fact-skipping [`next_monitor_event`] would silently swallow.
    let err = loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::Disconnected(err) => break err,
            MonitorEvent::Tip { .. } | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. } => {}
            other => panic!("unexpected pre-disconnect event, got {other:?}"),
        }
    };
    assert!(
        matches!(err, ChainError::Consistency { .. }),
        "the graded zero-match hard-fail is a Consistency fact, got {err:?}"
    );
    assert!(
        tokio::time::timeout(LIVE, futures::StreamExt::next(&mut events))
            .await
            .expect("liveness timeout (fixture misbehaved)")
            .is_none(),
        "no RAW stream item may follow the terminal Disconnected fact (CONTRACT rule 4) — the live leg re-opened after the disconnect (grok Major 3)"
    );
    let (index_hits, _) = fixture.flavor_hits();
    assert!(
        index_hits.len() < 400,
        "the graded signal aborted the sweep at {} served blocks, never reaching the mis-configured tail",
        index_hits.len()
    );
}

/// S5b — blindbit SESSION variant of S5 (flavor routing + the unified tick
/// contract, CM-FIX grok F2): EVERY session tick re-attests the tip and
/// re-sweeps the uncommitted window `checkpoint+1..=tip` through the FULL
/// `/tweak-index` (this is what drains the D5-held tail); the WI-7 live tick
/// serves the newly observed blocks as cut-through `/tweaks` deltas folded
/// through the SAME session fold. History never touches cut-through, live
/// deltas never fetch the full index themselves — but the re-attested tip
/// re-sweep does, and the advanced tip is reported as a fact.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: birth bind, held tail, tip re-attestation, same-session confirm, exactly-once; splitting would obscure the tick narrative"
)]
#[tokio::test]
async fn s5b_blindbit_session_flavor_routing_pull_index_live_cut_through() {
    use bitcoin::secp256k1::PublicKey;

    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();
    let tweak_a = PublicKey::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[1u8; 32]).expect("sk"),
    );
    let tweak_b = PublicKey::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[2u8; 32]).expect("sk"),
    );
    let mut script = BlindbitScript::new_chain(10, 0xDD);
    let block = script.blocks.get_mut(&5).expect("block 5");
    block.full_tweaks = vec![tweak_a, tweak_b];
    block.cut_through_tweaks = vec![tweak_a]; // dust-filtered cut-through
    let fixture = BlindbitFixture::start(script);

    // Pure pull session: the resume re-sweep drives the full index only.
    let mut session = blindbit_resume_session(&fixture.url, &wallet, (height(0), genesis))
        .await
        .expect("resume session bound");
    session.startup_sweep().expect("one-shot gate");
    {
        let mut events = session.events().expect("events stream");
        drain_pull_leg(&mut events).await;
    }
    drop(session);
    let (mut index_hits, cut_hits) = fixture.flavor_hits();
    assert_eq!(
        cut_hits,
        Vec::<u32>::new(),
        "history never touches cut-through"
    );
    // The backend fetch stream is `buffered(CONCURRENT_FILTER_REQUESTS)`:
    // hit ORDER is nondeterministic under load — compare as a set.
    index_hits.sort_unstable();
    assert_eq!(
        index_hits,
        (1..=10).collect::<Vec<u32>>(),
        "one full-index hit per swept block, got {index_hits:?}"
    );

    // Live session bound at the tip (pull leg empty), two consumer ticks
    // (D-H): first observation, then a staged chain advance 11..=12.
    // `BindPoint::CaughtUp` is the explicit already-caught-up bind — this
    // scenario tests the live leg, not the birth sweep.
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let mut live = backend_blindbit_v1::BlindbitMonitor::connect_and_bind_with_live(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver,
        HashSet::new(),
        backend_blindbit_v1::BindPoint::CaughtUp,
    )
    .await
    .expect("live session bound at the verified tip");
    live.startup_sweep().expect("one-shot gate");
    {
        let mut events = live.events().expect("events stream");
        drain_pull_leg(&mut events).await; // first tick: the Tip{10} report
    }
    fixture.update(|script| {
        script.tip = 12;
        for h in 11..=12u32 {
            script.blocks.insert(
                h,
                scenario_matrix::BlindbitBlock {
                    hash: derived_hash(0xDD, h),
                    full_tweaks: vec![tweak_a, tweak_b],
                    cut_through_tweaks: vec![tweak_a],
                    utxos: Vec::new(),
                    filter_elements: Vec::new(),
                },
            );
        }
    });
    {
        let mut events = live.events().expect("second tick");
        // CM-FIX: the tick re-attests the tip, so the pull leg
        // re-sweeps the uncommitted window 11..=12 from the session's
        // checkpoint through the FULL index (rule 5), then the live tick
        // folds the cut-through deltas of the same blocks through the SAME
        // session fold and reports the new tip as a fact.
        // CM-FIX (grok fix-series review 2026-12-27, minors): drain through
        // the LIVE tip. The first `Tip` is the pull leg's fact (the
        // re-sweep's last served bundle); the live fold of the same window's
        // cut-through deltas runs after `CaughtUp` and must dedupe against
        // the pull truth (exactly-once, D-I) before the live `Tip` closes
        // the tick.
        let mut tips: Vec<(bitcoin::absolute::Height, bitcoin::BlockHash)> = Vec::new();
        loop {
            match tokio::time::timeout(LIVE, futures::StreamExt::next(&mut events)).await {
                Ok(Some(MonitorEvent::Tip { height, block_hash })) => {
                    tips.push((height, block_hash));
                }
                Ok(Some(
                    MonitorEvent::Extension(_) | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. }
                    // CM-R8: the re-swept window's shallow fold surfaces its
                    // mined fact before the settle drains it Confirmed.
                    | MonitorEvent::Unconfirmed { .. },
                )) => {}
                Ok(Some(other)) => panic!("unexpected event on the live tick, got {other:?}"),
                Ok(None) => break,
                Err(elapsed) => panic!("liveness timeout on the live tick ({elapsed})"),
            }
        }
        assert_eq!(
            tips.as_slice(),
            &[
                (height(12), derived_hash(0xDD, 12)),
                (height(12), derived_hash(0xDD, 12)),
            ],
            "the pull leg's Tip fact AND the live leg's Tip fact both close the tick — the live fold ran and deduped against the pull truth, got {tips:?}"
        );
    }
    let (mut index_hits, mut cut_hits) = fixture.flavor_hits();
    index_hits.sort_unstable();
    cut_hits.sort_unstable();
    assert_eq!(
        cut_hits,
        vec![11, 12],
        "live deltas hit the cut-through endpoint only, got {cut_hits:?}"
    );
    assert_eq!(
        index_hits,
        (1..=12).collect::<Vec<u32>>(),
        "the re-attested tip re-sweeps the uncommitted window (11..=12) through the full index on top of the initial 1..=10 sweep, got {index_hits:?}"
    );
}

/// The blindbit payment fixture shared by the session tail scenarios: a
/// (tweak, output key, utxo JSON) triple whose block tweak derives — through
/// the wallet's own matcher arithmetic — the output key planted in the
/// block's new-utxos filter and served as the block's matched utxo.
fn blindbit_payment(wallet: &Wallet) -> (bitcoin::secp256k1::PublicKey, Vec<u8>, serde_json::Value) {
    use bitcoin::hashes::Hash as _;
    use silentpayments::utils::receiving::calculate_ecdh_shared_secret;

    let secp = Secp256k1::new();
    let tweak_sk = SecretKey::from_slice(&[11u8; 32]).expect("sk");
    let tweak = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &tweak_sk);
    let secret = calculate_ecdh_shared_secret(&tweak, &wallet.b_scan);
    let output_key = wallet
        .sp_receiver
        .generate_output_keys_from_shared_secret(&secret)
        .expect("output keys")
        .into_values()
        .next()
        .expect("one output key");
    let txid = bitcoin::Txid::from_byte_array([0xaa; 32]);
    let script_hex = {
        let mut bytes = vec![0x51u8, 0x20];
        bytes.extend_from_slice(&output_key.serialize());
        hex::encode(bytes)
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

/// S7b — CM-FIX (grok review 2026-12-25 finding 2) acceptance: a
/// resume-from-genesis session sweeps to the tip, the last `<depth` blocks
/// sit held inside the D5 buffer, the chain advances — and the tail
/// CONFIRMS ON THE SAME SESSION at the next live tick, exactly once, with
/// the session checkpoint committing from the fold onto the deepest deep
/// height. Before the fix the session's tip was armed once at bind: the
/// held tail was never re-served and `Confirmed` never arrived.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: held tail, tip re-attestation, same-session confirm, exactly-once, flavor evidence; splitting would obscure the tick narrative"
)]
#[tokio::test]
async fn s7b_blindbit_session_tail_confirms_on_the_same_session() {
    const PAY_HEIGHT: u32 = 18; // 3 deep at tip 20 — held by the D5 gate.
    const TIP: u32 = 20;
    let wallet = wallet();
    let genesis = genesis_block(Network::Regtest).block_hash();
    let (tweak, out_key, mut utxo) = blindbit_payment(&wallet);

    let mut script = BlindbitScript::new_chain(TIP, 0xE0);
    {
        let block = script.blocks.get_mut(&PAY_HEIGHT).expect("pay block");
        block.full_tweaks = vec![tweak];
        block.cut_through_tweaks = vec![tweak];
        block.filter_elements = vec![out_key.clone()];
        utxo["block_height"] = serde_json::json!(PAY_HEIGHT);
        utxo["block_hash"] = serde_json::json!(derived_hash(0xE0, PAY_HEIGHT).to_string());
        block.utxos = vec![utxo];
    }
    let fixture = BlindbitFixture::start(script);

    // Resume-from-genesis session WITH the live leg folded in.
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let mut session = backend_blindbit_v1::BlindbitMonitor::connect_and_bind_with_live(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet.b_scan,
        wallet.sp_receiver,
        HashSet::new(),
        backend_blindbit_v1::BindPoint::Birth(None),
    )
    .await
    .expect("birth session with live leg");
    assert_eq!(
        session.checkpoint(),
        (height(0), genesis),
        "a birth session binds at genesis"
    );
    session.startup_sweep().expect("one-shot gate");

    // Tick 1: the full sweep 1..=20; the payment at 18 sits 3 deep — held,
    // no Confirmed; the checkpoint commits onto the deepest deep height (15).
    let mut events = session.events().expect("events stream");
    while let Some(event) = next_monitor_event(&mut events).await {
        assert!(
            !matches!(event, MonitorEvent::Confirmed(_)),
            "a shallow tail stays held inside the D5 buffer, got {event:?}"
        );
    }
    drop(events);
    assert_eq!(
        session.checkpoint(),
        (height(TIP - 5), derived_hash(0xE0, TIP - 5)),
        "the checkpoint commits onto the deepest deep height only"
    );

    // The chain advances 20 -> 24: the held tail becomes deep.
    fixture.update(|script| {
        script.tip = 24;
        for h in 21..=24u32 {
            script.blocks.insert(
                h,
                scenario_matrix::BlindbitBlock {
                    hash: derived_hash(0xE0, h),
                    full_tweaks: vec![],
                    cut_through_tweaks: vec![],
                    utxos: Vec::new(),
                    filter_elements: Vec::new(),
                },
            );
        }
    });

    // Tick 2: the tip re-attests, the pull leg re-sweeps the uncommitted
    // window 16..=24 through the full index, and the held payment confirms
    // on the SAME session under its own hash — the live leg's cut-through
    // deltas of the same blocks dedupe against it (exactly-once).
    let confirmed: Vec<spdk_core::monitor::OutputEvent>;
    let tip_fact: (bitcoin::absolute::Height, bitcoin::BlockHash);
    {
        let mut confirmed_acc: Vec<spdk_core::monitor::OutputEvent> = Vec::new();
        let mut tips: Vec<(bitcoin::absolute::Height, bitcoin::BlockHash)> = Vec::new();
        let mut events = session.events().expect("second tick");
        // CM-FIX (grok fix-series review 2026-12-27, minors): drain through
        // the LIVE tip — the first `Tip` is the pull leg's fact (the
        // re-sweep of the uncommitted window); the live fold of the same
        // window's cut-through deltas runs after `CaughtUp` and must dedupe
        // against the pull truth (exactly-once) before the live `Tip`
        // closes the tick.
        loop {
            match tokio::time::timeout(LIVE, futures::StreamExt::next(&mut events)).await {
                Ok(Some(MonitorEvent::Confirmed(out))) => confirmed_acc.push(out),
                Ok(Some(MonitorEvent::Tip { height, block_hash })) => {
                    tips.push((height, block_hash));
                }
                Ok(Some(
                    MonitorEvent::Extension(_) | MonitorEvent::CaughtUp | MonitorEvent::Checkpoint { .. }
                    // CM-R8: the re-swept window's shallow fold surfaces its
                    // mined fact before the settle drains it Confirmed.
                    | MonitorEvent::Unconfirmed { .. },
                )) => {}
                Ok(Some(other)) => panic!("unexpected event on the advance tick, got {other:?}"),
                Ok(None) => break,
                Err(elapsed) => panic!(
                    "timed out waiting for the advance tick ({elapsed}); confirmed {confirmed_acc:?}, tips {tips:?}"
                ),
            }
        }
        confirmed = confirmed_acc;
        tip_fact = *tips.last().expect("the advance tick reports its tip fact");
        assert_eq!(
            tips.len(),
            2,
            "the pull leg AND the live leg each report the advanced tip — the live fold ran and deduped against the pull truth, got {tips:?}"
        );
    }
    assert_eq!(
        confirmed.len(),
        1,
        "the held tail confirms exactly once on the SAME session, got {confirmed:?}"
    );
    assert_eq!(
        (confirmed[0].txid, confirmed[0].vout),
        (bitcoin::Txid::from_byte_array([0xaa; 32]), 0),
        "the held payment"
    );
    assert_eq!(
        confirmed[0].block_hash,
        Some(derived_hash(0xE0, PAY_HEIGHT)),
        "confirms under its own hash"
    );
    assert_eq!(
        confirmed[0].confirmation_depth, 6,
        "truthful D5 depth at the fold that releases the hold"
    );
    assert_eq!(
        tip_fact,
        (height(24), derived_hash(0xE0, 24)),
        "the advanced tip is reported as a fact"
    );
    assert_eq!(
        session.checkpoint(),
        (height(19), derived_hash(0xE0, 19)),
        "the session checkpoint commits from the fold onto the deepest deep height"
    );

    // Tick 3 (quiet): exactly-once holds — no second Confirmed, ever.
    {
        let mut events = session.events().expect("third tick");
        while let Some(event) = next_monitor_event(&mut events).await {
            assert!(
                !matches!(event, MonitorEvent::Confirmed(_)),
                "exactly-once across ticks, got {event:?}"
            );
        }
    }
    let (index_hits, cut_hits) = fixture.flavor_hits();
    assert!(
        index_hits.contains(&PAY_HEIGHT),
        "the re-sweep re-served the held tail through the full index"
    );
    assert!(
        cut_hits.contains(&21) && cut_hits.contains(&24),
        "the live leg served the new blocks through cut-through"
    );
}

/// S6b — blindbit SESSION variant of S6: the identity and flavor refusals
/// are the monitor's CONNECT-TIME probe on the unified surface (D4/D6) —
/// a wrong self-reported network, no usable tweak flavor, or a genesis
/// contradiction refuse to scan with typed errors; a matching identity
/// probes clean and the session binds.
#[tokio::test]
async fn s6b_blindbit_session_identity_probe_refusal() {
    let genesis = genesis_block(Network::Regtest).block_hash();

    // (a) matching self-report → connect succeeds, the session binds.
    let wallet_a = wallet();
    let ok = BlindbitScript::new_chain(10, 0xEE);
    let fixture = BlindbitFixture::start(ok);
    let mut session = blindbit_resume_session(&fixture.url, &wallet_a, (height(0), genesis))
        .await
        .expect("matching identity probes clean");
    session.startup_sweep().expect("one-shot gate");
    drop(session);

    // (b) wrong self-reported network → typed refusal, no scan.
    let wallet_b = wallet();
    let mut wrong_net = BlindbitScript::new_chain(10, 0xEE);
    wrong_net.network = "main".to_owned();
    let fixture = BlindbitFixture::start(wrong_net);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let err = backend_blindbit_v1::BlindbitMonitor::connect(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet_b.b_scan,
        wallet_b.sp_receiver,
        HashSet::new(),
    )
    .await
    .expect_err("wrong self-reported network refuses to scan");
    assert!(
        matches!(err, ChainError::Consistency { .. }),
        "typed identity refusal, got {err:?}"
    );

    // (c) no usable tweak flavor → refuse to scan blindly (D6).
    let wallet_c = wallet();
    let mut no_flavor = BlindbitScript::new_chain(10, 0xEE);
    no_flavor.tweaks_full_basic = false;
    no_flavor.tweaks_full_with_dust_filter = false;
    no_flavor.tweaks_cut_through_with_dust_filter = false;
    let fixture = BlindbitFixture::start(no_flavor);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let err = backend_blindbit_v1::BlindbitMonitor::connect(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet_c.b_scan,
        wallet_c.sp_receiver,
        HashSet::new(),
    )
    .await
    .expect_err("no usable flavor refuses to scan");
    assert!(
        matches!(err, ChainError::CapabilityRefused { .. }),
        "typed capability refusal, got {err:?}"
    );

    // (d) genesis contradiction → the block-0 attestation disagrees with
    // the expected chain's genesis → typed refusal.
    let wallet_d = wallet();
    let mut bad_genesis = BlindbitScript::new_chain(10, 0xEE);
    bad_genesis.blocks.insert(
        0,
        scenario_matrix::BlindbitBlock {
            hash: derived_hash(0x11, 0),
            full_tweaks: vec![],
            cut_through_tweaks: vec![],
            utxos: Vec::new(),
            filter_elements: Vec::new(),
        },
    );
    let fixture = BlindbitFixture::start(bad_genesis);
    let client = backend_blindbit_v1::BlindbitClient::new(&fixture.url).expect("client");
    let err = backend_blindbit_v1::BlindbitMonitor::connect(
        client,
        Amount::from_sat(0),
        Network::Regtest,
        wallet_d.b_scan,
        wallet_d.sp_receiver,
        HashSet::new(),
    )
    .await
    .expect_err("genesis contradiction refuses to scan");
    assert!(
        matches!(err, ChainError::Consistency { .. }),
        "typed genesis refusal, got {err:?}"
    );
}

/// S7 — the unified counterpart of legacy S7 (WI-9): the mandatory startup
/// sweep on [`frigate::FrigateMonitor`] delivers the confirmed payment with
/// the block hash of the header path (D3/D4), the D-E `CaughtUp` fact ends
/// the sweep BEFORE the live leg opens (the pull→push leg-switch
/// `Extension` fact, D1), and the stream STAYS OPEN after catch-up. The
/// legacy name said "`then_closes`" — the stream never closes; the rename
/// pins the real behavior. Contract: D1, D2, D3, D-E. ENGINE-level pin:
/// depth-1 sweep-mapping semantics (`with_confirm_depth(1)`) — the consumer
/// facade serves the default depth, so the consumer-facing counterpart of
/// this contract is the events-only migration scenarios (S8, S9, S14c, S17).
#[tokio::test]
async fn s7_startup_sweep_delivers_confirmed_events_then_stays_live() {
    let wallet = wallet();
    let (tweak, payment, outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let script = ElectrumScript::default().with_chain(10);
    let headers = script.headers.clone();
    let hash_at = move |h: u32| headers[&h].block_hash();
    let mut script = script;
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&Secp256k1::new()),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after sweep");

    // Behavioral: the sweep confirms the payment under its OWN block hash
    // from the header path (D3/D4).
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("the sweep emits the payment confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the payment, got {confirmed:?}");
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.block_hash,
        Some(hash_at(5)),
        "block hash from the header path"
    );

    // Facts (D-E): CaughtUp ends the sweep BEFORE the live leg opens.
    let mut caught_up = false;
    loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Extension(_) if caught_up => break,
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Checkpoint { .. } => {}
            other => panic!("unexpected event between sweep and live leg: {other:?}"),
        }
    }
    assert!(caught_up, "CaughtUp precedes the live leg");

    // The stream stays open after catch-up (the live leg waits for pushes) —
    // the legacy S7 name ("then_closes") was stale.
    let quiet =
        tokio::time::timeout(Duration::from_millis(500), futures::StreamExt::next(&mut events))
            .await;
    assert!(
        quiet.is_err(),
        "the stream stays open after catch-up, got {quiet:?}"
    );
}

/// S8 — the unified counterpart of legacy S8 (WI-9), on the consumer-facing
/// events-only path (concrete `ChainMonitor` facade): height-0 (mempool)
/// rows in the silent-payments history are confined to candidates —
/// `Unconfirmed` events (the backend declares `mempool_leg` via the
/// stream's opening `Capabilities` fact), never `Confirmed`, and the sweep
/// still completes. Contract: D2.
#[tokio::test]
async fn s8_height_0_mempool_rows_never_confirm_on_the_monitor() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, _outpoint, _script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let mempool_entry = SpHistoryEntry {
        height: 0,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    };

    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.sp_history = vec![mempool_entry];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    // Consumer-facing path (events-only migration): the concrete
    // `ChainMonitor` facade constructed from a `BackendConfig::Frigate`.
    let mut monitor = spdk_wallet::ChainMonitor::connect(
        wallet.b_scan,
        wallet.sp_receiver,
        Network::Regtest,
        (height(0), genesis_block(Network::Regtest).block_hash()),
        HashSet::new(),
        spdk_wallet::BackendConfig::Frigate(spdk_wallet::FrigateConfig {
            url: fixture.addr.clone(),
            labels: None,
            confirmed_outputs: Vec::new(),
            bitcoind_rpc: None,
            confirm_depth: None,
        }),
    )
    .await
    .expect("facade connect");
    // Events-only API: NO `startup_sweep` call — opening the stream starts
    // the catch-up (the sweep is the stream's first leg).
    let mut events = monitor.events().expect("events stream opens without any sweep call");

    // Consume the whole sweep (up to the pull→push leg switch): mempool
    // rows are candidates, never confirmations. The facade stream opens
    // with the self-describing `Capabilities` fact.
    let mut saw_candidate = false;
    let mut caught_up = false;
    loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::Unconfirmed { .. } => saw_candidate = true,
            MonitorEvent::Confirmed(_) => {
                panic!("height-0 mempool rows must not produce Confirmed events");
            }
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Extension(_) if caught_up => break,
            MonitorEvent::Capabilities(_)
            | MonitorEvent::Extension(_)
            | MonitorEvent::Tip { .. }
            | MonitorEvent::Checkpoint { .. } => {}
            other => panic!("unexpected event during the sweep: {other:?}"),
        }
    }
    assert!(
        saw_candidate,
        "the mempool row is reported as an Unconfirmed candidate (mempool_leg declared)"
    );
    assert!(caught_up, "the sweep still finishes");
}

/// S9 — the unified counterpart of legacy S9 (WI-9), on the consumer-facing
/// events-only path (concrete `ChainMonitor` facade): a subscribe-time sweep
/// failure delivers no scan data — the refusal is ONE terminal
/// `Disconnected(ChainError)` fact and the stream ends (no retry, no
/// partial data; recovery is a NEW `ChainMonitor` from the checkpoint).
/// Contract: D2 + rules 4/8 + D6.
#[tokio::test]
async fn s9_subscribe_time_sweep_failure_is_a_disconnected_fact() {
    let wallet = wallet();
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.fail_subscribe = true;

    let fixture = ElectrumFixture::start(script).await;
    // Consumer-facing path (events-only migration): the concrete
    // `ChainMonitor` facade constructed from a `BackendConfig::Frigate` —
    // no `startup_sweep` call, the stream opens straight into the (failing)
    // catch-up.
    let mut monitor = spdk_wallet::ChainMonitor::connect(
        wallet.b_scan,
        wallet.sp_receiver,
        Network::Regtest,
        (height(0), genesis_block(Network::Regtest).block_hash()),
        HashSet::new(),
        spdk_wallet::BackendConfig::Frigate(spdk_wallet::FrigateConfig {
            url: fixture.addr.clone(),
            labels: None,
            confirmed_outputs: Vec::new(),
            bitcoind_rpc: None,
            confirm_depth: None,
        }),
    )
    .await
    .expect("facade connect");
    let mut events = monitor.events().expect("events stream opens without any sweep call");

    // The FIRST behavioral event is the fact itself: no scan data precedes
    // the refusal (the opening `Capabilities` stream fact is skipped).
    let fact = next_monitor_event(&mut events)
        .await
        .expect("the refusal must surface");
    assert!(
        matches!(fact, MonitorEvent::Disconnected(_)),
        "a refused subscribe delivers no scan data, got {fact:?}"
    );
    assert!(
        next_monitor_event(&mut events).await.is_none(),
        "no events follow the failure fact (rules 4/8)"
    );
}

/// S10 — the unified counterpart of legacy S10 (WI-9): a mid-sweep
/// connection loss on [`frigate::FrigateMonitor`] delivers the block-5
/// `Confirmed`, then ONE `Disconnected` fact ends the stream — block 6 is
/// never confirmed. Facts only; terminality is consumer policy. Contract:
/// D6.
#[tokio::test]
async fn s10_connection_loss_surfaces_as_disconnected_then_closed_stream() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, _outpoint, _script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let script = ElectrumScript::default().with_chain(10);
    let headers = script.headers.clone();
    let hash_at = move |h: u32| headers[&h].block_hash();
    let mut script = script;
    // Two confirmed payments, one in each of blocks 5 and 6; the fixture
    // drops the connection when the header for block 6 is requested.
    script.drop_header_at = Some(6);
    script.sp_history = vec![
        SpHistoryEntry {
            height: 5,
            txid: payment.compute_txid(),
            tweak_key: tweak.public_key(&secp),
        },
        SpHistoryEntry {
            height: 6,
            txid: payment.compute_txid(),
            tweak_key: tweak.public_key(&secp),
        },
    ];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after sweep");

    // Block 5 is delivered before the drop.
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("the sweep emits the block-5 confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for block 5, got {confirmed:?}");
    };
    assert_eq!(
        confirmed.block_hash,
        Some(hash_at(5)),
        "block 5 is delivered before the drop"
    );

    // The drop: a Disconnected fact ends the stream; block 6 is NEVER
    // confirmed.
    loop {
        let event = next_monitor_event(&mut events)
            .await
            .expect("the connection loss must surface as a fact");
        match event {
            MonitorEvent::Disconnected(_) => break,
            MonitorEvent::Confirmed(_) => {
                panic!("the block-6 payment is never confirmed after the drop");
            }
            _ => {}
        }
    }
    assert!(
        next_monitor_event(&mut events).await.is_none(),
        "no events follow the Disconnected fact"
    );
}

/// S11 — the unified counterpart of legacy S11 (WI-9): on
/// [`frigate::FrigateMonitor`], a mempool spender (height-0 row in the
/// script history) is NOT a confirmed spend — only confirmed history rows
/// produce spends. The scenario stops at the pull→push leg switch: the
/// staged rewrite of the history is S13's in-stream re-inspection.
/// Contract: D2 (unconfirmed→confirmed only in the history sweep), D5.
#[tokio::test]
async fn s11_history_rewrite_mempool_spender_is_not_a_confirmed_spend() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);
    let spender_txid = spender.compute_txid();

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();

    // First query: the spender is in the mempool (height 0) → NOT a spend.
    let script = ElectrumScript::default().with_chain(10);
    let mut script = script;
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(spender_txid, bitcoin::consensus::serialize(&spender));
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    script.script_history.insert(
        script_hash.clone(),
        vec![HistoryEntry {
            txid: spender_txid,
            height: 0, // mempool: not a confirmed spend
        }],
    );
    script.rewritten_history.insert(
        script_hash.clone(),
        vec![HistoryEntry {
            txid: spender_txid,
            height: 7, // the staged rewrite — consumed by S13, not here
        }],
    );

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after sweep");

    // The payment confirms from the silent-payments history…
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("the sweep emits the payment confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the payment, got {confirmed:?}");
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);

    // …and the height-0 history row produces NO spend. Stop at the pull→push
    // leg switch (the staged rewrite is S13's re-inspection, not this view).
    let mut caught_up = false;
    loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::CaughtUp => caught_up = true,
            MonitorEvent::Extension(_) if caught_up => break,
            MonitorEvent::Spent(_) => {
                panic!("a height-0 history row is not a confirmed spend");
            }
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Checkpoint { .. } => {}
            other => panic!("unexpected event during the sweep: {other:?}"),
        }
    }
    assert!(caught_up, "the sweep still finishes");
    drop(events);
    assert_eq!(
        fixture.history_queries(),
        1,
        "only the sweep's own pull inspection ran; the mempool row produced no spend"
    );
}

/// S16c — CM-FIX (grok review 2026-12-25 finding 5) acceptance: the D5
/// depth gate applies to the SPEND's own block. The payment at height 5 is
/// already 8 deep against the connect tip 12 and confirms from the connect
/// tip alone (grok F3), but its spender sits in block 12 — the tip itself,
/// 1 conf. `Spent` must NOT reach the consumer while the spend block is
/// shallow, even though the output's `Confirmed` has drained; it releases
/// only once the tip makes block 12 six deep, carrying truthful depth 6
/// under its own hash. Before the fix the spend of the now-confirmed
/// output was emitted immediately with its derivation-time depth 1.
#[expect(
    clippy::too_many_lines,
    reason = "one coherent scenario: deep-output drain at CaughtUp, shallow spend block held, pushed-header release with truthful re-measure"
)]
#[tokio::test]
async fn s16c_deep_output_shallow_spend_held_until_the_spend_block_deepens() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(12);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(
        spender.compute_txid(),
        bitcoin::consensus::serialize(&spender),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    let spend_history = vec![HistoryEntry {
        txid: spender.compute_txid(),
        height: 12,
    }];
    script
        .script_history
        .insert(script_hash.clone(), spend_history.clone());
    // No rewrite staged: the truth is unchanged — the release below comes
    // from the depth gate, not from a re-derivation.
    script.rewritten_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Regtest).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect");
    // DEFAULT depth 6 — the spend-block gate is the point of the scenario.
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // Stream facts first: the pull-leg Extension, the connect-tip Tip (12),
    // then `CaughtUp` — after which the 8-deep payment drains from the
    // connect tip alone (grok F3).
    let mut seen_caught_up = false;
    let confirmed = loop {
        let event = next_stream_event(&mut events).await;
        match event {
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::Unconfirmed { .. } => {}
            MonitorEvent::CaughtUp => seen_caught_up = true,
            MonitorEvent::Confirmed(confirmed) => {
                assert!(
                    seen_caught_up,
                    "the drain follows `CaughtUp`, got {confirmed:?}"
                );
                break confirmed;
            }
            other => panic!("expected stream facts then the drained `Confirmed`, got {other:?}"),
        }
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 8,
        "truthful D5 depth: block 5 at the connect tip 12 is 8 deep"
    );

    // F5: the spender sits in block 12 — the tip itself, 1 conf. The output
    // is confirmed, but the SPEND block is shallow: no `Spent` may flow
    // (stream facts skipped) on a chain that stays quiet at 12.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while gating the shallow spend");
            if !matches!(
                event,
                MonitorEvent::Extension(_)
                    | MonitorEvent::Tip { .. }
                    | MonitorEvent::Checkpoint { .. }
            ) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "F5: a spend whose own block is shallow must be held even after \
         its output confirmed, got {nothing:?}"
    );
    drop(events);

    // The chain grows by pushed headers ONLY (13..=17) — no history
    // rewrite, no scripthash notification. Whenever the observed tip makes
    // block 12 exactly 6 deep (settle or header leg), the gate releases.
    let headers = chain_headers(17);
    let pushed: Vec<(u32, Header)> = (13..=17).map(|h| (h, headers[h as usize - 1])).collect();
    fixture.stage_header_pushes(&pushed);

    let mut events = monitor.events().expect("reconnect events stream");
    let spent = loop {
        match next_stream_event(&mut events).await {
            MonitorEvent::Spent(spent) => break spent,
            MonitorEvent::Extension(_) | MonitorEvent::Tip { .. } | MonitorEvent::CaughtUp => {}
            other => panic!("expected the gated `Spent` once block 12 is 6 deep, got {other:?}"),
        }
    };
    assert_eq!(spent.spent_outpoint, outpoint, "the payment's outpoint");
    assert_eq!(
        spent.confirmation_depth, 6,
        "truthful D5 depth: block 12 at tip 17 is 6 deep"
    );
    assert_eq!(
        spent.block_hash,
        Some(headers[11].block_hash()),
        "the spend anchors under its own block hash"
    );
}

/// S19 — CM-FIX (grok review 2026-12-25 finding 10): the spend-path
/// `get_transaction` (the script-history inspection) follows the SAME N5
/// failure policy as the discovery fold's fetch: a failed fetch is SKIPPED
/// and queued for in-run re-inspection — it does not end the stream as an
/// immediate `FetchFailed`. Same wire call, one policy. Proven here: the
/// spender transaction's first fetch is staged to fail (fixture ordinal 2 —
/// ordinal 1 is the discovery fold's payment fetch); the retry pass
/// re-fetches it, the sweep completes with `CaughtUp`, and the `Spent` fact
/// is delivered. Contract: rules 4/5 (failures are facts, never swallowed —
/// deferral keeps the fact pending, readiness withheld until it drains),
/// N5.
#[tokio::test]
async fn s19_spend_inspection_fetch_failure_defers_and_retries() {
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(log::LevelFilter::Debug));
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, out_script) = fabricate_payment(&wallet.b_scan, &wallet.b_spend);
    let spender = spend_tx(outpoint);
    let spender_txid = spender.compute_txid();

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(10);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    txs.insert(spender_txid, bitcoin::consensus::serialize(&spender));
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    script.script_history.insert(
        script_hash,
        vec![HistoryEntry {
            txid: spender_txid,
            height: 6,
        }],
    );
    // The sweep's wire call order: (1) the payment discovery fetch, (2..=4)
    // the spend-path inspection of the spender — staged to fail through the
    // client's full 3-attempt retry ladder (REQUEST_ATTEMPTS) so the failure
    // surfaces to the caller — then (5) the re-inspection retry, which
    // succeeds. Same wire surface, staged policy-level failure.
    script.fail_tx_get_calls = HashSet::from([2, 3, 4]);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    // The payment confirms from the silent-payments history (fetch ordinal 1
    // succeeded).
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("sweep emits the payment confirmation");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the payment, got {confirmed:?}");
    };
    assert_eq!((confirmed.txid, confirmed.vout), (outpoint.txid, outpoint.vout));

    // CONTRACT (F10): the staged spend-inspection fetch failure does NOT end
    // the stream — the deferred entry re-inspects in-run and the spend is
    // delivered, with `CaughtUp` (readiness) only after it drained.
    let spent = loop {
        let event = next_stream_event(&mut events).await;
        if !matches!(event, MonitorEvent::Checkpoint { .. }) {
            break event;
        }
    };
    let MonitorEvent::Spent(spent) = spent else {
        panic!("expected the deferred spend to be re-inspected and delivered, got {spent:?}");
    };
    assert_eq!(spent.spent_outpoint, outpoint);
    assert_eq!(spent.spent_by, spender_txid);

    let caught = next_stream_event(&mut events).await;
    assert!(
        matches!(caught, MonitorEvent::CaughtUp),
        "the sweep completes with CaughtUp only after the deferred spend drained, got {caught:?}"
    );
}

/// S19b — CM-FIX (grok F10): the spend-path fetch failures count against the
/// SAME cumulative budget as the discovery fold (N5); past it the stream
/// reports its terminal fact instead of deferring forever. Proven here: the
/// script history stages 11 spendable entries whose transactions the fixture
/// never serves — the 11th fetch failure crosses the budget of 10 and the
/// stream ends with a `Disconnected(SweepFailed)` fact. Contract: rules 4/8
/// (facts, terminality is consumer policy), N5.
#[tokio::test]
async fn s19b_spend_path_fetch_budget_exhaustion_is_a_terminal_fact() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, _outpoint, out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);

    let script_hash =
        electrum_streaming_client::ElectrumScriptHash::new(out_script.as_script()).to_string();
    let mut script = ElectrumScript::default().with_chain(10);
    script.sp_history = vec![SpHistoryEntry {
        height: 5,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }];
    script.progress = 1.0;
    // Only the payment tx is served: every spend-path inspection fetch below
    // fails ("no such tx"), 11 of them — past the cumulative budget of 10.
    let mut txs = HashMap::new();
    txs.insert(
        payment.compute_txid(),
        bitcoin::consensus::serialize(&payment),
    );
    script.txs = txs;
    script
        .script_status
        .insert(script_hash.clone(), "11".repeat(32));
    let spend_history: Vec<HistoryEntry> = (0..11)
        .map(|idx| {
            let mut bytes = [0u8; 32];
            bytes[0] = idx;
            HistoryEntry {
                txid: Txid::from_byte_array(bytes),
                height: 6,
            }
        })
        .collect();
    script.script_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        Vec::new(),
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("connect")
    .with_confirm_depth(1);
    monitor
        .startup_sweep()
        .expect("one-shot startup sweep gate");
    let mut events = monitor.events().expect("events stream after startup sweep");

    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("sweep emits the payment confirmation");
    assert!(matches!(confirmed, MonitorEvent::Confirmed(_)));

    let fact = loop {
        let event = next_stream_event(&mut events).await;
        if !matches!(event, MonitorEvent::Checkpoint { .. }) {
            break event;
        }
    };
    assert!(
        matches!(
            &fact,
            MonitorEvent::Disconnected(ChainError::SweepFailed { detail })
                if detail.contains("transaction-fetch failures"),
        ),
        "past the N5 budget the spend path reports its terminal fact, got {fact:?}"
    );
}
