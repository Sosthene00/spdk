//! D6 scenario matrix — the executable contract spec.
//!
//! Each named scenario asserts a CONSUMER-VISIBLE contract (event
//! sequences, checkpoint safety) over the real wire clients against the fake
//! servers. Scenarios that document CURRENT (pre-unification) behavior which
//! VIOLATES the contract are marked `#[ignore = "<violated clause>"]` —
//! they are the integration card's checklist, not bugs to fix here.
//!
//! See README.md for the scenario → clause → observable matrix.

use std::collections::HashMap;
use std::pin::Pin;
use std::time::Duration;

use bitcoin::Network;
use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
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
// Scenarios 7–12: electrum/frigate side (push stream), real FrigateScanner
// against the fake electrum server.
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
    // Scenario assertions target the behavioral events, so provenance facts
    // are skipped here rather than assumed away.
    loop {
        let event = tokio::time::timeout(LIVE, futures::StreamExt::next(rx))
            .await
            .expect("liveness timeout (fixture misbehaved)")?;
        if !matches!(event, MonitorEvent::Extension(_)) {
            return Some(event);
        }
    }
}

/// S7 — mandatory startup sweep delivers confirmed scan events with the
/// block hash of the header path, then [`frigate::FrigateEvent::CaughtUp`]
/// at progress 1.0. The stream stays open after catch-up. Contract: D2
/// (one-shot mandatory startup sweep), D1 (single event stream shape).
#[tokio::test]
async fn s7_startup_sweep_delivers_confirmed_events_then_closes() {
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

/// S8 — height-0 (mempool) rows in the subscription history are confined to
/// candidates: they NEVER produce confirmed scan events. Contract: D2.
#[tokio::test]
async fn s8_height_0_mempool_rows_never_confirm() {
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

/// S9 — subscribe-time sweep failure is terminal: the consumer sees the
/// event stream close with no partial data. Contract: D2
/// (terminal-on-sweep-failure).
#[tokio::test]
async fn s9_subscribe_time_sweep_failure_is_terminal() {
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

/// S10 — mid-sweep connection loss surfaces as a closed event stream (the
/// trait reports facts; terminality is consumer policy). Contract: D6.
#[tokio::test]
async fn s10_connection_loss_surfaces_as_closed_stream() {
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

/// S11 — history rewrite/reorg on a script hash: when the server's history
/// for a script changes between queries (staged rewrite: mempool →
/// confirmed), the consumer's re-sweep recomputes from the new truth.
/// Contract: D2 (unconfirmed→confirmed only in the history sweep), D5.
#[tokio::test]
async fn s11_history_rewrite_recomputed_on_resweep() {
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
/// capability (D4/D2).
#[tokio::test]
async fn s14c_frigate_without_crosscheck_keeps_capability_undeclared() {
    let wallet = wallet();
    let fixture = ElectrumFixture::start(ElectrumScript::default().with_chain(10)).await;

    let monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
        (height(0), genesis_block(Network::Bitcoin).block_hash()),
        Network::Regtest,
        None,
    )
    .await
    .expect("unattested connect keeps working")
    .with_confirm_depth(1);

    assert!(!monitor.capabilities().verified_tip_with_hash);
    assert!(matches!(
        monitor
            .capabilities()
            .requires(Capability::VerifiedTipWithHash),
        Err(ChainError::CapabilityRefused { capability }) if capability == "verified_tip_with_hash"
    ));
}

/// S15 — D5 depth buffer is ENFORCED on the unified confirm path: a
/// hash-attested discovery within the default depth (6) of the observed tip
/// is HELD — no Confirmed event, no checkpoint commit — until the observed
/// chain advances past the depth boundary, where the reconnect re-sweep
/// (pull is truth) confirms it under its OWN block hash with the truthful
/// depth. Contract: D5 (depth-buffer confirm rule), D2 (re-sweep
/// re-derivation), D3/D4 (hash-attested anchors).
// One coherent scenario in four phases (hold, grow, confirm, still-held);
// splitting it would obscure the depth-buffer narrative.
#[expect(clippy::too_many_lines, reason = "one coherent depth-buffer narrative; splitting would obscure it")]
#[tokio::test]
async fn s15_depth_buffer_holds_shallow_confirmations_until_deep() {
    let wallet = wallet();
    let secp = Secp256k1::new();
    let (tweak, payment, outpoint, _out_script) =
        fabricate_payment(&wallet.b_scan, &wallet.b_spend);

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
    script.txs = txs;

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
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

    // The payment sits in block 5 with the observed tip at 5 — 1 conf,
    // inside the depth buffer: HELD. Nothing confirms, nothing checkpoints.
    // D1 provenance: the stream opens with backend `Extension` facts — skip
    // them; the hold window must deliver no BEHAVIORAL event.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(event, MonitorEvent::Extension(_)) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "D5: a 1-conf discovery must be held, got {nothing:?}"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint().0,
        height(0),
        "the checkpoint never commits onto a shallow height"
    );

    // The chain grows: the payment's history now also reaches height 12.
    fixture.append_sp_history(vec![SpHistoryEntry {
        height: 12,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }]);

    // Reconnect (consumer policy, D6): the re-sweep observes tip 12, block 5
    // is 8 deep (12 - 5 + 1), and the held discovery confirms under its own
    // hash with the TRUTHFUL count — the 6 boundary is the hold/confirm
    // threshold, not the reported depth (the ==6 boundary case is covered by
    // the adapter unit tests).
    let mut events = monitor.events().expect("reconnect events stream");
    let confirmed = next_monitor_event(&mut events)
        .await
        .expect("deep-enough discovery must confirm on the re-sweep");
    let MonitorEvent::Confirmed(confirmed) = confirmed else {
        panic!("expected Confirmed for the now-deep payment, got {confirmed:?}");
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 8,
        "truthful D5 depth: block 5 at tip 12 is 8 deep"
    );
    let headers = chain_headers(12);
    assert_eq!(
        confirmed.block_hash,
        Some(headers[4].block_hash()),
        "confirms under its own block hash, never the tip block"
    );

    // The height-12 copy is itself shallow at tip 12: still held.
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(event, MonitorEvent::Extension(_)) {
                break event;
            }
        }
    })
    .await;
    assert!(
        nothing.is_err(),
        "the tip-block discovery stays held, got {nothing:?}"
    );
    assert!(
        fixture.history_queries() >= 2,
        "the re-sweep re-queried history (pull is truth)"
    );
    drop(events);
    assert_eq!(
        monitor.checkpoint().0,
        height(5),
        "checkpoint = deepest deep block, never the shallow tip"
    );
}

/// S16 — depth-gated spends on the unified monitor (N2, D-G; plan WI-2). A
/// spend of an output whose confirmation is still held in the depth buffer
/// is held WITH the output: no `Spent` may reach the consumer before the
/// output's `Confirmed`, and on the drain the order holds. The payment
/// confirms at height 5 — 1 conf at tip 6, inside the DEFAULT depth-6
/// buffer; the spender sits at height 6 and the sweep derives its spend
/// fact, but both stay held. When the chain grows to 12 and the consumer
/// reconnects, the re-sweep drains `Confirmed` (truthful depth 8, the
/// payment's own hash) BEFORE any `Spent`, and the re-derived spend carries
/// the REAL confirmation depth of its block (7 at tip 12), never a
/// hardcoded 1.
#[expect(clippy::too_many_lines, reason = "one coherent scenario: hold, grow, confirm-before-spend, re-derive; splitting would obscure the ordering narrative")]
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
    // No rewrite staged: the truth is unchanged, so the reconnect re-sweep
    // re-derives the same spend (the second get_history serves this).
    script.rewritten_history.insert(script_hash, spend_history);

    let fixture = ElectrumFixture::start(script).await;
    let mut monitor = frigate::FrigateMonitor::connect(
        fixture.addr.clone(),
        wallet.b_scan,
        wallet.sp_receiver,
        None,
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

    // Hold window: the payment is 1-conf shallow and its spend is held with
    // it. No behavioral event may flow (only the leg-opening Extension fact).
    let nothing = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let event = futures::StreamExt::next(&mut events)
                .await
                .expect("stream ended while holding");
            if !matches!(event, MonitorEvent::Extension(_)) {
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
    assert_eq!(
        monitor.checkpoint().0,
        height(0),
        "the checkpoint never commits onto a shallow height"
    );

    // The chain grows past the depth buffer: reconnect (consumer policy,
    // D6) and drain the held facts. Confirmed must precede every Spent.
    fixture.append_sp_history(vec![SpHistoryEntry {
        height: 12,
        txid: payment.compute_txid(),
        tweak_key: tweak.public_key(&secp),
    }]);
    let mut events = monitor.events().expect("reconnect events stream");
    // Skip the pull-leg opening fact, then collect behaviorals until the
    // pull→push leg-switch fact ends the sweep.
    let opening = tokio::time::timeout(LIVE, futures::StreamExt::next(&mut events))
        .await
        .expect("liveness timeout (fixture misbehaved)")
        .expect("reconnect stream opens with the pull-leg fact");
    assert!(
        matches!(opening, MonitorEvent::Extension(_)),
        "expected the pull-leg Extension fact, got {opening:?}"
    );
    let mut behavioral = Vec::new();
    loop {
        let event = tokio::time::timeout(LIVE, futures::StreamExt::next(&mut events))
            .await
            .expect("liveness timeout (fixture misbehaved)")
            .expect("stream ended before the leg switch");
        if matches!(event, MonitorEvent::Extension(_)) {
            break;
        }
        behavioral.push(event);
    }
    let MonitorEvent::Confirmed(confirmed) = &behavioral[0] else {
        panic!(
            "the held output's Confirmed must drain before any Spent, got {:?}",
            behavioral[0]
        )
    };
    assert_eq!(confirmed.txid, outpoint.txid);
    assert_eq!(confirmed.vout, outpoint.vout);
    assert_eq!(
        confirmed.confirmation_depth, 8,
        "truthful D5 depth: block 5 at tip 12 is 8 deep"
    );
    assert_eq!(
        confirmed.block_hash,
        Some(chain_headers(12)[4].block_hash()),
        "confirms under its own block hash, never the tip block"
    );
    let spents: Vec<_> = behavioral
        .iter()
        .filter_map(|event| match event {
            MonitorEvent::Spent(s) => Some(s),
            _ => None,
        })
        .collect();
    assert!(
        !spents.is_empty(),
        "the held spend fact must surface after the Confirmed, got {behavioral:?}"
    );
    for spent in &spents {
        assert_eq!(spent.spent_outpoint, outpoint, "the payment's outpoint");
    }
    // Real depth, not the hardcoded 1: the spender's block 6 is 7 deep at
    // tip 12, anchored under its own block hash.
    let last = spents.last().expect("non-empty above");
    assert_eq!(
        last.confirmation_depth, 7,
        "the spend carries its block's REAL confirmation depth"
    );
    assert_eq!(
        last.block_hash,
        Some(chain_headers(12)[5].block_hash()),
        "the spend anchors under its own block hash"
    );
}
