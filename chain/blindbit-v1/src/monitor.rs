//! blindbit-v1 mapped onto the unified chain-monitor layer (card G2).
//!
//! Maps the existing pull primitives of this crate onto
//! `spdk_core::monitor::ChainMonitorCore` instead of duplicating them:
//!
//! - the pull core — and therefore every synthesized startup sweep — uses
//!   the **full** tweak index (`/tweak-index`, `with_cutthrough = false`);
//!   cut-through `/tweaks` is reserved for live deltas only
//!   ([`BlindbitMonitor::live_delta_stream`]). Birth/recovery scans on
//!   cut-through silently miss spent outputs (known defect, D2).
//! - per-block pull failures surface as closed [`ChainError`] facts, never
//!   swallowed (D6).
//! - the capability probe refuses to scan blindly when the server serves no
//!   usable tweak flavor; empty-but-valid data is a graded signal (D6).
//! - the tip is backend-verified **with block hash**: `/block-height` alone
//!   is a bare height and never a checkpoint (D4).

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin::absolute::Height;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint, Txid};
use futures::{Stream, StreamExt as _, stream};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::chain::ChainBackend as _;
use spdk_core::monitor::{
    BlockDataBundle, CapabilitySet, ChainError, ChainMonitorCore, DepthBuffer, LocalScanCore,
    MatchedInput, MatchedOutput, MonitorSession, spender_unattested as core_spender_unattested,
};

use crate::{BlindbitBackend, BlindbitClient};

/// Blindbit's spent-index attests *that* an outpoint was consumed but not
/// the spending transaction; this all-zeros txid is the documented
/// "spender unattested by this backend" marker on `MatchedInput::spent_by`.
#[must_use]
pub fn spender_unattested() -> Txid {
    core_spender_unattested()
}

/// Graded empty signal (D6): warn after this many consecutive zero-match
/// blocks.
pub const DEFAULT_EMPTY_WARN_AFTER: u32 = 100;
/// Graded empty signal (D6): hard-fail after this many consecutive
/// zero-match blocks, when the stretch also extends below the tip delta.
pub const DEFAULT_EMPTY_FAIL_AFTER: u32 = 500;
/// Graded empty signal (D6): zero-match blocks within this distance of the
/// tip are exempt from the hard-fail (recent blocks are legitimately empty).
pub const DEFAULT_EMPTY_TIP_DELTA: u32 = 10;

/// The blindbit-v1 backend as a [`ChainMonitorCore`]: pull-shaped truth leg
/// over the full tweak index, with capability probe, backend-verified tip
/// and graded empty signal integrated.
#[derive(Debug)]
pub struct BlindbitMonitor {
    /// WI-6: the pull core is the shared `LocalScanCore` over this crate's
    /// backend — ONE matching implementation (full tweak index, no
    /// cut-through), carrying the rolling owned-outpoint set so newly
    /// created silent-payment outputs are actually discoverable.
    core: LocalScanCore<BlindbitBackend>,
    client: BlindbitClient,
    dust_limit: Amount,
    caps: CapabilitySet,
    /// Provisional tip reported by the capability probe. Used **only** for
    /// the graded empty-signal geometry; a bare height is never a
    /// checkpoint (D4).
    provisional_tip: Height,
    consecutive_empty: AtomicU32,
    empty_warn_after: u32,
    empty_fail_after: u32,
    empty_tip_delta: u32,
}

impl BlindbitMonitor {
    /// Probe the server's capability and chain identity, then connect.
    ///
    /// Refuses to scan blindly (D6) with [`ChainError::CapabilityRefused`]
    /// when the server serves no usable tweak flavor, and with
    /// [`ChainError::Consistency`] when the self-reported network does not
    /// match `expected_network` or the block-0 hash contradicts the
    /// genesis of the expected chain (a genesis probe that the server does
    /// not serve is a warning, not a mismatch fact).
    ///
    /// The resulting monitor declares exactly
    /// [`spdk_core::monitor::Capability::VerifiedTipWithHash`] — no mempool
    /// leg, no push stream; capabilities are never faked.
    pub async fn connect(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<Self, ChainError> {
        let info = client.info().await.map_err(|e| ChainError::ConnectionLost {
            detail: format!("capability probe failed: {e}"),
        })?;

        // Chain identity probe (D4): self-reported network must match.
        if info.network != expected_network {
            return Err(ChainError::Consistency {
                detail: format!(
                    "chain identity mismatch: server reports {:?}, configured {:?}",
                    info.network, expected_network
                ),
            });
        }

        // Refuse to scan blindly (D6): no usable tweak flavor on the server.
        if !(info.tweaks_full_basic
            || info.tweaks_full_with_dust_filter
            || info.tweaks_cut_through_with_dust_filter)
        {
            return Err(ChainError::CapabilityRefused {
                capability: "usable tweak flavor: refuse to scan blindly".to_owned(),
            });
        }

        // Genesis attestation (D4): on a public chain the self-reported
        // network is cross-checked against the block-0 hash when the server
        // serves it; a mismatch refuses to scan.
        let genesis = genesis_block(expected_network).block_hash();
        match client
            .filter_new_utxos(Height::from_consensus(0).map_err(|e| ChainError::Consistency {
                detail: format!("height 0 rejected: {e}"),
            })?)
            .await
        {
            Ok(filter) if filter.block_hash != genesis => {
                return Err(ChainError::Consistency {
                    detail: format!(
                        "genesis mismatch: server block 0 is {}, expected {genesis}",
                        filter.block_hash
                    ),
                });
            }
            Ok(_) => {}
            Err(e) => {
                log::warn!("genesis attestation unavailable (server does not serve block 0): {e}");
            }
        }

        let backend = BlindbitBackend::new(client.clone());
        Ok(Self {
            core: LocalScanCore::new(
                backend,
                b_scan,
                sp_receiver,
                owned_outpoints,
                dust_limit,
                // Full tweak index on the truth leg; cut-through is
                // reserved for live deltas (`live_delta_stream`).
                false,
            ),
            client,
            dust_limit,
            caps: CapabilitySet::none().with_verified_tip_with_hash(),
            provisional_tip: info.height,
            consecutive_empty: AtomicU32::new(0),
            empty_warn_after: DEFAULT_EMPTY_WARN_AFTER,
            empty_fail_after: DEFAULT_EMPTY_FAIL_AFTER,
            empty_tip_delta: DEFAULT_EMPTY_TIP_DELTA,
        })
    }

    /// Builder: override the graded empty-signal thresholds (D6).
    #[must_use]
    pub const fn with_empty_signal_thresholds(
        mut self,
        warn_after: u32,
        fail_after: u32,
        tip_delta: u32,
    ) -> Self {
        self.empty_warn_after = warn_after;
        self.empty_fail_after = fail_after;
        self.empty_tip_delta = tip_delta;
        self
    }

    /// Backend-verified tip `(height, block_hash)` (D4).
    ///
    /// `/block-height` is a bare height — never a checkpoint on its own.
    /// The hash is attested through the backend's own data path (the
    /// per-block filter responses, each carrying its block hash) and
    /// cross-checked for consistency before the pair is returned.
    pub async fn verified_tip(&self) -> Result<(Height, BlockHash), ChainError> {
        let height = self
            .client
            .block_height()
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("tip height fetch failed: {e}"),
            })?;
        let new_utxos = self
            .client
            .filter_new_utxos(height)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("tip hash fetch failed: {e}"),
            })?;
        if new_utxos.block_height != height {
            return Err(ChainError::Consistency {
                detail: format!(
                    "new-utxo filter reports block {} for requested tip {height}",
                    new_utxos.block_height
                ),
            });
        }
        let spent = self
            .client
            .filter_spent(height)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("tip hash cross-check failed: {e}"),
            })?;
        if spent.block_hash != new_utxos.block_hash {
            return Err(ChainError::Consistency {
                detail: format!(
                    "tip hash mismatch between filter endpoints: {} vs {}",
                    new_utxos.block_hash, spent.block_hash
                ),
            });
        }
        Ok((height, new_utxos.block_hash))
    }

    /// Connect, verify the tip and bind a [`MonitorSession`] whose
    /// checkpoint commits on the backend-verified hash (D4). The session is
    /// returned unswept: the consumer runs the one-shot startup sweep over
    /// the remaining range via [`ChainMonitorCore::block_data_stream`]
    /// (full tweak index) before consuming live events.
    pub async fn connect_and_bind(
        client: BlindbitClient,
        dust_limit: Amount,
        expected_network: Network,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let mut monitor = Self::connect(
            client,
            dust_limit,
            expected_network,
            b_scan,
            sp_receiver,
            owned_outpoints,
        )
        .await?;
        let (height, hash) = monitor.verified_tip().await?;
        // The backend-attested tip arms the session's pull leg (D4/D-D).
        monitor.core.set_verified_tip((height, hash));
        Ok(MonitorSession::new(monitor, (height, hash)))
    }

    /// Cut-through stream for **live deltas only** (`/tweaks`).
    ///
    /// The shared contract reserves cut-through for live deltas; history
    /// (birth/recovery/startup sweeps) must go through
    /// [`ChainMonitorCore::block_data_stream`], which always uses the full
    /// `/tweak-index` because cut-through silently misses spent outputs.
    pub fn live_delta_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let start = range.start().to_consensus_u32();
        let end = range.end().to_consensus_u32();
        // D5 depth attribution: one tip fetch per stream, then every bundle
        // carries its truthful confirmation count against that tip.
        Box::pin(stream::once(self.depth_tip()).flat_map(move |tip| {
            stream::iter(start..=end).then(move |height| async move {
                self.live_bundle(height, true, tip).await
            })
        }))
    }

    /// D5 tip for depth attribution: the backend-attested tip when reachable,
    /// otherwise the connect-time self-reported height (logged — a degraded
    /// but still data-path-sourced tip, never a silent guess).
    async fn depth_tip(&self) -> u32 {
        match self.verified_tip().await {
            Ok((height, _)) => height.to_consensus_u32(),
            Err(e) => {
                log::warn!(
                    "attested tip unavailable for D5 depth ({e}); using connect-time self-reported height {}",
                    self.provisional_tip.to_consensus_u32()
                );
                self.provisional_tip.to_consensus_u32()
            }
        }
    }

    /// Pull one LIVE block through the cut-through endpoint and map it onto
    /// a [`BlockDataBundle`]. Matching goes through the shared matcher held
    /// by the local scan core (WI-6) — one matching implementation for the
    /// pull core and the live leg.
    async fn live_bundle(
        &self,
        height: u32,
        cut_through: bool,
        depth_tip: u32,
    ) -> Result<BlockDataBundle, ChainError> {
        let block_height = Height::from_consensus(height).expect("range bounds are heights");
        let data = self
            .core
            .backend()
            .get_block_data_for_range(
                block_height..=block_height,
                self.dust_limit,
                cut_through,
            )
            .next()
            .await
            .ok_or_else(|| ChainError::FetchFailed {
                detail: format!("empty pull stream for block {block_height}"),
            })?
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("block {block_height} pull failed: {e}"),
            })?;
        let block_hash = data.blkhash();
        let tweaks = data.tweaks();

        let (outs, ins) = self
            .core
            .matcher()
            .match_block(self.core.backend(), &data)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("block {block_height} match failed: {e:#}"),
            })?;
        let matched_outputs: Vec<MatchedOutput> = outs
            .into_iter()
            .map(|(outpoint, out)| MatchedOutput {
                txid: outpoint.txid,
                vout: outpoint.vout,
                spend: Some(out),
            })
            .collect();
        let matched_inputs: Vec<MatchedInput> = ins
            .into_iter()
            .map(|outpoint| MatchedInput {
                outpoint,
                spent_by: spender_unattested(),
            })
            .collect();
        self.grade_empty_range(block_height, &matched_outputs, &matched_inputs)?;

        Ok(BlockDataBundle {
            height: block_height,
            block_hash,
            tweaks,
            matched_outputs,
            matched_inputs,
            // D5 depth attribution: the truthful confirmation count of this
            // block against the backend's tip (attested per stream, connect-
            // time self-report as the logged fallback). Height 0 stays 0 —
            // the mempool sentinel never counts a confirmation.
            confirmation_depth: DepthBuffer::new(depth_tip).confirmations(height),
        })
    }

    /// Graded empty signal (D6): zero-match blocks warn first, then
    /// hard-fail once the consecutive empty stretch exceeds the fail
    /// threshold **and** extends more than the tip delta below the
    /// provisional tip (recent blocks near the tip are legitimately empty).
    fn grade_empty_range(
        &self,
        block_height: Height,
        matched_outputs: &[MatchedOutput],
        matched_inputs: &[MatchedInput],
    ) -> Result<(), ChainError> {
        if !matched_outputs.is_empty() || !matched_inputs.is_empty() {
            self.consecutive_empty.store(0, Ordering::Relaxed);
            return Ok(());
        }
        let empty = self.consecutive_empty.fetch_add(1, Ordering::Relaxed) + 1;
        if empty == self.empty_warn_after {
            log::warn!("blindbit monitor: {empty} consecutive zero-match blocks (graded signal)");
        }
        let tip_floor = self
            .provisional_tip
            .to_consensus_u32()
            .saturating_sub(self.empty_tip_delta);
        if empty >= self.empty_fail_after && block_height.to_consensus_u32() < tip_floor {
            return Err(ChainError::Consistency {
                detail: format!(
                    "{empty} consecutive zero-match blocks below the tip delta — refusing to scan blindly"
                ),
            });
        }
        Ok(())
    }
}

impl ChainMonitorCore for BlindbitMonitor {
    fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    fn verified_tip(&self) -> Option<(Height, BlockHash)> {
        self.core.verified_tip()
    }

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        // The pull core is the shared `LocalScanCore` (WI-6): full tweak
        // index, shared matcher, rolling owned-outpoint set. This wrapper
        // only adds the blindbit-specific D5 depth attribution and the
        // graded empty signal.
        let inner = self.core.block_data_stream(range);
        Box::pin(
            stream::once(async move { (self.depth_tip().await, inner) }).flat_map(move |(tip, inner)| {
                inner.then(move |item| async move {
                    match item {
                        Ok(bundle) => {
                            let bundle = BlockDataBundle {
                                confirmation_depth: DepthBuffer::new(tip)
                                    .confirmations(bundle.height.to_consensus_u32()),
                                ..bundle
                            };
                            self.grade_empty_range(
                                bundle.height,
                                &bundle.matched_outputs,
                                &bundle.matched_inputs,
                            )?;
                            Ok(bundle)
                        }
                        Err(fact) => Err(fact),
                    }
                })
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::XOnlyPublicKey;
    use bitcoin::{Amount, BlockHash, Network, OutPoint, Txid};
    use futures::StreamExt as _;
    use spdk_core::monitor::{ChainError, ChainMonitorCore as _};

    use super::{BlindbitMonitor, spender_unattested};
    use crate::BlindbitClient;
    use crate::utils::input_hashes_map;

    /// Drive async client code on a tokio reactor (reqwest requires one);
    /// the mock server side stays plain `std::net`.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(fut)
    }

    const HASH_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const HASH_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const MAINNET_GENESIS: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    /// Minimal mock blindbit server: canned status+JSON per request path
    /// (query stripped), records every requested path. No new dependencies.
    struct MockServer {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
    }

    fn spawn_mock(routes: Vec<(String, u16, String)>) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let route_map: HashMap<String, (u16, String)> = routes
            .into_iter()
            .map(|(path, status, body)| (path, (status, body)))
            .collect();
        let seen = Arc::clone(&requests);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 8192];
                let read = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..read]);
                let request_line = head.lines().next().unwrap_or_default();
                let path = request_line.split_whitespace().nth(1).unwrap_or_default();
                let path = path.split('?').next().unwrap_or_default().to_owned();
                seen.lock().expect("lock").push(path.clone());
                let (status, body) = route_map
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, "{}".to_owned()));
                let reason = if status == 200 { "OK" } else { "Internal Server Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        MockServer { port, requests }
    }

    fn info_json(
        network: &str,
        height: u32,
        full_basic: bool,
        full_dust: bool,
        cut_through: bool,
    ) -> String {
        format!(
            r#"{{"network":"{network}","height":{height},"tweaks_only":false,"tweaks_full_basic":{full_basic},"tweaks_full_with_dust_filter":{full_dust},"tweaks_cut_through_with_dust_filter":{cut_through}}}"#
        )
    }

    fn filter_json(hash: &str, height: u32) -> String {
        format!(
            r#"{{"block_hash":"{hash}","block_height":{height},"data":"00","filter_type":0}}"#
        )
    }

    fn height(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
    }

    fn url(port: u16) -> String {
        format!("http://127.0.0.1:{port}")
    }

    /// Deterministic test scan secret + silentpayments receiver.
    fn test_scan_secret() -> (bitcoin::secp256k1::SecretKey, silentpayments::receiving::Receiver) {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use silentpayments::receiving::{Label, Receiver};
        use silentpayments::{Network as SpNetwork, SpVersion};

        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .unwrap();
        (scan_sk, receiver)
    }

    fn connect_monitor(port: u16, network: Network) -> BlindbitMonitor {
        let client = BlindbitClient::new(&url(port)).expect("client");
        let (scan_sk, receiver) = test_scan_secret();
        block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            network,
            scan_sk,
            receiver,
            HashSet::new(),
        ))
        .expect("connect")
    }

    /// The pull core (and thus the synthesized startup sweep) uses the FULL
    /// tweak index and never the cut-through endpoint (D2).
    #[test]
    fn pull_core_uses_full_tweak_index() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/tweak-index/101".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/new-utxos/101".to_owned(), 200, filter_json(HASH_A, 101)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/101".to_owned(), 200, filter_json(HASH_A, 101)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
            ("/utxos/101".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert_eq!(bundles.len(), 2, "one bundle per block");
        assert!(bundles.iter().all(Result::is_ok), "no facts expected: {bundles:?}");

        let requests = server.requests.lock().expect("lock").clone();
        assert!(
            requests.contains(&"/tweak-index/100".to_owned())
                && requests.contains(&"/tweak-index/101".to_owned()),
            "full index requested per block, got {requests:?}"
        );
        assert!(
            !requests.iter().any(|path| path.starts_with("/tweaks/")),
            "cut-through must not serve the pull core, got {requests:?}"
        );
        assert!(
            !requests.iter().any(|path| path.starts_with("/spent-index/")),
            "no spend probe with no owned outpoints, got {requests:?}"
        );
    }

    /// Refuse to scan blindly when the server serves no usable flavor (D6).
    #[test]
    fn refuses_to_scan_without_usable_flavor() {
        let server = spawn_mock(vec![(
            "/info".to_owned(),
            200,
            info_json("main", 900, false, false, false),
        )]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let err = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            test_scan_secret().0,
            test_scan_secret().1,
            HashSet::new(),
        ))
        .expect_err("must refuse");
        assert!(
            matches!(err, ChainError::CapabilityRefused { .. }),
            "got {err:?}"
        );
        assert_eq!(
            server.requests.lock().expect("lock").len(),
            1,
            "probe only, no scanning"
        );
    }

    /// The tip is verified with a block hash through the backend's own data
    /// path; a bare height alone is never a checkpoint (D4).
    #[test]
    fn verified_tip_attests_block_hash() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_A, 900)),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let tip = block_on(monitor.verified_tip()).expect("verified tip");
        assert_eq!(tip.0, height(900));
        assert_eq!(tip.1.to_string(), HASH_A, "hash attested, not a bare height");

        // Hash mismatch between the two attesting endpoints is a fact.
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":900}"#.to_owned()),
            ("/filter/new-utxos/900".to_owned(), 200, filter_json(HASH_A, 900)),
            ("/filter/spent/900".to_owned(), 200, filter_json(HASH_B, 900)),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let err = block_on(monitor.verified_tip()).expect_err("mismatch must be a fact");
        assert!(matches!(err, ChainError::Consistency { .. }), "got {err:?}");
    }

    /// Per-block pull failures surface as closed [`ChainError`] facts,
    /// never swallowed (D6).
    #[test]
    fn per_block_failure_is_a_chain_error_fact() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 500, "{}".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);
        let item =
            block_on(monitor.block_data_stream(height(100)..=height(100)).next());
        assert!(
            matches!(item, Some(Err(ChainError::FetchFailed { .. }))),
            "got {item:?}"
        );
    }

    /// Empty-but-valid data is graded: hard-fail once the consecutive empty
    /// stretch exceeds the threshold below the tip, exempt within the tip
    /// delta (D6).
    #[test]
    fn graded_empty_signal_hard_fails_below_tip() {
        let mut routes = vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
        ];
        for h in [100u32, 101] {
            routes.push((format!("/tweak-index/{h}"), 200, "[]".to_owned()));
            routes.push((format!("/filter/new-utxos/{h}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/filter/spent/{h}"), 200, filter_json(HASH_A, h)));
            routes.push((format!("/utxos/{h}"), 200, "[]".to_owned()));
        }
        let server = spawn_mock(routes.clone());
        let monitor = connect_monitor(server.port, Network::Bitcoin)
            .with_empty_signal_thresholds(1, 2, 0);

        let items: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert!(
            items[0].is_ok(),
            "first empty block still streams: {items:?}"
        );
        assert!(
            matches!(items[1], Err(ChainError::Consistency { .. })),
            "graded hard-fail once past the threshold below the tip: {items:?}"
        );

        // Within the tip delta the stretch is exempt (recent blocks are
        // legitimately empty).
        let server = spawn_mock(routes.clone());
        let monitor = connect_monitor(server.port, Network::Bitcoin)
            .with_empty_signal_thresholds(1, 2, 900);
        let items: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert!(
            items.iter().all(Result::is_ok),
            "no hard-fail within the tip delta: {items:?}"
        );
    }

    /// Chain-identity probe: a self-reported network that contradicts the
    /// configured one refuses to scan (D4).
    #[test]
    fn chain_identity_mismatch_refuses() {
        let server = spawn_mock(vec![(
            "/info".to_owned(),
            200,
            info_json("test", 900, true, true, true),
        )]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let err = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            test_scan_secret().0,
            test_scan_secret().1,
            HashSet::new(),
        ))
        .expect_err("must refuse");
        assert!(matches!(err, ChainError::Consistency { .. }), "got {err:?}");
    }

    // ---- D5 depth attribution (t_be59f872) ----

    /// D5: the bundle's `confirmation_depth` is the truthful confirmation
    /// count against the backend's verified tip — never the constant-0
    /// reservation. Block 100 at verified tip 105 is exactly 6 deep (the
    /// default D5 depth).
    #[test]
    fn bundle_depth_is_truthful_against_the_verified_tip() {
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":105}"#.to_owned()),
            ("/filter/new-utxos/105".to_owned(), 200, filter_json(HASH_A, 105)),
            ("/filter/spent/105".to_owned(), 200, filter_json(HASH_A, 105)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(100)).collect::<Vec<_>>());
        let bundle = bundles
            .into_iter()
            .next()
            .expect("one bundle")
            .expect("ok bundle");
        assert_eq!(
            bundle.confirmation_depth, 6,
            "block 100 at tip 105 is 6 deep (D5), got {}",
            bundle.confirmation_depth
        );
        assert!(
            server
                .requests
                .lock()
                .expect("lock")
                .iter()
                .any(|path| path == "/block-height"),
            "depth comes from the attested tip surface"
        );
    }

    /// A shallow block reports its PARTIAL depth (below the D5 default of 6
    /// it is not confirmed), and height 0 stays the mempool sentinel (0).
    #[test]
    fn shallow_bundle_reports_partial_depth() {
        // Verified tip 102: block 100 is 3 deep — not yet confirmed.
        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/block-height".to_owned(), 200, r#"{"block_height":102}"#.to_owned()),
            ("/filter/new-utxos/102".to_owned(), 200, filter_json(HASH_A, 102)),
            ("/filter/spent/102".to_owned(), 200, filter_json(HASH_A, 102)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/utxos/100".to_owned(), 200, "[]".to_owned()),
        ]);
        let monitor = connect_monitor(server.port, Network::Bitcoin);

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(100)).collect::<Vec<_>>());
        let bundle = bundles
            .into_iter()
            .next()
            .expect("one bundle")
            .expect("ok bundle");
        assert_eq!(
            bundle.confirmation_depth, 3,
            "3 confirmations at tip 102, got {}",
            bundle.confirmation_depth
        );
    }
    // ---- WI-6 (CM6): /utxos and /spent-index only on filter-matched blocks ----

    /// BIP-158 GCS over `items` keyed by `block_hash` (`M=784_931`, `P=19` — the
    /// `BlockFilter` parameters), hex-encoded for the mock filter `data` field.
    fn gcs_filter_hex(block_hash: &BlockHash, items: &[Vec<u8>]) -> String {
        use bitcoin::bip158::GcsFilterWriter;

        let hash = block_hash.to_byte_array();
        let k0 = u64::from_le_bytes(hash[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(hash[8..16].try_into().expect("8 bytes"));
        let mut content = Vec::new();
        {
            let mut writer = GcsFilterWriter::new(&mut content, k0, k1, 784_931, 19);
            for item in items {
                writer.add_element(item);
            }
            writer.finish().expect("gcs encode");
        }
        hex::encode(content)
    }

    fn filter_json_data(hash: &str, height: u32, data: &str) -> String {
        format!(
            r#"{{"block_hash":"{hash}","block_height":{height},"data":"{data}","filter_type":0}}"#
        )
    }

    /// Mock routes for a two-block stretch: block 100 carries NO tweaks (its
    /// filters cannot match), block 101 carries one tweak whose derived
    /// candidate keys are planted in the new-utxo filter, and the owned
    /// outpoint hash in the spent filter.
    fn filter_gated_routes(
        output_key: XOnlyPublicKey,
        tweak: &str,
        owned_input_hash: &[u8],
    ) -> Vec<(String, u16, String)> {
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let out_txid = Txid::from_byte_array([0xaa; 32]);
        let utxo = format!(
            r#"{{"txid":"{out_txid}","vout":0,"value":1000,"scriptpubkey":"5120{output_key}","block_height":101,"block_hash":"{HASH_A}","timestamp":0,"spent":false}}"#
        );
        let new_utxo_data = gcs_filter_hex(&hash_a, &[output_key.serialize().to_vec()]);
        let spent_data = gcs_filter_hex(&hash_a, &[owned_input_hash.to_vec()]);
        vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/tweak-index/101".to_owned(), 200, format!("[\"{tweak}\"]")),
            ("/filter/new-utxos/101".to_owned(), 200, filter_json_data(HASH_A, 101, &new_utxo_data)),
            ("/filter/spent/101".to_owned(), 200, filter_json_data(HASH_A, 101, &spent_data)),
            ("/utxos/101".to_owned(), 200, format!("[{utxo}]")),
            (
                "/spent-index/101".to_owned(),
                200,
                format!(
                    r#"{{"block_hash":"{HASH_A}","data":["{}"]}}"#,
                    hex::encode(owned_input_hash)
                ),
            ),
        ]
    }

    /// WI-6 acceptance: `/utxos` and `/spent-index` are fetched only on
    /// filter-matched blocks (the shared matcher gates on the block filters),
    /// and a matched output carries REAL spend material (no fixed scan-key
    /// set: newly created silent-payment outputs are discoverable).
    #[test]
    fn utxos_and_spent_index_fetched_only_on_filter_matched_blocks() {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use silentpayments::receiving::{Label, Receiver};
        use silentpayments::utils::receiving::calculate_ecdh_shared_secret;
        use silentpayments::{Network as SpNetwork, SpVersion};

        let secp = Secp256k1::signing_only();
        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let receiver = Receiver::new(
            SpVersion::ZERO,
            scan_sk.public_key(&secp),
            spend_sk.public_key(&secp),
            Label::new(scan_sk, 0),
            SpNetwork::Testnet,
        )
        .unwrap();

        let tweak_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
        let tweak = tweak_sk.public_key(&secp);
        let secret = calculate_ecdh_shared_secret(&tweak, &scan_sk);
        let output_key = receiver
            .generate_output_keys_from_shared_secret(&secret)
            .expect("output keys")
            .into_values()
            .next()
            .expect("one output key");

        let owned = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 3);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");
        let owned_input_hash = *input_hashes_map(&HashSet::from([owned]), hash_a)
            .expect("hashes")
            .keys()
            .next()
            .expect("one hash");

        let server = spawn_mock(filter_gated_routes(
            output_key,
            &tweak.to_string(),
            &owned_input_hash,
        ));
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let monitor = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            scan_sk,
            receiver,
            HashSet::from([owned]),
        ))
        .expect("connect");

        let bundles: Vec<_> =
            block_on(monitor.block_data_stream(height(100)..=height(101)).collect::<Vec<_>>());
        assert_eq!(bundles.len(), 2, "one bundle per block: {bundles:?}");
        let bundle_100 = bundles[0].as_ref().expect("block 100 bundle ok");
        let bundle_101 = bundles[1].as_ref().expect("block 101 bundle ok");

        assert!(
            bundle_100.matched_outputs.is_empty() && bundle_100.matched_inputs.is_empty(),
            "no tweaks and no spend filter match on block 100: {bundle_100:?}"
        );
        assert_eq!(bundle_101.matched_outputs.len(), 1, "{bundle_101:?}");
        let matched = &bundle_101.matched_outputs[0];
        assert_eq!((matched.txid, matched.vout), (Txid::from_byte_array([0xaa; 32]), 0));
        let spend = matched
            .spend
            .as_ref()
            .expect("the shared matcher restores real spend material");
        assert_eq!(spend.txout.value, Amount::from_sat(1000));
        let expected_spk: Vec<u8> = [0x51u8, 0x20]
            .into_iter()
            .chain(output_key.serialize())
            .collect();
        assert_eq!(
            spend.txout.script_pubkey.as_bytes(),
            expected_spk,
            "p2tr script of the matched output key"
        );
        assert_eq!(bundle_101.matched_inputs.len(), 1, "{bundle_101:?}");
        assert_eq!(bundle_101.matched_inputs[0].outpoint, owned);
        assert_eq!(bundle_101.matched_inputs[0].spent_by, spender_unattested());

        let requests = server.requests.lock().expect("lock");
        assert!(requests.contains(&"/utxos/101".to_owned()), "{requests:?}");
        assert!(requests.contains(&"/spent-index/101".to_owned()), "{requests:?}");
        assert!(
            !requests.contains(&"/utxos/100".to_owned()),
            "/utxos only on filter-matched blocks, got {requests:?}"
        );
        assert!(
            !requests.contains(&"/spent-index/100".to_owned()),
            "/spent-index only on filter-matched blocks, got {requests:?}"
        );
    }
}
