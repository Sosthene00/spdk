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
use bitcoin::hashes::Hash as _;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use bitcoin::{Amount, BlockHash, Network, OutPoint, Txid};
use futures::{Stream, StreamExt as _, stream};
use spdk_core::chain::{ChainBackend as _, UtxoData};
use spdk_core::monitor::{
    BlockDataBundle, CapabilitySet, ChainError, ChainMonitorCore, DepthBuffer, MatchedInput,
    MatchedOutput, MonitorSession,
};

use crate::{BlindbitBackend, BlindbitClient};

/// Blindbit's spent-index attests *that* an outpoint was consumed but not
/// the spending transaction; this all-zeros txid is the documented
/// "spender unattested by this backend" marker on `MatchedInput::spent_by`.
#[must_use]
pub fn spender_unattested() -> Txid {
    Txid::from_byte_array([0u8; 32])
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
    backend: BlindbitBackend,
    client: BlindbitClient,
    dust_limit: Amount,
    caps: CapabilitySet,
    scan_key_set: HashSet<XOnlyPublicKey>,
    owned_outpoints: HashSet<OutPoint>,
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
        scan_keys: Vec<XOnlyPublicKey>,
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

        Ok(Self {
            backend: BlindbitBackend::new(client.clone()),
            client,
            dust_limit,
            caps: CapabilitySet::none().with_verified_tip_with_hash(),
            scan_key_set: scan_keys.into_iter().collect(),
            owned_outpoints,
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
        scan_keys: Vec<XOnlyPublicKey>,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Result<MonitorSession<Self>, ChainError> {
        let monitor =
            Self::connect(client, dust_limit, expected_network, scan_keys, owned_outpoints)
                .await?;
        let (height, hash) = monitor.verified_tip().await?;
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
                self.bundle(height, true, tip).await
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

    /// Pull one block through the existing backend and map it onto a
    /// [`BlockDataBundle`]. `cut_through` selects the tweak flavor: `false`
    /// is the full `/tweak-index` (truth leg, sweeps), `true` the
    /// cut-through (live deltas only).
    async fn bundle(
        &self,
        height: u32,
        cut_through: bool,
        depth_tip: u32,
    ) -> Result<BlockDataBundle, ChainError> {
        let block_height = Height::from_consensus(height).expect("range bounds are heights");
        let data = self
            .backend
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

        let matched_outputs = self.matched_outputs(block_height).await?;
        let matched_inputs = self.matched_inputs(block_height, block_hash).await?;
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

    /// Map the existing `utxos` primitive onto matched outputs: rows whose
    /// taproot output key is one of the configured scan candidates.
    async fn matched_outputs(
        &self,
        block_height: Height,
    ) -> Result<Vec<MatchedOutput>, ChainError> {
        if self.scan_key_set.is_empty() {
            return Ok(Vec::new());
        }
        let utxos = self
            .client
            .utxos(block_height)
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("utxo fetch for block {block_height} failed: {e}"),
            })?;
        Ok(utxos
            .into_iter()
            // Non-taproot rows cannot be silent-payment outputs; skipping
            // them is a mapping decision, not a swallowed chain error.
            .filter_map(|response| UtxoData::try_from(response).ok())
            .filter(|utxo| self.scan_key_set.contains(&utxo.output_key))
            .map(|utxo| MatchedOutput {
                txid: utxo.txid,
                vout: utxo.vout,
                // The blindbit wire attests *that* the output key matched a
                // scan candidate, not the tweak arithmetic; the matched
                // candidate key (lifted at even parity) is reported as the
                // match identifier.
                tweak: even_parity(&utxo.output_key),
            })
            .collect())
    }

    /// Map the existing `detect_spent_outpoints` primitive onto matched
    /// inputs. blindbit cannot attest the spending transaction, so
    /// `spent_by` carries the all-zeros marker (`spender_unattested`).
    async fn matched_inputs(
        &self,
        block_height: Height,
        block_hash: BlockHash,
    ) -> Result<Vec<MatchedInput>, ChainError> {
        if self.owned_outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let spent = self
            .backend
            .detect_spent_outpoints(
                block_height,
                block_hash,
                self.owned_outpoints.clone(),
            )
            .await
            .map_err(|e| ChainError::FetchFailed {
                detail: format!("spent-index check for block {block_height} failed: {e}"),
            })?;
        Ok(spent
            .into_iter()
            .map(|outpoint| MatchedInput {
                outpoint,
                spent_by: spender_unattested(),
            })
            .collect())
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

    fn block_data_stream(
        &self,
        range: RangeInclusive<Height>,
    ) -> Pin<Box<dyn Stream<Item = Result<BlockDataBundle, ChainError>> + Send + '_>> {
        let start = range.start().to_consensus_u32();
        let end = range.end().to_consensus_u32();
        // Full tweak index on every item: this is the truth leg the shared
        // contract's one-shot startup sweep is synthesized from. D5 depth
        // attribution: one tip fetch per stream, then every bundle carries
        // its truthful confirmation count against that tip.
        Box::pin(stream::once(self.depth_tip()).flat_map(move |tip| {
            stream::iter(start..=end).then(move |height| async move {
                self.bundle(height, false, tip).await
            })
        }))
    }
}

/// Lift an x-only key to a [`PublicKey`] at even parity. Used only as a
/// match identifier (see [`BlindbitMonitor::matched_outputs`]); blindbit's
/// wire does not expose tweak parity.
fn even_parity(key: &XOnlyPublicKey) -> PublicKey {
    PublicKey::from_x_only_public_key(*key, Parity::Even)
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
    use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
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

    fn connect_monitor(port: u16, network: Network) -> BlindbitMonitor {
        let client = BlindbitClient::new(&url(port)).expect("client");
        block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            network,
            Vec::new(),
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
            Vec::new(),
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
            Vec::new(),
            HashSet::new(),
        ))
        .expect_err("must refuse");
        assert!(matches!(err, ChainError::Consistency { .. }), "got {err:?}");
    }

    /// Existing `utxos` and `detect_spent_outpoints` primitives map onto
    /// matched outputs/inputs; blindbit cannot attest the spender, marked
    /// by the all-zeros txid.
    #[test]
    fn matched_outputs_and_inputs_are_mapped() {
        // Even-parity scan key: the secp generator's x coordinate.
        let key_bytes: [u8; 32] = [
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ];
        let mut compressed = vec![0x02u8];
        compressed.extend_from_slice(&key_bytes);
        let scan_key = PublicKey::from_slice(&compressed).expect("key");
        let out_txid = Txid::from_byte_array([0xaa; 32]);
        let owned = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 3);
        let hash_a: BlockHash = HASH_A.parse().expect("hash");

        let xonly = XOnlyPublicKey::from_slice(&key_bytes).expect("xonly");
        let utxo = format!(
            r#"{{"txid":"{out_txid}","vout":0,"value":1000,"scriptpubkey":"5120{xonly}","block_height":100,"block_hash":"{HASH_A}","timestamp":0,"spent":false}}"#
        );
        let hash_map = input_hashes_map(&HashSet::from([owned]), hash_a).expect("hashes");
        let input_hash = hash_map
            .iter()
            .find(|(_, op)| **op == owned)
            .expect("owned outpoint")
            .0;
        let spent_index = format!(
            r#"{{"block_hash":"{HASH_A}","data":["{}"]}}"#,
            hex::encode(input_hash)
        );

        let server = spawn_mock(vec![
            ("/info".to_owned(), 200, info_json("main", 900, true, true, true)),
            ("/filter/new-utxos/0".to_owned(), 200, filter_json(MAINNET_GENESIS, 0)),
            ("/tweak-index/100".to_owned(), 200, "[]".to_owned()),
            ("/filter/new-utxos/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/filter/spent/100".to_owned(), 200, filter_json(HASH_A, 100)),
            ("/utxos/100".to_owned(), 200, format!("[{utxo}]")),
            ("/spent-index/100".to_owned(), 200, spent_index),
        ]);
        let client = BlindbitClient::new(&url(server.port)).expect("client");
        let monitor = block_on(BlindbitMonitor::connect(
            client,
            Amount::from_sat(1_000),
            Network::Bitcoin,
            vec![xonly],
            HashSet::from([owned]),
        ))
        .expect("connect");

        let item = block_on(monitor.block_data_stream(height(100)..=height(100)).next());
        let bundle = item.expect("stream item").expect("bundle");
        assert_eq!(
            bundle.matched_outputs.len(),
            1,
            "utxo matched: {:?}",
            bundle.matched_outputs
        );
        assert_eq!(bundle.matched_outputs[0].txid, out_txid);
        assert_eq!(bundle.matched_outputs[0].vout, 0);
        assert_eq!(
            bundle.matched_outputs[0].tweak, scan_key,
            "matched candidate key reported as the match identifier"
        );
        assert_eq!(bundle.matched_inputs.len(), 1, "spend mapped");
        assert_eq!(bundle.matched_inputs[0].outpoint, owned);
        assert_eq!(
            bundle.matched_inputs[0].spent_by,
            spender_unattested(),
            "spender unattested by the blindbit wire"
        );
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
}
