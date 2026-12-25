//! Shared silent-payment matching stage (WI-6, plan gap 1/gap 3): ONE
//! matching implementation behind `SpScanner` and `LocalScanCore`. Owns the
//! scan-secret derivation ([`output_key_to_secret_map`]), the block-filter
//! match check, the utxo scan and the rolling owned-outpoint input match;
//! callers only feed block data and a backend.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use anyhow::Result;
use bitcoin::secp256k1::{PublicKey, Scalar, SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, TxOut};
use silentpayments::SharedSecret;
use silentpayments::receiving::{Label, Receiver as SpReceiver};
use silentpayments::utils::receiving::{
    calculate_ecdh_shared_secret, generate_script_pubkey_from_output_key,
};

use crate::chain::{BoxedBlockData, ChainBackend, UtxoData};
use crate::scanner::DiscoveredOutput;

/// The shared silent-payment matcher (WI-6): matches block data against the
/// wallet's scan key — outputs via the block's new-utxo filter plus a utxo
/// scan, inputs via the spent filter plus a spent-index probe over the
/// ROLLING set of owned outpoints. Discovered outputs enter the rolling set
/// and spent outputs leave it, so a receive-then-spend inside one sweep is
/// detected. The matcher carries no I/O of its own: it drives the
/// [`ChainBackend`] handed to [`SpMatcher::match_block`].
#[derive(Debug)]
pub struct SpMatcher {
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    /// Interior-mutable so `match_block` can run through `&self` inside
    /// `&self`-borrowed streams; blocks are processed sequentially, the lock
    /// is never contended and never held across an await.
    owned_outpoints: Mutex<HashSet<OutPoint>>,
}

impl SpMatcher {
    #[must_use]
    pub const fn new(
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
    ) -> Self {
        Self {
            b_scan,
            sp_receiver,
            owned_outpoints: Mutex::new(owned_outpoints),
        }
    }

    /// Snapshot of the rolling owned-outpoint set.
    #[must_use]
    pub fn owned_outpoints(&self) -> HashSet<OutPoint> {
        self.owned_outpoints
            .lock()
            .expect("matcher lock poisoned")
            .clone()
    }

    /// Match one block against the wallet: outputs first (filter check, then
    /// the utxo scan), then the rolling input match. Returns the discovered
    /// outputs keyed by outpoint and the set of owned outpoints spent in
    /// this block.
    ///
    /// # Errors
    /// Backend fetch failures and matching failures, with the failing stage
    /// as anyhow context; the monitor core maps them onto closed
    /// [`ChainError`](crate::monitor::ChainError) facts at its boundary.
    pub async fn match_block(
        &self,
        backend: &(impl ChainBackend + ?Sized),
        blockdata: &BoxedBlockData,
    ) -> Result<(HashMap<OutPoint, DiscoveredOutput>, HashSet<OutPoint>)> {
        let outs = self.match_outputs(backend, blockdata).await?;

        {
            let mut owned = self.owned_outpoints.lock().expect("matcher lock poisoned");
            owned.extend(outs.keys().copied());
        }
        let owned = self.owned_outpoints();
        let ins = self.match_inputs(backend, blockdata, &owned).await?;
        {
            let mut owned = self.owned_outpoints.lock().expect("matcher lock poisoned");
            owned.retain(|item| !ins.contains(item));
        }

        Ok((outs, ins))
    }

    /// Outputs: derive the secrets for the block's tweak set, gate on the
    /// block's new-utxo filter (no utxo fetch without a filter match), then
    /// scan the block's utxos through the receiver.
    async fn match_outputs(
        &self,
        backend: &(impl ChainBackend + ?Sized),
        blockdata: &BoxedBlockData,
    ) -> Result<HashMap<OutPoint, DiscoveredOutput>> {
        let mut res = HashMap::new();

        let tweaks = blockdata.tweaks();
        if tweaks.is_empty() {
            return Ok(res);
        }

        let secrets_map = output_key_to_secret_map(&self.b_scan, &self.sp_receiver, tweaks)?;

        let candidate_keys: Vec<XOnlyPublicKey> = secrets_map.keys().copied().collect();

        let matched_outputs = blockdata.check_match_outputs(candidate_keys)?;

        // if match: fetch and scan utxos
        if matched_outputs {
            log::info!("matched outputs on: {}", blockdata.blkheight());
            let found =
                scan_utxos(backend, blockdata.blkheight(), secrets_map, &self.sp_receiver).await?;

            for (label, utxo, tweak) in found {
                let outpoint = OutPoint {
                    txid: utxo.txid,
                    vout: utxo.vout,
                };

                let spk_bytes = generate_script_pubkey_from_output_key(utxo.output_key);
                let script_pubkey = ScriptBuf::from_bytes(spk_bytes.to_vec());

                res.insert(
                    outpoint,
                    DiscoveredOutput {
                        txout: TxOut {
                            value: utxo.value,
                            script_pubkey,
                        },
                        tweak,
                        label,
                    },
                );
            }
        }
        Ok(res)
    }

    /// Inputs: gate on the block's spent filter (no spent-index probe
    /// without a filter match), then ask the backend which of the rolling
    /// owned outpoints it spent.
    async fn match_inputs(
        &self,
        backend: &(impl ChainBackend + ?Sized),
        blockdata: &BoxedBlockData,
        owned_outpoints: &HashSet<OutPoint>,
    ) -> Result<HashSet<OutPoint>> {
        if owned_outpoints.is_empty() {
            return Ok(HashSet::new());
        }

        let matched_inputs = blockdata.check_match_inputs(owned_outpoints)?;

        if matched_inputs {
            // if match: return the set of all outpoints that have been spent this block
            log::info!("matched inputs on: {}", blockdata.blkheight());
            backend
                .detect_spent_outpoints(
                    blockdata.blkheight(),
                    blockdata.blkhash(),
                    owned_outpoints.clone(),
                )
                .await
        } else {
            // no match: return an empty set
            Ok(HashSet::new())
        }
    }
}

async fn scan_utxos(
    backend: &(impl ChainBackend + ?Sized),
    blkheight: bitcoin::absolute::Height,
    secrets_map: HashMap<XOnlyPublicKey, SharedSecret>,
    sp_receiver: &SpReceiver,
) -> Result<Vec<(Option<Label>, UtxoData, Scalar)>> {
    let utxos = backend.utxos(blkheight).await?;

    let mut res: Vec<(Option<Label>, UtxoData, Scalar)> = vec![];

    // group utxos by the txid
    let mut txmap: HashMap<bitcoin::Txid, Vec<UtxoData>> = HashMap::new();
    for utxo in utxos {
        txmap.entry(utxo.txid).or_default().push(utxo);
    }

    for utxos in txmap.into_values() {
        // check if we know the secret to any of the spks
        let mut secret = None;
        for utxo in &utxos {
            if let Some(s) = secrets_map.get(&utxo.output_key) {
                secret = Some(s);
                break;
            }
        }

        // skip this tx if no secret is found
        let Some(secret) = secret else { continue };

        let output_keys: Vec<XOnlyPublicKey> = utxos.iter().map(|utxo| utxo.output_key).collect();

        let ours = sp_receiver.scan_transaction(secret, &output_keys)?;

        for utxo in utxos {
            if utxo.spent {
                continue;
            }

            for (label, map) in &ours {
                if let Some(scalar) = map.get(&utxo.output_key) {
                    res.push((label.clone(), utxo, *scalar));
                    break;
                }
            }
        }
    }

    Ok(res)
}

/// Derive the scan secrets for a block's tweak set: every output key the
/// wallet could own for these tweaks maps to the shared secret that produced
/// it (rayon-parallel when the feature is on).
pub fn output_key_to_secret_map(
    b_scan: &SecretKey,
    sp_receiver: &SpReceiver,
    tweak_data_vec: Vec<PublicKey>,
) -> Result<HashMap<XOnlyPublicKey, SharedSecret>> {
    // if using rayon feature, import the preludes
    #[cfg(feature = "rayon")]
    use rayon::prelude::*;

    // parallel iterator using rayon
    #[cfg(feature = "rayon")]
    let tweak_data_iterator = tweak_data_vec.into_par_iter();

    // regular iterator
    #[cfg(not(feature = "rayon"))]
    let tweak_data_iterator = tweak_data_vec.into_iter();

    let items: Result<Vec<_>> = tweak_data_iterator
        .map(|tweak| {
            let secret = calculate_ecdh_shared_secret(&tweak, b_scan);
            let output_keys = sp_receiver.generate_output_keys_from_shared_secret(&secret)?;

            Ok((secret, output_keys.into_values()))
        })
        .collect();

    let mut res = HashMap::new();
    for (secret, spks) in items? {
        for spk in spks {
            res.insert(spk, secret);
        }
    }
    Ok(res)
}
