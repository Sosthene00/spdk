use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::Result;
use bitcoin::absolute::Height;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, OutPoint};
use futures::channel::mpsc::{Receiver, Sender, channel};
use futures::{SinkExt as _, Stream, StreamExt as _, pin_mut};
use log::{info, warn};
use silentpayments::receiving::Receiver as SpReceiver;
use spdk_core::chain::{BoxedBlockData, BoxedChainBackend};
use spdk_core::scanner::{ScanResult, SpMatcher};
// D-B: SpScanner still drives the deprecated Scanner trait until Dana
// migrates to the monitor surface.
#[expect(deprecated)]
use spdk_core::scanner::Scanner;
use tokio::task;

const BUFFER_SIZE: usize = 1000;

/// The local silent-payment scanner (WI-6): a thin driver over the shared
/// [`SpMatcher`] — ONE matching implementation, shared with the monitor
/// core (`spdk_core::monitor::LocalScanCore`).
pub struct SpScanner {
    backend: BoxedChainBackend,
    matcher: SpMatcher,
    dust_limit: Amount,
    with_cutthrough: bool,
    keep_scanning: &'static AtomicBool,
}

impl SpScanner {
    pub fn new(
        backend: BoxedChainBackend,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        owned_outpoints: HashSet<OutPoint>,
        dust_limit: Amount,
        with_cutthrough: bool,
        keep_scanning: &'static AtomicBool,
    ) -> Self {
        Self {
            backend,
            matcher: SpMatcher::new(b_scan, sp_receiver, owned_outpoints),
            dust_limit,
            with_cutthrough,
            keep_scanning,
        }
    }
}

// D-B: implementing the deprecated trait warns too; SpScanner is kept
// until Dana migrates to the monitor surface.
#[expect(deprecated)]
impl Scanner for SpScanner {
    fn scan_blocks(self, range: RangeInclusive<Height>) -> Receiver<Result<ScanResult>> {
        info!(
            "start: {} end: {}",
            range.start().to_consensus_u32(),
            range.end().to_consensus_u32(),
        );
        let start_time: Instant = Instant::now();

        let (tx, rx) = channel(BUFFER_SIZE);

        let dust_limit = self.dust_limit;
        let with_cutthrough = self.with_cutthrough;

        // get block data stream
        let block_data_stream = self
            .backend
            .get_block_data_for_range(range, dust_limit, with_cutthrough);

        let backend = self.backend;
        let matcher = self.matcher;

        let keep_scanning = self.keep_scanning;

        task::spawn(async move {
            let mut tx = tx;
            match process_block_data_stream(
                block_data_stream,
                backend,
                // A clone goes to the processing loop; the original stays
                // here to surface a premature end as an error item.
                tx.clone(),
                matcher,
                keep_scanning,
            )
            .await
            {
                Ok(()) => info!(
                    "Blindbit scan complete in {} seconds",
                    start_time.elapsed().as_secs()
                ),
                Err(e) => {
                    warn!(
                        "scan FAILED, aborted at first per-block error \
                         (fail-fast; checkpointed blocks resume on the next scan tick): {e:#}"
                    );
                    // Surface the failure to the consumer: a scan that did
                    // not complete must never look like a successful empty
                    // scan ("complete, 0 tweaks processed").
                    let _ = tx.send(Err(e)).await;
                }
            }
        });

        rx
    }
}

async fn process_block_data_stream(
    block_data_stream: impl Stream<Item = Result<BoxedBlockData>>,
    backend: BoxedChainBackend,
    mut tx: Sender<Result<ScanResult>>,
    matcher: SpMatcher,
    keep_scanning: &AtomicBool,
) -> Result<()> {
    pin_mut!(block_data_stream);

    let mut tweak_count = 0;
    let mut block_count = 0;

    while let Some(blockdata) = block_data_stream.next().await {
        // if interrupt requested: stop scanning and return
        if !keep_scanning.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }

        // Fail-fast (t_e93f85c2 fix step 4): any per-block fetch error aborts
        // the scan immediately with that error — a range scan must never
        // report success while any block in the range was not fetched and
        // processed. Blocks already emitted act as the checkpoint; the next
        // scan tick resumes from there.
        let blockdata = blockdata?;
        let blkhash = blockdata.blkhash();
        let blkheight = blockdata.blkheight();

        tweak_count += blockdata.tweaks().len();
        block_count += 1;

        let (discovered_outputs, discovered_inputs) =
            matcher.match_block(&*backend, &blockdata).await?;

        tx.send(Ok(ScanResult {
            blkheight,
            blkhash,
            discovered_inputs,
            discovered_outputs,
        }))
        .await?;
    }

    info!("Total number of tweaks processed: {tweak_count}");
    info!("Total number of blocks processed: {block_count}");

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;

    use anyhow::anyhow;
    use bitcoin::BlockHash;
    use futures::stream;
    use spdk_core::chain::ChainBackend;
    use spdk_core::scanner::SpMatcher;

    use super::*;

    static KEEP_SCANNING: AtomicBool = AtomicBool::new(true);

    /// Backend whose range-fetch contract is never reached: the test stream
    /// errors on its first item, before any backend call could happen.
    struct NeverBackend;

    #[async_trait::async_trait]
    impl ChainBackend for NeverBackend {
        fn get_block_data_for_range(
            &self,
            _range: RangeInclusive<Height>,
            _dust_limit: Amount,
            _with_cutthrough: bool,
        ) -> Pin<Box<dyn Stream<Item = Result<BoxedBlockData>> + Send>> {
            unimplemented!("first stream item errors before any backend use")
        }

        async fn detect_spent_outpoints(
            &self,
            _block_height: Height,
            _block_hash: BlockHash,
            _outpoints: HashSet<OutPoint>,
        ) -> Result<HashSet<OutPoint>> {
            unimplemented!("first stream item errors before any backend use")
        }

        async fn utxos(&self, _block_height: Height) -> Result<Vec<spdk_core::chain::UtxoData>> {
            unimplemented!("first stream item errors before any backend use")
        }
    }

    /// Fix step 4 (`t_e93f85c2`): fail-fast — the first per-block error aborts
    /// the scan and is returned as the scan's error, never swallowed into an
    /// empty success.
    #[tokio::test]
    async fn first_per_block_error_aborts_the_scan_with_that_error() {
        let (tx, mut rx) = channel(BUFFER_SIZE);
        let backend: BoxedChainBackend = Box::new(NeverBackend);

        let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let client = spdk_wallet::client::SpClient::new(
            scan_sk,
            spdk_wallet::client::SpendKey::Secret(spend_sk),
            bitcoin::Network::Bitcoin,
        )
        .unwrap();

        let failing_stream = stream::iter(vec![
            Err(anyhow!("boom: block 1 unavailable")) as Result<BoxedBlockData>
        ]);

        let matcher = SpMatcher::new(scan_sk, client.receiver(), HashSet::new());

        let res = process_block_data_stream(
            failing_stream,
            backend,
            tx,
            matcher,
            &KEEP_SCANNING,
        )
        .await;

        let err = res.expect_err("fail-fast: the per-block error must abort the scan");
        assert!(
            format!("{err:#}").contains("boom: block 1 unavailable"),
            "the scan error must carry the underlying per-block error, got: {err:#}"
        );
        assert!(
            rx.next().await.is_none(),
            "no results may be emitted after the abort"
        );
    }
}
