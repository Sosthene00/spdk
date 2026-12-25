use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::client::{FrigateClient, FrigateWorker};
use bitcoin::absolute::Height;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid, XOnlyPublicKey};
use electrum_streaming_client::notification::{
    HeaderNotification, Notification, ScriptHashNotification, SpNotification,
};
use electrum_streaming_client::{ElectrumScriptHash, Event, request};
use futures::{Stream, StreamExt as _};
use log::{debug, error, info, warn};
use silentpayments::receiving::Receiver as SpReceiver;
use silentpayments::utils::receiving::{
    calculate_ecdh_shared_secret, generate_script_pubkey_from_output_key,
};
use spdk_core::scanner::{DiscoveredOutput, ScanResult};

/// Events the run loop has produced, drained by the stream's `poll_next`.
/// One poll of the run loop can enqueue a whole history sweep; `poll_next`
/// yields one event at a time after that.
type EventQueue = Arc<Mutex<VecDeque<FrigateEvent>>>;

/// Cumulative transaction-fetch failures (counted after each call's request
/// retries were exhausted; NOT reset by successful fetches) tolerated before
/// the connection is treated as broken and the worker stops. Total rather
/// than consecutive: a server that fails intermittently would otherwise
/// never cross the budget while silently dropping outputs (F-rev1214).
const MAX_TX_FETCH_FAILURES: u32 = 10;

/// Events from a [`FrigateScanner`] worker.
///
/// Historical results arrive before the first [`FrigateEvent::CaughtUp`]. Later events are the
/// current phase: new blocks, mempool transactions, tip changes, and spends. The worker does not
/// retract a confirmed output whose block is later reorged.
#[deprecated(
    note = "superseded by the unified monitor surface: see MIGRATION.md (D-B: kept until Dana migrates)"
)]
#[derive(Debug)]
pub enum FrigateEvent {
    /// Owned outputs confirmed in a block.
    Confirmed(ScanResult),
    /// Owned outputs seen in the mempool. A later [`FrigateEvent::Confirmed`] reports confirmation.
    Unconfirmed {
        txid: Txid,
        discovered_outputs: HashMap<OutPoint, DiscoveredOutput>,
    },
    /// The historical scan has reached progress `1.0`. Emitted once.
    CaughtUp,
    /// The chain tip. A same-height notice with a different hash is a reorg of the tip block.
    Tip { height: Height, hash: BlockHash },
    /// Outpoints spent in a confirmed transaction.
    Spent(HashSet<OutPoint>),
    /// The connection ended. No further events follow.
    Disconnected(String),
}

/// The running subscription: the run loop and the electrum socket driver,
/// polled together — no spawned task anywhere. Dropping the stream drops
/// both futures and closes the connection.
#[must_use = "dropping the stream closes the frigate connection"]
pub struct FrigateStream {
    driver: FrigateWorker,
    /// Set once `driver` returns. A completed future must not be polled again.
    driver_done: bool,
    run: Pin<Box<dyn Future<Output = ()> + Send>>,
    queue: EventQueue,
    ended: bool,
}

impl Stream for FrigateStream {
    type Item = FrigateEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrigateEvent>> {
        let this = self.get_mut();
        loop {
            if let Some(event) = this.queue.lock().unwrap().pop_front() {
                return Poll::Ready(Some(event));
            }
            if this.ended {
                return Poll::Ready(None);
            }
            // The driver must be polled for requests and notifications to
            // make progress; the run loop awaits both. Idle poll is cheap
            // (returns Pending off the socket). A finished driver is not
            // polled again: the run loop observes the event-stream end.
            if !this.driver_done
                && let Poll::Ready(result) = this.driver.as_mut().poll(cx)
            {
                debug!("electrum driver finished: {result:?}");
                this.driver_done = true;
            }
            match this.run.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    // The wrapper queues `Disconnected` before returning.
                    debug!("frigate run loop ended");
                    this.ended = true;
                }
                Poll::Pending => {
                    // The run loop may have queued a request after the driver
                    // poll above. Poll once more so that request is written
                    // before we yield; if the socket closed on that poll, give
                    // the run loop another turn to observe it.
                    if !this.driver_done
                        && let Poll::Ready(result) = this.driver.as_mut().poll(cx)
                    {
                        debug!("electrum driver finished: {result:?}");
                        this.driver_done = true;
                        continue;
                    }
                    // Events are queued before the run loop awaits the next
                    // notification. Yield them on this poll; the socket will
                    // not wake us just because the queue is non-empty.
                    if !this.queue.lock().unwrap().is_empty() {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

struct Watch {
    tracked_scripts: HashMap<ElectrumScriptHash, HashSet<OutPoint>>,
    inspected_txids: HashMap<ElectrumScriptHash, HashSet<Txid>>,
    unconfirmed: HashMap<Txid, HashMap<OutPoint, DiscoveredOutput>>,
    /// Transactions whose fetch was skipped below the failure budget, queued
    /// for in-run re-request (F-rev1214): a skip must not be final.
    retry_fetches: HashMap<Txid, PendingFetch>,
    caught_up: bool,
}

/// A queued re-fetch: a `get_transaction` skipped below the failure budget
/// (see [`FrigateScanner::discover`]), kept so the fetch is retried in-run
/// instead of dropping the transaction silently. `confirmed` is the leg the
/// entry came from: `Some(height)` re-emits `Confirmed` once fetched,
/// `None` re-emits `Unconfirmed`.
struct PendingFetch {
    tweak: PublicKey,
    confirmed: Option<u32>,
}

#[deprecated(
    note = "superseded by the unified monitor surface: see MIGRATION.md (D-B: kept until Dana migrates)"
)]
pub struct FrigateScanner {
    client: FrigateClient,
    b_scan: SecretKey,
    sp_receiver: SpReceiver,
    labels: Option<Vec<u32>>,
    /// Outputs of earlier runs of this wallet (script → outpoints). Re-subscribed on `start`,
    /// so spend monitoring survives a restart: the Frigate protocol re-delivers silent payment
    /// history only from the requested start height, so without this, outputs confirmed before
    /// the checkpoint would never be watched for spends again.
    previous_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
    tip_height: Height,
    tip_hash: BlockHash,
    /// Taken by [`FrigateScanner::start`]. Behind a `Mutex` so the scanner
    /// stays `Sync`: the run loop holds `&self` across `.await`.
    driver: Mutex<Option<FrigateWorker>>,
}

impl FrigateScanner {
    pub async fn new(
        host_url: String,
        b_scan: SecretKey,
        sp_receiver: SpReceiver,
        labels: Option<Vec<u32>>,
        previous_outputs: HashMap<ScriptBuf, HashSet<OutPoint>>,
    ) -> anyhow::Result<Self> {
        let mut client = FrigateClient::connect(&host_url, None).await?;
        let mut driver = client
            .take_worker()
            .expect("fresh FrigateClient always holds its worker");
        // `block_height` subscribes and waits for the response; the socket is
        // only serviced while `driver` is polled.
        let (tip_height, tip_hash) =
            FrigateClient::drive_worker(&mut driver, client.block_height())
                .await
                .map_err(|err| {
                    anyhow::anyhow!("electrum connection ended before the tip was fetched: {err}")
                })??;
        Ok(Self {
            client,
            driver: Mutex::new(Some(driver)),
            b_scan,
            sp_receiver,
            labels,
            previous_outputs,
            tip_height,
            tip_hash,
        })
    }

    /// Subscribe from `from` and return the event stream.
    ///
    /// Polling the stream drives the electrum socket; nothing runs in the
    /// background. Dropping it closes the connection. The first events are the
    /// current tip and historical matches. [`FrigateEvent::CaughtUp`] marks the
    /// end of history. Later events are live blocks, mempool, tip changes, and
    /// spends.
    ///
    /// The outputs of earlier runs (passed to [`FrigateScanner::new`]) are re-subscribed right
    /// after the silent payment subscribe, and their history is swept once: the Frigate protocol
    /// reports a script's pre-existing history only in the subscribe response and does not
    /// re-notify it, so this is the only chance to detect spends that happened while the wallet
    /// was offline. They surface as [`FrigateEvent::Spent`].
    ///
    /// On [`FrigateEvent::Disconnected`] the consumer may rebuild a scanner (passing its
    /// persisted outputs as `previous_outputs`) and `start` again from its checkpoint height:
    /// history from there is re-delivered, and consumers should treat confirmed outpoints as
    /// idempotent.
    ///
    /// The socket is not read between this call returning and the stream being polled.
    /// [`FrigateScanner::new`] has already subscribed to headers, so poll promptly.
    pub fn start(self, from: Height) -> FrigateStream {
        info!("Frigate scan from {}", from.to_consensus_u32());
        let queue: EventQueue = Arc::new(Mutex::new(VecDeque::new()));
        let driver = self
            .driver
            .lock()
            .unwrap()
            .take()
            .expect("start consumes the scanner driver");
        let run = {
            let queue = queue.clone();
            Box::pin(async move {
                // Same contract as the old spawned wrapper: a Disconnect is
                // queued before the loop returns.
                if let Err(message) = self.run(from, &queue).await {
                    push(&queue, FrigateEvent::Disconnected(message));
                }
            })
        };
        FrigateStream {
            driver,
            driver_done: false,
            run,
            queue,
            ended: false,
        }
    }

    async fn run(mut self, from: Height, queue: &EventQueue) -> Result<(), String> {
        push(
            queue,
            FrigateEvent::Tip {
                height: self.tip_height,
                hash: self.tip_hash,
            },
        );

        let subscribe_params = request::SpSubscribe {
            scan_priv_key: self.b_scan,
            spend_pub_key: self.sp_receiver.receiving_code().m_pubkey(),
            start: Some(request::SpSubscribeStart::Point(
                from.to_consensus_u32().into(),
            )),
            labels: self.labels.take(),
        };
        if let Err(err) = self.client.subscribe(subscribe_params).await {
            return Err(format!("silent payment subscribe failed: {err}"));
        }

        let mut watch = Watch {
            tracked_scripts: HashMap::new(),
            inspected_txids: HashMap::new(),
            unconfirmed: HashMap::new(),
            retry_fetches: HashMap::new(),
            caught_up: false,
        };

        for (script, outpoints) in std::mem::take(&mut self.previous_outputs) {
            let script_hash = ElectrumScriptHash::from(script.as_script());
            watch
                .tracked_scripts
                .entry(script_hash)
                .or_default()
                .extend(outpoints);
            subscribe_and_sweep(&self.client, script_hash, &mut watch, queue).await?;
        }

        while let Some(event) = self.client.events.next().await {
            let Event::Notification(notification) = event else {
                continue;
            };
            match notification {
                Notification::SpSubscribe(notification) => {
                    self.on_silent_payments(notification, queue, &mut watch)
                        .await?;
                }
                Notification::ScriptHash(notification) => {
                    self.on_script_hash(notification, queue, &mut watch).await?;
                }
                Notification::Header(header) => {
                    self.on_header(&header, queue, &mut watch).await?;
                }
                Notification::Unknown(notification) => {
                    debug!("Ignoring unsupported notification: {notification:?}");
                }
            }
        }

        Err("frigate event stream ended".to_owned())
    }

    async fn on_silent_payments(
        &mut self,
        notification: SpNotification,
        queue: &EventQueue,
        watch: &mut Watch,
    ) -> Result<(), String> {
        let mut confirmed_by_height: BTreeMap<u32, Vec<(Txid, PublicKey)>> = BTreeMap::new();
        let mut mempool = Vec::new();
        for history in notification.history {
            if history.height == 0 {
                mempool.push((history.tx_hash, history.tweak_key));
            } else {
                confirmed_by_height
                    .entry(history.height)
                    .or_default()
                    .push((history.tx_hash, history.tweak_key));
            }
        }

        for (height, tweaks) in confirmed_by_height {
            let header = self
                .client
                .get_block_header(height)
                .await
                .map_err(|err| format!("block header {height} failed: {err}"))?;
            let blkheight = Height::from_consensus(height)
                .map_err(|err| format!("invalid block height {height}: {err}"))?;
            let blkhash = header.header.block_hash();
            for (txid, tweak) in tweaks {
                let Some(discovered_outputs) =
                    self.discover(txid, &tweak, watch, Some(height)).await?
                else {
                    continue;
                };
                watch.unconfirmed.remove(&txid);
                // A queued re-fetch for this txid is now resolved: drop it so
                // a stale leg cannot re-emit after the Confirmed above.
                watch.retry_fetches.remove(&txid);
                // subscribe_outputs(&self.client, watch, &discovered_outputs, queue).await?;
                push(
                    queue,
                    FrigateEvent::Confirmed(ScanResult {
                        blkheight,
                        blkhash,
                        discovered_inputs: HashSet::new(),
                        discovered_outputs: discovered_outputs.clone(),
                    }),
                );
                subscribe_outputs(&self.client, watch, &discovered_outputs, queue).await?;
            }
        }

        for (txid, tweak) in mempool {
            let Some(discovered_outputs) = self.discover(txid, &tweak, watch, None).await? else {
                continue;
            };
            watch.unconfirmed.insert(txid, discovered_outputs.clone());
            // A queued re-fetch for this txid is now resolved: drop it so a
            // stale leg cannot re-emit after the Unconfirmed above.
            watch.retry_fetches.remove(&txid);
            push(
                queue,
                FrigateEvent::Unconfirmed {
                    txid,
                    discovered_outputs: discovered_outputs.clone(),
                },
            );
            subscribe_outputs(&self.client, watch, &discovered_outputs, queue).await?;
        }

        // Re-request fetches skipped earlier in the run so a recovered
        // historical output precedes `CaughtUp`: once the consumer advances
        // its checkpoint past the tx, a restart never re-delivers it.
        self.retry_pending(queue, watch).await?;

        if notification.progress >= 1.0 && !watch.caught_up {
            watch.caught_up = true;
            info!("Frigate scan caught up");
            push(queue, FrigateEvent::CaughtUp);
        }
        Ok(())
    }

    async fn on_script_hash(
        &mut self,
        notification: ScriptHashNotification,
        queue: &EventQueue,
        watch: &mut Watch,
    ) -> Result<(), String> {
        let script_hash = notification.script_hash();
        if !watch.tracked_scripts.contains_key(&script_hash) {
            debug!("Ignoring script-hash notification for untracked script {script_hash}");
            return Ok(());
        }
        sweep_script(&self.client, script_hash, watch, queue).await
    }

    async fn on_header(
        &mut self,
        header: &HeaderNotification,
        queue: &EventQueue,
        watch: &mut Watch,
    ) -> Result<(), String> {
        // Periodic retry trigger: header notifications arrive on every new
        // block even with no wallet activity, so a queued mempool fetch is
        // re-requested without waiting for the next silent-payment event.
        self.retry_pending(queue, watch).await?;
        let notified = header.height();
        let new_height = Height::from_consensus(notified)
            .map_err(|err| format!("invalid tip height {notified}: {err}"))?;
        let new_hash = header.header().block_hash();
        if new_height < self.tip_height
            || (new_height == self.tip_height && new_hash != self.tip_hash)
        {
            warn!(
                "Chain tip moved from {} ({}) to {new_height} ({new_hash})",
                self.tip_height, self.tip_hash
            );
        } else if new_hash != self.tip_hash {
            info!(
                "Chain tip advanced from {} to {new_height}",
                self.tip_height
            );
        } else {
            debug!("Header notification repeats tip {new_height}");
            return Ok(());
        }

        self.tip_height = new_height;
        self.tip_hash = new_hash;
        push(
            queue,
            FrigateEvent::Tip {
                height: new_height,
                hash: new_hash,
            },
        );
        Ok(())
    }

    /// Fetches `txid` and returns its owned outputs, or `None` when the
    /// transaction holds none of ours or could not be processed.
    ///
    /// A transaction fetch that exhausts the client's retries is skipped
    /// (with a warning) and queued on `watch.retry_fetches` for in-run
    /// re-request, unless the cumulative-failure budget is exceeded, in which
    /// case the connection is treated as broken and the worker stops. The
    /// error is surfaced as [`FrigateEvent::Disconnected`].
    async fn discover(
        &self,
        txid: Txid,
        tweak: &PublicKey,
        watch: &mut Watch,
        confirmed: Option<u32>,
    ) -> Result<Option<HashMap<OutPoint, DiscoveredOutput>>, String> {
        let full_tx = match self.client.get_transaction(txid).await {
            Ok(full_tx) => full_tx,
            Err(err) => {
                let failures = self.client.total_tx_fetch_failures();
                if failures > MAX_TX_FETCH_FAILURES {
                    return Err(format!(
                        "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                    ));
                }
                warn!("Skipping transaction {txid} after fetch failure: {err}");
                // Queue for in-run retry (F-rev1214): a skipped fetch must
                // not silently drop the transaction. Re-requested on every
                // later notification and before `CaughtUp`.
                watch.retry_fetches.insert(
                    txid,
                    PendingFetch {
                        tweak: *tweak,
                        confirmed,
                    },
                );
                return Ok(None);
            }
        };
        match process_outputs(&full_tx.tx, &self.b_scan, &self.sp_receiver, tweak) {
            Ok(outputs) if outputs.is_empty() => {
                debug!("No owned outputs in {txid}");
                Ok(None)
            }
            Ok(outputs) => Ok(Some(outputs)),
            Err(err) => {
                warn!("Skipping malformed transaction {txid}: {err}");
                Ok(None)
            }
        }
    }

    /// Re-requests every queued transaction fetch (see `discover`). A retry
    /// that succeeds is processed exactly like the original leg would have
    /// been; one that fails again is re-queued by `discover`. Called on
    /// every silent-payment and header notification, so a skipped fetch is
    /// retried within the run — before `CaughtUp`, and on later blocks for
    /// mempool entries.
    async fn retry_pending(&self, queue: &EventQueue, watch: &mut Watch) -> Result<(), String> {
        let pending: Vec<(Txid, PendingFetch)> = std::mem::take(&mut watch.retry_fetches)
            .into_iter()
            .collect();
        for (txid, fetch) in pending {
            let confirmed = fetch.confirmed;
            let Some(discovered_outputs) =
                self.discover(txid, &fetch.tweak, watch, confirmed).await?
            else {
                continue;
            };
            if let Some(height) = confirmed {
                match self.client.get_block_header(height).await {
                    Ok(header) => {
                        watch.unconfirmed.remove(&txid);
                        let blkheight = Height::from_consensus(height)
                            .map_err(|err| format!("invalid block height {height}: {err}"))?;
                        let blkhash = header.header.block_hash();
                        subscribe_outputs(&self.client, watch, &discovered_outputs, queue).await?;
                        push(
                            queue,
                            FrigateEvent::Confirmed(ScanResult {
                                blkheight,
                                blkhash,
                                discovered_inputs: HashSet::new(),
                                discovered_outputs,
                            }),
                        );
                    }
                    Err(err) => {
                        // Header still failing: keep the entry queued; the
                        // next notification retries it. The retry path never
                        // aborts the worker — the main path owns that policy.
                        warn!("Retry of {txid}: block header {height} failed: {err}");
                        watch.retry_fetches.insert(txid, fetch);
                    }
                }
            } else {
                subscribe_outputs(&self.client, watch, &discovered_outputs, queue).await?;
                watch.unconfirmed.insert(txid, discovered_outputs.clone());
                push(
                    queue,
                    FrigateEvent::Unconfirmed {
                        txid,
                        discovered_outputs,
                    },
                );
            }
        }
        Ok(())
    }
}

/// Queues an event for the consumer. Infallible: the queue drops with the
/// stream — "consumer gone" is now "stream dropped", not a send failure.
fn push(queue: &EventQueue, event: FrigateEvent) {
    queue.lock().unwrap().push_back(event);
}

/// Subscribes to the script hash /// Subscribes to the script of every discovered output and tracks its outpoints.
///
/// Tracking happens in full BEFORE any subscribe-and-sweep: a discovery that
/// carries two outpoints on the same script (one transaction paying twice to
/// the same taproot key) must have both outpoints tracked when the history
/// sweep runs — `script_events` checks spent inputs against `tracked_scripts`,
/// so a sibling outpoint missing from tracking at sweep time makes its
/// pre-existing spend invisible to the only sweep that will ever see it.
///
/// Each newly-tracked script is subscribed and swept exactly once. Scripts that
/// were already tracked are skipped entirely: their sweep ran when tracking
/// began, and any spend AFTER that subscribe arrives as a script-hash status
/// notification, which `on_script_hash` re-sweeps.
///
/// Failures are fatal (see `subscribe_and_sweep`).
async fn subscribe_outputs(
    client: &FrigateClient,
    watch: &mut Watch,
    discovered_outputs: &HashMap<OutPoint, DiscoveredOutput>,
    queue: &EventQueue,
) -> Result<(), String> {
    let mut new_scripts: Vec<ElectrumScriptHash> = Vec::new();
    for (outpoint, output) in discovered_outputs {
        let script_hash = ElectrumScriptHash::from(output.txout.script_pubkey.as_script());
        if !watch.tracked_scripts.contains_key(&script_hash) && !new_scripts.contains(&script_hash)
        {
            new_scripts.push(script_hash);
        }
        watch
            .tracked_scripts
            .entry(script_hash)
            .or_default()
            .insert(*outpoint);
    }

    for script_hash in new_scripts {
        subscribe_and_sweep(client, script_hash, watch, queue).await?;
    }
    Ok(())
}

/// Fetches `script_hash`'s history once and forwards the events it yields.
///
/// Held mempool discoveries that now show a confirmation height become
/// [`FrigateEvent::Confirmed`]; unseen confirmed transactions spending tracked outpoints
/// become [`FrigateEvent::Spent`]. History and transaction fetch failures are logged and
/// skipped WITHOUT being marked inspected, so a later notification for the script retries
/// them; each transaction-fetch failure counts toward the client's consecutive-failure
/// budget. Exceeding that budget stops the scan; the error is surfaced as
/// [`FrigateEvent::Disconnected`].
async fn sweep_script(
    client: &FrigateClient,
    script_hash: ElectrumScriptHash,
    watch: &mut Watch,
    queue: &EventQueue,
) -> Result<(), String> {
    let events = script_events(client, script_hash, watch).await?;
    emit_script_events(events, watch, queue);
    Ok(())
}

/// Applies the event bookkeeping (dropping spent outpoints from tracking, together with the
/// script's inspection cache once it has no tracked outpoints left) and forwards the events.
fn emit_script_events(events: Vec<FrigateEvent>, watch: &mut Watch, queue: &EventQueue) {
    for event in events {
        if let FrigateEvent::Spent(ref spent) = event {
            for outpoints in watch.tracked_scripts.values_mut() {
                outpoints.retain(|outpoint| !spent.contains(outpoint));
            }
            watch
                .tracked_scripts
                .retain(|_, outpoints| !outpoints.is_empty());
            // A script with outpoints left must keep its cache: dropping it
            // re-fetches the same history and emits `Spent` again. Scripts
            // that just went empty can no longer grow a cache.
            watch
                .inspected_txids
                .retain(|script, _| watch.tracked_scripts.contains_key(script));
        }
        push(queue, event);
    }
}

/// Turns one fetch of `script_hash`'s history into events.
///
/// A held mempool discovery is confirmed once its txid shows a confirmation height in the
/// script's history (the canonical confirmation channel — the Frigate protocol does not
/// re-notify a mempool transaction when it confirms). Every confirmed history transaction not
/// inspected yet is fetched and its inputs are checked against the script's tracked outpoints;
/// inspected txids are remembered so each transaction is inspected once.
///
/// Errors: a `get_history` failure is logged and yields no events (the next notification for
/// the script re-runs the sweep); a transaction fetch that exhausts the client's retries is
/// skipped uninspected unless the cumulative-failure budget is exceeded, in which case the
/// connection is treated as broken and the error propagates (the worker stops and
/// surfaces [`FrigateEvent::Disconnected`]; the txid stays uninspected so a restart re-checks it).
async fn script_events(
    client: &FrigateClient,
    script_hash: ElectrumScriptHash,
    watch: &mut Watch,
) -> Result<Vec<FrigateEvent>, String> {
    let Some(owned_outpoints) = watch.tracked_scripts.get(&script_hash).cloned() else {
        return Ok(Vec::new());
    };

    let history = match client.get_history(script_hash).await {
        Ok(history) => history,
        Err(err) => {
            return Err(format!(
                "Unable to inspect history for script hash {script_hash}: {err}"
            ));
        }
    };

    let mut events = Vec::new();
    let mut spent = HashSet::new();
    let mut newly_inspected = HashSet::new();

    for entry in history {
        let Some(height) = entry.confirmation_height() else {
            continue;
        };
        let txid = entry.txid();

        if let Some(discovered_outputs) = watch.unconfirmed.remove(&txid) {
            match client.get_block_header(height.to_consensus_u32()).await {
                Ok(header) => events.push(FrigateEvent::Confirmed(ScanResult {
                    blkheight: height,
                    blkhash: header.header.block_hash(),
                    discovered_inputs: HashSet::new(),
                    discovered_outputs,
                })),
                Err(err) => {
                    error!("Unable to fetch block header at height {height} for {txid}: {err}");
                    watch.unconfirmed.insert(txid, discovered_outputs);
                }
            }
        }

        let already_inspected = watch
            .inspected_txids
            .get(&script_hash)
            .is_some_and(|seen| seen.contains(&txid));
        if already_inspected || newly_inspected.contains(&txid) {
            continue;
        }

        let full_tx = match client.get_transaction(txid).await {
            Ok(full_tx) => full_tx,
            Err(err) => {
                let failures = client.total_tx_fetch_failures();
                if failures > MAX_TX_FETCH_FAILURES {
                    return Err(format!(
                        "{failures} transaction-fetch failures (limit {MAX_TX_FETCH_FAILURES}); connection treated as broken"
                    ));
                }
                error!("Unable to fetch transaction {txid}: {err}");
                continue;
            }
        };
        for input in full_tx.tx.input {
            if owned_outpoints.contains(&input.previous_output) {
                spent.insert(input.previous_output);
            }
        }
        newly_inspected.insert(txid);
    }

    if !newly_inspected.is_empty() {
        watch
            .inspected_txids
            .entry(script_hash)
            .or_default()
            .extend(newly_inspected);
    }

    if !spent.is_empty() {
        events.push(FrigateEvent::Spent(spent));
    }
    Ok(events)
}

pub fn process_outputs(
    tx: &Transaction,
    b_scan: &SecretKey,
    sp_receiver: &SpReceiver,
    tweak: &PublicKey,
) -> anyhow::Result<HashMap<OutPoint, DiscoveredOutput>> {
    let secret = calculate_ecdh_shared_secret(tweak, b_scan);
    let txid: Txid = tx.compute_txid();
    let outputs_to_check = tx
        .output
        .iter()
        .enumerate()
        .filter(|(_idx, x)| x.script_pubkey.is_p2tr())
        .map(|(idx, txout)| {
            let output_key = XOnlyPublicKey::from_slice(&txout.script_pubkey.as_bytes()[2..])
                .map_err(|e| anyhow::anyhow!("invalid Taproot output key at index {idx}: {e}"))?;
            let vout = u32::try_from(idx)
                .map_err(|e| anyhow::anyhow!("output index {idx} does not fit in u32: {e}"))?;
            Ok((vout, txout.value, output_key))
        })
        .collect::<anyhow::Result<Vec<(u32, bitcoin::Amount, XOnlyPublicKey)>>>()?;

    let output_keys: Vec<XOnlyPublicKey> = outputs_to_check
        .iter()
        .map(|(_, _, output_key)| *output_key)
        .collect();

    let ours = sp_receiver.scan_transaction(&secret, &output_keys)?;

    let mut res = HashMap::new();
    for (vout, value, output_key) in outputs_to_check {
        for (label, map) in &ours {
            if let Some(tweak) = map.get(&output_key) {
                let outpoint = OutPoint { txid, vout };
                let spk_bytes = generate_script_pubkey_from_output_key(output_key);
                let script_pubkey = ScriptBuf::from_bytes(spk_bytes.to_vec());

                res.insert(
                    outpoint,
                    DiscoveredOutput {
                        txout: TxOut {
                            value,
                            script_pubkey,
                        },
                        tweak: *tweak,
                        label: label.clone(),
                    },
                );
                break;
            }
        }
    }

    Ok(res)
}

/// Subscribes to `script_hash` and sweeps its existing history once.
///
/// Both steps are mandatory. The Frigate server reports a script's pre-existing
/// history only in the subscribe response and does not re-notify it, so this is
/// the single chance to detect spends that pre-date the subscription — offline
/// spends, or a spend confirmed in the same block the output was discovered in.
/// Any failure is fatal: the caller surfaces `Disconnected`, the consumer
/// re-subscribes from its checkpoint, and the replay re-runs the sweep with
/// identical inputs (confirmed outputs are idempotent, B3.4 dedupe).
async fn subscribe_and_sweep(
    client: &FrigateClient,
    script_hash: ElectrumScriptHash,
    watch: &mut Watch,
    queue: &EventQueue,
) -> Result<(), String> {
    let request = request::ScriptHashSubscribe { script_hash };
    if let Err(err) = client.scripthash_subscribe(request).await {
        return Err(format!(
            "scripthash subscribe failed for {script_hash}: {err} — \
             pre-subscribe spends are unrecoverable without a re-subscribe"
        ));
    }
    sweep_script(client, script_hash, watch, queue).await
}

#[cfg(test)]
#[path = "vectors.rs"]
mod vectors;
