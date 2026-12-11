use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use bitcoin::absolute::Height;
use bitcoin::constants::ChainHash;
use bitcoin::{BlockHash, Network, Txid};
use electrum_streaming_client::notification::HeaderNotification;
use electrum_streaming_client::response::{FullTx, HeaderResp, HeadersSubscribeResp, SpSubscribeResp};
use electrum_streaming_client::{
    AsyncClient, ElectrumScriptHash, ElectrumScriptStatus, Event, request,
};
use futures::channel::mpsc::UnboundedReceiver;
use log::{debug, info};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[expect(unused, reason = "worker is used to keep the connection alive")]
pub struct FrigateClient {
    pub client: AsyncClient,
    pub events: UnboundedReceiver<Event>,
    pub request_timeout: Duration,
    /// `Mutex` so the client stays `Sync`: request futures hold `&self` across
    /// `.await`, and `&T: Send` requires `T: Sync`. The worker is taken out
    /// before it is polled; the lock is never held across an await.
    worker: Mutex<Option<FrigateWorker>>,
    protocol_version: String,
}

#[derive(Debug)]
pub enum FrigateError {
    Connection(String),
    Timeout(String),
    Request(String),
}

type Result<T, E = FrigateError> = std::result::Result<T, E>;

/// Electrum socket future for a [`FrigateClient`].
///
/// The connection does not progress unless this is polled. [`FrigateClient::connect`]
/// drives it through the version handshake and puts it back; after
/// [`FrigateClient::take_worker`] the caller polls it.
pub type FrigateWorker = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

impl std::fmt::Display for FrigateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connection(msg) => write!(f, "connection error: {msg}"),
            Self::Timeout(msg) => write!(f, "request timeout: {msg}"),
            Self::Request(msg) => write!(f, "request error: {msg}"),
        }
    }
}

impl std::error::Error for FrigateError {}

impl FrigateClient {
    /// Default timeout for the version handshake and later requests.
    pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// Connects and negotiates `server.version` before returning.
    ///
    /// `request_timeout` applies to that handshake and to every later request.
    /// The handshake is the first request on the connection. If it fails, the
    /// worker future is dropped and the socket closes.
    pub async fn connect(host_url: &str, request_timeout: Option<Duration>) -> Result<Self> {
        let request_timeout = request_timeout.unwrap_or(Self::DEFAULT_REQUEST_TIMEOUT);
        let stream = TcpStream::connect(host_url).await.map_err(|err| {
            FrigateError::Connection(format!("can't connect to socket '{host_url}': {err}"))
        })?;

        let (reader, writer) = stream.into_split();
        let mut client = Self::new(reader, writer);
        client.request_timeout = request_timeout;

        // Nothing else polls the worker until the caller takes it. Drive it
        // for the handshake, then put it back so `take_worker` still finds it.
        let mut worker = client
            .worker
            .lock()
            .unwrap()
            .take()
            .expect("fresh FrigateClient always holds its worker");
        let protocol_version = Self::drive_worker(
            &mut worker,
            negotiate_version(&client.client, request_timeout),
        )
        .await
        .map_err(|err| {
            FrigateError::Connection(format!("connection ended during version handshake: {err}"))
        })??;
        *client.worker.lock().unwrap() = Some(worker);
        client.protocol_version = protocol_version;

        Ok(client)
    }

    fn new<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (client, events, worker) = AsyncClient::new_tokio(reader, writer);

        Self {
            client,
            events,
            worker: Mutex::new(Some(Box::pin(worker))),
            request_timeout: Self::DEFAULT_REQUEST_TIMEOUT,
            protocol_version: String::new(),
        }
    }

    /// Sets a custom request timeout for this client.
    #[expect(unused, reason = "tbd")]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Protocol version negotiated with the server during [`Self::connect`].
    pub fn version(&self) -> &str {
        &self.protocol_version
    }

    /// Extracts the worker future so a caller can poll it alongside its own
    /// loop instead of spawning it. `None` after the first call.
    pub fn take_worker(&mut self) -> Option<FrigateWorker> {
        self.worker.lock().unwrap().take()
    }

    /// Polls `worker` until `fut` completes.
    ///
    /// The socket is idle unless `worker` is polled, so requests made before
    /// [`Self::take_worker`] have to be driven this way. `Ok(())` from the
    /// worker means the connection closed before `fut` finished.
    pub async fn drive_worker<T>(
        worker: &mut FrigateWorker,
        fut: impl Future<Output = T>,
    ) -> std::io::Result<T> {
        tokio::pin!(fut);
        tokio::select! {
            biased;
            value = &mut fut => Ok(value),
            result = worker.as_mut() => match result {
                Ok(()) => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "electrum connection closed before the request completed",
                )),
                Err(err) => Err(err),
            },
        }
    }

    /// Returns the network this server is following.
    ///
    /// Identified from the genesis hash in `server.features`. Only the networks known to
    /// rust-bitcoin are recognized: mainnet, testnet3, testnet4, the default signet, and regtest.
    /// A custom signet genesis hash is rejected.
    pub async fn network(&self) -> Result<Network> {
        let res = timeout(
            self.request_timeout,
            self.client.send_request(request::Features),
        )
        .await
        .map_err(|_| FrigateError::Timeout("Features request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("Features request failed: {e}")))?;

        let chain_hash = ChainHash::from_genesis_block_hash(res.genesis_hash);
        Network::from_chain_hash(chain_hash).ok_or_else(|| {
            FrigateError::Request(format!("unrecognized genesis hash {}", res.genesis_hash))
        })
    }

    /// Returns the height, hash and header of the chain tip.
    ///
    /// Electrum exposes the tip through `blockchain.headers.subscribe`. That call also subscribes
    /// this connection to later tip notifications, which arrive on [`Self::events`]. There is no
    /// headers unsubscribe, so those notifications continue until the connection closes. Drain
    /// `events`, or use a connection that is not shared with a scan, if this client stays open.
    pub async fn subscribe_header(&self) -> Result<HeadersSubscribeResp> {
        let res = timeout(
            self.request_timeout,
            self.client.send_request(request::HeadersSubscribe),
        )
        .await
        .map_err(|_| FrigateError::Timeout("Headers subscribe request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("Headers subscribe request failed: {e}")))?;

        Ok(res)
    }

    /// Returns the `(height, block hash)` of the chain tip, subscribing to tip
    /// notifications as a side effect (see [`Self::subscribe_header`]).
    pub async fn block_height(&self) -> Result<(Height, BlockHash)> {
        let tip = self.subscribe_header().await?;
        let height = Height::from_consensus(tip.height).map_err(|err| {
            FrigateError::Request(format!("invalid tip height {}: {err}", tip.height))
        })?;
        Ok((height, tip.header.block_hash()))
    }

    pub async fn get_block_header(&self, height: u32) -> Result<HeaderResp> {
        let res = timeout(
            self.request_timeout,
            self.client.send_request(request::Header { height }),
        )
        .await
        .map_err(|_| FrigateError::Timeout("Header request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("Header request failed: {e}")))?;
        Ok(res)
    }

    pub async fn get_transaction(&self, txid: Txid) -> Result<FullTx> {
        let res = timeout(
            self.request_timeout,
            self.client.send_request(request::GetTx { txid }),
        )
        .await
        .map_err(|_| FrigateError::Timeout("GetTx request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("GetTx request failed: {e}")))?;
        Ok(res)
    }

    /// Make a request to the Frigate electrum server to subscribe to the outputs beloging to the
    /// given silent payment address Once the server receives the request notification will be
    /// sent to the client everytime an ouput is found.
    ///
    /// See: <https://github.com/sparrowwallet/frigate#blockchainsilentpaymentssubscribe>
    pub async fn subscribe(
        &mut self,
        subscribe_req: request::SpSubscribe,
    ) -> Result<SpSubscribeResp> {
        debug!("Sending subscribe event request...");

        let res = timeout(
            self.request_timeout,
            self.client.send_request(subscribe_req),
        )
        .await
        .map_err(|_| FrigateError::Timeout("Subscribe request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("Subscribe request failed: {e}")))?;

        info!("Subscribed to silent payment address: {res:?}");
        Ok(res)
    }

    pub async fn unsubscribe(&self, unsub_req: request::SpUnsubscribe) -> Result<()> {
        let res = timeout(self.request_timeout, self.client.send_request(unsub_req))
            .await
            .map_err(|_| FrigateError::Timeout("Unsubscribe request timed out".to_owned()))?
            .map_err(|e| FrigateError::Request(format!("Unsubscribe request failed: {e}")))?;

        info!("Unsubscribed to silent payment address: {res:?}");
        Ok(())
    }

    pub async fn scripthash_subscribe(
        &self,
        sub_req: request::ScriptHashSubscribe,
    ) -> Result<Option<ElectrumScriptStatus>> {
        let res = timeout(self.request_timeout, self.client.send_request(sub_req))
            .await
            .map_err(|_| FrigateError::Timeout("Script hash subscription timed out".to_owned()))?
            .map_err(|e| {
                FrigateError::Request(format!("Script hash subscription request failed: {e}"))
            })?;

        info!("Subscribed to script: {res:?}");
        Ok(res)
    }

    pub async fn get_history(
        &self,
        script_hash: ElectrumScriptHash,
    ) -> Result<Vec<electrum_streaming_client::response::Tx>> {
        let res = timeout(
            self.request_timeout,
            self.client
                .send_request(request::GetHistory { script_hash }),
        )
        .await
        .map_err(|_| FrigateError::Timeout("Script history request timed out".to_owned()))?
        .map_err(|e| FrigateError::Request(format!("Script history request failed: {e}")))?;
        Ok(res)
    }
}

async fn negotiate_version(client: &AsyncClient, request_timeout: Duration) -> Result<String> {
    debug!("Sending version request to Frigate server...");
    let res = timeout(
        request_timeout,
        client.send_request(request::ServerVersion {
            client_name: "spdk".into(),
            protocol_version: request::SupportedVersion::Range(["1.3.2".into(), "1.4.1".into()]),
        }),
    )
    .await
    .map_err(|_| FrigateError::Timeout("Version request timed out".to_owned()))?
    .map_err(|e| FrigateError::Request(format!("Version request failed: {e}")))?;
    Ok(res.protocol_version)
}
