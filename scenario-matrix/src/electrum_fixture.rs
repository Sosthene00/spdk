//! Fake electrum/frigate server (line-delimited JSON-RPC over TCP).
//!
//! tokio-based. Handles exactly the methods the frigate scanner issues
//! (`server.version`, `blockchain.headers.subscribe`,
//! `blockchain.silentpayments.subscribe`, `blockchain.block.header`,
//! `blockchain.transaction.get`, `blockchain.scripthash.subscribe`,
//! `blockchain.scripthash.get_history`)
//! and pushes notifications synchronously after the triggering response —
//! reorgs, dropped pushes and sweep failures are all staged in the script,
//! never by timing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use bitcoin::block::{Header, Version};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash as _;
use bitcoin::{Network, TxMerkleNode, Txid};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// One entry of the silent-payments subscription history (`TxTweak`).
#[derive(Debug, Clone)]
pub struct SpHistoryEntry {
    /// Confirmation height; `0` = mempool (height-0 entry, D2).
    pub height: u32,
    /// Transaction carrying the silent payment.
    pub txid: Txid,
    /// Tweak key (`input_hash*A`), hex on the wire.
    pub tweak_key: bitcoin::secp256k1::PublicKey,
}

/// One entry of a script-hash history.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// Transaction id.
    pub txid: Txid,
    /// Confirmation height; `0` = mempool entry.
    pub height: u32,
}

/// Scriptable fixture state.
#[derive(Debug, Default)]
pub struct ElectrumScript {
    /// History pushed as the `blockchain.silentpayments.subscribe`
    /// notification right after a successful subscribe.
    pub sp_history: Vec<SpHistoryEntry>,
    /// Scan progress pushed with that notification (1.0 ends the sweep).
    pub progress: f32,
    /// Scripted header chain, height → header (hashes are derived from the
    /// headers themselves, so header proofs stay self-consistent).
    pub headers: HashMap<u32, Header>,
    /// Raw transactions by txid (consensus bytes).
    pub txs: HashMap<Txid, Vec<u8>>,
    /// Script-hash histories by electrum script hash (hex string).
    pub script_history: HashMap<String, Vec<HistoryEntry>>,
    /// Rewritten histories returned on the SECOND `get_history` per script —
    /// the staged reorg/history-rewrite.
    pub rewritten_history: HashMap<String, Vec<HistoryEntry>>,
    /// Script-hash subscribe status strings (arbitrary, consumer-ignored).
    pub script_status: HashMap<String, String>,
    /// Stage: subscribe-time sweep failure (error response).
    pub fail_subscribe: bool,
    /// Stage: drop the connection instead of answering this header request.
    pub drop_header_at: Option<u32>,
    /// Stage: swallow the scripthash.subscribe notification (dropped push).
    pub suppress_script_notification: bool,
    /// Number of `get_history` calls observed (used by expected-failure pins).
    pub history_queries: usize,
    /// `start` heights of the silent-payments subscribe requests observed so
    /// far, in request order — the re-sweep-from-checkpoint pin (S17).
    pub sp_starts: Vec<u32>,
    /// 1-based ordinals of the `blockchain.transaction.get` requests to
    /// answer with an error (CM-FIX grok F10: staged fetch failures on ONE
    /// wire surface, e.g. the spend-path inspection but not the discovery
    /// fold). Counting is per connection, in request order.
    pub fail_tx_get_calls: HashSet<usize>,
    /// Running count of `blockchain.transaction.get` requests served.
    pub tx_get_calls: usize,
    /// Server-initiated notifications delivered after the next response.
    pub pending_pushes: VecDeque<Value>,
}

impl ElectrumScript {
    /// A regtest header chain of `count` blocks (heights 1..=count).
    #[must_use]
    pub fn with_chain(mut self, count: u32) -> Self {
        let chain = chain_headers(count);
        for (idx, header) in chain.into_iter().enumerate() {
            self.headers
                .insert(u32::try_from(idx + 1).expect("fits"), header);
        }
        self
    }
}

/// Build `count` regtest headers linked genesis → tip. Hashes follow from the
/// headers, so any consumer-visible hash assertion stays honest.
#[must_use]
pub fn chain_headers(count: u32) -> Vec<Header> {
    let genesis = genesis_block(Network::Regtest).header;
    let mut prev = genesis.block_hash();
    let mut out = Vec::with_capacity(count as usize);
    for i in 1..=count {
        let mut merkle_bytes = [0u8; 32];
        merkle_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let header = Header {
            version: Version::from_consensus(1),
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array(merkle_bytes),
            time: genesis.time + i,
            bits: genesis.bits,
            nonce: 0,
        };
        prev = header.block_hash();
        out.push(header);
    }
    out
}

/// Running fake electrum instance.
pub struct ElectrumFixture {
    /// `host:port` to hand to `FrigateClient::connect`.
    pub addr: String,
    script: Arc<Mutex<ElectrumScript>>,
}

impl ElectrumFixture {
    /// Bind a random port on localhost and start serving `script`.
    pub async fn start(script: ElectrumScript) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let script = Arc::new(Mutex::new(script));
        let shared = Arc::clone(&script);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    serve(stream, shared).await;
                });
            }
        });
        Self {
            addr: addr.to_string(),
            script,
        }
    }

    /// Number of `blockchain.scripthash.get_history` requests served so far.
    #[must_use]
    pub fn history_queries(&self) -> usize {
        self.script.lock().expect("script lock").history_queries
    }

    /// The `start` heights of every silent-payments subscribe request served
    /// so far, in request order — pins where each sweep began (S17: the
    /// reconnect re-sweep must start from the header-committed checkpoint,
    /// not from the birth height).
    #[must_use]
    pub fn sp_starts(&self) -> Vec<u32> {
        self.script.lock().expect("script lock").sp_starts.clone()
    }

    /// Stage `blockchain.headers.subscribe` notifications (the WI-3 header
    /// leg): delivered in order after the next response, like every staged
    /// push. Each push carries the header at `height` of the scripted chain.
    pub fn stage_header_pushes(&self, pushes: &[(u32, Header)]) {
        let mut script = self.script.lock().expect("script lock");
        for (height, header) in pushes {
            script.pending_pushes.push_back(notification(
                "blockchain.headers.subscribe",
                json!([{
                    "hex": bitcoin::consensus::encode::serialize_hex(header),
                    "height": height,
                }]),
            ));
        }
    }

    /// Override scripted headers between streams (staged reorg): every
    /// subsequent `blockchain.block.header` / `blockchain.headers.subscribe`
    /// answer uses the given `(height, header)` pairs; other heights keep the
    /// scripted chain. This is how a same-height different-hash reorg is
    /// staged without timing (S18).
    pub fn rewrite_headers(&self, headers: &[(u32, Header)]) {
        let mut script = self.script.lock().expect("script lock");
        for (height, header) in headers {
            script.headers.insert(*height, *header);
        }
    }

    /// Stage additional silent-payments history entries between streams
    /// (chain-growth scenarios): visible to every subsequent sweep.
    pub fn append_sp_history(&self, entries: Vec<SpHistoryEntry>) {
        self.script
            .lock()
            .expect("script lock")
            .sp_history
            .extend(entries);
    }
}

async fn serve(stream: TcpStream, script: Arc<Mutex<ElectrumScript>>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = req.get("id").and_then(Value::as_i64).unwrap_or(0);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(out) = dispatch(id, method, &req, &mut script.lock().expect("script lock")) else {
            return;
        };
        for msg in out {
            let mut wire = msg.to_string();
            wire.push('\n');
            if writer.write_all(wire.as_bytes()).await.is_err() {
                return;
            }
        }
        let _ = writer.flush().await;
    }
}

/// `None` drops the connection without a response (staged header loss).
fn dispatch(id: i64, method: &str, req: &Value, s: &mut ElectrumScript) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    match method {
        "server.version" => {
            out.push(ok(id, json!(["scenario-fixture", "1.4"])));
        }
        "blockchain.headers.subscribe" => {
            let (height, header) = s
                .headers
                .iter()
                .max_by_key(|(height, _)| *height)
                .map_or_else(
                    || (0, genesis_block(Network::Regtest).header),
                    |(height, header)| (*height, *header),
                );
            out.push(ok(
                id,
                json!({
                    "hex": bitcoin::consensus::encode::serialize_hex(&header),
                    "height": height,
                }),
            ));
        }
        "blockchain.silentpayments.subscribe" => {
            if s.fail_subscribe {
                out.push(err(id, json!({"code": -1, "message": "subscribe refused"})));
            } else {
                let start_height = param_u32(&req["params"], 2);
                s.sp_starts.push(start_height);
                let subscription =
                    json!({"address": "fixture", "labels": [0], "start_height": start_height});
                out.push(ok(id, subscription.clone()));
                let history: Vec<Value> = s
                    .sp_history
                    .iter()
                    .map(|e| {
                        json!({
                            "height": e.height,
                            "tx_hash": e.txid.to_string(),
                            "tweak_key": e.tweak_key.to_string(),
                        })
                    })
                    .collect();
                out.push(notification(
                    "blockchain.silentpayments.subscribe",
                    json!({
                        "subscription": subscription,
                        "progress": s.progress,
                        "history": history,
                    }),
                ));
            }
        }
        "blockchain.block.header" => {
            let height = param_u32(&req["params"], 0);
            if s.drop_header_at == Some(height) {
                // Staged connection loss: vanish without answering.
                return None;
            }
            match s.headers.get(&height) {
                Some(header) => {
                    out.push(ok(
                        id,
                        Value::String(bitcoin::consensus::encode::serialize_hex(header)),
                    ));
                }
                None => {
                    out.push(err(id, json!({"code": -2, "message": "unknown height"})));
                }
            }
        }
        "blockchain.transaction.get" => {
            s.tx_get_calls += 1;
            if s.fail_tx_get_calls.contains(&s.tx_get_calls) {
                out.push(err(
                    id,
                    json!({"code": -3, "message": "staged fetch failure (F10)"}),
                ));
                return Some(out);
            }
            let txid = req["params"]
                .get(0)
                .and_then(Value::as_str)
                .and_then(|raw| raw.parse::<Txid>().ok());
            match txid.and_then(|t| s.txs.get(&t)) {
                Some(raw) => out.push(ok(id, Value::String(hex::encode(raw)))),
                None => out.push(err(id, json!({"code": -3, "message": "no such tx"}))),
            }
        }
        "blockchain.scripthash.subscribe" => out.extend(script_hash_subscribe(id, req, s)),
        "blockchain.scripthash.get_history" => out.extend(script_hash_history(id, req, s)),
        _ => {
            out.push(err(
                id,
                json!({"code": -32601, "message": "method not found"}),
            ));
        }
    }
    out.extend(s.pending_pushes.drain(..));
    Some(out)
}

fn script_param(req: &Value) -> String {
    req["params"]
        .get(0)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn script_hash_subscribe(id: i64, req: &Value, s: &ElectrumScript) -> Vec<Value> {
    let sh = script_param(req);
    let status = s
        .script_status
        .get(&sh)
        .cloned()
        .unwrap_or_else(|| "0".repeat(64));
    let mut out = vec![ok(id, json!(status))];
    if !s.suppress_script_notification {
        out.push(notification(
            "blockchain.scripthash.subscribe",
            json!([sh, status]),
        ));
    }
    out
}

fn script_hash_history(id: i64, req: &Value, s: &mut ElectrumScript) -> Vec<Value> {
    s.history_queries += 1;
    let sh = script_param(req);
    let source = if s.history_queries >= 2 {
        s.rewritten_history.get(&sh)
    } else {
        s.script_history.get(&sh)
    };
    let entries = source.cloned().unwrap_or_default();
    // Electrum wire: mempool rows carry `fee` and height 0; confirmed rows
    // carry only `height`. A height-0 row without `fee` is parsed as confirmed-at-0.
    let items: Vec<Value> = entries
        .iter()
        .map(|entry| {
            if entry.height == 0 {
                json!({"tx_hash": entry.txid.to_string(), "fee": 0, "height": 0})
            } else {
                json!({"tx_hash": entry.txid.to_string(), "height": entry.height})
            }
        })
        .collect();
    vec![ok(id, Value::Array(items))]
}

fn param_u32(params: &Value, index: usize) -> u32 {
    params
        .get(index)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

fn ok(id: i64, result: Value) -> Value {
    rpc([
        ("jsonrpc", json!("2.0")),
        ("id", json!(id)),
        ("result", result),
    ])
}

fn err(id: i64, error: Value) -> Value {
    rpc([
        ("jsonrpc", json!("2.0")),
        ("id", json!(id)),
        ("error", error),
    ])
}

fn notification(method: &str, params: Value) -> Value {
    rpc([
        ("jsonrpc", json!("2.0")),
        ("method", json!(method)),
        ("params", params),
    ])
}

fn rpc<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}
