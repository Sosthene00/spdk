//! Fake blindbit-oracle HTTP server.
//!
//! std-only (blocking `TcpListener`, one thread per connection), speaks just
//! enough HTTP/1.1 for `reqwest`. Every response is scripted per block in
//! [`BlindbitScript`], so failure modes (flavor misconfiguration, stale
//! old-chain residue, re-pointed chains) are staged deterministically — the
//! fixture mutates its script only on explicit test action, never on a timer.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use bitcoin::BlockHash;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::PublicKey;
use serde_json::{Value, json};

/// Scripted per-block data.
#[derive(Debug, Clone)]
pub struct BlindbitBlock {
    /// Hash the fixture attests for this block (free-form: a blindbit
    /// instance reports hashes as bare data — no header proof — which is
    /// exactly why D4 demands hash verification of the attestation).
    pub hash: BlockHash,
    /// Tweaks served by `/tweak-index/{h}` (full flavor).
    pub full_tweaks: Vec<PublicKey>,
    /// Tweaks served by `/tweaks/{h}` (cut-through flavor).
    pub cut_through_tweaks: Vec<PublicKey>,
    /// Extra elements carried by the block's new-utxos filter (BIP-158 —
    /// the derived output keys a receiver queries for). Empty for a block
    /// whose filter matches nothing (filler-only).
    pub filter_elements: Vec<Vec<u8>>,
    /// Utxos served by `/utxos/{h}` (raw wire-shape JSON objects). Empty
    /// serves `[]` — no matched outputs even when the filter matches.
    pub utxos: Vec<Value>,
}

/// Scriptable fixture state.
#[derive(Debug, Clone)]
// The excessive bools mirror the wire shape of the blindbit `/info`
// response the fixture scripts; splitting them would obscure the mapping.
#[expect(clippy::struct_excessive_bools)]
pub struct BlindbitScript {
    /// Tip served by `/block-height`.
    pub tip: u32,
    /// Per-block scripted data.
    pub blocks: BTreeMap<u32, BlindbitBlock>,
    /// Hash-at-height-1 attestation (identity probe, D4). `None` simulates a
    /// backend that cannot self-attest.
    pub hash_at_height_1: Option<BlockHash>,
    /// Flavor misconfiguration: index endpoints answer empty-but-valid (`[]`)
    /// while `/info` still advertises full flavor.
    pub empty_but_valid: bool,
    /// Self-reported network in `/info` (identity probe, D4). Defaults to
    /// `"regtest"`; another value stages a wrong-network refusal.
    pub network: String,
    /// Flavor flags served by `/info` (D6 probe). Defaults to all `true`;
    /// all-false stages the "no usable flavor" refusal.
    pub tweaks_full_basic: bool,
    pub tweaks_full_with_dust_filter: bool,
    pub tweaks_cut_through_with_dust_filter: bool,
    /// Requests recorded for endpoint-routing assertions.
    pub tweak_index_hits: VecDeque<u32>,
    /// Requests recorded for endpoint-routing assertions.
    pub cut_through_hits: VecDeque<u32>,
}

impl Default for BlindbitScript {
    fn default() -> Self {
        Self {
            tip: 0,
            blocks: BTreeMap::new(),
            hash_at_height_1: None,
            empty_but_valid: false,
            network: "regtest".to_owned(),
            tweaks_full_basic: true,
            tweaks_full_with_dust_filter: true,
            tweaks_cut_through_with_dust_filter: true,
            tweak_index_hits: VecDeque::new(),
            cut_through_hits: VecDeque::new(),
        }
    }
}

impl BlindbitScript {
    /// Convenience constructor: `count` blocks whose hashes are derived from
    /// the height, full flavor, empty cut-through.
    #[must_use]
    pub fn new_chain(tip: u32, hash_prefix: u8) -> Self {
        let mut blocks = BTreeMap::new();
        for h in 1..=tip {
            let mut bytes = [hash_prefix; 32];
            bytes[..4].copy_from_slice(&h.to_be_bytes());
            blocks.insert(
                h,
                BlindbitBlock {
                    hash: BlockHash::from_byte_array(bytes),
                    full_tweaks: Vec::new(),
                    cut_through_tweaks: Vec::new(),
                    filter_elements: Vec::new(),
                    utxos: Vec::new(),
                },
            );
        }
        Self {
            tip,
            blocks,
            ..Self::default()
        }
    }
}

/// Running fake blindbit instance.
pub struct BlindbitFixture {
    /// Base URL to hand to `BlindbitClient::new`.
    pub url: String,
    script: Arc<Mutex<BlindbitScript>>,
}

impl BlindbitFixture {
    /// Bind a random port on localhost and start serving `script`.
    #[must_use]
    pub fn start(script: BlindbitScript) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = listener.local_addr().expect("local addr");
        let script = Arc::new(Mutex::new(script));
        let shared = Arc::clone(&script);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || handle_connection(stream, &shared));
            }
        });
        Self {
            url: format!("http://{addr}"),
            script,
        }
    }

    /// Mutate the running fixture's script (staged, test-actioned only —
    /// never on a timer): stage chain advances/re-points between live ticks.
    pub fn update(&self, mutate: impl FnOnce(&mut BlindbitScript)) {
        let mut s = self.script.lock().expect("script lock");
        mutate(&mut s);
    }

    /// Recorded endpoint hits: `(tweak-index hits, cut-through hits)`.
    #[must_use]
    pub fn flavor_hits(&self) -> (Vec<u32>, Vec<u32>) {
        let s = self.script.lock().expect("script lock");
        (
            s.tweak_index_hits.iter().copied().collect(),
            s.cut_through_hits.iter().copied().collect(),
        )
    }

    /// The block the fixture would attest at `height`.
    #[must_use]
    pub fn attested(&self, height: u32) -> Option<BlindbitBlock> {
        self.script
            .lock()
            .expect("script lock")
            .blocks
            .get(&height)
            .cloned()
    }
}

fn handle_connection(mut stream: TcpStream, script: &Arc<Mutex<BlindbitScript>>) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return,
            Ok(_) => buf.push(byte[0]),
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let (status, body) = route(&path, script);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn route(path: &str, script: &Arc<Mutex<BlindbitScript>>) -> (String, String) {
    let mut s = script.lock().expect("script lock");
    let path = path.split('?').next().unwrap_or(path);

    if path == "/block-height" {
        return reply(&json!({ "block_height": s.tip }));
    }
    if path == "/info" {
        return reply(&json!({
            "network": s.network,
            "height": s.tip,
            "tweaks_only": false,
            "tweaks_full_basic": s.tweaks_full_basic,
            "tweaks_full_with_dust_filter": s.tweaks_full_with_dust_filter,
            "tweaks_cut_through_with_dust_filter": s.tweaks_cut_through_with_dust_filter,
        }));
    }

    if let Some(height) = path.strip_prefix("/tweak-index/") {
        return tweak_reply(&mut s, height, false);
    }
    if let Some(height) = path.strip_prefix("/tweaks/") {
        return tweak_reply(&mut s, height, true);
    }
    if let Some(height) = path.strip_prefix("/filter/new-utxos/") {
        return filter_reply(&s, height, "new-utxos");
    }
    if let Some(height) = path.strip_prefix("/filter/spent/") {
        return filter_reply(&s, height, "spent");
    }
    if let Some(height) = path.strip_prefix("/spent-index/") {
        return match parse_height(height) {
            Some(h) => match block_hash(&s, h) {
                Some(hash) => reply(&json!({ "block_hash": hash.to_string(), "data": [] })),
                None => not_found(),
            },
            None => not_found(),
        };
    }
    if let Some(height) = path.strip_prefix("/utxos/") {
        return match parse_height(height) {
            Some(h) => match s.blocks.get(&h) {
                Some(block) if !block.utxos.is_empty() => reply(&Value::Array(
                    block.utxos.clone(),
                )),
                _ => reply(&json!([])),
            },
            None => not_found(),
        };
    }

    not_found()
}

fn tweak_reply(s: &mut BlindbitScript, height: &str, cut_through: bool) -> (String, String) {
    let Some(h) = parse_height(height) else {
        return not_found();
    };
    if cut_through {
        s.cut_through_hits.push_back(h);
    } else {
        s.tweak_index_hits.push_back(h);
    }
    if s.empty_but_valid {
        return reply(&json!([]));
    }
    match s.blocks.get(&h) {
        Some(block) => {
            let tweaks: Vec<PublicKey> = if cut_through {
                block.cut_through_tweaks.clone()
            } else {
                block.full_tweaks.clone()
            };
            let encoded: Vec<String> = tweaks.iter().map(ToString::to_string).collect();
            reply(&json!(encoded))
        }
        None => not_found(),
    }
}

fn filter_reply(s: &BlindbitScript, height: &str, kind: &str) -> (String, String) {
    let Some(h) = parse_height(height) else {
        return not_found();
    };
    let hash = if h == 1 {
        s.hash_at_height_1.or_else(|| block_hash(s, h))
    } else {
        block_hash(s, h)
    };
    match hash {
        Some(hash) => {
            // BIP-158 filter item count (leading varint of the filter
            // data): the fixture has no real filter, but the item count
            // must be CONSISTENT with the scripted tweaks — the backend
            // refuses index data whose tweak hits disagree with the
            // new-utxos filter in either direction (never scan on
            // inconsistent index data). One scripted taproot output when
            // the block carries tweaks, none otherwise; a block's
            // `filter_elements` are added on top (a payable block's derived
            // output keys — the receiver's GCS query hits them).
            let filler = u64::from(
                s.blocks
                    .get(&h)
                    .is_some_and(|block| {
                        !block.full_tweaks.is_empty() || !block.cut_through_tweaks.is_empty()
                    }),
            );
            let elements = s
                .blocks
                .get(&h)
                .map(|block| block.filter_elements.clone())
                .unwrap_or_default();
            reply(&json!({
                "block_hash": hash.to_string(),
                "block_height": h,
                "data": gcs_filter_hex(&hash, &elements, filler),
                "filter_type": i32::from(kind == "spent"),
            }))
        }
        None => not_found(),
    }
}

/// Well-formed fake BIP-158 filter content, hex-encoded.
///
/// The consumer runs real GCS `match_any` against this content keyed by the
/// block hash: a bare count varint is a TRUNCATED filter and makes every
/// query fail with an I/O EOF, so the body is a real Golomb-Rice coded set
/// built with the same keys the reader derives (`k0`/`k1` from the block
/// hash, BIP-158 P=19, M=784931). The elements are filler
/// (block-hash-derived, never a receiver candidate key), so the filter is
/// queryable but matches nothing.
fn gcs_filter_hex(hash: &BlockHash, elements: &[Vec<u8>], filler_count: u64) -> String {
    let bytes = hash.as_byte_array();
    let k0 = u64::from_le_bytes(bytes[0..8].try_into().expect("8 byte slice"));
    let k1 = u64::from_le_bytes(bytes[8..16].try_into().expect("8 byte slice"));
    let mut content = Vec::new();
    {
        let mut writer =
            bitcoin::bip158::GcsFilterWriter::new(&mut content, k0, k1, 784_931, 19);
        for element in elements {
            writer.add_element(element);
        }
        for i in 0..filler_count {
            let mut element = *bytes;
            element[0] = u8::try_from(i).expect("filter item count fits a byte");
            writer.add_element(&element);
        }
        writer.finish().expect("gcs filter build");
    }
    let mut hex = String::with_capacity(content.len() * 2);
    for byte in content {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn block_hash(s: &BlindbitScript, h: u32) -> Option<BlockHash> {
    s.blocks.get(&h).map(|b| b.hash)
}

fn parse_height(raw: &str) -> Option<u32> {
    raw.parse().ok()
}

fn reply(value: &Value) -> (String, String) {
    ("200 OK".to_owned(), value.to_string())
}

fn not_found() -> (String, String) {
    (
        "404 Not Found".to_owned(),
        json!({ "error": "unmocked endpoint" }).to_string(),
    )
}
