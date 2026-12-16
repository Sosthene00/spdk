//! Fake bitcoind JSON-RPC server for the D4 sanctioned hash cross-check.
//!
//! std-only (blocking `TcpListener`, one thread per connection), speaks just
//! enough HTTP/1.1 for `reqwest`. Every `getblockhash` response is scripted
//! per height, so attestation mismatches are staged deterministically — the
//! fixture mutates its script only on explicit test action, never on a timer.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use bitcoin::BlockHash;
use serde_json::{Value, json};

/// Scripted `getblockhash` responses, per height.
#[derive(Debug, Clone, Default)]
pub struct BitcoindScript {
    pub hashes: HashMap<u32, BlockHash>,
}

impl BitcoindScript {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_hash(mut self, height: u32, hash: BlockHash) -> Self {
        self.hashes.insert(height, hash);
        self
    }
}

/// Running fake bitcoind instance.
#[derive(Debug)]
pub struct BitcoindFixture {
    addr: String,
    script: Arc<Mutex<BitcoindScript>>,
}

impl BitcoindFixture {
    /// Bind `127.0.0.1:0` and serve the scripted script until dropped.
    pub fn start(script: BitcoindScript) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = listener.local_addr().expect("local addr").to_string();
        let script = Arc::new(Mutex::new(script));
        let served = script.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let served = served.clone();
                std::thread::spawn(move || serve(stream, &served));
            }
        });
        Self { addr, script }
    }

    /// RPC URL for [`frigate::attest::BitcoindRpc::new`] (no credentials —
    /// the fixture ignores auth).
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[must_use]
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Restage a height's attested hash (explicit test action only).
    pub fn set_hash(&self, height: u32, hash: BlockHash) {
        self.script
            .lock()
            .expect("script lock")
            .hashes
            .insert(height, hash);
    }
}

fn serve(mut stream: TcpStream, script: &Arc<Mutex<BitcoindScript>>) {
    while let Some(request) = read_request(&mut stream) {
        let height = u32::try_from(
            request
                .get("params")
                .and_then(|p| p.get(0))
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
        .unwrap_or(0);
        let reply = match request.get("method").and_then(Value::as_str) {
            Some("getblockhash") => match script.lock().expect("script lock").hashes.get(&height) {
                Some(hash) => {
                    json!({"result": hash.to_string(), "error": Value::Null, "id": request.get("id").cloned().unwrap_or(Value::Null)})
                }
                None => {
                    json!({"result": Value::Null, "error": {"code": -8, "message": format!("Block height out of range: {height}")}, "id": request.get("id").cloned().unwrap_or(Value::Null)})
                }
            },
            other => {
                json!({"result": Value::Null, "error": {"code": -32601, "message": format!("Method not found: {:?}", other)}, "id": request.get("id").cloned().unwrap_or(Value::Null)})
            }
        };
        let body = serde_json::to_string(&reply).expect("serialize reply");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            body.len(),
            body
        );
        if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
    }
}

/// Read one HTTP request (head + Content-Length body); `None` on EOF/error.
fn read_request(stream: &mut TcpStream) -> Option<Value> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    let len: usize = head_text
        .lines()
        .find_map(|line| {
            let lower = line.trim().to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body).ok()?;
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            // Reply with a JSON-RPC parse error instead of panicking (dsh
            // N5): a panic here kills the per-connection thread and the
            // client hangs on its timeout — the loud failure must surface
            // through the client's typed error instead.
            let reply = json!({"result": Value::Null, "error": {"code": -32700, "message": format!("parse error: {e}")}, "id": Value::Null});
            let body_text = serde_json::to_string(&reply).expect("serialize reply");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_text.len(),
                body_text
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            return None;
        }
    };
    Some(request)
}
