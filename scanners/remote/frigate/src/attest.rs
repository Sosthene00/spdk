//! bitcoind RPC client backing the D4 sanctioned hash cross-check.
//!
//! The electrum/friglet wire cannot self-attest a block hash for a height,
//! so the frigate leg only declares
//! [`spdk_core::monitor::Capability::VerifiedTipWithHash`] when a configured
//! bitcoind (the only tip authority, per D4) is supplied at connect and its
//! attestation agrees with the wire's own data path — fail-fast on mismatch
//! via [`spdk_core::monitor::probe_chain_identity`].

use std::time::Duration;

use bitcoin::BlockHash;
use spdk_core::monitor::ChainError;

// Bound on the bitcoind attestation leg (dsh N2): the electrum wire path
// this cross-check guards has a 10 s request timeout; the attesting surface
// must not be able to stall fail-fast either.
/// Minimal JSON-RPC client over HTTP basic-auth (the standard bitcoind
/// RPC surface). Only the calls the D4 attestation needs are exposed:
/// `getblockhash`.
pub struct BitcoindRpc {
    url: String,
    auth: Option<(String, String)>,
    client: reqwest::Client,
}

impl BitcoindRpc {
    /// Client for a bitcoind JSON-RPC endpoint (`http://host:port`).
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            auth: Some((user.into(), password.into())),
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client builder with only timeouts cannot fail"),
        }
    }

    /// `getblockhash` — the sanctioned tip/hash authority (D4).
    ///
    /// # Errors
    /// [`ChainError::FetchFailed`] on bitcoind -8 ("Block height out of
    /// range" — at an arbitrary height this means the node is behind or
    /// pruned, a retryable fact, CM-R2); [`ChainError::ConnectionLost`] on
    /// transport/HTTP/other RPC-error responses; [`ChainError::Consistency`]
    /// on a malformed result (the attestation must never be silently
    /// degraded to "unknown").
    pub async fn block_hash(&self, height: u32) -> Result<BlockHash, ChainError> {
        let body = serde_json::json!({
            "jsonrpc": "1.0",
            "id": "spdk-d4-attest",
            "method": "getblockhash",
            "params": [height],
        });
        let mut req = self.client.post(&self.url).json(&body);
        if let Some((user, password)) = &self.auth {
            req = req.basic_auth(user, Some(password));
        }
        let resp = req.send().await.map_err(|e| ChainError::ConnectionLost {
            detail: format!("bitcoind RPC getblockhash({height}) failed: {e}"),
        })?;
        let status = resp.status();
        let value: serde_json::Value =
            resp.json().await.map_err(|e| ChainError::ConnectionLost {
                detail: format!(
                    "bitcoind RPC getblockhash({height}) returned non-JSON (HTTP {status}): {e}"
                ),
            })?;
        if let Some(err) = value.get("error").filter(|e| !e.is_null()) {
            // bitcoind -8 ("Block height out of range") at an arbitrary
            // height usually means the node is behind or pruned (CM-R2): a
            // retryable fetch failure, not a consistency fact. The dsh-N6
            // consistency ruling was made for the height-1 identity probe,
            // where the node is expected to have height 1; the checkpoint
            // attestation consumes this surface at arbitrary heights, where
            // -8 reads as a lagging node. A hash that IS returned but
            // mismatches stays a Consistency fact (the caller's
            // `verify_resume`); transport failures stay ConnectionLost.
            let detail = format!("bitcoind RPC getblockhash({height}) error: {err}");
            if err.get("code").and_then(serde_json::Value::as_i64) == Some(-8) {
                return Err(ChainError::FetchFailed { detail });
            }
            return Err(ChainError::ConnectionLost { detail });
        }
        let hex = value
            .get("result")
            .and_then(|r| r.as_str())
            .ok_or_else(|| ChainError::Consistency {
                detail: format!("bitcoind RPC getblockhash({height}) returned no hash"),
            })?;
        hex.parse::<BlockHash>()
            .map_err(|e| ChainError::Consistency {
                detail: format!(
                    "bitcoind RPC getblockhash({height}) returned a malformed hash: {e}"
                ),
            })
    }
}
