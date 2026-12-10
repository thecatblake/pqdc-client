//! The Engine API over authenticated JSON-RPC.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pqdc_crypto::sha256;
use pqdc_state_transition::{requests::get_execution_requests, requests::get_execution_requests_list, ExecutionEngine};
use pqdc_types::*;
use serde_json::{json, Value};

use crate::{json as j, BuiltPayload, Engine, Error, ForkchoiceState, PayloadAttributes, PayloadId, Result};

/// An execution client reached over HTTP.
pub struct HttpEngine {
    url: String,
    secret: Vec<u8>,
    agent: ureq::Agent,
    next_id: AtomicU64,
}

/// HMAC-SHA-256 (RFC 2104).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).chain(message.iter().copied()).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).chain(sha256(&inner)).collect();
    sha256(&outer)
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// The token of the Engine API authentication: HS256 over an `iat` claim.
fn jwt(secret: &[u8], issued_at: u64) -> String {
    let header = base64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = base64url(format!(r#"{{"iat":{issued_at}}}"#).as_bytes());
    let signature = base64url(&hmac_sha256(secret, format!("{header}.{claims}").as_bytes()));
    format!("{header}.{claims}.{signature}")
}

impl HttpEngine {
    /// `secret_hex` is the content of the JWT secret file: 32 bytes in hex,
    /// with or without `0x`.
    pub fn new(url: &str, secret_hex: &str) -> Result<Self> {
        let secret = j::parse_data(&Value::String(format!("0x{}", secret_hex.trim().trim_start_matches("0x"))), "jwt secret")?;
        let agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(8))).build().into();
        Ok(Self { url: url.to_string(), secret, agent, next_id: AtomicU64::new(1) })
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let request = json!({
            "jsonrpc": "2.0",
            "id": self.next_id.fetch_add(1, Ordering::Relaxed),
            "method": method,
            "params": params,
        });
        let mut response = self
            .agent
            .post(&self.url)
            .header("authorization", format!("Bearer {}", jwt(&self.secret, now)))
            .send_json(&request)
            .map_err(|e| Error::Transport(format!("{method}: {e}")))?;
        let reply: Value =
            response.body_mut().read_json().map_err(|e| Error::Transport(format!("{method}: {e}")))?;
        if let Some(error) = reply.get("error").filter(|e| !e.is_null()) {
            return Err(Error::Rpc {
                code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: format!("{method}: {error}"),
            });
        }
        reply.get("result").cloned().ok_or_else(|| Error::Malformed(format!("{method}: no result")))
    }
}

impl ExecutionEngine for HttpEngine {
    fn verify_and_notify_new_payload(&self, request: &NewPayloadRequest) -> bool {
        let params = json!([
            j::execution_payload(&request.execution_payload),
            request.versioned_hashes.iter().map(|hash| j::data(&hash.0)).collect::<Vec<_>>(),
            j::data(&request.parent_beacon_block_root.0),
            get_execution_requests_list(&request.execution_requests)
                .iter()
                .map(|entry| j::data(entry))
                .collect::<Vec<_>>(),
        ]);
        match self.call("engine_newPayloadV5", params) {
            // `ACCEPTED` and `SYNCING` mean the execution client cannot judge
            // the payload yet. The caller must feed payloads in chain order,
            // so anything but `VALID` is a failure here.
            Ok(status) => status.get("status").and_then(Value::as_str) == Some("VALID"),
            Err(_) => false,
        }
    }
}

impl Engine for HttpEngine {
    fn genesis_block_hash(&self) -> Result<Hash32> {
        let block = self.call("eth_getBlockByNumber", json!(["0x0", false]))?;
        j::parse_fixed(block.get("hash").unwrap_or(&Value::Null), "genesis hash")
    }

    fn forkchoice_updated(
        &self,
        state: &ForkchoiceState,
        attributes: Option<&PayloadAttributes>,
    ) -> Result<Option<PayloadId>> {
        let params = json!([
            {
                "headBlockHash": j::data(&state.head_block_hash.0),
                "safeBlockHash": j::data(&state.safe_block_hash.0),
                "finalizedBlockHash": j::data(&state.finalized_block_hash.0),
            },
            attributes.map(j::payload_attributes),
        ]);
        let reply = self.call("engine_forkchoiceUpdatedV4", params)?;
        let status = reply.pointer("/payloadStatus/status").and_then(Value::as_str).unwrap_or("");
        if status != "VALID" {
            return Err(Error::Rejected(reply.to_string()));
        }
        match reply.get("payloadId").filter(|id| !id.is_null()) {
            Some(id) => Ok(Some(j::parse_fixed::<8>(id, "payloadId")?.0)),
            None => Ok(None),
        }
    }

    fn get_payload(&self, id: PayloadId) -> Result<BuiltPayload> {
        let reply = self.call("engine_getPayloadV6", json!([j::data(&id)]))?;
        let payload = j::parse_execution_payload(
            reply.get("executionPayload").ok_or_else(|| Error::Malformed("executionPayload".into()))?,
        )?;
        let entries = |pointer: &str| -> Result<Vec<Vec<u8>>> {
            match reply.pointer(pointer).and_then(Value::as_array) {
                Some(entries) => entries.iter().map(|entry| j::parse_data(entry, pointer)).collect(),
                None => Ok(Vec::new()),
            }
        };
        let execution_requests = get_execution_requests(&entries("/executionRequests")?)
            .map_err(|e| Error::Malformed(format!("executionRequests: {e}")))?;
        let blob_kzg_commitments = entries("/blobsBundle/commitments")?
            .into_iter()
            .map(|c| c.try_into().map(pqdc_ssz::FixedBytes).map_err(|_| Error::Malformed("commitment".into())))
            .collect::<Result<_>>()?;
        Ok(BuiltPayload { payload, execution_requests, blob_kzg_commitments })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test case 2.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block.
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn base64url_has_no_padding() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn jwt_has_three_parts_and_a_stable_signature() {
        let token = jwt(&[7; 32], 1_700_000_000);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
        assert_eq!(token, jwt(&[7; 32], 1_700_000_000));
        assert_ne!(token, jwt(&[8; 32], 1_700_000_000));
    }
}
