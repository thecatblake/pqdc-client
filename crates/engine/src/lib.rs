//! The Engine API, as far as a pq-dc consensus client drives an execution
//! client: build a payload on a parent, hand a payload over for validation,
//! and move the execution head.
//!
//! [`HttpEngine`] speaks the JSON-RPC of Amsterdam-capable execution clients
//! (`engine_forkchoiceUpdatedV4`, `engine_getPayloadV6`, `engine_newPayloadV5`)
//! with JWT authentication. [`MockEngine`] is an in-process stand-in for tests.

mod http;
mod json;
mod mock;

pub use http::HttpEngine;
pub use mock::MockEngine;

use pqdc_state_transition::ExecutionEngine;
use pqdc_types::*;

/// What the execution client should treat as head, safe and finalized.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForkchoiceState {
    pub head_block_hash: Hash32,
    pub safe_block_hash: Hash32,
    pub finalized_block_hash: Hash32,
}

/// What a new payload must contain, beyond its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadAttributes {
    pub timestamp: u64,
    pub prev_randao: Bytes32,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: Root,
    pub slot_number: Slot,
    pub target_gas_limit: u64,
}

/// A payload build in progress.
pub type PayloadId = [u8; 8];

/// A payload as the execution client built it.
#[derive(Clone, Debug)]
pub struct BuiltPayload {
    pub payload: ExecutionPayload,
    pub execution_requests: ExecutionRequests,
    /// The commitments of the blobs its transactions carry.
    pub blob_kzg_commitments: Vec<KZGCommitment>,
}

#[derive(Debug)]
pub enum Error {
    /// The request did not reach the execution client, or the reply was not HTTP 200.
    Transport(String),
    /// The execution client answered with a JSON-RPC error.
    Rpc { code: i64, message: String },
    /// The reply does not have the expected shape.
    Malformed(String),
    /// The execution client does not accept the fork choice state (`SYNCING` or `INVALID`).
    Rejected(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Transport(e) => write!(f, "engine transport: {e}"),
            Error::Rpc { code, message } => write!(f, "engine error {code}: {message}"),
            Error::Malformed(e) => write!(f, "engine reply malformed: {e}"),
            Error::Rejected(e) => write!(f, "engine rejected the fork choice state: {e}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// The execution client. `verify_and_notify_new_payload` comes from the
/// state transition's [`ExecutionEngine`].
pub trait Engine: ExecutionEngine {
    /// The hash of the execution genesis block.
    fn genesis_block_hash(&self) -> Result<Hash32>;

    /// Move the execution head, and with `attributes` start building a payload on it.
    fn forkchoice_updated(
        &self,
        state: &ForkchoiceState,
        attributes: Option<&PayloadAttributes>,
    ) -> Result<Option<PayloadId>>;

    /// The payload of a build started by [`Engine::forkchoice_updated`].
    fn get_payload(&self, id: PayloadId) -> Result<BuiltPayload>;
}
