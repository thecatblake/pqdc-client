//! The pq-dc beacon chain state transition function.
//!
//! A port of `specs/_features/pq/beacon-chain.md` (and the parts of the forks
//! below it that pq-dc keeps) at `consensus-specs@bde2349e`. Function names
//! and order follow the spec so the two can be read side by side.
//!
//! Where the spec `assert`s or raises, these functions return [`Error`]. A
//! state that a failed transition has touched must be discarded, as the spec
//! requires; callers transition a copy.

pub mod block;
pub mod epoch;
pub mod helpers;
pub mod operations;
pub mod requests;
pub mod withdrawals;

use pqdc_crypto::{AggregateVerifier, Vrf, Xmss};
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

pub use helpers::*;

/// Why a transition is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A spec assertion failed; the message names it.
    Invalid(&'static str),
    /// A value does not fit its SSZ type.
    Ssz(pqdc_ssz::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(message) => write!(f, "invalid transition: {message}"),
            Error::Ssz(error) => write!(f, "invalid transition: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<pqdc_ssz::Error> for Error {
    fn from(error: pqdc_ssz::Error) -> Self {
        Error::Ssz(error)
    }
}

pub type Result<T = ()> = std::result::Result<T, Error>;

/// Return `Err(Error::Invalid(message))` unless `condition` holds: the
/// spec's `assert`.
#[macro_export]
macro_rules! ensure {
    ($condition:expr, $message:literal) => {
        if !($condition) {
            return Err($crate::Error::Invalid($message));
        }
    };
}

/// What a transition needs besides the state: the chain configuration and
/// the cryptography backends.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub config: &'a Config,
    pub xmss: &'a dyn Xmss,
    pub vrf: &'a dyn Vrf,
    pub aggregates: &'a dyn AggregateVerifier,
}

/// The execution engine, as far as the consensus layer calls into it.
pub trait ExecutionEngine {
    /// Return `true` if and only if the payload of `request` is valid.
    fn verify_and_notify_new_payload(&self, request: &NewPayloadRequest) -> bool;
}

/// An engine that accepts every payload, as the spec's `NoopExecutionEngine`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopExecutionEngine;

impl ExecutionEngine for NoopExecutionEngine {
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequest) -> bool {
        true
    }
}

/// `state_transition`
pub fn state_transition(
    ctx: &Context,
    state: &mut BeaconState,
    signed_block: &SignedBeaconBlock,
    validate_result: bool,
) -> Result {
    let block = &signed_block.message;
    // Process slots (including those with no blocks) since block
    process_slots(ctx, state, block.slot)?;
    // Verify signature
    if validate_result {
        ensure!(verify_block_signature(ctx, state, signed_block)?, "block signature");
    }
    // Process block
    block::process_block(ctx, state, block)?;
    // Verify state root
    if validate_result {
        ensure!(block.state_root == state.hash_tree_root(), "block state root");
    }
    Ok(())
}

/// `verify_block_signature`
pub fn verify_block_signature(
    ctx: &Context,
    state: &BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<bool> {
    let proposer = validator(state, signed_block.message.proposer_index)?;
    let domain = get_domain(ctx, state, DOMAIN_BEACON_PROPOSER, None);
    let signing_root = compute_signing_root(&signed_block.message, domain);
    let leaf_index = compute_xmss_leaf_index(signed_block.message.slot, LEAF_OFFSET_BEACON_PROPOSER);
    Ok(ctx.xmss.verify(&proposer.pubkey.0, leaf_index, &signing_root.0, &signed_block.signature.0))
}

/// `process_slots`
pub fn process_slots(ctx: &Context, state: &mut BeaconState, slot: Slot) -> Result {
    ensure!(state.slot < slot, "process_slots: target slot not after state slot");
    while state.slot < slot {
        process_slot(state);
        // Process round on the start slot of the next round
        if (state.slot + 1) % SLOTS_PER_ROUND == 0 {
            epoch::process_round(ctx, state)?;
        }
        // Process epoch on the start slot of the next epoch
        if (state.slot + 1) % SLOTS_PER_EPOCH == 0 {
            epoch::process_epoch(ctx, state)?;
        }
        state.slot += 1;
    }
    Ok(())
}

/// `process_slot`
pub fn process_slot(state: &mut BeaconState) {
    let slot_index = us(state.slot % SLOTS_PER_HISTORICAL_ROOT);
    // Cache state root
    let previous_state_root = state.hash_tree_root();
    state.state_roots[slot_index] = previous_state_root;
    // Cache latest block header state root
    if state.latest_block_header.state_root.is_zero() {
        state.latest_block_header.state_root = previous_state_root;
    }
    // Cache block root
    let previous_block_root = state.latest_block_header.hash_tree_root();
    state.block_roots[slot_index] = previous_block_root;
    // Cache target checkpoint root
    if state.target_checkpoint.root.is_zero() {
        state.target_checkpoint.root = previous_block_root;
    }
    // Unset the next payload availability
    let next_slot_index = us((state.slot + 1) % SLOTS_PER_HISTORICAL_ROOT);
    state.execution_payload_availability[next_slot_index] = false;
}
