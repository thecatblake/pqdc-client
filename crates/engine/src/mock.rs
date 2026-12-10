//! An execution client that builds empty payloads in memory. It checks what
//! a real one would about the order of calls: a payload's parent must be
//! known, and the head must be a known block.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

use pqdc_crypto::sha256;
use pqdc_ssz::{FixedBytes, ProgressiveList, Ssz};
use pqdc_state_transition::ExecutionEngine;
use pqdc_types::*;

use crate::{BuiltPayload, Engine, Error, ForkchoiceState, PayloadAttributes, PayloadId, Result};

#[derive(Default)]
struct State {
    /// Block number by hash, for every block built or validated.
    blocks: HashMap<Hash32, u64>,
    builds: HashMap<PayloadId, (Hash32, PayloadAttributes)>,
    head: Hash32,
    rejected: HashSet<Hash32>,
}

pub struct MockEngine {
    genesis: Hash32,
    state: Mutex<State>,
}

impl MockEngine {
    pub fn new(genesis: Hash32) -> Self {
        let state = State { blocks: HashMap::from([(genesis, 0)]), head: genesis, ..State::default() };
        Self { genesis, state: Mutex::new(state) }
    }

    /// The current head and its block number.
    pub fn head(&self) -> (Hash32, u64) {
        let state = self.state.lock().unwrap();
        (state.head, state.blocks[&state.head])
    }

    /// How many blocks are known, the genesis block included.
    pub fn block_count(&self) -> usize {
        self.state.lock().unwrap().blocks.len()
    }

    /// Make `verify_and_notify_new_payload` fail for `block_hash`.
    pub fn reject(&self, block_hash: Hash32) {
        self.state.lock().unwrap().rejected.insert(block_hash);
    }
}

impl ExecutionEngine for MockEngine {
    fn verify_and_notify_new_payload(&self, request: &NewPayloadRequest) -> bool {
        let payload = &request.execution_payload;
        let mut state = self.state.lock().unwrap();
        let Some(parent_number) = state.blocks.get(&payload.parent_hash).copied() else {
            return false;
        };
        if state.rejected.contains(&payload.block_hash) || payload.block_number != parent_number + 1 {
            return false;
        }
        state.blocks.insert(payload.block_hash, payload.block_number);
        true
    }
}

impl Engine for MockEngine {
    fn genesis_block_hash(&self) -> Result<Hash32> {
        Ok(self.genesis)
    }

    fn forkchoice_updated(
        &self,
        forkchoice: &ForkchoiceState,
        attributes: Option<&PayloadAttributes>,
    ) -> Result<Option<PayloadId>> {
        let mut state = self.state.lock().unwrap();
        if !state.blocks.contains_key(&forkchoice.head_block_hash) {
            return Err(Error::Rejected("SYNCING: unknown head".into()));
        }
        state.head = forkchoice.head_block_hash;
        Ok(attributes.map(|attributes| {
            let mut seed = forkchoice.head_block_hash.0.to_vec();
            seed.extend_from_slice(&attributes.slot_number.to_le_bytes());
            seed.extend_from_slice(&attributes.parent_beacon_block_root.0);
            let id: PayloadId = sha256(&seed)[..8].try_into().unwrap();
            state.builds.insert(id, (forkchoice.head_block_hash, attributes.clone()));
            id
        }))
    }

    fn get_payload(&self, id: PayloadId) -> Result<BuiltPayload> {
        let state = self.state.lock().unwrap();
        let (parent_hash, attributes) =
            state.builds.get(&id).ok_or(Error::Rpc { code: -38001, message: "unknown payload".into() })?;
        let mut payload = ExecutionPayload {
            parent_hash: *parent_hash,
            fee_recipient: attributes.suggested_fee_recipient,
            prev_randao: attributes.prev_randao,
            block_number: state.blocks[parent_hash] + 1,
            gas_limit: attributes.target_gas_limit,
            timestamp: attributes.timestamp,
            withdrawals: ProgressiveList::new(attributes.withdrawals.clone()),
            slot_number: attributes.slot_number,
            ..ExecutionPayload::default()
        };
        // Any value that commits to the content will do as a block hash.
        let mut preimage = payload.hash_tree_root().0.to_vec();
        preimage.extend_from_slice(&attributes.parent_beacon_block_root.0);
        payload.block_hash = FixedBytes(sha256(&preimage));
        Ok(BuiltPayload {
            payload,
            execution_requests: ExecutionRequests::default(),
            blob_kzg_commitments: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(slot: u64) -> PayloadAttributes {
        PayloadAttributes {
            timestamp: 6 * slot,
            prev_randao: FixedBytes([1; 32]),
            suggested_fee_recipient: FixedBytes([2; 20]),
            withdrawals: Vec::new(),
            parent_beacon_block_root: FixedBytes([3; 32]),
            slot_number: slot,
            target_gas_limit: 30_000_000,
        }
    }

    fn request(payload: ExecutionPayload) -> NewPayloadRequest {
        NewPayloadRequest { execution_payload: payload, ..NewPayloadRequest::default() }
    }

    #[test]
    fn builds_validates_and_moves_the_head_in_order() {
        let genesis = FixedBytes([9; 32]);
        let engine = MockEngine::new(genesis);
        let at = |hash| ForkchoiceState { head_block_hash: hash, ..ForkchoiceState::default() };

        let id = engine.forkchoice_updated(&at(genesis), Some(&attributes(1))).unwrap().unwrap();
        let first = engine.get_payload(id).unwrap().payload;
        assert_eq!((first.parent_hash, first.block_number, first.slot_number), (genesis, 1, 1));

        // The head cannot move to a block that was never validated.
        assert!(engine.forkchoice_updated(&at(first.block_hash), None).is_err());
        assert!(engine.verify_and_notify_new_payload(&request(first.clone())));
        assert_eq!(engine.forkchoice_updated(&at(first.block_hash), None).unwrap(), None);
        assert_eq!(engine.head(), (first.block_hash, 1));

        // A payload whose parent is unknown is invalid, and so is a rejected one.
        let mut orphan = first.clone();
        orphan.parent_hash = FixedBytes([4; 32]);
        assert!(!engine.verify_and_notify_new_payload(&request(orphan)));
        let id = engine.forkchoice_updated(&at(first.block_hash), Some(&attributes(2))).unwrap().unwrap();
        let second = engine.get_payload(id).unwrap().payload;
        engine.reject(second.block_hash);
        assert!(!engine.verify_and_notify_new_payload(&request(second)));
        assert_eq!(engine.block_count(), 2);
    }
}
