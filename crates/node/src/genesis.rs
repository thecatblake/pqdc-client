//! The genesis of a pq-dc network that starts in the `pq` fork, and the
//! placeholder keys of test networks.
//!
//! With [`stub_validators`] this is the genesis that the vector generator
//! builds (`vectors/lib.py`, `create_genesis_state`), so the reference vectors
//! check it. Those keys are **not secret**: a public key is a hash of the
//! validator's number and [`StubSigner`] signs with stubs that only carry a
//! leaf index, for networks that run with signature verification off.
//!
//! In every network the VRF trees are placeholders: all slots of a tree open
//! to the same leaf ([`placeholder_vrf_tree`]).

use pqdc_crypto::sha256;
use pqdc_ssz::{BitVector, FixedBytes, Ssz, Vector};
use pqdc_state_transition::{helpers::*, Result};
use pqdc_types::{constants::*, preset::*, *};

/// The first builder's key number.
const BUILDER_KEY_BASE: u64 = 1 << 15;

/// The placeholder XMSS public key of key number `key`.
pub fn pubkey(key: u64) -> XMSSPubkey {
    let mut seed = [0u8; 32];
    seed[24..].copy_from_slice(&(key + 1).to_be_bytes());
    FixedBytes(sha256(&[&b"XMSS stub pubkey"[..], &seed].concat()))
}

/// The placeholder VRF tree of `leaf`: its root and its proof for any slot.
pub fn placeholder_vrf_tree(leaf: [u8; 32]) -> ([u8; 32], Vec<[u8; 32]>) {
    pqdc_crypto::placeholder_vrf_tree(leaf, VRF_TREE_DEPTH as usize)
}

fn stub_vrf_leaf(key: u64) -> [u8; 32] {
    sha256(&[&b"vrf leaf"[..], &key.to_le_bytes()].concat())
}

pub fn vrf_root(key: u64) -> Root {
    FixedBytes(placeholder_vrf_tree(stub_vrf_leaf(key)).0)
}

/// A stub signature: like a real one, it starts with its leaf index.
pub fn stub_signature(leaf_index: u64) -> XMSSSignature {
    let mut signature = [0x11u8; XMSS_SIGNATURE_SIZE];
    signature[..4].copy_from_slice(&(leaf_index as u32).to_le_bytes());
    FixedBytes(signature)
}

fn address(tag: &[u8], index: u64) -> ExecutionAddress {
    let hash = sha256(&[tag, &index.to_le_bytes()].concat());
    FixedBytes(hash[..20].try_into().expect("20 bytes"))
}

fn credentials(prefix: u8, address: &ExecutionAddress) -> Bytes32 {
    let mut out = [0u8; 32];
    out[0] = prefix;
    out[12..].copy_from_slice(&address.0);
    FixedBytes(out)
}

/// The keys a validator registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisValidator {
    pub pubkey: XMSSPubkey,
    pub vrf_root: Root,
}

/// What a genesis is made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisParams {
    /// Seconds since the Unix epoch.
    pub genesis_time: u64,
    /// The hash of the execution genesis block.
    pub execution_block_hash: Hash32,
    /// The validators, in the order of their indices.
    pub validators: Vec<GenesisValidator>,
    pub builder_count: u64,
}

/// The validators with key numbers `0..count`, for [`StubSigner`].
pub fn stub_validators(count: u64) -> Vec<GenesisValidator> {
    (0..count).map(|key| GenesisValidator { pubkey: pubkey(key), vrf_root: vrf_root(key) }).collect()
}

/// A signer for networks without signature verification: the keys of
/// [`stub_validators`], stub signatures, nothing recorded.
pub struct StubSigner {
    keys: std::collections::HashMap<[u8; 32], u64>,
}

impl StubSigner {
    pub fn new(keys: impl IntoIterator<Item = u64>) -> Self {
        Self { keys: keys.into_iter().map(|key| (pubkey(key).0, key)).collect() }
    }
}

impl pqdc_crypto::Signer for StubSigner {
    fn public_keys(&self) -> Vec<[u8; 32]> {
        self.keys.keys().copied().collect()
    }

    fn sign(&self, pubkey: &[u8; 32], leaf_index: u64, _: &[u8; 32]) -> core::result::Result<Vec<u8>, pqdc_crypto::SignError> {
        self.keys.get(pubkey).ok_or(pqdc_crypto::SignError::UnknownKey)?;
        Ok(stub_signature(leaf_index).0.to_vec())
    }

    fn vrf_proof(&self, pubkey: &[u8; 32], _: u64) -> core::result::Result<Vec<[u8; 32]>, pqdc_crypto::SignError> {
        let key = self.keys.get(pubkey).ok_or(pqdc_crypto::SignError::UnknownKey)?;
        Ok(placeholder_vrf_tree(stub_vrf_leaf(*key)).1)
    }

    fn load_record(&self, _: &[u8; 32], _: &str) -> core::result::Result<Option<Vec<u8>>, pqdc_crypto::SignError> {
        Ok(None)
    }

    fn store_record(&self, _: &[u8; 32], _: &str, _: &[u8]) -> core::result::Result<(), pqdc_crypto::SignError> {
        Ok(())
    }
}

/// The genesis state.
pub fn genesis_state(config: &Config, params: &GenesisParams) -> Result<BeaconState> {
    let validator_count = params.validators.len() as u64;
    let eth1_block_hash = FixedBytes([0xda; 32]);
    let mut state = BeaconState {
        genesis_time: params.genesis_time,
        fork: Fork {
            previous_version: FixedBytes(config.eip8483_fork_version),
            current_version: FixedBytes(config.pq_fork_version),
            epoch: GENESIS_EPOCH,
        },
        randao_mixes: Vector::new(vec![eth1_block_hash; EPOCHS_PER_HISTORICAL_VECTOR as usize])?,
        eth1_data: Eth1Data {
            deposit_root: FixedBytes([0x42; 32]),
            deposit_count: validator_count,
            block_hash: eth1_block_hash,
        },
        ..BeaconState::default()
    };
    for (i, genesis_validator) in (0u64..).zip(&params.validators) {
        let addr = address(b"validator", i);
        let (balance, withdrawal_credentials) = if i % 5 == 0 {
            (64_000_000_000, credentials(COMPOUNDING_WITHDRAWAL_PREFIX, &addr))
        } else if i % 7 == 0 {
            // Credentials that no withdrawal applies to.
            let mut hash = sha256(&addr.0);
            hash[0] = 0;
            (32_000_000_000, FixedBytes(hash))
        } else {
            (32_000_000_000, credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, &addr))
        };
        state.validators.push(Validator {
            pubkey: genesis_validator.pubkey,
            vrf_root: genesis_validator.vrf_root,
            withdrawal_credentials,
            effective_balance: balance,
            slashed: false,
            activation_eligibility_epoch: GENESIS_EPOCH,
            activation_epoch: GENESIS_EPOCH,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        });
        state.balances.push(balance);
        state.inactivity_scores.push(0);
        state.round_participation.push(0);
        state.target_participation.push(false);
        state.progress_participation.push(false);
    }
    state.genesis_validators_root = state.validators.hash_tree_root();

    state.latest_block_hash = params.execution_block_hash;
    state.latest_execution_payload_bid = ExecutionPayloadBid {
        // The genesis bid's block hash is the empty hash
        parent_block_hash: params.execution_block_hash,
        execution_requests_root: ExecutionRequests::default().hash_tree_root(),
        ..ExecutionPayloadBid::default()
    };
    state.latest_block_header =
        BeaconBlockHeader { body_root: genesis_block_body(&state).hash_tree_root(), ..Default::default() };

    for i in 0..params.builder_count {
        state.builders.push(Builder {
            pubkey: pubkey(BUILDER_KEY_BASE + i),
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: address(b"builder", i),
            balance: 10 * MIN_DEPOSIT_AMOUNT,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        });
    }
    state.execution_payload_availability = BitVector::new(vec![true; SLOTS_PER_HISTORICAL_ROOT as usize])?;

    // The first height, with its root filled in by the first `process_slot`
    state.target_checkpoint = HeightCheckpoint { height: 1, root: Root::ZERO };

    let mut lookahead = Vec::new();
    for epoch in 0..=MIN_SEED_LOOKAHEAD {
        lookahead.extend(get_beacon_proposer_indices(&state, epoch)?);
    }
    state.proposer_lookahead = Vector::new(lookahead)?;

    // `initialize_ptc_window`: an empty previous epoch, then the current
    // epoch and the lookahead.
    let slots = SLOTS_PER_EPOCH * (MIN_SEED_LOOKAHEAD + 1);
    let mut ptcs = vec![PayloadTimelinessCommittee::default(); SLOTS_PER_EPOCH as usize];
    for slot in 0..slots {
        ptcs.push(compute_ptc(&state, slot)?);
    }
    state.ptc_window = Vector::new(ptcs)?;
    // `initialize_head_vote_committee_window`
    let mut committees = vec![HeadVoteCommittee::default(); SLOTS_PER_EPOCH as usize];
    for slot in 0..slots {
        committees.push(compute_head_vote_committee(&state, slot)?);
    }
    state.head_vote_committee_window = Vector::new(committees)?;
    Ok(state)
}

fn genesis_block_body(state: &BeaconState) -> BeaconBlockBody {
    let mut body = BeaconBlockBody::default();
    body.signed_execution_payload_bid.message = state.latest_execution_payload_bid.clone();
    body
}

/// The block that `state` is the post-state of.
pub fn genesis_block(state: &BeaconState) -> BeaconBlock {
    BeaconBlock {
        state_root: state.hash_tree_root(),
        body: genesis_block_body(state),
        ..BeaconBlock::default()
    }
}
