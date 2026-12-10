//! The SSZ types of the pq-dc spec.
//!
//! Field order, tree shape and active-fields layouts follow
//! `specs/_features/pq/beacon-chain.md` and the forks it builds on.

use crate::constants::XMSS_SIGNATURE_SIZE;
use crate::preset::*;
use pqdc_ssz::{
    ssz_container, ssz_progressive_container, BitVector, ByteList, FixedBytes, List,
    ProgressiveBitList, ProgressiveList, Root, Vector, U256,
};

// Custom types
pub type Slot = u64;
pub type Epoch = u64;
pub type Round = u64;
pub type Height = u64;
pub type Gwei = u64;
pub type ValidatorIndex = u64;
pub type BuilderIndex = u64;
pub type CommitteeIndex = u64;
pub type WithdrawalIndex = u64;
pub type ParticipationFlags = u8;
pub type PayloadStatus = u8;
pub type Bytes32 = FixedBytes<32>;
pub type Bytes48 = FixedBytes<48>;
pub type Bytes96 = FixedBytes<96>;
pub type Hash32 = FixedBytes<32>;
pub type Version = FixedBytes<4>;
pub type DomainType = FixedBytes<4>;
pub type Domain = FixedBytes<32>;
pub type ExecutionAddress = FixedBytes<20>;
pub type KZGCommitment = FixedBytes<48>;
pub type VersionedHash = FixedBytes<32>;
pub type XMSSPubkey = FixedBytes<32>;
pub type XMSSSignature = FixedBytes<XMSS_SIGNATURE_SIZE>;

// Collection types
pub type VRFProof = Vector<Bytes32, 32>; // VRF_TREE_DEPTH + 1
pub type AttestationProof = ByteList<{ MAX_STARK_PROOF_SIZE as usize }>;
pub type AggregationBits = ProgressiveBitList;
pub type AttestationCommitteeBits = BitVector<{ ATTESTATION_COMMITTEES_PER_ROUND as usize }>;
pub type AttestingIndices = ProgressiveList<ValidatorIndex>;
pub type HeadVoteCommitteeBits = BitVector<{ HEAD_VOTE_COMMITTEE_SIZE as usize }>;
pub type HeadVoteCommitteeIndices = List<ValidatorIndex, { HEAD_VOTE_COMMITTEE_SIZE as usize }>;
pub type HeadVoteCommittee = Vector<ValidatorIndex, { HEAD_VOTE_COMMITTEE_SIZE as usize }>;
pub type HeadVoteCommitteeWindow =
    Vector<HeadVoteCommittee, { ((MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH) as usize }>;
pub type HeadVoteParticipation = Vector<HeadVoteCommitteeBits, { (2 * SLOTS_PER_EPOCH) as usize }>;
pub type HeadVoteSupportBits = ProgressiveBitList;
pub type HeightParticipation = ProgressiveList<bool>;
pub type RoundParticipation = ProgressiveList<ParticipationFlags>;
pub type PendingFinalities = List<PendingFinality, { PENDING_FINALITY_WINDOW as usize }>;
pub type PayloadTimelinessCommittee = Vector<ValidatorIndex, { PTC_SIZE as usize }>;
pub type PayloadTimelinessCommitteeWindow =
    Vector<PayloadTimelinessCommittee, { ((MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH) as usize }>;
pub type ProposerLookahead =
    Vector<ValidatorIndex, { ((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH) as usize }>;
pub type ExecutionPayloadAvailability = BitVector<{ SLOTS_PER_HISTORICAL_ROOT as usize }>;
pub type BuilderPendingPayments = Vector<BuilderPendingPayment, { (2 * SLOTS_PER_EPOCH) as usize }>;
pub type Transaction = ProgressiveList<u8>;
pub type DepositProof = Vector<Bytes32, 33>; // DEPOSIT_CONTRACT_TREE_DEPTH + 1

ssz_container! {
    pub struct Fork {
        pub previous_version: Version,
        pub current_version: Version,
        pub epoch: Epoch,
    }
}

ssz_container! {
    pub struct ForkData {
        pub current_version: Version,
        pub genesis_validators_root: Root,
    }
}

ssz_container! {
    pub struct SigningData {
        pub object_root: Root,
        pub domain: Domain,
    }
}

ssz_container! {
    pub struct Eth1Data {
        pub deposit_root: Root,
        pub deposit_count: u64,
        pub block_hash: Hash32,
    }
}

ssz_container! {
    pub struct HistoricalSummary {
        pub block_summary_root: Root,
        pub state_summary_root: Root,
    }
}

ssz_container! {
    pub struct BeaconBlockHeader {
        pub slot: Slot,
        pub proposer_index: ValidatorIndex,
        pub parent_root: Root,
        pub state_root: Root,
        pub body_root: Root,
    }
}

ssz_container! {
    pub struct SignedBeaconBlockHeader {
        pub message: BeaconBlockHeader,
        pub signature: XMSSSignature,
    }
}

ssz_container! {
    pub struct Validator {
        pub pubkey: XMSSPubkey,
        pub vrf_root: Root,
        pub withdrawal_credentials: Bytes32,
        pub effective_balance: Gwei,
        pub slashed: bool,
        pub activation_eligibility_epoch: Epoch,
        pub activation_epoch: Epoch,
        pub exit_epoch: Epoch,
        pub withdrawable_epoch: Epoch,
    }
}

ssz_container! {
    pub struct Builder {
        pub pubkey: XMSSPubkey,
        pub version: u8,
        pub execution_address: ExecutionAddress,
        pub balance: Gwei,
        pub deposit_epoch: Epoch,
        pub withdrawable_epoch: Epoch,
    }
}

ssz_container! {
    pub struct HeightCheckpoint {
        pub height: Height,
        pub root: Root,
    }
}

ssz_container! {
    pub struct AttestationData {
        pub target: HeightCheckpoint,
        pub timeout: bool,
        pub finality: HeightCheckpoint,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1]
    pub struct IndexedAttestation {
        pub attesting_indices: AttestingIndices,
        pub data: AttestationData,
        pub proof: AttestationProof,
        pub round: Round,
    }
}

ssz_container! {
    pub struct AttesterSlashing {
        pub attestation_1: IndexedAttestation,
        pub attestation_2: IndexedAttestation,
    }
}

ssz_container! {
    pub struct ProposerSlashing {
        pub signed_header_1: SignedBeaconBlockHeader,
        pub signed_header_2: SignedBeaconBlockHeader,
    }
}

ssz_progressive_container! {
    [1, 1, 0, 1, 1]
    pub struct Attestation {
        pub aggregation_bits: AggregationBits,
        pub data: AttestationData,
        pub committee_bits: AttestationCommitteeBits,
        pub round: Round,
    }
}

ssz_container! {
    pub struct SingleAttestation {
        pub committee_index: CommitteeIndex,
        pub attester_index: ValidatorIndex,
        pub data: AttestationData,
        pub signature: XMSSSignature,
        pub round: Round,
    }
}

ssz_container! {
    pub struct HeadVoteData {
        pub slot: Slot,
        pub beacon_block_root: Root,
        pub payload_status: PayloadStatus,
    }
}

ssz_progressive_container! {
    [1, 1]
    pub struct HeadVote {
        pub voter_indices: HeadVoteCommitteeIndices,
        pub data: HeadVoteData,
    }
}

ssz_container! {
    pub struct HeadVoteMessage {
        pub validator_index: ValidatorIndex,
        pub data: HeadVoteData,
        pub signature: XMSSSignature,
    }
}

ssz_container! {
    pub struct PayloadAttestationData {
        pub beacon_block_root: Root,
        pub slot: Slot,
        pub payload_present: bool,
        pub blob_data_available: bool,
    }
}

ssz_container! {
    pub struct PayloadAttestationMessage {
        pub validator_index: ValidatorIndex,
        pub data: PayloadAttestationData,
        pub signature: XMSSSignature,
    }
}

ssz_container! {
    pub struct PendingFinality {
        pub checkpoint: HeightCheckpoint,
        pub slot: Slot,
        pub participation: HeightParticipation,
    }
}

// Deposits. `BeaconBlockBody.deposits` is kept for layout stability and must
// be empty; deposits arrive as execution requests.

ssz_container! {
    pub struct DepositData {
        pub pubkey: Bytes48,
        pub withdrawal_credentials: Bytes32,
        pub amount: Gwei,
        pub signature: Bytes96,
    }
}

ssz_container! {
    pub struct Deposit {
        pub proof: DepositProof,
        pub data: DepositData,
    }
}

ssz_container! {
    pub struct PendingDeposit {
        pub pubkey: Bytes48,
        pub withdrawal_credentials: Bytes32,
        pub amount: Gwei,
        pub signature: Bytes96,
        pub slot: Slot,
    }
}

ssz_container! {
    pub struct PendingPartialWithdrawal {
        pub validator_index: ValidatorIndex,
        pub amount: Gwei,
        pub withdrawable_epoch: Epoch,
    }
}

ssz_container! {
    pub struct PendingConsolidation {
        pub source_index: ValidatorIndex,
        pub target_index: ValidatorIndex,
    }
}

// Execution requests

ssz_container! {
    pub struct DepositRequest {
        pub pubkey: Bytes48,
        pub withdrawal_credentials: Bytes32,
        pub amount: Gwei,
        pub signature: Bytes96,
        pub index: u64,
    }
}

ssz_container! {
    pub struct WithdrawalRequest {
        pub source_address: ExecutionAddress,
        pub validator_pubkey: Bytes48,
        pub amount: Gwei,
    }
}

ssz_container! {
    pub struct ConsolidationRequest {
        pub source_address: ExecutionAddress,
        pub source_pubkey: Bytes48,
        pub target_pubkey: Bytes48,
    }
}

ssz_container! {
    pub struct BuilderDepositRequest {
        pub pubkey: Bytes48,
        pub withdrawal_credentials: Bytes32,
        pub amount: Gwei,
        pub signature: Bytes96,
    }
}

ssz_container! {
    pub struct BuilderExitRequest {
        pub source_address: ExecutionAddress,
        pub pubkey: Bytes48,
    }
}

ssz_container! {
    pub struct ValidatorPreregistrationRequest {
        pub pubkey: XMSSPubkey,
        pub withdrawal_credentials: Bytes32,
        pub vrf_root: Root,
    }
}

ssz_container! {
    pub struct BuilderPreregistrationRequest {
        pub pubkey: XMSSPubkey,
        pub withdrawal_credentials: Bytes32,
    }
}

ssz_container! {
    pub struct VoluntaryExitRequest {
        pub pubkey: XMSSPubkey,
    }
}

ssz_container! {
    pub struct ValidatorPreregistration {
        pub pubkey: XMSSPubkey,
        pub withdrawal_credentials: Bytes32,
        pub vrf_root: Root,
        pub expiry_slot: Slot,
    }
}

ssz_container! {
    pub struct BuilderPreregistration {
        pub pubkey: XMSSPubkey,
        pub withdrawal_credentials: Bytes32,
        pub expiry_slot: Slot,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1, 1, 0, 0, 1, 1, 1]
    pub struct ExecutionRequests {
        pub deposits: ProgressiveList<DepositRequest>,
        pub withdrawals: ProgressiveList<WithdrawalRequest>,
        pub consolidations: ProgressiveList<ConsolidationRequest>,
        pub builder_deposits: ProgressiveList<BuilderDepositRequest>,
        pub builder_exits: ProgressiveList<BuilderExitRequest>,
        pub validator_preregistrations: ProgressiveList<ValidatorPreregistrationRequest>,
        pub builder_preregistrations: ProgressiveList<BuilderPreregistrationRequest>,
        pub voluntary_exits: ProgressiveList<VoluntaryExitRequest>,
    }
}

// Execution payloads and builders

ssz_container! {
    pub struct Withdrawal {
        pub index: WithdrawalIndex,
        pub validator_index: ValidatorIndex,
        pub address: ExecutionAddress,
        pub amount: Gwei,
    }
}

ssz_container! {
    pub struct BuilderPendingWithdrawal {
        pub fee_recipient: ExecutionAddress,
        pub amount: Gwei,
        pub builder_index: BuilderIndex,
    }
}

ssz_container! {
    pub struct BuilderPendingPayment {
        pub weight: Gwei,
        pub withdrawal: BuilderPendingWithdrawal,
        pub proposer_index: ValidatorIndex,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    pub struct ExecutionPayloadBid {
        pub parent_block_hash: Hash32,
        pub parent_block_root: Root,
        pub block_hash: Hash32,
        pub prev_randao: Bytes32,
        pub fee_recipient: ExecutionAddress,
        pub gas_limit: u64,
        pub builder_index: BuilderIndex,
        pub slot: Slot,
        pub value: Gwei,
        pub execution_payment: Gwei,
        pub blob_kzg_commitments: ProgressiveList<KZGCommitment>,
        pub execution_requests_root: Root,
    }
}

ssz_container! {
    pub struct SignedExecutionPayloadBid {
        pub message: ExecutionPayloadBid,
        pub signature: XMSSSignature,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    pub struct ExecutionPayload {
        pub parent_hash: Hash32,
        pub fee_recipient: ExecutionAddress,
        pub state_root: Bytes32,
        pub receipts_root: Bytes32,
        pub logs_bloom: FixedBytes<{ BYTES_PER_LOGS_BLOOM as usize }>,
        pub prev_randao: Bytes32,
        pub block_number: u64,
        pub gas_limit: u64,
        pub gas_used: u64,
        pub timestamp: u64,
        pub extra_data: ByteList<{ MAX_EXTRA_DATA_BYTES as usize }>,
        pub base_fee_per_gas: U256,
        pub block_hash: Hash32,
        pub transactions: ProgressiveList<Transaction>,
        pub withdrawals: ProgressiveList<Withdrawal>,
        pub blob_gas_used: u64,
        pub excess_blob_gas: u64,
        pub block_access_list: ProgressiveList<u8>,
        pub slot_number: u64,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1, 1]
    pub struct ExecutionPayloadEnvelope {
        pub payload: ExecutionPayload,
        pub execution_requests: ExecutionRequests,
        pub builder_index: BuilderIndex,
        pub beacon_block_root: Root,
        pub parent_beacon_block_root: Root,
    }
}

ssz_container! {
    pub struct SignedExecutionPayloadEnvelope {
        pub message: ExecutionPayloadEnvelope,
        pub signature: XMSSSignature,
    }
}

ssz_progressive_container! {
    [1, 1, 1, 1]
    pub struct NewPayloadRequest {
        pub execution_payload: ExecutionPayload,
        pub versioned_hashes: List<VersionedHash, { MAX_BLOB_COMMITMENTS_PER_BLOCK as usize }>,
        pub parent_beacon_block_root: Root,
        pub execution_requests: ExecutionRequests,
    }
}

// Blocks

ssz_progressive_container! {
    [1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1]
    pub struct BeaconBlockBody {
        pub randao_reveal: VRFProof,
        pub eth1_data: Eth1Data,
        pub graffiti: Bytes32,
        pub proposer_slashings: ProgressiveList<ProposerSlashing>,
        pub attester_slashings: ProgressiveList<AttesterSlashing>,
        pub attestations: ProgressiveList<Attestation>,
        pub deposits: ProgressiveList<Deposit>,
        pub signed_execution_payload_bid: SignedExecutionPayloadBid,
        pub parent_execution_requests: ExecutionRequests,
        pub proof: AttestationProof,
        pub head_votes: ProgressiveList<HeadVote>,
        pub head_vote_support: ProgressiveList<HeadVoteSupportBits>,
    }
}

ssz_container! {
    pub struct BeaconBlock {
        pub slot: Slot,
        pub proposer_index: ValidatorIndex,
        pub parent_root: Root,
        pub state_root: Root,
        pub body: BeaconBlockBody,
    }
}

ssz_container! {
    pub struct SignedBeaconBlock {
        pub message: BeaconBlock,
        pub signature: XMSSSignature,
    }
}

// State

ssz_progressive_container! {
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1,
     1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    pub struct BeaconState {
        pub genesis_time: u64,
        pub genesis_validators_root: Root,
        pub slot: Slot,
        pub fork: Fork,
        pub latest_block_header: BeaconBlockHeader,
        pub block_roots: Vector<Root, { SLOTS_PER_HISTORICAL_ROOT as usize }>,
        pub state_roots: Vector<Root, { SLOTS_PER_HISTORICAL_ROOT as usize }>,
        pub historical_roots: List<Root, { HISTORICAL_ROOTS_LIMIT as usize }>,
        pub eth1_data: Eth1Data,
        pub eth1_data_votes:
            List<Eth1Data, { (EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH) as usize }>,
        pub eth1_deposit_index: u64,
        pub validators: ProgressiveList<Validator>,
        pub balances: ProgressiveList<Gwei>,
        pub randao_mixes: Vector<Bytes32, { EPOCHS_PER_HISTORICAL_VECTOR as usize }>,
        pub slashings: Vector<Gwei, { EPOCHS_PER_SLASHINGS_VECTOR as usize }>,
        pub inactivity_scores: ProgressiveList<u64>,
        pub latest_block_hash: Hash32,
        pub next_withdrawal_index: WithdrawalIndex,
        pub next_withdrawal_validator_index: ValidatorIndex,
        pub historical_summaries: List<HistoricalSummary, { HISTORICAL_ROOTS_LIMIT as usize }>,
        pub deposit_requests_start_index: u64,
        pub deposit_balance_to_consume: Gwei,
        pub exit_balance_to_consume: Gwei,
        pub earliest_exit_epoch: Epoch,
        pub consolidation_balance_to_consume: Gwei,
        pub earliest_consolidation_epoch: Epoch,
        pub pending_deposits: ProgressiveList<PendingDeposit>,
        pub pending_partial_withdrawals: ProgressiveList<PendingPartialWithdrawal>,
        pub pending_consolidations: ProgressiveList<PendingConsolidation>,
        pub proposer_lookahead: ProposerLookahead,
        pub builders: ProgressiveList<Builder>,
        pub next_withdrawal_builder_index: BuilderIndex,
        pub execution_payload_availability: ExecutionPayloadAvailability,
        pub builder_pending_payments: BuilderPendingPayments,
        pub builder_pending_withdrawals: ProgressiveList<BuilderPendingWithdrawal>,
        pub latest_execution_payload_bid: ExecutionPayloadBid,
        pub payload_expected_withdrawals: ProgressiveList<Withdrawal>,
        pub ptc_window: PayloadTimelinessCommitteeWindow,
        pub validator_preregistrations: ProgressiveList<ValidatorPreregistration>,
        pub builder_preregistrations: ProgressiveList<BuilderPreregistration>,
        pub target_checkpoint: HeightCheckpoint,
        pub justified_checkpoint: HeightCheckpoint,
        pub finalized_checkpoint: HeightCheckpoint,
        pub target_slot: Slot,
        pub finalized_slot: Slot,
        pub target_participation: HeightParticipation,
        pub progress_participation: HeightParticipation,
        pub round_participation: RoundParticipation,
        pub pending_finality: PendingFinalities,
        pub head_vote_participation: HeadVoteParticipation,
        pub head_vote_committee_window: HeadVoteCommitteeWindow,
    }
}
