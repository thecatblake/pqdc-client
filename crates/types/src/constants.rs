//! Constants of the pq-dc spec: values that no preset or configuration changes.

use crate::{DomainType, FixedBytes};

pub const UINT64_MAX: u64 = u64::MAX;
pub const UINT64_MAX_SQRT: u64 = 4_294_967_295;
pub const GENESIS_SLOT: u64 = 0;
pub const GENESIS_EPOCH: u64 = 0;
pub const GENESIS_ROUND: u64 = 0;
pub const FAR_FUTURE_EPOCH: u64 = u64::MAX;
pub const BASIS_POINTS: u64 = 10_000;

// Withdrawal credential prefixes
pub const ETH1_ADDRESS_WITHDRAWAL_PREFIX: u8 = 0x01;
pub const COMPOUNDING_WITHDRAWAL_PREFIX: u8 = 0x02;
pub const BUILDER_WITHDRAWAL_PREFIX: u8 = 0xB0;

// Domains
pub const DOMAIN_BEACON_PROPOSER: DomainType = FixedBytes([0x00, 0, 0, 0]);
pub const DOMAIN_RANDAO: DomainType = FixedBytes([0x02, 0, 0, 0]);
pub const DOMAIN_BEACON_BUILDER: DomainType = FixedBytes([0x0B, 0, 0, 0]);
pub const DOMAIN_PTC_ATTESTER: DomainType = FixedBytes([0x0C, 0, 0, 0]);
pub const DOMAIN_HEAD_VOTE: DomainType = FixedBytes([0x12, 0, 0, 0]);
pub const DOMAIN_HEAD_VOTE_COMMITTEE: DomainType = FixedBytes([0x13, 0, 0, 0]);
pub const DOMAIN_FINALITY_ATTESTER: DomainType = FixedBytes([0x14, 0, 0, 0]);

// Incentivization weights
pub const PROPOSER_WEIGHT: u64 = 8;
pub const WEIGHT_DENOMINATOR: u64 = 64;
pub const PROGRESS_WEIGHT: u64 = 40;
pub const FINALITY_WEIGHT: u64 = 14;
/// `PARTICIPATION_FLAG_WEIGHTS_PQ`, indexed by flag index.
pub const PARTICIPATION_FLAG_WEIGHTS_PQ: [u64; 2] = [PROGRESS_WEIGHT, FINALITY_WEIGHT];

// Participation flag indices
pub const PROGRESS_FLAG_INDEX: u8 = 0;
pub const FINALITY_FLAG_INDEX: u8 = 1;

// Execution-layer triggered requests
pub const FULL_EXIT_REQUEST_AMOUNT: u64 = 0;
pub const DEPOSIT_REQUEST_TYPE: u8 = 0x00;
pub const WITHDRAWAL_REQUEST_TYPE: u8 = 0x01;
pub const CONSOLIDATION_REQUEST_TYPE: u8 = 0x02;
pub const BUILDER_DEPOSIT_REQUEST_TYPE: u8 = 0x03;
pub const BUILDER_EXIT_REQUEST_TYPE: u8 = 0x04;
pub const VALIDATOR_PREREGISTRATION_REQUEST_TYPE: u8 = 0x07;
pub const BUILDER_PREREGISTRATION_REQUEST_TYPE: u8 = 0x08;
pub const VOLUNTARY_EXIT_REQUEST_TYPE: u8 = 0x09;

// Builders
pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;
pub const BUILDER_INDEX_SELF_BUILD: u64 = u64::MAX;
pub const BUILDER_PAYMENT_THRESHOLD_NUMERATOR: u64 = 6;
pub const BUILDER_PAYMENT_THRESHOLD_DENOMINATOR: u64 = 10;
pub const PAYLOAD_BUILDER_VERSION: u8 = 0;

// Payload status of a fork choice node
pub const PAYLOAD_STATUS_EMPTY: u8 = 0;
pub const PAYLOAD_STATUS_FULL: u8 = 1;
pub const PAYLOAD_STATUS_PENDING: u8 = 2;

// Blobs
pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

// XMSS
pub const XMSS_SIGNATURE_SIZE: usize = 2404;
pub const XMSS_RESERVED_LEAVES: u64 = 1 << 15;
pub const XMSS_ATTESTATION_LEAVES: u64 = 1 << 29;
pub const XMSS_BUILDER_BID_LEAVES: u64 = 1 << 30;
pub const XMSS_LEAVES_PER_SLOT: u64 = 1 << 3;

// XMSS leaf offsets within a slot
pub const LEAF_OFFSET_BEACON_PROPOSER: u64 = 0;
pub const LEAF_OFFSET_AGGREGATE_AND_PROOF: u64 = 1;
pub const LEAF_OFFSET_PTC_ATTESTER: u64 = 2;
pub const LEAF_OFFSET_PROPOSER_PREFERENCES: u64 = 3;
pub const LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE: u64 = 4;
pub const LEAF_OFFSET_HEAD_VOTE: u64 = 5;

// VRF
pub const VRF_TREE_DEPTH: u64 = 31;

// Deposits
/// `XMSS_DEPOSIT_PREFIX`: the 16 zero bytes that mark a 48-byte deposit
/// public key as an XMSS key rather than a BLS key.
pub const XMSS_DEPOSIT_PREFIX: [u8; 16] = [0; 16];
pub const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;
pub const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;

// Fork choice
pub const INFINITE_TIME_MS: u64 = u64::MAX;
pub const SLOW_LOCK_WINDOW: u64 = 4;
