//! Math, predicates, accessors and mutators of the beacon state.

use crate::{ensure, Context, Error, Result};
use pqdc_crypto::sha256;
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

/// A `u64` index as a `usize`.
#[inline]
pub fn us(value: u64) -> usize {
    value as usize
}

/// The spec's `hash`: SHA-256.
pub fn hash(data: &[u8]) -> Bytes32 {
    FixedBytes(sha256(data))
}

// ---------------------------------------------------------------------------
// Checked access. The spec raises `IndexError` on these; that is an invalid
// transition, not a crash.
// ---------------------------------------------------------------------------

pub fn validator(state: &BeaconState, index: ValidatorIndex) -> Result<&Validator> {
    state.validators.get(us(index)).ok_or(Error::Invalid("validator index out of range"))
}

pub fn validator_mut(state: &mut BeaconState, index: ValidatorIndex) -> Result<&mut Validator> {
    state.validators.get_mut(us(index)).ok_or(Error::Invalid("validator index out of range"))
}

pub fn balance(state: &BeaconState, index: ValidatorIndex) -> Result<Gwei> {
    state.balances.get(us(index)).copied().ok_or(Error::Invalid("balance index out of range"))
}

pub fn builder(state: &BeaconState, index: BuilderIndex) -> Result<&Builder> {
    state.builders.get(us(index)).ok_or(Error::Invalid("builder index out of range"))
}

/// The registry index of the validator with `pubkey`, if any.
pub fn validator_index_by_pubkey(state: &BeaconState, pubkey: &XMSSPubkey) -> Option<ValidatorIndex> {
    state.validators.iter().position(|validator| validator.pubkey == *pubkey).map(|i| i as u64)
}

/// The registry index of the builder with `pubkey`, if any.
pub fn builder_index_by_pubkey(state: &BeaconState, pubkey: &XMSSPubkey) -> Option<BuilderIndex> {
    state.builders.iter().position(|builder| builder.pubkey == *pubkey).map(|i| i as u64)
}

// ---------------------------------------------------------------------------
// Math
// ---------------------------------------------------------------------------

/// `integer_squareroot`: the largest `x` such that `x**2 <= n`.
pub fn integer_squareroot(n: u64) -> u64 {
    if n == UINT64_MAX {
        return UINT64_MAX_SQRT;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

pub fn compute_epoch_at_slot(slot: Slot) -> Epoch {
    slot / SLOTS_PER_EPOCH
}

pub fn compute_start_slot_at_epoch(epoch: Epoch) -> Slot {
    epoch * SLOTS_PER_EPOCH
}

pub fn compute_activation_exit_epoch(epoch: Epoch) -> Epoch {
    epoch + 1 + MAX_SEED_LOOKAHEAD
}

pub fn compute_round_at_slot(slot: Slot) -> Round {
    slot / SLOTS_PER_ROUND
}

pub fn compute_start_slot_at_round(round: Round) -> Slot {
    round * SLOTS_PER_ROUND
}

pub fn compute_epoch_at_round(round: Round) -> Epoch {
    compute_epoch_at_slot(compute_start_slot_at_round(round))
}

/// `compute_attestation_committee_slot`
pub fn compute_attestation_committee_slot(round: Round, index: CommitteeIndex) -> Slot {
    let committees_per_slot = ATTESTATION_COMMITTEES_PER_ROUND / SLOTS_PER_ROUND;
    compute_start_slot_at_round(round) + index / committees_per_slot
}

pub fn get_current_epoch(state: &BeaconState) -> Epoch {
    compute_epoch_at_slot(state.slot)
}

pub fn get_previous_epoch(state: &BeaconState) -> Epoch {
    get_current_epoch(state).saturating_sub(1)
}

pub fn get_current_round(state: &BeaconState) -> Round {
    compute_round_at_slot(state.slot)
}

/// `get_previous_round`: the previous round, or `GENESIS_ROUND` if that is
/// the current round.
pub fn get_previous_round(state: &BeaconState) -> Round {
    get_current_round(state).saturating_sub(1)
}

/// `seconds_to_milliseconds`, saturating at `UINT64_MAX`.
pub fn seconds_to_milliseconds(seconds: u64) -> u64 {
    seconds.saturating_mul(1000)
}

pub fn compute_time_at_slot_ms(ctx: &Context, genesis_time_ms: u64, slot: Slot) -> u64 {
    genesis_time_ms + slot * ctx.config.slot_duration_ms
}

/// `compute_time_at_slot`: the time in seconds at the start of `slot`.
pub fn compute_time_at_slot(ctx: &Context, genesis_time: u64, slot: Slot) -> u64 {
    compute_time_at_slot_ms(ctx, seconds_to_milliseconds(genesis_time), slot) / 1000
}

// ---------------------------------------------------------------------------
// XMSS leaves
// ---------------------------------------------------------------------------

/// `compute_xmss_attestation_leaf_index`
pub fn compute_xmss_attestation_leaf_index(round: Round) -> u64 {
    XMSS_RESERVED_LEAVES + round
}

/// `compute_xmss_leaf_index`: the leaf at which a message of the type given
/// by `leaf_offset` is signed for `slot`.
pub fn compute_xmss_leaf_index(slot: Slot, leaf_offset: u64) -> u64 {
    XMSS_RESERVED_LEAVES
        + XMSS_ATTESTATION_LEAVES
        + XMSS_BUILDER_BID_LEAVES
        + slot * XMSS_LEAVES_PER_SLOT
        + leaf_offset
}

/// `is_builder_bid_leaf_index`
pub fn is_builder_bid_leaf_index(leaf_index: u64) -> bool {
    let start = XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES;
    start <= leaf_index && leaf_index < start + XMSS_BUILDER_BID_LEAVES
}

// ---------------------------------------------------------------------------
// Deposit public keys
// ---------------------------------------------------------------------------

/// `is_legacy_pubkey`: a BLS public key rather than an XMSS public key.
pub fn is_legacy_pubkey(pubkey: &Bytes48) -> bool {
    pubkey.0[..16] != XMSS_DEPOSIT_PREFIX
}

/// The XMSS public key in the low 32 bytes of a 48-byte request key.
pub fn xmss_pubkey_of(pubkey: &Bytes48) -> XMSSPubkey {
    FixedBytes(pubkey.0[16..].try_into().expect("32 bytes"))
}

/// A 48-byte deposit key that names the XMSS key `pubkey`.
pub fn deposit_pubkey_of(pubkey: &XMSSPubkey) -> Bytes48 {
    let mut bytes = [0u8; 48];
    bytes[16..].copy_from_slice(&pubkey.0);
    FixedBytes(bytes)
}

fn hash_with_domain(pubkey: &Bytes48, domain: u8) -> Bytes32 {
    let mut data = pubkey.0.to_vec();
    data.push(domain);
    hash(&data)
}

/// `compute_legacy_xmss_pubkey`
pub fn compute_legacy_xmss_pubkey(pubkey: &Bytes48) -> XMSSPubkey {
    hash_with_domain(pubkey, LEGACY_XMSS_PUBKEY_DOMAIN)
}

/// `compute_legacy_vrf_root`
pub fn compute_legacy_vrf_root(pubkey: &Bytes48) -> Root {
    hash_with_domain(pubkey, LEGACY_VRF_ROOT_DOMAIN)
}

/// `compute_deposit_pubkey`: the XMSS public key that a deposit naming
/// `pubkey` is for.
pub fn compute_deposit_pubkey(pubkey: &Bytes48) -> XMSSPubkey {
    if is_legacy_pubkey(pubkey) {
        compute_legacy_xmss_pubkey(pubkey)
    } else {
        xmss_pubkey_of(pubkey)
    }
}

/// `compute_deposit_vrf_root`
pub fn compute_deposit_vrf_root(deposit: &PendingDeposit) -> Root {
    if is_legacy_pubkey(&deposit.pubkey) {
        compute_legacy_vrf_root(&deposit.pubkey)
    } else {
        FixedBytes(deposit.signature.0[..32].try_into().expect("32 bytes"))
    }
}

// ---------------------------------------------------------------------------
// Merkle branches, shuffling, selection
// ---------------------------------------------------------------------------

/// `is_valid_merkle_branch`
pub fn is_valid_merkle_branch(
    leaf: &Bytes32,
    branch: &[Bytes32],
    depth: u64,
    index: u64,
    root: &Root,
) -> bool {
    if us(depth) != branch.len() {
        return false;
    }
    let mut value = *leaf;
    for (i, sibling) in branch.iter().enumerate() {
        // `index // 2**i % 2`; bits past 63 are zero.
        let bit = if i < 64 { (index >> i) & 1 } else { 0 };
        value = if bit == 1 {
            hash(&[sibling.0, value.0].concat())
        } else {
            hash(&[value.0, sibling.0].concat())
        };
    }
    value == *root
}

/// `compute_shuffled_index`: the swap-or-not shuffle of one index.
pub fn compute_shuffled_index(mut index: u64, index_count: u64, seed: &Bytes32) -> Result<u64> {
    ensure!(index < index_count, "compute_shuffled_index: index out of range");
    for current_round in 0..SHUFFLE_ROUND_COUNT as u8 {
        let mut data = seed.0.to_vec();
        data.push(current_round);
        let pivot =
            u64::from_le_bytes(hash(&data).0[..8].try_into().expect("8 bytes")) % index_count;
        let flip = (pivot + index_count - index) % index_count;
        let position = index.max(flip);
        data.extend_from_slice(&((position / 256) as u32).to_le_bytes());
        let source = hash(&data);
        let byte = source.0[us((position % 256) / 8)];
        if (byte >> (position % 8)) & 1 == 1 {
            index = flip;
        }
    }
    Ok(index)
}

/// `compute_balance_weighted_selection`: `size` indices sampled by effective
/// balance from `indices`. The result can contain duplicates.
pub fn compute_balance_weighted_selection(
    state: &BeaconState,
    indices: &[ValidatorIndex],
    seed: &Bytes32,
    size: u64,
    shuffle_indices: bool,
) -> Result<Vec<ValidatorIndex>> {
    const MAX_RANDOM_VALUE: u64 = (1 << 16) - 1;
    let total = indices.len() as u64;
    ensure!(total > 0, "compute_balance_weighted_selection: no candidates");
    let effective_balances = indices
        .iter()
        .map(|index| validator(state, *index).map(|validator| validator.effective_balance))
        .collect::<Result<Vec<_>>>()?;
    let mut selected = Vec::with_capacity(us(size));
    let mut random_bytes = Bytes32::ZERO;
    let mut i: u64 = 0;
    while (selected.len() as u64) < size {
        let offset = us(i % 16 * 2);
        if offset == 0 {
            random_bytes = hash(&[&seed.0[..], &(i / 16).to_le_bytes()].concat());
        }
        let mut next_index = i % total;
        if shuffle_indices {
            next_index = compute_shuffled_index(next_index, total, seed)?;
        }
        let weight = effective_balances[us(next_index)] * MAX_RANDOM_VALUE;
        let random_value =
            u16::from_le_bytes([random_bytes.0[offset], random_bytes.0[offset + 1]]) as u64;
        let threshold = MAX_EFFECTIVE_BALANCE_ELECTRA * random_value;
        if weight >= threshold {
            selected.push(indices[us(next_index)]);
        }
        i += 1;
    }
    Ok(selected)
}

// ---------------------------------------------------------------------------
// Domains and signing roots
// ---------------------------------------------------------------------------

/// `compute_domain`
pub fn compute_domain(
    domain_type: DomainType,
    fork_version: Version,
    genesis_validators_root: Root,
) -> Domain {
    let fork_data_root =
        ForkData { current_version: fork_version, genesis_validators_root }.hash_tree_root();
    let mut domain = [0u8; 32];
    domain[..4].copy_from_slice(&domain_type.0);
    domain[4..].copy_from_slice(&fork_data_root.0[..28]);
    FixedBytes(domain)
}

/// `get_domain`: the signature domain of a message at `epoch` (the current
/// epoch if `None`).
pub fn get_domain(
    _ctx: &Context,
    state: &BeaconState,
    domain_type: DomainType,
    epoch: Option<Epoch>,
) -> Domain {
    let epoch = epoch.unwrap_or_else(|| get_current_epoch(state));
    let fork_version = if epoch < state.fork.epoch {
        state.fork.previous_version
    } else {
        state.fork.current_version
    };
    compute_domain(domain_type, fork_version, state.genesis_validators_root)
}

/// `compute_signing_root`
pub fn compute_signing_root<T: Ssz>(object: &T, domain: Domain) -> Root {
    SigningData { object_root: object.hash_tree_root(), domain }.hash_tree_root()
}

// ---------------------------------------------------------------------------
// Validator predicates
// ---------------------------------------------------------------------------

pub fn is_active_validator(validator: &Validator, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

pub fn is_eligible_for_activation_queue(validator: &Validator) -> bool {
    validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH
        && validator.effective_balance >= MIN_ACTIVATION_BALANCE
}

/// `is_eligible_for_activation`: placement in the queue is finalized and the
/// validator has not yet been activated.
pub fn is_eligible_for_activation(state: &BeaconState, validator: &Validator) -> bool {
    validator.activation_eligibility_epoch <= compute_epoch_at_slot(state.finalized_slot)
        && validator.activation_epoch == FAR_FUTURE_EPOCH
}

pub fn is_slashable_validator(validator: &Validator, epoch: Epoch) -> bool {
    !validator.slashed
        && validator.activation_epoch <= epoch
        && epoch < validator.withdrawable_epoch
}

pub fn has_eth1_withdrawal_credential(validator: &Validator) -> bool {
    validator.withdrawal_credentials.0[0] == ETH1_ADDRESS_WITHDRAWAL_PREFIX
}

pub fn is_compounding_withdrawal_credential(withdrawal_credentials: &Bytes32) -> bool {
    withdrawal_credentials.0[0] == COMPOUNDING_WITHDRAWAL_PREFIX
}

pub fn has_compounding_withdrawal_credential(validator: &Validator) -> bool {
    is_compounding_withdrawal_credential(&validator.withdrawal_credentials)
}

pub fn has_execution_withdrawal_credential(validator: &Validator) -> bool {
    has_eth1_withdrawal_credential(validator) || has_compounding_withdrawal_credential(validator)
}

pub fn is_builder_withdrawal_credential(withdrawal_credentials: &Bytes32) -> bool {
    withdrawal_credentials.0[0] == BUILDER_WITHDRAWAL_PREFIX
}

/// The execution address in the low 20 bytes of withdrawal credentials.
pub fn credentials_address(withdrawal_credentials: &Bytes32) -> ExecutionAddress {
    FixedBytes(withdrawal_credentials.0[12..].try_into().expect("20 bytes"))
}

pub fn get_max_effective_balance(validator: &Validator) -> Gwei {
    if has_compounding_withdrawal_credential(validator) {
        MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        MIN_ACTIVATION_BALANCE
    }
}

pub fn is_fully_withdrawable_validator(validator: &Validator, balance: Gwei, epoch: Epoch) -> bool {
    has_execution_withdrawal_credential(validator)
        && validator.withdrawable_epoch <= epoch
        && balance > 0
}

pub fn is_partially_withdrawable_validator(validator: &Validator, balance: Gwei) -> bool {
    let max_effective_balance = get_max_effective_balance(validator);
    has_execution_withdrawal_credential(validator)
        && validator.effective_balance == max_effective_balance
        && balance > max_effective_balance
}

pub fn is_eligible_for_partial_withdrawals(validator: &Validator, balance: Gwei) -> bool {
    validator.exit_epoch == FAR_FUTURE_EPOCH
        && validator.effective_balance >= MIN_ACTIVATION_BALANCE
        && balance > MIN_ACTIVATION_BALANCE
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

pub fn is_builder_index(validator_index: ValidatorIndex) -> bool {
    validator_index & BUILDER_INDEX_FLAG != 0
}

pub fn convert_builder_index_to_validator_index(builder_index: BuilderIndex) -> ValidatorIndex {
    builder_index | BUILDER_INDEX_FLAG
}

pub fn convert_validator_index_to_builder_index(validator_index: ValidatorIndex) -> BuilderIndex {
    validator_index & !BUILDER_INDEX_FLAG
}

/// `is_active_builder`: placement in the builder list is finalized and the
/// builder has not initiated an exit.
pub fn is_active_builder(state: &BeaconState, builder_index: BuilderIndex) -> Result<bool> {
    let builder = builder(state, builder_index)?;
    Ok(builder.deposit_epoch < compute_epoch_at_slot(state.finalized_slot)
        && builder.withdrawable_epoch == FAR_FUTURE_EPOCH)
}

/// `get_pending_balance_to_withdraw_for_builder`
pub fn get_pending_balance_to_withdraw_for_builder(
    state: &BeaconState,
    builder_index: BuilderIndex,
) -> Gwei {
    let withdrawals = state
        .builder_pending_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.builder_index == builder_index)
        .map(|withdrawal| withdrawal.amount);
    let payments = state
        .builder_pending_payments
        .iter()
        .filter(|payment| payment.withdrawal.builder_index == builder_index)
        .map(|payment| payment.withdrawal.amount);
    withdrawals.chain(payments).sum()
}

/// `can_builder_cover_bid`
pub fn can_builder_cover_bid(
    state: &BeaconState,
    builder_index: BuilderIndex,
    bid_amount: Gwei,
) -> Result<bool> {
    let builder_balance = builder(state, builder_index)?.balance;
    let pending = get_pending_balance_to_withdraw_for_builder(state, builder_index);
    let min_balance = MIN_DEPOSIT_AMOUNT + pending;
    if builder_balance < min_balance {
        return Ok(false);
    }
    Ok(builder_balance - min_balance >= bid_amount)
}

/// `initiate_builder_exit`
pub fn initiate_builder_exit(ctx: &Context, state: &mut BeaconState, builder_index: BuilderIndex) -> Result {
    let withdrawable_epoch = get_current_epoch(state) + ctx.config.min_builder_withdrawability_delay;
    let builder = state
        .builders
        .get_mut(us(builder_index))
        .ok_or(Error::Invalid("builder index out of range"))?;
    builder.withdrawable_epoch = withdrawable_epoch;
    Ok(())
}

/// `get_index_for_new_builder`: the first reusable slot of the registry, or
/// its end.
pub fn get_index_for_new_builder(state: &BeaconState) -> BuilderIndex {
    let current_epoch = get_current_epoch(state);
    state
        .builders
        .iter()
        .position(|builder| builder.withdrawable_epoch <= current_epoch && builder.balance == 0)
        .unwrap_or(state.builders.len()) as u64
}

// ---------------------------------------------------------------------------
// Beacon state accessors
// ---------------------------------------------------------------------------

/// `get_block_root_at_slot`
pub fn get_block_root_at_slot(state: &BeaconState, slot: Slot) -> Result<Root> {
    ensure!(
        slot < state.slot && state.slot <= slot.saturating_add(SLOTS_PER_HISTORICAL_ROOT),
        "get_block_root_at_slot: slot out of range"
    );
    Ok(state.block_roots[us(slot % SLOTS_PER_HISTORICAL_ROOT)])
}

pub fn get_randao_mix(state: &BeaconState, epoch: Epoch) -> Bytes32 {
    state.randao_mixes[us(epoch % EPOCHS_PER_HISTORICAL_VECTOR)]
}

pub fn get_active_validator_indices(state: &BeaconState, epoch: Epoch) -> Vec<ValidatorIndex> {
    state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| is_active_validator(validator, epoch))
        .map(|(index, _)| index as u64)
        .collect()
}

/// `get_seed`
pub fn get_seed(state: &BeaconState, epoch: Epoch, domain_type: DomainType) -> Bytes32 {
    let mix = get_randao_mix(state, epoch + EPOCHS_PER_HISTORICAL_VECTOR - MIN_SEED_LOOKAHEAD - 1);
    hash(&[&domain_type.0[..], &epoch.to_le_bytes(), &mix.0].concat())
}

/// `get_beacon_proposer_index`: the proposer at the current slot.
pub fn get_beacon_proposer_index(state: &BeaconState) -> ValidatorIndex {
    state.proposer_lookahead[us(state.slot % SLOTS_PER_EPOCH)]
}

/// `get_total_balance`: the combined effective balance of `indices`, at
/// least one increment to avoid divisions by zero.
pub fn get_total_balance(
    state: &BeaconState,
    indices: impl IntoIterator<Item = ValidatorIndex>,
) -> Result<Gwei> {
    let mut total: Gwei = 0;
    for index in indices {
        total += validator(state, index)?.effective_balance;
    }
    Ok(total.max(EFFECTIVE_BALANCE_INCREMENT))
}

pub fn get_total_active_balance(state: &BeaconState) -> Gwei {
    let current_epoch = get_current_epoch(state);
    let total: Gwei = state
        .validators
        .iter()
        .filter(|validator| is_active_validator(validator, current_epoch))
        .map(|validator| validator.effective_balance)
        .sum();
    total.max(EFFECTIVE_BALANCE_INCREMENT)
}

/// `get_beacon_proposer_indices`: the proposers of `epoch`.
pub fn get_beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<Vec<ValidatorIndex>> {
    let indices: Vec<ValidatorIndex> = get_active_validator_indices(state, epoch)
        .into_iter()
        .filter(|index| !state.validators[us(*index)].slashed)
        .collect();
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER);
    let start_slot = compute_start_slot_at_epoch(epoch);
    (0..SLOTS_PER_EPOCH)
        .map(|i| {
            let slot_seed = hash(&[&seed.0[..], &(start_slot + i).to_le_bytes()].concat());
            Ok(compute_balance_weighted_selection(state, &indices, &slot_seed, 1, true)?[0])
        })
        .collect()
}

fn compute_slot_committee(
    state: &BeaconState,
    slot: Slot,
    domain_type: DomainType,
    size: u64,
) -> Result<Vec<ValidatorIndex>> {
    let epoch = compute_epoch_at_slot(slot);
    let seed = hash(&[&get_seed(state, epoch, domain_type).0[..], &slot.to_le_bytes()].concat());
    let indices = get_active_validator_indices(state, epoch);
    compute_balance_weighted_selection(state, &indices, &seed, size, true)
}

/// `compute_ptc`: the payload timeliness committee for `slot`, with possible
/// duplicates.
pub fn compute_ptc(state: &BeaconState, slot: Slot) -> Result<PayloadTimelinessCommittee> {
    Ok(Vector::new(compute_slot_committee(state, slot, DOMAIN_PTC_ATTESTER, PTC_SIZE)?)?)
}

/// `compute_head_vote_committee`: the head vote committee for `slot`, with
/// possible duplicates.
pub fn compute_head_vote_committee(state: &BeaconState, slot: Slot) -> Result<HeadVoteCommittee> {
    Ok(Vector::new(compute_slot_committee(
        state,
        slot,
        DOMAIN_HEAD_VOTE_COMMITTEE,
        HEAD_VOTE_COMMITTEE_SIZE,
    )?)?)
}

/// Index into a rolling per-slot window that covers the previous, current
/// and lookahead epochs.
fn window_index(state: &BeaconState, slot: Slot, fork_epoch: Epoch) -> Result<usize> {
    let epoch = compute_epoch_at_slot(slot);
    ensure!(epoch >= fork_epoch, "committee window: slot before the fork");
    let state_epoch = get_current_epoch(state);
    if epoch < state_epoch {
        ensure!(epoch + 1 == state_epoch, "committee window: slot too old");
        return Ok(us(slot % SLOTS_PER_EPOCH));
    }
    ensure!(epoch <= state_epoch + MIN_SEED_LOOKAHEAD, "committee window: slot too far ahead");
    let offset = (epoch - state_epoch + 1) * SLOTS_PER_EPOCH;
    Ok(us(offset + slot % SLOTS_PER_EPOCH))
}

/// `get_ptc`
pub fn get_ptc<'a>(
    ctx: &Context,
    state: &'a BeaconState,
    slot: Slot,
) -> Result<&'a PayloadTimelinessCommittee> {
    Ok(&state.ptc_window[window_index(state, slot, ctx.config.gloas_fork_epoch)?])
}

/// `get_head_vote_committee`
pub fn get_head_vote_committee<'a>(
    ctx: &Context,
    state: &'a BeaconState,
    slot: Slot,
) -> Result<&'a HeadVoteCommittee> {
    Ok(&state.head_vote_committee_window[window_index(state, slot, ctx.config.pq_fork_epoch)?])
}

/// `get_committee_indices`: the committees marked in `committee_bits`.
pub fn get_committee_indices(committee_bits: &[bool]) -> impl Iterator<Item = CommitteeIndex> + '_ {
    committee_bits.iter().enumerate().filter(|(_, bit)| **bit).map(|(index, _)| index as u64)
}

/// `get_attestation_committee`: the attestation committee at `index` for
/// `epoch`, given the active validator `indices` of that epoch.
pub fn attestation_committee_of(
    indices: &[ValidatorIndex],
    epoch: Epoch,
    index: CommitteeIndex,
) -> Vec<ValidatorIndex> {
    let count = indices.len() as u64;
    let start = count * index / ATTESTATION_COMMITTEES_PER_ROUND;
    let end = count * (index + 1) / ATTESTATION_COMMITTEES_PER_ROUND;
    (start..end).map(|position| indices[us((position + epoch) % count)]).collect()
}

/// `get_attestation_committee`
pub fn get_attestation_committee(
    state: &BeaconState,
    epoch: Epoch,
    index: CommitteeIndex,
) -> Vec<ValidatorIndex> {
    attestation_committee_of(&get_active_validator_indices(state, epoch), epoch, index)
}

/// The committees of `aggregate`, in the order of its `committee_bits`.
fn aggregate_committees(state: &BeaconState, epoch: Epoch, aggregate: &Attestation) -> Vec<Vec<ValidatorIndex>> {
    let indices = get_active_validator_indices(state, epoch);
    get_committee_indices(&aggregate.committee_bits)
        .map(|committee_index| attestation_committee_of(&indices, epoch, committee_index))
        .collect()
}

/// `is_valid_aggregation_bits`: one bit for each member of the committees
/// marked in `committee_bits`, within the aggregate limit.
pub fn is_valid_aggregation_bits(state: &BeaconState, epoch: Epoch, aggregate: &Attestation) -> bool {
    let committees_size: usize =
        aggregate_committees(state, epoch, aggregate).iter().map(Vec::len).sum();
    if committees_size as u64 > MAX_VALIDATORS_PER_AGGREGATE {
        return false;
    }
    aggregate.aggregation_bits.len() == committees_size
}

/// The participants of `aggregate`, grouped by committee in the order of its
/// `committee_bits`.
pub fn get_aggregate_participants_by_committee(
    state: &BeaconState,
    epoch: Epoch,
    aggregate: &Attestation,
) -> Result<Vec<Vec<ValidatorIndex>>> {
    let mut committee_offset = 0;
    let mut participants = Vec::new();
    for committee in aggregate_committees(state, epoch, aggregate) {
        let mut members = Vec::new();
        for (i, validator_index) in committee.iter().enumerate() {
            let bit = aggregate
                .aggregation_bits
                .get(committee_offset + i)
                .ok_or(Error::Invalid("aggregation bits shorter than committees"))?;
            if *bit {
                members.push(*validator_index);
            }
        }
        committee_offset += committee.len();
        participants.push(members);
    }
    Ok(participants)
}

/// `get_attesting_indices`: the set of validators marked in `attestation`,
/// sorted.
pub fn get_attesting_indices(state: &BeaconState, attestation: &Attestation) -> Result<Vec<ValidatorIndex>> {
    let epoch = compute_epoch_at_round(attestation.round);
    let mut indices: Vec<ValidatorIndex> =
        get_aggregate_participants_by_committee(state, epoch, attestation)?.concat();
    indices.sort_unstable();
    indices.dedup();
    Ok(indices)
}

/// `get_indexed_attestation`
pub fn get_indexed_attestation(
    state: &BeaconState,
    attestation: &Attestation,
    proof: AttestationProof,
) -> Result<IndexedAttestation> {
    Ok(IndexedAttestation {
        attesting_indices: get_attesting_indices(state, attestation)?.into(),
        data: attestation.data.clone(),
        proof,
        round: attestation.round,
    })
}

// ---------------------------------------------------------------------------
// Finality gadget weights
// ---------------------------------------------------------------------------

/// `get_validator_weight`: the weight of a validator in finality gadget
/// quorums. Inactivity lowers it, down to zero at the ejection score.
pub fn get_validator_weight(state: &BeaconState, index: ValidatorIndex) -> Result<u128> {
    let increments = (validator(state, index)?.effective_balance / EFFECTIVE_BALANCE_INCREMENT) as u128;
    let inactivity_score = state
        .inactivity_scores
        .get(us(index))
        .copied()
        .ok_or(Error::Invalid("inactivity score index out of range"))?
        .min(EJECTION_INACTIVITY_SCORE) as u128;
    let ejection = EJECTION_INACTIVITY_SCORE as u128;
    Ok(increments * ((ejection - inactivity_score) * (ejection + inactivity_score)))
}

/// `get_total_weight`
pub fn get_total_weight(
    state: &BeaconState,
    indices: impl IntoIterator<Item = ValidatorIndex>,
) -> Result<u128> {
    let mut total = 0u128;
    for index in indices {
        total += get_validator_weight(state, index)?;
    }
    Ok(total)
}

/// `get_participating_weight`: the combined weight of the active and
/// unslashed validators marked in `participation`.
pub fn get_participating_weight(state: &BeaconState, participation: &[bool]) -> Result<u128> {
    let mut total = 0u128;
    for index in get_active_validator_indices(state, get_current_epoch(state)) {
        let participated = participation
            .get(us(index))
            .ok_or(Error::Invalid("participation shorter than the registry"))?;
        if *participated && !state.validators[us(index)].slashed {
            total += get_validator_weight(state, index)?;
        }
    }
    Ok(total)
}

/// `has_quorum`: the validators marked in `participation` hold at least two
/// thirds of the total weight of the active validators.
pub fn has_quorum(state: &BeaconState, participation: &[bool]) -> Result<bool> {
    let active_indices = get_active_validator_indices(state, get_current_epoch(state));
    let participating_weight = get_participating_weight(state, participation)?;
    let total_weight = get_total_weight(state, active_indices)?;
    Ok(participating_weight > 0 && participating_weight * 3 >= total_weight * 2)
}

/// `has_builder_payment_quorum`
pub fn has_builder_payment_quorum(participation: &[bool]) -> bool {
    let seats = participation.iter().filter(|is_set| **is_set).count() as u64;
    let quorum = HEAD_VOTE_COMMITTEE_SIZE * BUILDER_PAYMENT_THRESHOLD_NUMERATOR;
    seats * BUILDER_PAYMENT_THRESHOLD_DENOMINATOR >= quorum
}

// ---------------------------------------------------------------------------
// Churn
// ---------------------------------------------------------------------------

fn base_churn(ctx: &Context, state: &BeaconState) -> Gwei {
    let churn = ctx
        .config
        .min_per_epoch_churn_limit_electra
        .max(get_total_active_balance(state) / ctx.config.churn_limit_quotient_gloas);
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
}

/// `get_activation_churn_limit`
pub fn get_activation_churn_limit(ctx: &Context, state: &BeaconState) -> Gwei {
    ctx.config.max_per_epoch_activation_churn_limit_gloas.min(base_churn(ctx, state))
}

/// `get_exit_churn_limit`
pub fn get_exit_churn_limit(ctx: &Context, state: &BeaconState) -> Gwei {
    base_churn(ctx, state)
}

/// `get_consolidation_churn_limit`
pub fn get_consolidation_churn_limit(ctx: &Context, state: &BeaconState) -> Gwei {
    let churn = get_total_active_balance(state) / ctx.config.consolidation_churn_limit_quotient;
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
}

/// The shared body of `compute_exit_epoch_and_update_churn` and
/// `compute_consolidation_epoch_and_update_churn`: returns the new
/// `(earliest_epoch, balance_to_consume)`.
fn consume_churn(
    state: &BeaconState,
    earliest_epoch: Epoch,
    balance_to_consume: Gwei,
    per_epoch_churn: Gwei,
    balance: Gwei,
) -> Result<(Epoch, Gwei)> {
    let mut earliest = earliest_epoch.max(compute_activation_exit_epoch(get_current_epoch(state)));
    // New epoch for the churn.
    let mut to_consume = if earliest_epoch < earliest { per_epoch_churn } else { balance_to_consume };
    // The balance does not fit in the current earliest epoch.
    if balance > to_consume {
        ensure!(per_epoch_churn > 0, "churn limit is zero");
        let balance_to_process = balance - to_consume;
        let additional_epochs = (balance_to_process - 1) / per_epoch_churn + 1;
        earliest += additional_epochs;
        to_consume += additional_epochs * per_epoch_churn;
    }
    Ok((earliest, to_consume - balance))
}

/// `compute_exit_epoch_and_update_churn`
pub fn compute_exit_epoch_and_update_churn(
    ctx: &Context,
    state: &mut BeaconState,
    exit_balance: Gwei,
) -> Result<Epoch> {
    let (earliest, to_consume) = consume_churn(
        state,
        state.earliest_exit_epoch,
        state.exit_balance_to_consume,
        get_exit_churn_limit(ctx, state),
        exit_balance,
    )?;
    state.exit_balance_to_consume = to_consume;
    state.earliest_exit_epoch = earliest;
    Ok(earliest)
}

/// `compute_consolidation_epoch_and_update_churn`
pub fn compute_consolidation_epoch_and_update_churn(
    ctx: &Context,
    state: &mut BeaconState,
    consolidation_balance: Gwei,
) -> Result<Epoch> {
    let (earliest, to_consume) = consume_churn(
        state,
        state.earliest_consolidation_epoch,
        state.consolidation_balance_to_consume,
        get_consolidation_churn_limit(ctx, state),
        consolidation_balance,
    )?;
    state.consolidation_balance_to_consume = to_consume;
    state.earliest_consolidation_epoch = earliest;
    Ok(earliest)
}

// ---------------------------------------------------------------------------
// Beacon state mutators
// ---------------------------------------------------------------------------

pub fn increase_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result {
    let balance =
        state.balances.get_mut(us(index)).ok_or(Error::Invalid("balance index out of range"))?;
    *balance += delta;
    Ok(())
}

pub fn decrease_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result {
    let balance =
        state.balances.get_mut(us(index)).ok_or(Error::Invalid("balance index out of range"))?;
    *balance = balance.saturating_sub(delta);
    Ok(())
}

/// `add_participation_flag`
pub fn add_participation_flag(state: &mut BeaconState, index: ValidatorIndex, flag_index: u8) -> Result {
    let flags = state
        .round_participation
        .get_mut(us(index))
        .ok_or(Error::Invalid("round participation index out of range"))?;
    *flags |= 1 << flag_index;
    Ok(())
}

pub fn has_flag(flags: ParticipationFlags, flag_index: u8) -> bool {
    flags & (1 << flag_index) != 0
}

/// `initiate_validator_exit`
pub fn initiate_validator_exit(ctx: &Context, state: &mut BeaconState, index: ValidatorIndex) -> Result {
    // Return if validator already initiated exit
    let (exit_epoch, effective_balance) = {
        let validator = validator(state, index)?;
        (validator.exit_epoch, validator.effective_balance)
    };
    if exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Compute exit queue epoch
    let exit_queue_epoch = compute_exit_epoch_and_update_churn(ctx, state, effective_balance)?;
    // Set validator exit epoch and withdrawable epoch
    let validator = validator_mut(state, index)?;
    validator.exit_epoch = exit_queue_epoch;
    validator.withdrawable_epoch = exit_queue_epoch + ctx.config.min_validator_withdrawability_delay;
    Ok(())
}

/// `slash_validator`
pub fn slash_validator(
    ctx: &Context,
    state: &mut BeaconState,
    slashed_index: ValidatorIndex,
    whistleblower_index: Option<ValidatorIndex>,
) -> Result {
    let epoch = get_current_epoch(state);
    initiate_validator_exit(ctx, state, slashed_index)?;
    let validator = validator_mut(state, slashed_index)?;
    validator.slashed = true;
    validator.withdrawable_epoch =
        validator.withdrawable_epoch.max(epoch + EPOCHS_PER_SLASHINGS_VECTOR);
    let effective_balance = validator.effective_balance;
    state.slashings[us(epoch % EPOCHS_PER_SLASHINGS_VECTOR)] += effective_balance;
    let slashing_penalty = effective_balance / MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA;
    decrease_balance(state, slashed_index, slashing_penalty)?;

    // Apply proposer and whistleblower rewards
    let proposer_index = get_beacon_proposer_index(state);
    let whistleblower_index = whistleblower_index.unwrap_or(proposer_index);
    let whistleblower_reward = effective_balance / WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA;
    let proposer_reward = whistleblower_reward * PROPOSER_WEIGHT / WEIGHT_DENOMINATOR;
    increase_balance(state, proposer_index, proposer_reward)?;
    increase_balance(state, whistleblower_index, whistleblower_reward - proposer_reward)?;

    // Remove pending builder payments for blocks proposed by the slashed validator
    for payment in state.builder_pending_payments.iter_mut() {
        if payment.proposer_index == slashed_index {
            *payment = BuilderPendingPayment::default();
        }
    }
    Ok(())
}

/// `get_pending_balance_to_withdraw`
pub fn get_pending_balance_to_withdraw(state: &BeaconState, validator_index: ValidatorIndex) -> Gwei {
    state
        .pending_partial_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.validator_index == validator_index)
        .map(|withdrawal| withdrawal.amount)
        .sum()
}

/// `queue_excess_active_balance`
pub fn queue_excess_active_balance(state: &mut BeaconState, index: ValidatorIndex) -> Result {
    let balance = balance(state, index)?;
    if balance > MIN_ACTIVATION_BALANCE {
        let excess_balance = balance - MIN_ACTIVATION_BALANCE;
        state.balances[us(index)] = MIN_ACTIVATION_BALANCE;
        let validator = validator(state, index)?;
        // An empty signature and GENESIS_SLOT distinguish this from a
        // pending deposit request.
        let deposit = PendingDeposit {
            pubkey: deposit_pubkey_of(&validator.pubkey),
            withdrawal_credentials: validator.withdrawal_credentials,
            amount: excess_balance,
            signature: Bytes96::ZERO,
            slot: GENESIS_SLOT,
        };
        state.pending_deposits.push(deposit);
    }
    Ok(())
}

/// `switch_to_compounding_validator`
pub fn switch_to_compounding_validator(state: &mut BeaconState, index: ValidatorIndex) -> Result {
    validator_mut(state, index)?.withdrawal_credentials.0[0] = COMPOUNDING_WITHDRAWAL_PREFIX;
    queue_excess_active_balance(state, index)
}

/// Set `list[index]`, or append when `index` is one past the end.
fn set_or_append<T>(list: &mut Vec<T>, index: usize, value: T) -> Result {
    if index == list.len() {
        list.push(value);
    } else {
        *list.get_mut(index).ok_or(Error::Invalid("set_or_append_list: index out of range"))? = value;
    }
    Ok(())
}

/// `get_validator_from_deposit`
pub fn get_validator_from_deposit(
    pubkey: XMSSPubkey,
    vrf_root: Root,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Validator {
    let mut validator = Validator {
        pubkey,
        vrf_root,
        withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    let max_effective_balance = get_max_effective_balance(&validator);
    validator.effective_balance =
        (amount - amount % EFFECTIVE_BALANCE_INCREMENT).min(max_effective_balance);
    validator
}

/// `add_validator_to_registry`
pub fn add_validator_to_registry(
    state: &mut BeaconState,
    pubkey: XMSSPubkey,
    vrf_root: Root,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result {
    let index = state.validators.len();
    let validator = get_validator_from_deposit(pubkey, vrf_root, withdrawal_credentials, amount);
    set_or_append(&mut state.validators, index, validator)?;
    set_or_append(&mut state.balances, index, amount)?;
    set_or_append(&mut state.inactivity_scores, index, 0)?;
    set_or_append(&mut state.round_participation, index, 0)?;
    set_or_append(&mut state.target_participation, index, false)?;
    set_or_append(&mut state.progress_participation, index, false)?;
    for pending in state.pending_finality.iter_mut() {
        set_or_append(&mut pending.participation, index, false)?;
    }
    Ok(())
}

/// `add_builder_to_registry`
pub fn add_builder_to_registry(
    state: &mut BeaconState,
    pubkey: XMSSPubkey,
    version: u8,
    execution_address: ExecutionAddress,
    amount: Gwei,
    slot: Slot,
) -> Result {
    let index = us(get_index_for_new_builder(state));
    let builder = Builder {
        pubkey,
        version,
        execution_address,
        balance: amount,
        deposit_epoch: compute_epoch_at_slot(slot),
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    set_or_append(&mut state.builders, index, builder)
}

// ---------------------------------------------------------------------------
// Preregistrations
// ---------------------------------------------------------------------------

/// `is_active_validator_preregistration` / `is_active_builder_preregistration`:
/// the preregistration with `expiry_slot` has not expired.
pub fn is_active_preregistration(state: &BeaconState, expiry_slot: Slot) -> bool {
    let parent_slot = state.latest_execution_payload_bid.slot;
    parent_slot < expiry_slot
}

/// `get_active_validator_preregistration`
pub fn get_active_validator_preregistration<'a>(
    state: &'a BeaconState,
    pubkey: &XMSSPubkey,
) -> Option<&'a ValidatorPreregistration> {
    // `get_validator_preregistration_index` returns the first record of the key.
    let preregistration = state.validator_preregistrations.iter().find(|p| p.pubkey == *pubkey)?;
    is_active_preregistration(state, preregistration.expiry_slot).then_some(preregistration)
}

/// `get_active_builder_preregistration`
pub fn get_active_builder_preregistration<'a>(
    state: &'a BeaconState,
    pubkey: &XMSSPubkey,
) -> Option<&'a BuilderPreregistration> {
    let preregistration = state.builder_preregistrations.iter().find(|p| p.pubkey == *pubkey)?;
    is_active_preregistration(state, preregistration.expiry_slot).then_some(preregistration)
}

/// `is_pending_validator`: a pending deposit is queued for `pubkey`.
pub fn is_pending_validator(pending_deposits: &[PendingDeposit], pubkey: &XMSSPubkey) -> bool {
    pending_deposits.iter().any(|deposit| compute_deposit_pubkey(&deposit.pubkey) == *pubkey)
}

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

/// `get_blob_parameters(epoch).max_blobs_per_block`
pub fn get_max_blobs_per_block(ctx: &Context, epoch: Epoch) -> u64 {
    ctx.config
        .blob_schedule
        .iter()
        .filter(|(entry_epoch, _)| epoch >= *entry_epoch)
        .max_by_key(|(entry_epoch, _)| *entry_epoch)
        .map(|(_, max_blobs)| *max_blobs)
        .unwrap_or(ctx.config.max_blobs_per_block_electra)
}

/// `kzg_commitment_to_versioned_hash`
pub fn kzg_commitment_to_versioned_hash(commitment: &KZGCommitment) -> VersionedHash {
    let mut versioned_hash = hash(&commitment.0);
    versioned_hash.0[0] = VERSIONED_HASH_VERSION_KZG;
    versioned_hash
}
