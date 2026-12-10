//! Block operations: slashings, finality attestations, head votes and the
//! aggregate proof of their signatures.

use crate::epoch::round_base_reward;
use crate::helpers::*;
use crate::{ensure, Context, Error, Result};
use pqdc_crypto::AggregateStatement;
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

/// `process_operations`
pub fn process_operations(ctx: &Context, state: &mut BeaconState, body: &BeaconBlockBody) -> Result {
    ensure!(body.deposits.is_empty(), "operations: deposits are not allowed in the body");
    ensure!(
        body.proposer_slashings.len() as u64 <= MAX_PROPOSER_SLASHINGS,
        "operations: too many proposer slashings"
    );
    ensure!(
        body.attester_slashings.len() as u64 <= MAX_ATTESTER_SLASHINGS_ELECTRA,
        "operations: too many attester slashings"
    );
    ensure!(
        body.attestations.len() as u64 <= MAX_ATTESTATIONS_PQ,
        "operations: too many attestations"
    );
    ensure!(body.head_votes.len() as u64 <= MAX_HEAD_VOTES, "operations: too many head votes");
    ensure!(
        body.head_vote_support.len() == body.head_votes.len(),
        "operations: head vote support does not match the head votes"
    );

    for proposer_slashing in body.proposer_slashings.iter() {
        process_proposer_slashing(ctx, state, proposer_slashing)?;
    }
    for attester_slashing in body.attester_slashings.iter() {
        process_attester_slashing(ctx, state, attester_slashing)?;
    }
    for attestation in body.attestations.iter() {
        process_attestation(state, attestation)?;
    }
    for (vote, support_bits) in body.head_votes.iter().zip(body.head_vote_support.iter()) {
        process_head_vote(ctx, state, vote, support_bits)?;
    }
    process_stark(ctx, state, body)
}

/// `process_proposer_slashing`
pub fn process_proposer_slashing(
    ctx: &Context,
    state: &mut BeaconState,
    proposer_slashing: &ProposerSlashing,
) -> Result {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;

    // Verify header slots match
    ensure!(header_1.slot == header_2.slot, "proposer slashing: slots differ");
    // Verify header proposer indices match
    ensure!(header_1.proposer_index == header_2.proposer_index, "proposer slashing: proposers differ");
    // Verify the headers are different
    ensure!(header_1 != header_2, "proposer slashing: headers are equal");
    // Verify the proposer is slashable
    let proposer = validator(state, header_1.proposer_index)?;
    ensure!(
        is_slashable_validator(proposer, get_current_epoch(state)),
        "proposer slashing: proposer not slashable"
    );
    // Verify signatures
    for signed_header in [&proposer_slashing.signed_header_1, &proposer_slashing.signed_header_2] {
        let epoch = compute_epoch_at_slot(signed_header.message.slot);
        let domain = get_domain(ctx, state, DOMAIN_BEACON_PROPOSER, Some(epoch));
        let signing_root = compute_signing_root(&signed_header.message, domain);
        let leaf_index =
            compute_xmss_leaf_index(signed_header.message.slot, LEAF_OFFSET_BEACON_PROPOSER);
        ensure!(
            ctx.xmss.verify(&proposer.pubkey.0, leaf_index, &signing_root.0, &signed_header.signature.0),
            "proposer slashing: signature"
        );
    }

    slash_validator(ctx, state, header_1.proposer_index, None)
}

/// `is_double_target_vote`: target votes for different roots at the same
/// height.
pub fn is_double_target_vote(data_1: &AttestationData, data_2: &AttestationData) -> bool {
    !data_1.timeout
        && !data_2.timeout
        && data_1.target.height == data_2.target.height
        && data_1.target.root != data_2.target.root
}

/// `is_conflicting_with_finality_pair`: `data` votes at the height of the
/// non-empty `finality` pair without a target vote for its root.
pub fn is_conflicting_with_finality_pair(data: &AttestationData, finality: &HeightCheckpoint) -> bool {
    if *finality == HeightCheckpoint::default() {
        return false;
    }
    if data.target.height != finality.height {
        return false;
    }
    data.timeout || data.target.root != finality.root
}

/// `is_slashable_attestation_data`: the slashing conditions of the finality
/// gadget.
pub fn is_slashable_attestation_data(data_1: &AttestationData, data_2: &AttestationData) -> bool {
    is_double_target_vote(data_1, data_2)
        || is_conflicting_with_finality_pair(data_1, &data_2.finality)
        || is_conflicting_with_finality_pair(data_2, &data_1.finality)
}

/// `is_valid_indexed_attestation`: not empty, sorted and unique indices, and
/// a valid proof of the attesters' signatures.
pub fn is_valid_indexed_attestation(
    ctx: &Context,
    state: &BeaconState,
    indexed_attestation: &IndexedAttestation,
) -> Result<bool> {
    let indices = &indexed_attestation.attesting_indices;
    if indices.is_empty()
        || indices.len() as u64 > MAX_VALIDATORS_PER_AGGREGATE
        || !indices.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Ok(false);
    }
    let pubkeys = indices
        .iter()
        .map(|index| validator(state, *index).map(|validator| validator.pubkey.0))
        .collect::<Result<Vec<_>>>()?;
    let epoch = compute_epoch_at_round(indexed_attestation.round);
    let domain = get_domain(ctx, state, DOMAIN_FINALITY_ATTESTER, Some(epoch));
    let signing_root = compute_signing_root(&indexed_attestation.data, domain);
    let statement = AggregateStatement {
        pubkeys,
        leaf_index: compute_xmss_attestation_leaf_index(indexed_attestation.round),
        message: signing_root.0,
    };
    Ok(ctx.aggregates.verify_aggregates(&[statement], &indexed_attestation.proof))
}

/// `process_attester_slashing`
pub fn process_attester_slashing(
    ctx: &Context,
    state: &mut BeaconState,
    attester_slashing: &AttesterSlashing,
) -> Result {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;
    ensure!(
        is_slashable_attestation_data(&attestation_1.data, &attestation_2.data),
        "attester slashing: data not slashable"
    );
    ensure!(
        is_valid_indexed_attestation(ctx, state, attestation_1)?,
        "attester slashing: attestation 1 invalid"
    );
    ensure!(
        is_valid_indexed_attestation(ctx, state, attestation_2)?,
        "attester slashing: attestation 2 invalid"
    );

    let mut slashed_any = false;
    // Both lists are sorted: their intersection comes out sorted.
    for index in attestation_1.attesting_indices.iter() {
        if attestation_2.attesting_indices.binary_search(index).is_err() {
            continue;
        }
        if is_slashable_validator(validator(state, *index)?, get_current_epoch(state)) {
            slash_validator(ctx, state, *index, None)?;
            slashed_any = true;
        }
    }
    ensure!(slashed_any, "attester slashing: nobody slashed");
    Ok(())
}

/// `is_well_formed_attestation_data`: the height pair and the finality pair
/// have valid forms.
pub fn is_well_formed_attestation_data(data: &AttestationData) -> bool {
    if data.target.height == 0 || data.target.root.is_zero() {
        return false;
    }
    if data.finality == HeightCheckpoint::default() {
        return true;
    }
    !data.finality.root.is_zero() && data.finality.height < data.target.height
}

/// `is_valid_attestation_data`: `data` names the target checkpoint of
/// `state`, or is a vote below the current height whose finality pair is
/// pending.
pub fn is_valid_attestation_data(state: &BeaconState, data: &AttestationData) -> bool {
    if data.target == state.target_checkpoint {
        return true;
    }
    state.pending_finality.iter().any(|pending| pending.checkpoint == data.finality)
        && data.finality.height < data.target.height
        && data.target.height < state.target_checkpoint.height
}

/// `process_attestation`
pub fn process_attestation(state: &mut BeaconState, attestation: &Attestation) -> Result {
    let data = &attestation.data;
    let epoch = compute_epoch_at_round(attestation.round);

    ensure!(is_well_formed_attestation_data(data), "attestation: malformed data");
    ensure!(is_valid_attestation_data(state, data), "attestation: data does not match the state");
    ensure!(attestation.round <= get_current_round(state), "attestation: round in the future");
    ensure!(
        epoch >= compute_epoch_at_slot(state.finalized_slot),
        "attestation: round before the finalized epoch"
    );
    ensure!(is_valid_aggregation_bits(state, epoch, attestation), "attestation: aggregation bits");

    let total_balance_root = integer_squareroot(get_total_active_balance(state));
    let is_target_vote = data.target == state.target_checkpoint;
    let mut proposer_reward_numerator: u64 = 0;
    for index in get_attesting_indices(state, attestation)? {
        let base_reward = round_base_reward(state, index, total_balance_root)?;
        let i = us(index);
        // A finality vote for a pending justification
        for pending_index in 0..state.pending_finality.len() {
            let pending = &mut state.pending_finality[pending_index];
            if pending.checkpoint != data.finality {
                continue;
            }
            let participated = pending
                .participation
                .get_mut(i)
                .ok_or(Error::Invalid("attestation: participation shorter than the registry"))?;
            if !*participated {
                *participated = true;
                add_participation_flag(state, index, FINALITY_FLAG_INDEX)?;
                proposer_reward_numerator += base_reward * FINALITY_WEIGHT;
            }
        }
        // A vote at the current height: progress, and a target vote unless it is a timeout
        if is_target_vote {
            let progressed = state
                .progress_participation
                .get_mut(i)
                .ok_or(Error::Invalid("attestation: participation shorter than the registry"))?;
            if !*progressed {
                *progressed = true;
                add_participation_flag(state, index, PROGRESS_FLAG_INDEX)?;
                proposer_reward_numerator += base_reward * PROGRESS_WEIGHT;
            }
            if !data.timeout {
                *state
                    .target_participation
                    .get_mut(i)
                    .ok_or(Error::Invalid("attestation: participation shorter than the registry"))? = true;
            }
        }
    }

    let reward_divisor = (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
    let proposer_reward = proposer_reward_numerator / reward_divisor;
    increase_balance(state, get_beacon_proposer_index(state), proposer_reward)
}

/// `is_head_vote_same_slot`: `data` votes for the block proposed at its slot.
pub fn is_head_vote_same_slot(state: &BeaconState, data: &HeadVoteData) -> Result<bool> {
    if data.slot == GENESIS_SLOT {
        return Ok(true);
    }
    if data.beacon_block_root != get_block_root_at_slot(state, data.slot)? {
        return Ok(false);
    }
    if data.beacon_block_root == get_block_root_at_slot(state, data.slot - 1)? {
        return Ok(false);
    }
    Ok(true)
}

/// `process_head_vote`
pub fn process_head_vote(
    ctx: &Context,
    state: &mut BeaconState,
    vote: &HeadVote,
    support_bits: &HeadVoteSupportBits,
) -> Result {
    let data = &vote.data;
    ensure!(
        data.slot.saturating_add(MIN_ATTESTATION_INCLUSION_DELAY) <= state.slot,
        "head vote: included too early"
    );
    let vote_epoch = compute_epoch_at_slot(data.slot);
    ensure!(
        vote_epoch == get_previous_epoch(state) || vote_epoch == get_current_epoch(state),
        "head vote: not from the previous or current epoch"
    );
    ensure!(
        matches!(data.payload_status, PAYLOAD_STATUS_EMPTY | PAYLOAD_STATUS_FULL | PAYLOAD_STATUS_PENDING),
        "head vote: unknown payload status"
    );
    let is_same_slot = is_head_vote_same_slot(state, data)?;
    if is_same_slot {
        ensure!(
            data.payload_status == PAYLOAD_STATUS_PENDING,
            "head vote: same-slot vote must be pending"
        );
    }

    let committee = get_head_vote_committee(ctx, state, data.slot)?.to_vec();
    ensure!(!vote.voter_indices.is_empty(), "head vote: no voters");
    ensure!(
        vote.voter_indices.windows(2).all(|pair| pair[0] < pair[1]),
        "head vote: voters not sorted and unique"
    );
    for index in vote.voter_indices.iter() {
        ensure!(committee.contains(index), "head vote: voter not in the committee");
    }
    ensure!(
        support_bits.len() == vote.voter_indices.len(),
        "head vote: support bits do not match the voters"
    );
    if support_bits.iter().any(|is_supported| *is_supported) {
        // Only votes of the previous slot can be counted as support
        ensure!(data.slot == state.slot - 1, "head vote: support for an old vote");
    }

    // Record the seats that voted for the block of their slot
    if is_same_slot {
        let participation_index = if vote_epoch == get_current_epoch(state) {
            SLOTS_PER_EPOCH + data.slot % SLOTS_PER_EPOCH
        } else {
            data.slot % SLOTS_PER_EPOCH
        };
        let participation = &mut state.head_vote_participation[us(participation_index)];
        for (position, index) in committee.iter().enumerate() {
            if vote.voter_indices.contains(index) {
                participation[position] = true;
            }
        }
    }
    Ok(())
}

/// `get_attestation_statements`: for each committee of `attestation` in
/// order, the statement that the signatures of its attesters prove.
pub fn get_attestation_statements(
    ctx: &Context,
    state: &BeaconState,
    attestation: &Attestation,
) -> Result<Vec<AggregateStatement>> {
    let epoch = compute_epoch_at_round(attestation.round);
    let domain = get_domain(ctx, state, DOMAIN_FINALITY_ATTESTER, Some(epoch));
    let message = compute_signing_root(&attestation.data, domain);
    let leaf_index = compute_xmss_attestation_leaf_index(attestation.round);
    Ok(get_aggregate_participants_by_committee(state, epoch, attestation)?
        .into_iter()
        .map(|members| AggregateStatement {
            pubkeys: members.iter().map(|index| state.validators[us(*index)].pubkey.0).collect(),
            leaf_index,
            message: message.0,
        })
        .collect())
}

/// `get_head_vote_statement`: the statement that the signatures of the
/// voters of `vote` prove.
pub fn get_head_vote_statement(
    ctx: &Context,
    state: &BeaconState,
    vote: &HeadVote,
) -> Result<AggregateStatement> {
    let data = &vote.data;
    let domain = get_domain(ctx, state, DOMAIN_HEAD_VOTE, Some(compute_epoch_at_slot(data.slot)));
    let message = compute_signing_root(data, domain);
    let pubkeys = vote
        .voter_indices
        .iter()
        .map(|index| validator(state, *index).map(|validator| validator.pubkey.0))
        .collect::<Result<Vec<_>>>()?;
    Ok(AggregateStatement {
        pubkeys,
        leaf_index: compute_xmss_leaf_index(data.slot, LEAF_OFFSET_HEAD_VOTE),
        message: message.0,
    })
}

/// `process_stark`: verify the one proof that covers every attestation and
/// head vote signature in the block.
pub fn process_stark(ctx: &Context, state: &BeaconState, body: &BeaconBlockBody) -> Result {
    let mut statements = Vec::new();
    for attestation in body.attestations.iter() {
        statements.extend(get_attestation_statements(ctx, state, attestation)?);
    }
    for vote in body.head_votes.iter() {
        statements.push(get_head_vote_statement(ctx, state, vote)?);
    }
    ensure!(ctx.aggregates.verify_aggregates(&statements, &body.proof), "stark: invalid proof");
    Ok(())
}
