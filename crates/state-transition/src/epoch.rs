//! Round processing (the finality gadget's incentives) and epoch processing.

use crate::helpers::*;
use crate::{Context, Error, Result};
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

// ---------------------------------------------------------------------------
// Round processing
// ---------------------------------------------------------------------------

/// `process_round`
pub fn process_round(ctx: &Context, state: &mut BeaconState) -> Result {
    process_inactivity_updates(ctx, state)?;
    process_rewards(state)?;
    process_participation_flag_updates(state)?;
    Ok(())
}

/// `get_finality_delay`: rounds since the round of the finalized slot.
pub fn get_finality_delay(state: &BeaconState) -> Round {
    let previous_round = get_previous_round(state);
    let finalized_round = compute_round_at_slot(state.finalized_slot);
    previous_round.saturating_sub(finalized_round)
}

/// `is_in_inactivity_leak`
pub fn is_in_inactivity_leak(state: &BeaconState) -> bool {
    get_finality_delay(state) > MIN_ROUNDS_TO_INACTIVITY_LEAK
}

/// `get_unslashed_participating_indices`: the active, unslashed validators
/// with `flag_index` set in the current round.
pub fn get_unslashed_participating_indices(
    state: &BeaconState,
    flag_index: u8,
) -> Result<Vec<ValidatorIndex>> {
    let mut participating = Vec::new();
    for index in get_active_validator_indices(state, get_current_epoch(state)) {
        let flags = *state
            .round_participation
            .get(us(index))
            .ok_or(Error::Invalid("round participation shorter than the registry"))?;
        if has_flag(flags, flag_index) && !state.validators[us(index)].slashed {
            participating.push(index);
        }
    }
    Ok(participating)
}

/// `process_inactivity_updates`
pub fn process_inactivity_updates(ctx: &Context, state: &mut BeaconState) -> Result {
    let mut is_participating = vec![false; state.validators.len()];
    for index in get_unslashed_participating_indices(state, PROGRESS_FLAG_INDEX)? {
        is_participating[us(index)] = true;
    }
    for index in get_active_validator_indices(state, get_current_epoch(state)) {
        let score = state
            .inactivity_scores
            .get_mut(us(index))
            .ok_or(Error::Invalid("inactivity scores shorter than the registry"))?;
        if is_participating[us(index)] {
            *score = score.saturating_sub(ctx.config.inactivity_score_recovery_rate);
        } else {
            *score += ctx.config.inactivity_score_bias;
            let is_ejected = *score >= EJECTION_INACTIVITY_SCORE;
            if is_ejected {
                initiate_validator_exit(ctx, state, index)?;
            }
        }
    }
    Ok(())
}

/// `get_round_base_reward`, given `integer_squareroot(get_total_active_balance(state))`.
pub fn round_base_reward(state: &BeaconState, index: ValidatorIndex, total_balance_root: u64) -> Result<Gwei> {
    let increments = validator(state, index)?.effective_balance / EFFECTIVE_BALANCE_INCREMENT;
    let reward_per_increment = EFFECTIVE_BALANCE_INCREMENT * ROUND_REWARD_FACTOR / total_balance_root;
    Ok(increments * reward_per_increment)
}

/// `get_round_base_reward`: the base reward for one round.
pub fn get_round_base_reward(state: &BeaconState, index: ValidatorIndex) -> Result<Gwei> {
    round_base_reward(state, index, integer_squareroot(get_total_active_balance(state)))
}

/// `get_flag_index_rewards`
pub fn get_flag_index_rewards(state: &BeaconState, flag_index: u8) -> Result<Vec<Gwei>> {
    let mut rewards = vec![0; state.validators.len()];
    if is_in_inactivity_leak(state) {
        return Ok(rewards);
    }
    let unslashed_participating_indices = get_unslashed_participating_indices(state, flag_index)?;
    let weight = PARTICIPATION_FLAG_WEIGHTS_PQ[flag_index as usize];
    let unslashed_participating_balance =
        get_total_balance(state, unslashed_participating_indices.iter().copied())?;
    let unslashed_participating_increments =
        unslashed_participating_balance / EFFECTIVE_BALANCE_INCREMENT;
    let total_active_balance = get_total_active_balance(state);
    let active_increments = total_active_balance / EFFECTIVE_BALANCE_INCREMENT;
    let total_balance_root = integer_squareroot(total_active_balance);
    for index in unslashed_participating_indices {
        let base_reward = round_base_reward(state, index, total_balance_root)?;
        let reward_numerator = base_reward * weight * unslashed_participating_increments;
        let reward_denominator = active_increments * WEIGHT_DENOMINATOR;
        rewards[us(index)] += reward_numerator / reward_denominator;
    }
    Ok(rewards)
}

/// `process_rewards`
pub fn process_rewards(state: &mut BeaconState) -> Result {
    for flag_index in 0..PARTICIPATION_FLAG_WEIGHTS_PQ.len() as u8 {
        let rewards = get_flag_index_rewards(state, flag_index)?;
        for (index, reward) in rewards.into_iter().enumerate() {
            increase_balance(state, index as u64, reward)?;
        }
    }
    Ok(())
}

/// `process_participation_flag_updates`: clear the round's flags, then carry
/// the progress flag of validators that already voted at the current height.
pub fn process_participation_flag_updates(state: &mut BeaconState) -> Result {
    state.round_participation = vec![0; state.validators.len()].into();
    for index in 0..state.validators.len() {
        let progressed = *state
            .progress_participation
            .get(index)
            .ok_or(Error::Invalid("progress participation shorter than the registry"))?;
        if progressed {
            add_participation_flag(state, index as u64, PROGRESS_FLAG_INDEX)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Epoch processing
// ---------------------------------------------------------------------------

/// `process_epoch`
pub fn process_epoch(ctx: &Context, state: &mut BeaconState) -> Result {
    process_registry_updates(ctx, state)?;
    process_slashings(state)?;
    process_eth1_data_reset(state);
    process_pending_deposits(ctx, state)?;
    process_pending_consolidations(state)?;
    process_builder_pending_payments(state);
    process_effective_balance_updates(state)?;
    process_slashings_reset(state);
    process_randao_mixes_reset(state);
    process_historical_summaries_update(state)?;
    process_proposer_lookahead(state)?;
    process_ptc_window(state)?;
    process_head_vote_committee_window(state)?;
    process_preregistration_expiry(state);
    Ok(())
}

/// `process_registry_updates`: activation eligibility, ejections and
/// activations.
pub fn process_registry_updates(ctx: &Context, state: &mut BeaconState) -> Result {
    let current_epoch = get_current_epoch(state);
    let activation_epoch = compute_activation_exit_epoch(current_epoch);
    for index in 0..state.validators.len() {
        let validator = &state.validators[index];
        if is_eligible_for_activation_queue(validator) {
            state.validators[index].activation_eligibility_epoch = current_epoch + 1;
        } else if is_active_validator(validator, current_epoch)
            && validator.effective_balance <= ctx.config.ejection_balance
        {
            initiate_validator_exit(ctx, state, index as u64)?;
        } else if is_eligible_for_activation(state, validator) {
            state.validators[index].activation_epoch = activation_epoch;
        }
    }
    Ok(())
}

/// `process_slashings`
pub fn process_slashings(state: &mut BeaconState) -> Result {
    let epoch = get_current_epoch(state);
    let total_balance = get_total_active_balance(state);
    let total_slashings: Gwei = state.slashings.iter().sum();
    let adjusted_total_slashing_balance =
        (total_slashings * PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX).min(total_balance);
    // Factored out from the total balance to avoid uint64 overflow
    let increment = EFFECTIVE_BALANCE_INCREMENT;
    let penalty_per_effective_balance_increment =
        adjusted_total_slashing_balance / (total_balance / increment);
    for index in 0..state.validators.len() {
        let validator = &state.validators[index];
        if validator.slashed && epoch + EPOCHS_PER_SLASHINGS_VECTOR / 2 == validator.withdrawable_epoch {
            let effective_balance_increments = validator.effective_balance / increment;
            let penalty = penalty_per_effective_balance_increment * effective_balance_increments;
            decrease_balance(state, index as u64, penalty)?;
        }
    }
    Ok(())
}

/// `process_eth1_data_reset`
pub fn process_eth1_data_reset(state: &mut BeaconState) {
    let next_epoch = get_current_epoch(state) + 1;
    if next_epoch % EPOCHS_PER_ETH1_VOTING_PERIOD == 0 {
        state.eth1_data_votes.clear();
    }
}

/// `apply_pending_deposit`
pub fn apply_pending_deposit(ctx: &Context, state: &mut BeaconState, deposit: &PendingDeposit) -> Result {
    let pubkey = compute_deposit_pubkey(&deposit.pubkey);
    match validator_index_by_pubkey(state, &pubkey) {
        None => {
            let index = state.validators.len();
            add_validator_to_registry(
                state,
                pubkey,
                compute_deposit_vrf_root(deposit),
                deposit.withdrawal_credentials,
                deposit.amount,
            )?;
            // A validator created from a BLS key can never sign: it exits at once.
            if is_legacy_pubkey(&deposit.pubkey) {
                let epoch = get_current_epoch(state);
                let validator = &mut state.validators[index];
                validator.exit_epoch = epoch;
                validator.withdrawable_epoch = epoch + ctx.config.min_validator_withdrawability_delay;
            }
            Ok(())
        }
        Some(validator_index) => increase_balance(state, validator_index, deposit.amount),
    }
}

/// `process_pending_deposits`
pub fn process_pending_deposits(ctx: &Context, state: &mut BeaconState) -> Result {
    let next_epoch = get_current_epoch(state) + 1;
    // Deposits consume the activation-only churn budget.
    let available_for_processing =
        state.deposit_balance_to_consume + get_activation_churn_limit(ctx, state);
    let mut processed_amount: Gwei = 0;
    let mut next_deposit_index = 0usize;
    let mut deposits_to_postpone = Vec::new();
    let mut is_churn_limit_reached = false;

    let pending_deposits = state.pending_deposits.0.clone();
    for deposit in &pending_deposits {
        // Stop at the first deposit that is not finalized yet.
        if deposit.slot > state.finalized_slot {
            break;
        }
        // Stop when the per-epoch limit is reached.
        if next_deposit_index as u64 >= MAX_PENDING_DEPOSITS_PER_EPOCH {
            break;
        }
        // Read validator state
        let mut is_validator_exited = false;
        let mut is_validator_withdrawn = false;
        let pubkey = compute_deposit_pubkey(&deposit.pubkey);
        if let Some(index) = validator_index_by_pubkey(state, &pubkey) {
            let validator = &state.validators[us(index)];
            is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH;
            is_validator_withdrawn = validator.withdrawable_epoch < next_epoch;
        }

        if is_validator_withdrawn || is_legacy_pubkey(&deposit.pubkey) {
            // The deposited balance will never become active: increase the
            // balance without consuming churn.
            apply_pending_deposit(ctx, state, deposit)?;
        } else if is_validator_exited {
            // The validator is exiting: postpone until after its withdrawable epoch.
            deposits_to_postpone.push(deposit.clone());
        } else {
            // Stop for this epoch if the deposit does not fit in the churn.
            is_churn_limit_reached = processed_amount + deposit.amount > available_for_processing;
            if is_churn_limit_reached {
                break;
            }
            // Consume churn and apply deposit.
            processed_amount += deposit.amount;
            apply_pending_deposit(ctx, state, deposit)?;
        }
        // However the deposit was handled, move on in the queue.
        next_deposit_index += 1;
    }

    let mut remaining = pending_deposits[next_deposit_index..].to_vec();
    remaining.extend(deposits_to_postpone);
    state.pending_deposits = remaining.into();

    // Accumulate churn only if the churn limit has been hit.
    state.deposit_balance_to_consume =
        if is_churn_limit_reached { available_for_processing - processed_amount } else { 0 };
    Ok(())
}

/// `process_pending_consolidations`
pub fn process_pending_consolidations(state: &mut BeaconState) -> Result {
    let next_epoch = get_current_epoch(state) + 1;
    let mut next_pending_consolidation = 0usize;
    let pending_consolidations = state.pending_consolidations.0.clone();
    for pending_consolidation in &pending_consolidations {
        let source_validator = validator(state, pending_consolidation.source_index)?;
        if source_validator.slashed {
            next_pending_consolidation += 1;
            continue;
        }
        if source_validator.withdrawable_epoch > next_epoch {
            break;
        }
        // The consolidated balance: active balance moves to the target, the
        // excess stays withdrawable.
        let source_effective_balance = balance(state, pending_consolidation.source_index)?
            .min(source_validator.effective_balance);
        decrease_balance(state, pending_consolidation.source_index, source_effective_balance)?;
        increase_balance(state, pending_consolidation.target_index, source_effective_balance)?;
        next_pending_consolidation += 1;
    }
    state.pending_consolidations.drain(..next_pending_consolidation);
    Ok(())
}

/// `process_builder_pending_payments`: settle the payments of the previous
/// epoch whose slot reached the head vote quorum, then rotate the windows.
pub fn process_builder_pending_payments(state: &mut BeaconState) {
    let slots = us(SLOTS_PER_EPOCH);
    for index in 0..slots {
        let payment = &state.builder_pending_payments[index];
        if payment.withdrawal.amount == 0 {
            continue;
        }
        if has_builder_payment_quorum(&state.head_vote_participation[index]) {
            let withdrawal = payment.withdrawal.clone();
            state.builder_pending_withdrawals.push(withdrawal);
        }
    }
    state.builder_pending_payments.rotate_left(slots);
    state.builder_pending_payments[slots..].fill(BuilderPendingPayment::default());
    state.head_vote_participation.rotate_left(slots);
    state.head_vote_participation[slots..].fill(HeadVoteCommitteeBits::default());
}

/// `process_effective_balance_updates`: update effective balances with
/// hysteresis.
pub fn process_effective_balance_updates(state: &mut BeaconState) -> Result {
    let hysteresis_increment = EFFECTIVE_BALANCE_INCREMENT / HYSTERESIS_QUOTIENT;
    let downward_threshold = hysteresis_increment * HYSTERESIS_DOWNWARD_MULTIPLIER;
    let upward_threshold = hysteresis_increment * HYSTERESIS_UPWARD_MULTIPLIER;
    for index in 0..state.validators.len() {
        let balance = balance(state, index as u64)?;
        let validator = &mut state.validators[index];
        let max_effective_balance = get_max_effective_balance(validator);
        if balance + downward_threshold < validator.effective_balance
            || validator.effective_balance + upward_threshold < balance
        {
            validator.effective_balance =
                (balance - balance % EFFECTIVE_BALANCE_INCREMENT).min(max_effective_balance);
        }
    }
    Ok(())
}

/// `process_slashings_reset`
pub fn process_slashings_reset(state: &mut BeaconState) {
    let next_epoch = get_current_epoch(state) + 1;
    state.slashings[us(next_epoch % EPOCHS_PER_SLASHINGS_VECTOR)] = 0;
}

/// `process_randao_mixes_reset`
pub fn process_randao_mixes_reset(state: &mut BeaconState) {
    let current_epoch = get_current_epoch(state);
    let next_epoch = current_epoch + 1;
    state.randao_mixes[us(next_epoch % EPOCHS_PER_HISTORICAL_VECTOR)] =
        get_randao_mix(state, current_epoch);
}

/// `process_historical_summaries_update`
pub fn process_historical_summaries_update(state: &mut BeaconState) -> Result {
    let next_epoch = get_current_epoch(state) + 1;
    if next_epoch % (SLOTS_PER_HISTORICAL_ROOT / SLOTS_PER_EPOCH) == 0 {
        let historical_summary = HistoricalSummary {
            block_summary_root: state.block_roots.hash_tree_root(),
            state_summary_root: state.state_roots.hash_tree_root(),
        };
        state.historical_summaries.push(historical_summary)?;
    }
    Ok(())
}

/// `process_proposer_lookahead`: shift out the first epoch and fill in the
/// last one.
pub fn process_proposer_lookahead(state: &mut BeaconState) -> Result {
    let slots = us(SLOTS_PER_EPOCH);
    let last_epoch_start = state.proposer_lookahead.len() - slots;
    let last_epoch_proposers =
        get_beacon_proposer_indices(state, get_current_epoch(state) + MIN_SEED_LOOKAHEAD + 1)?;
    state.proposer_lookahead.rotate_left(slots);
    state.proposer_lookahead[last_epoch_start..].copy_from_slice(&last_epoch_proposers);
    Ok(())
}

/// `process_ptc_window`: shift all epochs forward by one and fill in the
/// last one.
pub fn process_ptc_window(state: &mut BeaconState) -> Result {
    let slots = us(SLOTS_PER_EPOCH);
    let next_epoch = get_current_epoch(state) + MIN_SEED_LOOKAHEAD + 1;
    let start_slot = compute_start_slot_at_epoch(next_epoch);
    let committees = (start_slot..start_slot + SLOTS_PER_EPOCH)
        .map(|slot| compute_ptc(state, slot))
        .collect::<Result<Vec<_>>>()?;
    let last_epoch_start = state.ptc_window.len() - slots;
    state.ptc_window.rotate_left(slots);
    for (entry, committee) in state.ptc_window[last_epoch_start..].iter_mut().zip(committees) {
        *entry = committee;
    }
    Ok(())
}

/// `process_head_vote_committee_window`
pub fn process_head_vote_committee_window(state: &mut BeaconState) -> Result {
    let slots = us(SLOTS_PER_EPOCH);
    let current_epoch = get_current_epoch(state);
    let start_slot = compute_start_slot_at_epoch(current_epoch + MIN_SEED_LOOKAHEAD + 1);
    let committees = (start_slot..start_slot + SLOTS_PER_EPOCH)
        .map(|slot| compute_head_vote_committee(state, slot))
        .collect::<Result<Vec<_>>>()?;
    let last_epoch_start = state.head_vote_committee_window.len() - slots;
    state.head_vote_committee_window.rotate_left(slots);
    for (entry, committee) in
        state.head_vote_committee_window[last_epoch_start..].iter_mut().zip(committees)
    {
        *entry = committee;
    }
    Ok(())
}

/// `process_preregistration_expiry`: drop expired preregistrations.
pub fn process_preregistration_expiry(state: &mut BeaconState) {
    let parent_slot = state.latest_execution_payload_bid.slot;
    state.validator_preregistrations.retain(|p| parent_slot < p.expiry_slot);
    state.builder_preregistrations.retain(|p| parent_slot < p.expiry_slot);
}
