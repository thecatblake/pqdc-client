//! Execution-layer triggered requests, applied from the parent's payload.

use crate::helpers::*;
use crate::{ensure, Context, Error, Result};
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

/// `get_execution_requests_list`: the EIP-7685 encoding handed to the
/// execution engine, one entry per non-empty request type.
pub fn get_execution_requests_list(execution_requests: &ExecutionRequests) -> Vec<Vec<u8>> {
    fn entry<T: Ssz>(request_type: u8, requests: &ProgressiveList<T>) -> Option<Vec<u8>> {
        if requests.is_empty() {
            return None;
        }
        let mut bytes = vec![request_type];
        requests.ssz_append(&mut bytes);
        Some(bytes)
    }
    let requests = execution_requests;
    [
        entry(DEPOSIT_REQUEST_TYPE, &requests.deposits),
        entry(WITHDRAWAL_REQUEST_TYPE, &requests.withdrawals),
        entry(CONSOLIDATION_REQUEST_TYPE, &requests.consolidations),
        entry(BUILDER_DEPOSIT_REQUEST_TYPE, &requests.builder_deposits),
        entry(BUILDER_EXIT_REQUEST_TYPE, &requests.builder_exits),
        entry(VALIDATOR_PREREGISTRATION_REQUEST_TYPE, &requests.validator_preregistrations),
        entry(BUILDER_PREREGISTRATION_REQUEST_TYPE, &requests.builder_preregistrations),
        entry(VOLUNTARY_EXIT_REQUEST_TYPE, &requests.voluntary_exits),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// `get_execution_requests`: parse the EIP-7685 list that the execution
/// engine returns with a payload.
pub fn get_execution_requests(execution_requests_list: &[Vec<u8>]) -> Result<ExecutionRequests> {
    let mut requests = ExecutionRequests::default();
    let mut prev_request_type = None;
    for request in execution_requests_list {
        let (request_type, data) =
            request.split_first().ok_or(Error::Invalid("execution requests: empty entry"))?;
        // Check that the request data is not empty
        ensure!(!data.is_empty(), "execution requests: no data");
        // Check that requests are in strictly ascending order
        ensure!(prev_request_type < Some(*request_type), "execution requests: out of order");
        prev_request_type = Some(*request_type);
        match *request_type {
            DEPOSIT_REQUEST_TYPE => requests.deposits = Ssz::from_ssz_bytes(data)?,
            WITHDRAWAL_REQUEST_TYPE => requests.withdrawals = Ssz::from_ssz_bytes(data)?,
            CONSOLIDATION_REQUEST_TYPE => requests.consolidations = Ssz::from_ssz_bytes(data)?,
            BUILDER_DEPOSIT_REQUEST_TYPE => requests.builder_deposits = Ssz::from_ssz_bytes(data)?,
            BUILDER_EXIT_REQUEST_TYPE => requests.builder_exits = Ssz::from_ssz_bytes(data)?,
            VALIDATOR_PREREGISTRATION_REQUEST_TYPE => {
                requests.validator_preregistrations = Ssz::from_ssz_bytes(data)?
            }
            BUILDER_PREREGISTRATION_REQUEST_TYPE => {
                requests.builder_preregistrations = Ssz::from_ssz_bytes(data)?
            }
            VOLUNTARY_EXIT_REQUEST_TYPE => requests.voluntary_exits = Ssz::from_ssz_bytes(data)?,
            _ => return Err(Error::Invalid("execution requests: unknown type")),
        }
    }
    Ok(requests)
}

/// `process_deposit_request`
pub fn process_deposit_request(state: &mut BeaconState, deposit_request: &DepositRequest) {
    let pubkey = compute_deposit_pubkey(&deposit_request.pubkey);
    if let Some(preregistration) = get_active_validator_preregistration(state, &pubkey) {
        // A preregistered key only accepts the deposit it was bound to.
        if deposit_request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return;
        }
        if deposit_request.signature.0[..32] != preregistration.vrf_root.0 {
            return;
        }
        // `remove_validator_preregistration`
        state.validator_preregistrations.retain(|p| p.pubkey != pubkey);
    }
    state.pending_deposits.push(PendingDeposit {
        pubkey: deposit_request.pubkey,
        withdrawal_credentials: deposit_request.withdrawal_credentials,
        amount: deposit_request.amount,
        signature: deposit_request.signature,
        slot: state.slot,
    });
}

/// `process_withdrawal_request`
pub fn process_withdrawal_request(
    ctx: &Context,
    state: &mut BeaconState,
    withdrawal_request: &WithdrawalRequest,
) -> Result {
    // Ignore requests that name a BLS public key
    if is_legacy_pubkey(&withdrawal_request.validator_pubkey) {
        return Ok(());
    }
    let amount = withdrawal_request.amount;
    let is_full_exit_request = amount == FULL_EXIT_REQUEST_AMOUNT;

    // If partial withdrawal queue is full, only full exits are processed
    if state.pending_partial_withdrawals.len() as u64 == PENDING_PARTIAL_WITHDRAWALS_LIMIT
        && !is_full_exit_request
    {
        return Ok(());
    }

    // Verify pubkey exists
    let request_pubkey = xmss_pubkey_of(&withdrawal_request.validator_pubkey);
    let Some(index) = validator_index_by_pubkey(state, &request_pubkey) else {
        return Ok(());
    };
    let validator = &state.validators[us(index)];

    // Verify withdrawal credentials
    let has_correct_credential = has_execution_withdrawal_credential(validator);
    let is_correct_source_address =
        credentials_address(&validator.withdrawal_credentials) == withdrawal_request.source_address;
    if !(has_correct_credential && is_correct_source_address) {
        return Ok(());
    }
    // Verify the validator is active
    if !is_active_validator(validator, get_current_epoch(state)) {
        return Ok(());
    }
    // Verify exit has not been initiated
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the validator has been active long enough
    if get_current_epoch(state) < validator.activation_epoch + ctx.config.shard_committee_period {
        return Ok(());
    }

    let pending_balance_to_withdraw = get_pending_balance_to_withdraw(state, index);

    if is_full_exit_request {
        // Only exit validator if it has no pending withdrawals in the queue
        if pending_balance_to_withdraw == 0 {
            initiate_validator_exit(ctx, state, index)?;
        }
        return Ok(());
    }

    let balance = state.balances[us(index)];
    let has_sufficient_effective_balance = validator.effective_balance >= MIN_ACTIVATION_BALANCE;
    let has_excess_balance = balance > MIN_ACTIVATION_BALANCE + pending_balance_to_withdraw;

    // Only allow partial withdrawals with compounding withdrawal credentials
    if has_compounding_withdrawal_credential(validator)
        && has_sufficient_effective_balance
        && has_excess_balance
    {
        let to_withdraw = (balance - MIN_ACTIVATION_BALANCE - pending_balance_to_withdraw).min(amount);
        let exit_queue_epoch = compute_exit_epoch_and_update_churn(ctx, state, to_withdraw)?;
        let withdrawable_epoch = exit_queue_epoch + ctx.config.min_validator_withdrawability_delay;
        state.pending_partial_withdrawals.push(PendingPartialWithdrawal {
            validator_index: index,
            amount: to_withdraw,
            withdrawable_epoch,
        });
    }
    Ok(())
}

/// `is_valid_switch_to_compounding_request`
fn is_valid_switch_to_compounding_request(
    state: &BeaconState,
    consolidation_request: &ConsolidationRequest,
) -> bool {
    // Switch to compounding requires source and target be equal
    if consolidation_request.source_pubkey != consolidation_request.target_pubkey {
        return false;
    }
    // Verify pubkey exists
    let source_pubkey = xmss_pubkey_of(&consolidation_request.source_pubkey);
    let Some(source_index) = validator_index_by_pubkey(state, &source_pubkey) else {
        return false;
    };
    let source_validator = &state.validators[us(source_index)];
    // Verify request has been authorized
    if credentials_address(&source_validator.withdrawal_credentials)
        != consolidation_request.source_address
    {
        return false;
    }
    // Verify source withdrawal credentials
    if !has_eth1_withdrawal_credential(source_validator) {
        return false;
    }
    // Verify the source is active
    if !is_active_validator(source_validator, get_current_epoch(state)) {
        return false;
    }
    // Verify exit for source has not been initiated
    source_validator.exit_epoch == FAR_FUTURE_EPOCH
}

/// `process_consolidation_request`
pub fn process_consolidation_request(
    ctx: &Context,
    state: &mut BeaconState,
    consolidation_request: &ConsolidationRequest,
) -> Result {
    // Ignore requests that name a BLS public key
    if is_legacy_pubkey(&consolidation_request.source_pubkey)
        || is_legacy_pubkey(&consolidation_request.target_pubkey)
    {
        return Ok(());
    }
    let request_source_pubkey = xmss_pubkey_of(&consolidation_request.source_pubkey);
    let request_target_pubkey = xmss_pubkey_of(&consolidation_request.target_pubkey);

    if is_valid_switch_to_compounding_request(state, consolidation_request) {
        let source_index =
            validator_index_by_pubkey(state, &request_source_pubkey).expect("checked above");
        return switch_to_compounding_validator(state, source_index);
    }

    // Verify that source != target, so a consolidation cannot be used as an exit
    if consolidation_request.source_pubkey == consolidation_request.target_pubkey {
        return Ok(());
    }
    // If the pending consolidations queue is full, consolidation requests are ignored
    if state.pending_consolidations.len() as u64 == PENDING_CONSOLIDATIONS_LIMIT {
        return Ok(());
    }
    // If there is too little available consolidation churn limit, consolidation requests are ignored
    if get_consolidation_churn_limit(ctx, state) <= MIN_ACTIVATION_BALANCE {
        return Ok(());
    }

    // Verify pubkeys exist
    let Some(source_index) = validator_index_by_pubkey(state, &request_source_pubkey) else {
        return Ok(());
    };
    let Some(target_index) = validator_index_by_pubkey(state, &request_target_pubkey) else {
        return Ok(());
    };
    let source_validator = &state.validators[us(source_index)];
    let target_validator = &state.validators[us(target_index)];

    // Verify source withdrawal credentials
    let has_correct_credential = has_execution_withdrawal_credential(source_validator);
    let is_correct_source_address = credentials_address(&source_validator.withdrawal_credentials)
        == consolidation_request.source_address;
    if !(has_correct_credential && is_correct_source_address) {
        return Ok(());
    }
    // Verify that target has compounding withdrawal credentials
    if !has_compounding_withdrawal_credential(target_validator) {
        return Ok(());
    }
    // Verify the source and the target are active
    let current_epoch = get_current_epoch(state);
    if !is_active_validator(source_validator, current_epoch)
        || !is_active_validator(target_validator, current_epoch)
    {
        return Ok(());
    }
    // Verify exits for source and target have not been initiated
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH
        || target_validator.exit_epoch != FAR_FUTURE_EPOCH
    {
        return Ok(());
    }
    // Verify the source has been active long enough
    if current_epoch < source_validator.activation_epoch + ctx.config.shard_committee_period {
        return Ok(());
    }
    // Verify the source has no pending withdrawals in the queue
    if get_pending_balance_to_withdraw(state, source_index) > 0 {
        return Ok(());
    }

    // Initiate source validator exit and append pending consolidation
    let source_effective_balance = source_validator.effective_balance;
    let exit_epoch =
        compute_consolidation_epoch_and_update_churn(ctx, state, source_effective_balance)?;
    let source_validator = &mut state.validators[us(source_index)];
    source_validator.exit_epoch = exit_epoch;
    source_validator.withdrawable_epoch = exit_epoch + ctx.config.min_validator_withdrawability_delay;
    state.pending_consolidations.push(PendingConsolidation { source_index, target_index });
    Ok(())
}

/// `process_builder_deposit_request`
pub fn process_builder_deposit_request(
    ctx: &Context,
    state: &mut BeaconState,
    request: &BuilderDepositRequest,
) -> Result {
    // Ignore deposits with unexpected withdrawal credential prefixes
    if !is_builder_withdrawal_credential(&request.withdrawal_credentials) {
        return Ok(());
    }
    let pubkey = compute_deposit_pubkey(&request.pubkey);
    if let Some(preregistration) = get_active_builder_preregistration(state, &pubkey) {
        if request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        // `remove_builder_preregistration`
        state.builder_preregistrations.retain(|p| p.pubkey != pubkey);
    }

    match builder_index_by_pubkey(state, &pubkey) {
        None => {
            let builder_index = get_index_for_new_builder(state);
            add_builder_to_registry(
                state,
                pubkey,
                PAYLOAD_BUILDER_VERSION,
                credentials_address(&request.withdrawal_credentials),
                request.amount,
                state.slot,
            )?;
            // A builder created from a BLS key can never sign: it exits at once.
            if is_legacy_pubkey(&request.pubkey) {
                initiate_builder_exit(ctx, state, builder_index)?;
            }
        }
        Some(builder_index) => {
            let epoch = get_current_epoch(state);
            let builder = &mut state.builders[us(builder_index)];
            // If exited and swept, reset the withdrawable epoch
            if builder.withdrawable_epoch != FAR_FUTURE_EPOCH && builder.balance == 0 {
                builder.withdrawable_epoch = epoch + ctx.config.min_builder_withdrawability_delay;
            }
            // Increase balance by deposit amount
            builder.balance += request.amount;
        }
    }
    Ok(())
}

/// `process_builder_exit_request`
pub fn process_builder_exit_request(
    ctx: &Context,
    state: &mut BeaconState,
    request: &BuilderExitRequest,
) -> Result {
    let pubkey = xmss_pubkey_of(&request.pubkey);
    let Some(builder_index) = builder_index_by_pubkey(state, &pubkey) else {
        return Ok(());
    };
    if !is_active_builder(state, builder_index)? {
        return Ok(());
    }
    if state.builders[us(builder_index)].execution_address != request.source_address {
        return Ok(());
    }
    if get_pending_balance_to_withdraw_for_builder(state, builder_index) != 0 {
        return Ok(());
    }
    initiate_builder_exit(ctx, state, builder_index)
}

/// `process_validator_preregistration_request`
pub fn process_validator_preregistration_request(
    state: &mut BeaconState,
    request: &ValidatorPreregistrationRequest,
) {
    let pubkey = request.pubkey;
    // An active binding for this pubkey makes the new request a no-op
    if get_active_validator_preregistration(state, &pubkey).is_some() {
        return;
    }
    // A pubkey with an existing validator cannot be preregistered
    if validator_index_by_pubkey(state, &pubkey).is_some() {
        return;
    }
    // A pubkey with a pending deposit cannot be preregistered
    if is_pending_validator(&state.pending_deposits, &pubkey) {
        return;
    }
    // The capacity check counts only active records, so the timing of the
    // garbage-collection sweep does not affect admission
    let active_count = state
        .validator_preregistrations
        .iter()
        .filter(|p| is_active_preregistration(state, p.expiry_slot))
        .count() as u64;
    if active_count >= PREREGISTRATIONS_LIMIT {
        return;
    }

    let preregistration = ValidatorPreregistration {
        pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        vrf_root: request.vrf_root,
        expiry_slot: state.slot + PREREGISTRATION_EXPIRY_SLOTS,
    };
    match state.validator_preregistrations.iter().position(|p| p.pubkey == pubkey) {
        // Replace the expired record in place
        Some(index) => state.validator_preregistrations[index] = preregistration,
        None => state.validator_preregistrations.push(preregistration),
    }
}

/// `process_builder_preregistration_request`
pub fn process_builder_preregistration_request(
    state: &mut BeaconState,
    request: &BuilderPreregistrationRequest,
) {
    let pubkey = request.pubkey;
    // An active binding for this pubkey makes the new request a no-op
    if get_active_builder_preregistration(state, &pubkey).is_some() {
        return;
    }
    // A pubkey with an existing builder cannot be preregistered
    if builder_index_by_pubkey(state, &pubkey).is_some() {
        return;
    }
    let active_count = state
        .builder_preregistrations
        .iter()
        .filter(|p| is_active_preregistration(state, p.expiry_slot))
        .count() as u64;
    if active_count >= PREREGISTRATIONS_LIMIT {
        return;
    }

    let preregistration = BuilderPreregistration {
        pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        expiry_slot: state.slot + PREREGISTRATION_EXPIRY_SLOTS,
    };
    match state.builder_preregistrations.iter().position(|p| p.pubkey == pubkey) {
        // Replace the expired record in place
        Some(index) => state.builder_preregistrations[index] = preregistration,
        None => state.builder_preregistrations.push(preregistration),
    }
}

/// `process_voluntary_exit_request`
pub fn process_voluntary_exit_request(
    ctx: &Context,
    state: &mut BeaconState,
    request: &VoluntaryExitRequest,
) -> Result {
    let Some(index) = validator_index_by_pubkey(state, &request.pubkey) else {
        return Ok(());
    };
    let validator = &state.validators[us(index)];
    if !is_active_validator(validator, get_current_epoch(state)) {
        return Ok(());
    }
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if get_current_epoch(state) < validator.activation_epoch + ctx.config.shard_committee_period {
        return Ok(());
    }
    if get_pending_balance_to_withdraw(state, index) != 0 {
        return Ok(());
    }
    initiate_validator_exit(ctx, state, index)
}
