//! Withdrawals: builder payments, pending partial withdrawals and the two
//! sweeps, computed from the state alone (the payload must then match).

use crate::helpers::*;
use crate::{ensure, Error, Result};
use pqdc_types::preset::*;
use pqdc_types::*;

/// `ExpectedWithdrawals`
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedWithdrawals {
    pub withdrawals: Vec<Withdrawal>,
    pub processed_builder_withdrawals_count: u64,
    pub processed_partial_withdrawals_count: u64,
    pub processed_builders_sweep_count: u64,
    pub processed_sweep_withdrawals_count: u64,
}

/// Amount already withdrawn from `validator_index` by `withdrawals`.
fn withdrawn(withdrawals: &[Withdrawal], validator_index: ValidatorIndex) -> Gwei {
    withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.validator_index == validator_index)
        .map(|withdrawal| withdrawal.amount)
        .sum()
}

/// `get_balance_after_withdrawals`
pub fn get_balance_after_withdrawals(
    state: &BeaconState,
    validator_index: ValidatorIndex,
    withdrawals: &[Withdrawal],
) -> Result<Gwei> {
    balance(state, validator_index)?
        .checked_sub(withdrawn(withdrawals, validator_index))
        .ok_or(Error::Invalid("withdrawals exceed the validator balance"))
}

/// `get_builder_balance_after_withdrawals`
pub fn get_builder_balance_after_withdrawals(
    state: &BeaconState,
    builder_index: BuilderIndex,
    withdrawals: &[Withdrawal],
) -> Result<Gwei> {
    let validator_index = convert_builder_index_to_validator_index(builder_index);
    Ok(builder(state, builder_index)?.balance.saturating_sub(withdrawn(withdrawals, validator_index)))
}

/// `get_builder_withdrawals`: appends to `withdrawals`, returns the number of
/// pending builder withdrawals processed.
fn get_builder_withdrawals(
    state: &BeaconState,
    withdrawal_index: &mut WithdrawalIndex,
    withdrawals: &mut Vec<Withdrawal>,
) -> Result<u64> {
    let withdrawals_limit = us(MAX_WITHDRAWALS_PER_PAYLOAD - 1);
    ensure!(withdrawals.len() <= withdrawals_limit, "builder withdrawals: no room");
    let mut processed_count = 0;
    for withdrawal in state.builder_pending_withdrawals.iter() {
        if withdrawals.len() >= withdrawals_limit {
            break;
        }
        withdrawals.push(Withdrawal {
            index: *withdrawal_index,
            validator_index: convert_builder_index_to_validator_index(withdrawal.builder_index),
            address: withdrawal.fee_recipient,
            amount: withdrawal.amount,
        });
        *withdrawal_index += 1;
        processed_count += 1;
    }
    Ok(processed_count)
}

/// `get_pending_partial_withdrawals`
fn get_pending_partial_withdrawals(
    state: &BeaconState,
    withdrawal_index: &mut WithdrawalIndex,
    withdrawals: &mut Vec<Withdrawal>,
) -> Result<u64> {
    let epoch = get_current_epoch(state);
    let withdrawals_limit = (withdrawals.len() + us(MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP))
        .min(us(MAX_WITHDRAWALS_PER_PAYLOAD - 1));
    ensure!(withdrawals.len() <= withdrawals_limit, "partial withdrawals: no room");
    let mut processed_count = 0;
    for withdrawal in state.pending_partial_withdrawals.iter() {
        let is_withdrawable = withdrawal.withdrawable_epoch <= epoch;
        let has_reached_limit = withdrawals.len() >= withdrawals_limit;
        if !is_withdrawable || has_reached_limit {
            break;
        }
        let validator_index = withdrawal.validator_index;
        let validator = validator(state, validator_index)?;
        let balance = get_balance_after_withdrawals(state, validator_index, withdrawals)?;
        if is_eligible_for_partial_withdrawals(validator, balance) {
            withdrawals.push(Withdrawal {
                index: *withdrawal_index,
                validator_index,
                address: credentials_address(&validator.withdrawal_credentials),
                amount: (balance - MIN_ACTIVATION_BALANCE).min(withdrawal.amount),
            });
            *withdrawal_index += 1;
        }
        processed_count += 1;
    }
    Ok(processed_count)
}

/// `get_builders_sweep_withdrawals`
fn get_builders_sweep_withdrawals(
    state: &BeaconState,
    withdrawal_index: &mut WithdrawalIndex,
    withdrawals: &mut Vec<Withdrawal>,
) -> Result<u64> {
    let epoch = get_current_epoch(state);
    let builders_limit = (state.builders.len() as u64).min(MAX_BUILDERS_PER_WITHDRAWALS_SWEEP);
    let withdrawals_limit = us(MAX_WITHDRAWALS_PER_PAYLOAD - 1);
    ensure!(withdrawals.len() <= withdrawals_limit, "builders sweep: no room");
    let mut processed_count = 0;
    let mut builder_index = state.next_withdrawal_builder_index;
    for _ in 0..builders_limit {
        if withdrawals.len() >= withdrawals_limit {
            break;
        }
        let builder = builder(state, builder_index)?;
        let balance = get_builder_balance_after_withdrawals(state, builder_index, withdrawals)?;
        if builder.withdrawable_epoch <= epoch && balance > 0 {
            withdrawals.push(Withdrawal {
                index: *withdrawal_index,
                validator_index: convert_builder_index_to_validator_index(builder_index),
                address: builder.execution_address,
                amount: balance,
            });
            *withdrawal_index += 1;
        }
        builder_index = (builder_index + 1) % state.builders.len() as u64;
        processed_count += 1;
    }
    Ok(processed_count)
}

/// `get_validators_sweep_withdrawals`
fn get_validators_sweep_withdrawals(
    state: &BeaconState,
    withdrawal_index: &mut WithdrawalIndex,
    withdrawals: &mut Vec<Withdrawal>,
) -> Result<u64> {
    let epoch = get_current_epoch(state);
    let validators_limit = (state.validators.len() as u64).min(MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP);
    let withdrawals_limit = us(MAX_WITHDRAWALS_PER_PAYLOAD);
    // At least one space is reserved for validator sweep withdrawals
    ensure!(withdrawals.len() < withdrawals_limit, "validators sweep: no room");
    let mut processed_count = 0;
    let mut validator_index = state.next_withdrawal_validator_index;
    for _ in 0..validators_limit {
        if withdrawals.len() >= withdrawals_limit {
            break;
        }
        let validator = validator(state, validator_index)?;
        let balance = get_balance_after_withdrawals(state, validator_index, withdrawals)?;
        let amount = if is_fully_withdrawable_validator(validator, balance, epoch) {
            Some(balance)
        } else if is_partially_withdrawable_validator(validator, balance) {
            Some(balance - get_max_effective_balance(validator))
        } else {
            None
        };
        if let Some(amount) = amount {
            withdrawals.push(Withdrawal {
                index: *withdrawal_index,
                validator_index,
                address: credentials_address(&validator.withdrawal_credentials),
                amount,
            });
            *withdrawal_index += 1;
        }
        validator_index = (validator_index + 1) % state.validators.len() as u64;
        processed_count += 1;
    }
    Ok(processed_count)
}

/// `get_expected_withdrawals`
pub fn get_expected_withdrawals(state: &BeaconState) -> Result<ExpectedWithdrawals> {
    let mut withdrawal_index = state.next_withdrawal_index;
    let mut withdrawals = Vec::new();
    let processed_builder_withdrawals_count =
        get_builder_withdrawals(state, &mut withdrawal_index, &mut withdrawals)?;
    let processed_partial_withdrawals_count =
        get_pending_partial_withdrawals(state, &mut withdrawal_index, &mut withdrawals)?;
    let processed_builders_sweep_count =
        get_builders_sweep_withdrawals(state, &mut withdrawal_index, &mut withdrawals)?;
    let processed_sweep_withdrawals_count =
        get_validators_sweep_withdrawals(state, &mut withdrawal_index, &mut withdrawals)?;
    Ok(ExpectedWithdrawals {
        withdrawals,
        processed_builder_withdrawals_count,
        processed_partial_withdrawals_count,
        processed_builders_sweep_count,
        processed_sweep_withdrawals_count,
    })
}

/// `apply_withdrawals`
fn apply_withdrawals(state: &mut BeaconState, withdrawals: &[Withdrawal]) -> Result {
    for withdrawal in withdrawals {
        if is_builder_index(withdrawal.validator_index) {
            let builder_index = convert_validator_index_to_builder_index(withdrawal.validator_index);
            let builder = state
                .builders
                .get_mut(us(builder_index))
                .ok_or(Error::Invalid("builder index out of range"))?;
            builder.balance = builder.balance.saturating_sub(withdrawal.amount);
        } else {
            decrease_balance(state, withdrawal.validator_index, withdrawal.amount)?;
        }
    }
    Ok(())
}

/// `process_withdrawals`
pub fn process_withdrawals(state: &mut BeaconState) -> Result {
    // Return early if the parent block is empty
    if state.latest_block_hash != state.latest_execution_payload_bid.block_hash {
        return Ok(());
    }
    let expected = get_expected_withdrawals(state)?;
    apply_withdrawals(state, &expected.withdrawals)?;

    // `update_next_withdrawal_index`
    if let Some(latest_withdrawal) = expected.withdrawals.last() {
        state.next_withdrawal_index = latest_withdrawal.index + 1;
    }
    // `update_payload_expected_withdrawals`
    state.payload_expected_withdrawals = expected.withdrawals.clone().into();
    // `update_builder_pending_withdrawals`
    state.builder_pending_withdrawals.drain(..us(expected.processed_builder_withdrawals_count));
    // `update_pending_partial_withdrawals`
    state.pending_partial_withdrawals.drain(..us(expected.processed_partial_withdrawals_count));
    // `update_next_withdrawal_builder_index`
    if !state.builders.is_empty() {
        let next_index = state.next_withdrawal_builder_index + expected.processed_builders_sweep_count;
        state.next_withdrawal_builder_index = next_index % state.builders.len() as u64;
    }
    // `update_next_withdrawal_validator_index`
    let validator_count = state.validators.len() as u64;
    ensure!(validator_count > 0, "withdrawals: empty validator registry");
    state.next_withdrawal_validator_index = match expected.withdrawals.last() {
        // A full payload: the next sweep starts after the latest withdrawal's validator.
        Some(latest_withdrawal) if expected.withdrawals.len() as u64 == MAX_WITHDRAWALS_PER_PAYLOAD => {
            (latest_withdrawal.validator_index + 1) % validator_count
        }
        // Otherwise advance by the length of the sweep.
        _ => {
            (state.next_withdrawal_validator_index + MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP)
                % validator_count
        }
    };
    Ok(())
}
