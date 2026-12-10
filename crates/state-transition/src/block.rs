//! Block processing.

use crate::helpers::*;
use crate::operations::process_operations;
use crate::requests::*;
use crate::withdrawals::process_withdrawals;
use crate::{ensure, Context, Error, ExecutionEngine, Result};
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

/// `process_block`
pub fn process_block(ctx: &Context, state: &mut BeaconState, block: &BeaconBlock) -> Result {
    process_parent_execution_payload(ctx, state, block)?;
    process_block_header(state, block)?;
    process_withdrawals(state)?;
    process_execution_payload_bid(ctx, state, &block.body.signed_execution_payload_bid)?;
    process_randao(ctx, state, &block.body)?;
    process_eth1_data(state, &block.body)?;
    process_operations(ctx, state, &block.body)?;
    process_height_events(state)?;
    Ok(())
}

/// `process_block_header`
pub fn process_block_header(state: &mut BeaconState, block: &BeaconBlock) -> Result {
    // Verify that the slots match
    ensure!(block.slot == state.slot, "block header: slot mismatch");
    // Verify that the block is newer than latest block header
    ensure!(block.slot > state.latest_block_header.slot, "block header: not newer than the latest");
    // Verify that proposer index is the correct index
    ensure!(block.proposer_index == get_beacon_proposer_index(state), "block header: wrong proposer");
    // Verify that the parent matches
    ensure!(
        block.parent_root == state.latest_block_header.hash_tree_root(),
        "block header: parent root mismatch"
    );
    // Cache current block as the new latest block
    state.latest_block_header = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: Root::ZERO, // Overwritten in the next process_slot call
        body_root: block.body.hash_tree_root(),
    };
    // Verify proposer is not slashed
    ensure!(!validator(state, block.proposer_index)?.slashed, "block header: proposer slashed");
    Ok(())
}

/// `is_valid_vrf_proof`: `proof` opens the leaf at index `slot` of the tree
/// under the VRF root of the validator.
pub fn is_valid_vrf_proof(
    ctx: &Context,
    state: &BeaconState,
    validator_index: ValidatorIndex,
    slot: Slot,
    proof: &VRFProof,
) -> Result<bool> {
    let proof: Vec<[u8; 32]> = proof.iter().map(|node| node.0).collect();
    Ok(ctx.vrf.verify(&validator(state, validator_index)?.vrf_root.0, slot, VRF_TREE_DEPTH, &proof))
}

/// `process_randao`
pub fn process_randao(ctx: &Context, state: &mut BeaconState, body: &BeaconBlockBody) -> Result {
    let epoch = get_current_epoch(state);
    // Verify RANDAO reveal
    ensure!(
        is_valid_vrf_proof(ctx, state, get_beacon_proposer_index(state), state.slot, &body.randao_reveal)?,
        "randao: invalid VRF proof"
    );
    // Mix in RANDAO reveal
    let prev_randao = get_randao_mix(state, epoch);
    let mix = hash(&[&prev_randao.0[..], &body.randao_reveal[0].0, &DOMAIN_RANDAO.0].concat());
    state.randao_mixes[us(epoch % EPOCHS_PER_HISTORICAL_VECTOR)] = mix;
    Ok(())
}

/// `process_eth1_data`
pub fn process_eth1_data(state: &mut BeaconState, body: &BeaconBlockBody) -> Result {
    state.eth1_data_votes.push(body.eth1_data.clone())?;
    let votes = state.eth1_data_votes.iter().filter(|vote| **vote == body.eth1_data).count() as u64;
    if votes * 2 > EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH {
        state.eth1_data = body.eth1_data.clone();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution payload bid
// ---------------------------------------------------------------------------

/// `verify_execution_payload_bid_signature`
pub fn verify_execution_payload_bid_signature(
    ctx: &Context,
    state: &BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
) -> Result<bool> {
    let builder = builder(state, signed_bid.message.builder_index)?;
    let domain = get_domain(ctx, state, DOMAIN_BEACON_BUILDER, None);
    let signing_root = compute_signing_root(&signed_bid.message, domain);
    // A bid is signed at a leaf of its own choosing among those reserved for bids.
    let Some(leaf_index) = ctx.xmss.leaf_index(&signed_bid.signature.0) else {
        return Ok(false);
    };
    if !is_builder_bid_leaf_index(leaf_index) {
        return Ok(false);
    }
    Ok(ctx.xmss.verify(&builder.pubkey.0, leaf_index, &signing_root.0, &signed_bid.signature.0))
}

/// `process_execution_payload_bid`
pub fn process_execution_payload_bid(
    ctx: &Context,
    state: &mut BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
) -> Result {
    let bid = &signed_bid.message;
    let builder_index = bid.builder_index;
    let amount = bid.value;

    if builder_index == BUILDER_INDEX_SELF_BUILD {
        // For self-builds, amount must be zero regardless of withdrawal credential prefix
        ensure!(amount == 0, "bid: self-build with a value");
        ensure!(signed_bid.signature.is_zero(), "bid: self-build with a signature");
    } else {
        // Verify that the builder is active
        ensure!(is_active_builder(state, builder_index)?, "bid: builder not active");
        // Verify that the builder is a payload builder
        ensure!(
            builder(state, builder_index)?.version == PAYLOAD_BUILDER_VERSION,
            "bid: not a payload builder"
        );
        // Verify that the builder has funds to cover the bid
        ensure!(can_builder_cover_bid(state, builder_index, amount)?, "bid: builder cannot cover it");
        // Verify that the bid signature is valid
        ensure!(verify_execution_payload_bid_signature(ctx, state, signed_bid)?, "bid: signature");
    }

    // Verify commitments are under limit
    ensure!(
        bid.blob_kzg_commitments.len() as u64 <= get_max_blobs_per_block(ctx, get_current_epoch(state)),
        "bid: too many blob commitments"
    );
    // Verify that the bid is for the current slot
    ensure!(bid.slot == state.slot, "bid: wrong slot");
    ensure!(state.slot > GENESIS_SLOT, "bid: genesis slot");
    // Verify that the bid is for the right parent block
    ensure!(bid.parent_block_hash == state.latest_block_hash, "bid: wrong parent block hash");
    // Verify that the bid's block hash differs from its parent block hash
    ensure!(bid.block_hash != bid.parent_block_hash, "bid: block hash equals its parent");
    ensure!(
        bid.parent_block_root == get_block_root_at_slot(state, state.slot - 1)?,
        "bid: wrong parent block root"
    );
    ensure!(bid.prev_randao == get_randao_mix(state, get_current_epoch(state)), "bid: wrong prev_randao");

    // Record the pending payment if there is some payment
    if amount > 0 {
        let pending_payment = BuilderPendingPayment {
            weight: 0,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount,
                builder_index,
            },
            proposer_index: get_beacon_proposer_index(state),
        };
        state.builder_pending_payments[us(SLOTS_PER_EPOCH + bid.slot % SLOTS_PER_EPOCH)] =
            pending_payment;
    }

    // Cache the execution payload bid
    state.latest_execution_payload_bid = bid.clone();
    Ok(())
}

// ---------------------------------------------------------------------------
// Parent execution payload
// ---------------------------------------------------------------------------

/// `settle_builder_payment`
fn settle_builder_payment(state: &mut BeaconState, payment_index: usize) -> Result {
    let payment = state
        .builder_pending_payments
        .get_mut(payment_index)
        .ok_or(Error::Invalid("builder payment index out of range"))?;
    let withdrawal = std::mem::take(payment).withdrawal;
    if withdrawal.amount > 0 {
        state.builder_pending_withdrawals.push(withdrawal);
    }
    Ok(())
}

/// `apply_parent_execution_payload`
pub fn apply_parent_execution_payload(
    ctx: &Context,
    state: &mut BeaconState,
    requests: &ExecutionRequests,
) -> Result {
    let parent_bid = state.latest_execution_payload_bid.clone();
    let parent_slot = state.latest_block_header.slot;
    let parent_epoch = compute_epoch_at_slot(parent_slot);

    ensure!(
        requests.withdrawals.len() as u64 <= MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
        "requests: too many withdrawals"
    );
    ensure!(
        requests.consolidations.len() as u64 <= MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
        "requests: too many consolidations"
    );
    ensure!(
        requests.builder_deposits.len() as u64 <= MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
        "requests: too many builder deposits"
    );
    ensure!(
        requests.builder_exits.len() as u64 <= MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
        "requests: too many builder exits"
    );
    ensure!(
        requests.validator_preregistrations.len() as u64
            <= MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        "requests: too many validator preregistrations"
    );
    ensure!(
        requests.builder_preregistrations.len() as u64
            <= MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        "requests: too many builder preregistrations"
    );
    ensure!(
        requests.voluntary_exits.len() as u64 <= MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
        "requests: too many voluntary exits"
    );

    // Settle the builder payment before the requests so that a builder exit
    // request is rejected while the payment is pending
    if parent_epoch == get_current_epoch(state) {
        settle_builder_payment(state, us(SLOTS_PER_EPOCH + parent_slot % SLOTS_PER_EPOCH))?;
    } else if parent_epoch == get_previous_epoch(state) {
        settle_builder_payment(state, us(parent_slot % SLOTS_PER_EPOCH))?;
    } else if parent_bid.value > 0 {
        // The parent is older than the previous epoch: its payment entry has
        // been evicted, so append the withdrawal directly.
        state.builder_pending_withdrawals.push(BuilderPendingWithdrawal {
            fee_recipient: parent_bid.fee_recipient,
            amount: parent_bid.value,
            builder_index: parent_bid.builder_index,
        });
    }

    // Process execution requests from the parent's payload, at the child's slot.
    for request in requests.deposits.iter() {
        process_deposit_request(state, request);
    }
    for request in requests.withdrawals.iter() {
        process_withdrawal_request(ctx, state, request)?;
    }
    for request in requests.consolidations.iter() {
        process_consolidation_request(ctx, state, request)?;
    }
    for request in requests.builder_deposits.iter() {
        process_builder_deposit_request(ctx, state, request)?;
    }
    for request in requests.builder_exits.iter() {
        process_builder_exit_request(ctx, state, request)?;
    }
    for request in requests.validator_preregistrations.iter() {
        process_validator_preregistration_request(state, request);
    }
    for request in requests.builder_preregistrations.iter() {
        process_builder_preregistration_request(state, request);
    }
    for request in requests.voluntary_exits.iter() {
        process_voluntary_exit_request(ctx, state, request)?;
    }

    // Update parent payload availability and latest block hash
    state.execution_payload_availability[us(parent_slot % SLOTS_PER_HISTORICAL_ROOT)] = true;
    state.latest_block_hash = parent_bid.block_hash;
    Ok(())
}

/// `process_parent_execution_payload`
pub fn process_parent_execution_payload(
    ctx: &Context,
    state: &mut BeaconState,
    block: &BeaconBlock,
) -> Result {
    let bid = &block.body.signed_execution_payload_bid.message;
    let requests = &block.body.parent_execution_requests;
    if bid.parent_block_hash != state.latest_execution_payload_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        ensure!(*requests == ExecutionRequests::default(), "parent payload: requests for an empty parent");
        return Ok(());
    }
    // Parent was FULL -- verify the bid commitment and apply the payload
    ensure!(
        requests.hash_tree_root() == state.latest_execution_payload_bid.execution_requests_root,
        "parent payload: requests do not match the bid"
    );
    apply_parent_execution_payload(ctx, state, requests)
}

// ---------------------------------------------------------------------------
// Height events: justification, finalization and timeouts
// ---------------------------------------------------------------------------

/// `process_height_events`
pub fn process_height_events(state: &mut BeaconState) -> Result {
    // Finalize the highest pending justification with a quorum
    for index in 0..state.pending_finality.len() {
        if has_quorum(state, &state.pending_finality[index].participation)? {
            state.finalized_checkpoint = state.pending_finality[index].checkpoint.clone();
            state.finalized_slot = state.pending_finality[index].slot;
        }
    }
    let finalized_height = state.finalized_checkpoint.height;
    state.pending_finality.retain(|pending| pending.checkpoint.height > finalized_height);

    if has_quorum(state, &state.target_participation)? {
        state.justified_checkpoint = state.target_checkpoint.clone();
        // Keep only the newest pending justifications
        if state.pending_finality.len() as u64 == PENDING_FINALITY_WINDOW {
            state.pending_finality.drain_front(1);
        }
        let pending = PendingFinality {
            checkpoint: state.target_checkpoint.clone(),
            slot: state.target_slot,
            participation: vec![false; state.validators.len()].into(),
        };
        state.pending_finality.push(pending)?;
        advance_height(state);
    } else if has_quorum(state, &state.progress_participation)?
        // Timeouts count only after the delay
        && state.slot >= state.target_slot + TIMEOUT_DELAY_SLOTS
    {
        advance_height(state);
    }
    Ok(())
}

/// `advance_height`
pub fn advance_height(state: &mut BeaconState) {
    state.target_checkpoint = HeightCheckpoint {
        height: state.target_checkpoint.height + 1,
        // Filled in by the next `process_slot`
        root: Root::ZERO,
    };
    state.target_slot = state.latest_block_header.slot;
    state.target_participation = vec![false; state.validators.len()].into();
    state.progress_participation = vec![false; state.validators.len()].into();
}

// ---------------------------------------------------------------------------
// Execution payload envelope
// ---------------------------------------------------------------------------

/// `verify_execution_payload_envelope_signature`
pub fn verify_execution_payload_envelope_signature(
    ctx: &Context,
    state: &BeaconState,
    signed_envelope: &SignedExecutionPayloadEnvelope,
) -> Result<bool> {
    let builder_index = signed_envelope.message.builder_index;
    let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
        validator(state, state.latest_block_header.proposer_index)?.pubkey
    } else {
        builder(state, builder_index)?.pubkey
    };
    let domain = get_domain(ctx, state, DOMAIN_BEACON_BUILDER, None);
    let signing_root = compute_signing_root(&signed_envelope.message, domain);
    let leaf_index =
        compute_xmss_leaf_index(state.latest_block_header.slot, LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE);
    Ok(ctx.xmss.verify(&pubkey.0, leaf_index, &signing_root.0, &signed_envelope.signature.0))
}

/// `verify_execution_payload_envelope`: check an envelope against the
/// post-state of its beacon block.
pub fn verify_execution_payload_envelope(
    ctx: &Context,
    state: &BeaconState,
    signed_envelope: &SignedExecutionPayloadEnvelope,
    execution_engine: &dyn ExecutionEngine,
) -> Result {
    let envelope = &signed_envelope.message;
    let payload = &envelope.payload;

    // Verify signature
    ensure!(
        verify_execution_payload_envelope_signature(ctx, state, signed_envelope)?,
        "envelope: signature"
    );

    // Verify consistency with the beacon block
    let mut header = state.latest_block_header.clone();
    header.state_root = state.hash_tree_root();
    ensure!(envelope.beacon_block_root == header.hash_tree_root(), "envelope: wrong beacon block root");
    ensure!(
        envelope.parent_beacon_block_root == state.latest_block_header.parent_root,
        "envelope: wrong parent beacon block root"
    );

    // Verify consistency with the committed bid
    let bid = &state.latest_execution_payload_bid;
    ensure!(envelope.builder_index == bid.builder_index, "envelope: wrong builder");
    ensure!(payload.prev_randao == bid.prev_randao, "envelope: wrong prev_randao");
    ensure!(payload.gas_limit == bid.gas_limit, "envelope: wrong gas limit");
    ensure!(payload.block_hash == bid.block_hash, "envelope: wrong block hash");
    ensure!(
        envelope.execution_requests.hash_tree_root() == bid.execution_requests_root,
        "envelope: wrong execution requests root"
    );

    // Verify the execution payload is valid
    ensure!(payload.slot_number == state.slot, "envelope: wrong slot number");
    ensure!(payload.parent_hash == state.latest_block_hash, "envelope: wrong parent hash");
    ensure!(
        payload.timestamp == compute_time_at_slot(ctx, state.genesis_time, state.slot),
        "envelope: wrong timestamp"
    );
    ensure!(
        payload.withdrawals.hash_tree_root() == state.payload_expected_withdrawals.hash_tree_root(),
        "envelope: wrong withdrawals"
    );

    // Compute versioned hashes
    let versioned_hashes =
        bid.blob_kzg_commitments.iter().map(kzg_commitment_to_versioned_hash).collect();
    let request = NewPayloadRequest {
        execution_payload: payload.clone(),
        versioned_hashes: List::new(versioned_hashes)?,
        parent_beacon_block_root: envelope.parent_beacon_block_root,
        execution_requests: envelope.execution_requests.clone(),
    };
    ensure!(execution_engine.verify_and_notify_new_payload(&request), "envelope: invalid payload");
    Ok(())
}
