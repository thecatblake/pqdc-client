//! Runs the generated pq-dc vectors against the client (level L0).
//!
//! `cargo test -p pqdc-spec-tests --features minimal`, after generating the
//! vectors with `vectors/generate.py`.
#![cfg(feature = "minimal")]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use pqdc_crypto::{InsecureAcceptAll, MerkleVrf};
use pqdc_fork_choice::{get_forkchoice_store, ForkChoiceNode, Store};
use pqdc_spec_tests::*;
use pqdc_state_transition::{
    block::*, epoch::*, operations::*, process_slots, requests::*, state_transition,
    withdrawals::process_withdrawals, Context, NoopExecutionEngine,
};
use pqdc_types::*;
use serde_yaml::Value;

type Outcome = Result<(), String>;

/// Run `run` on every case of `runner`, and fail with a summary if any case
/// fails or panics.
fn run_cases(runner: &str, run: impl Fn(&str, &Path, &Context) -> Outcome) {
    let cases = cases(runner);
    assert!(
        !cases.is_empty(),
        "no {runner} vectors under {}: generate them with vectors/generate.py",
        vectors_root().display()
    );
    let mut failures = Vec::new();
    let mut by_handler = std::collections::BTreeMap::<String, (usize, usize)>::new();
    for (handler, dir) in &cases {
        let config = load_config(dir);
        // The vectors are generated with XMSS inactive: every signature and
        // proof verifies, and only leaf indices are read from signatures.
        let ctx = Context {
            config: &config,
            xmss: &InsecureAcceptAll,
            vrf: &MerkleVrf::SHA2,
            aggregates: &InsecureAcceptAll,
        };
        let outcome = catch_unwind(AssertUnwindSafe(|| run(handler, dir, &ctx)))
            .unwrap_or_else(|_| Err("panicked".to_string()));
        let entry = by_handler.entry(handler.clone()).or_default();
        entry.0 += 1;
        if let Err(message) = outcome {
            entry.1 += 1;
            failures.push(format!("{handler}/{}: {message}", name_of(dir)));
        }
    }
    for (handler, (total, failed)) in &by_handler {
        println!("{runner}/{handler}: {}/{total} passed", total - failed);
    }
    if !failures.is_empty() {
        let shown: Vec<&String> = failures.iter().take(25).collect();
        panic!("{} of {} {runner} cases failed:\n{shown:#?}", failures.len(), cases.len());
    }
}

/// Compare the outcome of a transition with the expected post-state, which
/// is absent if the spec rejects the input.
fn check_post(dir: &Path, state: &BeaconState, result: pqdc_state_transition::Result) -> Outcome {
    match (load_ssz::<BeaconState>(dir, "post"), result) {
        (None, Err(_)) => Ok(()),
        (None, Ok(())) => Err("accepted an input that the spec rejects".into()),
        (Some(_), Err(error)) => Err(format!("rejected an input that the spec accepts: {error}")),
        (Some(post), Ok(())) => {
            if *state == post {
                Ok(())
            } else {
                Err(format!("post-state differs in {:?}", diff_states(state, &post)))
            }
        }
    }
}

fn pre_state(dir: &Path) -> BeaconState {
    load_ssz(dir, "pre").expect("pre-state")
}

fn op<T: Ssz>(dir: &Path) -> T {
    load_ssz(dir, "op").expect("operation")
}

#[test]
fn ssz_static() {
    fn check<T: Ssz + PartialEq>(dir: &Path) -> Outcome {
        let bytes = load_bytes(dir, "serialized").expect("serialized");
        let value = T::from_ssz_bytes(&bytes).map_err(|error| format!("does not decode: {error:?}"))?;
        if value.to_ssz_bytes() != bytes {
            return Err("does not encode to the same bytes".into());
        }
        let roots = load_yaml(dir, "roots").expect("roots");
        let expected = roots["root"].as_str().expect("root");
        let root = hex(&value.hash_tree_root().0);
        if root != expected {
            return Err(format!("root {root}, expected {expected}"));
        }
        Ok(())
    }
    macro_rules! dispatch {
        ($handler:expr, $dir:expr; $($name:ident)*) => {
            match $handler {
                $(stringify!($name) => check::<$name>($dir),)*
                other => Err(format!("no type for handler {other}")),
            }
        };
    }
    run_cases("ssz_static", |handler, dir, _| {
        dispatch!(handler, dir;
            Fork ForkData SigningData Eth1Data HistoricalSummary BeaconBlockHeader
            SignedBeaconBlockHeader Validator Builder HeightCheckpoint AttestationData
            IndexedAttestation AttesterSlashing ProposerSlashing Attestation SingleAttestation
            HeadVoteData HeadVote HeadVoteMessage PayloadAttestationData PayloadAttestationMessage
            PendingFinality DepositData Deposit PendingDeposit PendingPartialWithdrawal
            PendingConsolidation DepositRequest WithdrawalRequest ConsolidationRequest
            BuilderDepositRequest BuilderExitRequest ValidatorPreregistrationRequest
            BuilderPreregistrationRequest VoluntaryExitRequest ValidatorPreregistration
            BuilderPreregistration ExecutionRequests Withdrawal BuilderPendingWithdrawal
            BuilderPendingPayment ExecutionPayloadBid SignedExecutionPayloadBid ExecutionPayload
            ExecutionPayloadEnvelope SignedExecutionPayloadEnvelope NewPayloadRequest
            BeaconBlockBody BeaconBlock SignedBeaconBlock BeaconState
        )
    });
}

#[test]
fn operations() {
    run_cases("operations", |handler, dir, ctx| {
        let mut state = pre_state(dir);
        let state = &mut state;
        let result = match handler {
            "block_header" => process_block_header(state, &op(dir)),
            "parent_execution_payload" => process_parent_execution_payload(ctx, state, &op(dir)),
            "execution_payload_bid" => process_execution_payload_bid(ctx, state, &op(dir)),
            "randao" => process_randao(ctx, state, &op(dir)),
            "eth1_data" => process_eth1_data(state, &op(dir)),
            "proposer_slashing" => process_proposer_slashing(ctx, state, &op(dir)),
            "attester_slashing" => process_attester_slashing(ctx, state, &op(dir)),
            "attestation" => process_attestation(state, &op(dir)),
            "stark" => process_stark(ctx, state, &op(dir)),
            "head_vote" => {
                let support: HeadVoteSupportBits = load_ssz(dir, "op2").expect("support bits");
                process_head_vote(ctx, state, &op(dir), &support)
            }
            "deposit_request" => Ok(process_deposit_request(state, &op(dir))),
            "withdrawal_request" => process_withdrawal_request(ctx, state, &op(dir)),
            "consolidation_request" => process_consolidation_request(ctx, state, &op(dir)),
            "builder_deposit_request" => process_builder_deposit_request(ctx, state, &op(dir)),
            "builder_exit_request" => process_builder_exit_request(ctx, state, &op(dir)),
            "validator_preregistration_request" => {
                Ok(process_validator_preregistration_request(state, &op(dir)))
            }
            "builder_preregistration_request" => {
                Ok(process_builder_preregistration_request(state, &op(dir)))
            }
            "voluntary_exit_request" => process_voluntary_exit_request(ctx, state, &op(dir)),
            "withdrawals" => process_withdrawals(state),
            "height_events" => process_height_events(state),
            other => return Err(format!("no operation for handler {other}")),
        };
        check_post(dir, state, result)
    });
}

#[test]
fn round_processing() {
    run_cases("round_processing", |handler, dir, ctx| {
        let mut state = pre_state(dir);
        let state = &mut state;
        let result = match handler {
            "inactivity_updates" => process_inactivity_updates(ctx, state),
            "rewards" => process_rewards(state),
            "participation_flag_updates" => process_participation_flag_updates(state),
            other => return Err(format!("no round step for handler {other}")),
        };
        check_post(dir, state, result)
    });
}

#[test]
fn epoch_processing() {
    run_cases("epoch_processing", |handler, dir, ctx| {
        let mut state = pre_state(dir);
        let state = &mut state;
        let result = match handler {
            "registry_updates" => process_registry_updates(ctx, state),
            "slashings" => process_slashings(state),
            "eth1_data_reset" => Ok(process_eth1_data_reset(state)),
            "pending_deposits" => process_pending_deposits(ctx, state),
            "pending_consolidations" => process_pending_consolidations(state),
            "builder_pending_payments" => Ok(process_builder_pending_payments(state)),
            "effective_balance_updates" => process_effective_balance_updates(state),
            "slashings_reset" => Ok(process_slashings_reset(state)),
            "randao_mixes_reset" => Ok(process_randao_mixes_reset(state)),
            "historical_summaries_update" => process_historical_summaries_update(state),
            "proposer_lookahead" => process_proposer_lookahead(state),
            "ptc_window" => process_ptc_window(state),
            "head_vote_committee_window" => process_head_vote_committee_window(state),
            "preregistration_expiry" => Ok(process_preregistration_expiry(state)),
            other => return Err(format!("no epoch step for handler {other}")),
        };
        check_post(dir, state, result)
    });
}

#[test]
fn sanity() {
    run_cases("sanity", |handler, dir, ctx| {
        let mut state = pre_state(dir);
        let result = match handler {
            "slots" => {
                let slots = load_yaml(dir, "slots").and_then(|v| v.as_u64()).expect("slots");
                let target = state.slot + slots;
                process_slots(ctx, &mut state, target)
            }
            "blocks" => {
                let meta = load_yaml(dir, "meta").expect("meta");
                let count = meta["blocks_count"].as_u64().expect("blocks_count");
                (0..count).try_for_each(|index| {
                    let block: SignedBeaconBlock =
                        load_ssz(dir, &format!("blocks_{index}")).expect("block");
                    state_transition(ctx, &mut state, &block, true)
                })
            }
            other => return Err(format!("no sanity run for handler {other}")),
        };
        check_post(dir, &state, result)
    });
}

fn node_text(node: &ForkChoiceNode) -> String {
    format!("{}:{}", hex(&node.root.0), node.payload_status)
}

fn checkpoint_value(checkpoint: &HeightCheckpoint) -> Value {
    serde_yaml::from_str(&format!(
        "{{height: {}, root: '{}'}}",
        checkpoint.height,
        hex(&checkpoint.root.0)
    ))
    .expect("yaml")
}

fn text_or_null<E>(node: Result<ForkChoiceNode, E>) -> Value {
    node.map_or(Value::Null, |node| Value::String(node_text(&node)))
}

/// What the store answers for the check `key`.
fn store_check(store: &Store, ctx: &Context, key: &str) -> Value {
    let yaml = |text: String| serde_yaml::from_str::<Value>(&text).expect("yaml");
    match key {
        "time_ms" => store.time_ms.into(),
        "justified_checkpoint" => checkpoint_value(&store.justified_checkpoint),
        "finalized_checkpoint" => checkpoint_value(&store.finalized_checkpoint),
        "max_height" => store.max_height.into(),
        "blocks" => (store.blocks.len() as u64).into(),
        "latest_confirmed" => node_text(&store.latest_confirmed).into(),
        "fast_confirmed_path" => {
            let mut nodes: Vec<String> = store.fast_confirmed_path.iter().map(node_text).collect();
            nodes.sort();
            Value::Sequence(nodes.into_iter().map(Value::String).collect())
        }
        "saved_confirmations" => Value::Mapping(
            store.saved_confirmations.iter().map(|(k, v)| ((*k).into(), node_text(v).into())).collect(),
        ),
        "locks" => {
            Value::Mapping(store.locks.iter().map(|(k, v)| ((*k).into(), node_text(v).into())).collect())
        }
        "head" => text_or_null(store.get_head(ctx)),
        "confirmed_node" => text_or_null(store.get_confirmed_node(ctx)),
        "ac_vote_head" => text_or_null(store.get_ac_vote_head(ctx)),
        "ac_proposal" => match store.get_ac_proposal(ctx) {
            Err(_) => Value::Null,
            Ok((head, messages, support_indices)) => yaml(format!(
                "{{head: '{}', messages: {}, support_indices: {:?}}}",
                node_text(&head),
                messages.len(),
                support_indices
            )),
        },
        "ac_frame" => match store.get_ac_frame(ctx) {
            Err(_) => Value::Null,
            Ok((confirmed, head)) => yaml(format!(
                "{{confirmed: {}, head: '{}'}}",
                confirmed.map_or("null".to_string(), |node| format!("'{}'", node_text(&node))),
                node_text(&head)
            )),
        },
        other => panic!("unknown check {other}"),
    }
}

#[test]
fn fork_choice() {
    run_cases("fork_choice", |_, dir, ctx| {
        let anchor_state: BeaconState = load_ssz(dir, "anchor_state").expect("anchor state");
        let anchor_block: BeaconBlock = load_ssz(dir, "anchor_block").expect("anchor block");
        let mut store = get_forkchoice_store(ctx, &anchor_state, &anchor_block)
            .map_err(|error| format!("anchor: {error}"))?;
        let steps = load_yaml(dir, "steps").expect("steps");
        for (index, step) in steps.as_sequence().expect("steps").iter().enumerate() {
            let step = step.as_mapping().expect("step");
            if let Some(time_ms) = step.get("tick_ms") {
                store
                    .on_tick(ctx, time_ms.as_u64().expect("time"))
                    .map_err(|error| format!("step {index}: tick: {error}"))?;
                continue;
            }
            if let Some(checks) = step.get("checks") {
                for (key, expected) in checks.as_mapping().expect("checks") {
                    let key = key.as_str().expect("check name");
                    let got = store_check(&store, ctx, key);
                    if got != *expected {
                        return Err(format!("step {index}: {key} is {got:?}, expected {expected:?}"));
                    }
                }
                continue;
            }
            let part = |kind: &str| step.get(kind).map(|name| name.as_str().expect("part name"));
            let (kind, result) = if let Some(name) = part("block") {
                let block: SignedBeaconBlock = load_ssz(dir, name).expect("block");
                ("block", store.on_block(ctx, &block))
            } else if let Some(name) = part("execution_payload") {
                let envelope: SignedExecutionPayloadEnvelope = load_ssz(dir, name).expect("envelope");
                (
                    "execution_payload",
                    store.on_execution_payload_envelope(ctx, &envelope, &NoopExecutionEngine),
                )
            } else if let Some(name) = part("head_vote_message") {
                let message: HeadVoteMessage = load_ssz(dir, name).expect("head vote message");
                ("head_vote_message", store.on_head_vote_message(ctx, &message))
            } else if let Some(name) = part("payload_attestation_message") {
                let message: PayloadAttestationMessage = load_ssz(dir, name).expect("PTC message");
                ("payload_attestation_message", store.on_payload_attestation_message(ctx, &message))
            } else {
                return Err(format!("step {index}: unknown step {step:?}"));
            };
            let valid = step.get("valid").and_then(Value::as_bool).expect("valid");
            match (valid, result) {
                (true, Err(error)) => {
                    return Err(format!("step {index}: {kind} rejected, the spec accepts it: {error}"))
                }
                (false, Ok(())) => {
                    return Err(format!("step {index}: {kind} accepted, the spec rejects it"))
                }
                _ => {}
            }
        }
        Ok(())
    });
}
