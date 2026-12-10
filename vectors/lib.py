"""
Shared pieces of the pq-dc vector generator: the spec with XMSS inactive, a
genesis state, a block builder and the case writer.

The upstream reference tests do not run at the pinned spec commit, so the
vectors are produced by driving the executable Python spec directly.
"""

import hashlib
import os
import shutil
from functools import cache

import snappy
import yaml

from eth_consensus_specs.utils import xmss

# The reference tests run with XMSS inactive: signatures are stubs that carry
# their leaf index, and every signature and aggregate proof verifies.
xmss.xmss_active = False

from eth_consensus_specs.pq import minimal as spec  # noqa: E402

PRESET = "minimal"
FORK = "pq"

# pq-dc is live from genesis in every vector.
BASE_CONFIG = {"PQ_FORK_EPOCH": 0, "GLOAS_FORK_EPOCH": 0}
_DEFAULT_CONFIG = spec.config
_active_config = dict(BASE_CONFIG)


def set_config(**overrides):
    """
    Install the minimal config with ``BASE_CONFIG`` and ``overrides`` applied.
    """
    global _active_config
    _active_config = {**BASE_CONFIG, **overrides}
    typed = {
        name: type(getattr(_DEFAULT_CONFIG, name))(value)
        for name, value in _active_config.items()
    }
    spec.config = _DEFAULT_CONFIG._replace(**typed)


set_config()

################################################################################
# Writing cases
################################################################################

OUT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
counts = {}


def reset_output(runners):
    """
    Remove the cases of ``runners``, so that no stale case survives a rerun.
    """
    for runner in runners:
        shutil.rmtree(os.path.join(OUT_ROOT, PRESET, FORK, runner), ignore_errors=True)


def write_case(runner, handler, name, parts, meta=None):
    """
    Write one case. SSZ objects in ``parts`` become ``<key>.ssz_snappy``,
    anything else ``<key>.yaml``. ``None`` parts are left out, which is how an
    absent post-state marks an invalid case.
    """
    path = os.path.join(OUT_ROOT, PRESET, FORK, runner, handler, name)
    os.makedirs(path, exist_ok=True)
    for key, value in parts.items():
        if value is None:
            continue
        if hasattr(value, "encode_bytes"):
            with open(os.path.join(path, key + ".ssz_snappy"), "wb") as f:
                f.write(snappy.compress(value.encode_bytes()))
        else:
            with open(os.path.join(path, key + ".yaml"), "w") as f:
                yaml.safe_dump(value, f, sort_keys=False)
    with open(os.path.join(path, "config.yaml"), "w") as f:
        yaml.safe_dump(dict(_active_config), f)
    if meta is not None:
        with open(os.path.join(path, "meta.yaml"), "w") as f:
            yaml.safe_dump(meta, f)
    counts[(runner, handler)] = counts.get((runner, handler), 0) + 1


def hex_root(value):
    return "0x" + bytes(value).hex()


def root_of(obj):
    return spec.hash_tree_root(obj)


################################################################################
# Keys
################################################################################

BUILDER_KEY_BASE = 2**15


def pubkey(key):
    """
    The placeholder XMSS public key of key number ``key``.
    """
    return spec.XMSSPubkey(xmss.StubPk(key + 1))


def request_pubkey(key):
    """
    The 48-byte key that an execution request names for key number ``key``.
    """
    return spec.Bytes48(bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(pubkey(key)))


@cache
def _vrf_nodes(key):
    nodes = [hashlib.sha256(b"vrf leaf" + key.to_bytes(8, "little")).digest()]
    for _ in range(spec.VRF_TREE_DEPTH):
        nodes.append(hashlib.sha256(nodes[-1] + nodes[-1]).digest())
    return tuple(nodes)


def vrf_root(key):
    return spec.Root(_vrf_nodes(key)[-1])


def vrf_proof(key):
    """
    A VRF proof for any slot: every leaf of the placeholder tree is the same.
    """
    nodes = _vrf_nodes(key)
    return spec.VRFProof(data=[nodes[0], *nodes[: spec.VRF_TREE_DEPTH]])


# Key number by public key, for the validators that can propose.
key_of = {}


def register_key(key):
    key_of[bytes(pubkey(key))] = key
    return key


def address(tag, index):
    return spec.ExecutionAddress(hashlib.sha256(tag + index.to_bytes(8, "little")).digest()[:20])


def eth1_credentials(addr):
    return spec.Bytes32(bytes(spec.ETH1_ADDRESS_WITHDRAWAL_PREFIX) + b"\x00" * 11 + bytes(addr))


def compounding_credentials(addr):
    return spec.Bytes32(bytes(spec.COMPOUNDING_WITHDRAWAL_PREFIX) + b"\x00" * 11 + bytes(addr))


def builder_credentials(addr):
    return spec.Bytes32(bytes(spec.BUILDER_WITHDRAWAL_PREFIX) + b"\x00" * 11 + bytes(addr))


def stub_signature(leaf_index):
    return spec.XMSSSignature(xmss.Sign(1, leaf_index, b"\x00" * 32))


################################################################################
# Genesis
################################################################################

GENESIS_BLOCK_HASH = b"\x77" * 32


def create_genesis_state(validator_count=64, builder_count=4):
    eth1_block_hash = b"\xda" * 32
    state = spec.BeaconState(
        genesis_time=0,
        fork=spec.Fork(
            previous_version=spec.config.EIP8483_FORK_VERSION,
            current_version=spec.config.PQ_FORK_VERSION,
            epoch=spec.GENESIS_EPOCH,
        ),
        randao_mixes=spec.RandaoMixes(data=[eth1_block_hash] * spec.EPOCHS_PER_HISTORICAL_VECTOR),
        eth1_data=spec.Eth1Data(
            deposit_root=b"\x42" * 32, deposit_count=validator_count, block_hash=eth1_block_hash
        ),
    )
    for i in range(validator_count):
        register_key(i)
        addr = address(b"validator", i)
        if i % 5 == 0:
            balance, credentials = 64 * 10**9, compounding_credentials(addr)
        elif i % 7 == 0:
            balance = 32 * 10**9
            credentials = spec.Bytes32(b"\x00" + hashlib.sha256(bytes(addr)).digest()[1:])
        else:
            balance, credentials = 32 * 10**9, eth1_credentials(addr)
        state.validators.append(
            spec.Validator(
                pubkey=pubkey(i),
                vrf_root=vrf_root(i),
                withdrawal_credentials=credentials,
                effective_balance=balance,
                activation_eligibility_epoch=spec.GENESIS_EPOCH,
                activation_epoch=spec.GENESIS_EPOCH,
                exit_epoch=spec.FAR_FUTURE_EPOCH,
                withdrawable_epoch=spec.FAR_FUTURE_EPOCH,
            )
        )
        state.balances.append(spec.Gwei(balance))
        state.inactivity_scores.append(spec.Uint64(0))
        state.round_participation.append(spec.ParticipationFlags(0))
        state.target_participation.append(spec.Boolean(False))
        state.progress_participation.append(spec.Boolean(False))
    state.genesis_validators_root = root_of(state.validators)

    state.latest_block_hash = spec.Hash32(GENESIS_BLOCK_HASH)
    state.latest_execution_payload_bid = spec.ExecutionPayloadBid(
        # The genesis bid's block hash is the empty hash
        block_hash=spec.Hash32(),
        parent_block_hash=spec.Hash32(GENESIS_BLOCK_HASH),
        execution_requests_root=root_of(spec.ExecutionRequests()),
    )
    state.latest_block_header = spec.BeaconBlockHeader(body_root=root_of(genesis_block_body(state)))

    for i in range(builder_count):
        state.builders.append(
            spec.Builder(
                pubkey=pubkey(BUILDER_KEY_BASE + i),
                version=spec.PAYLOAD_BUILDER_VERSION,
                execution_address=address(b"builder", i),
                balance=10 * spec.MIN_DEPOSIT_AMOUNT,
                deposit_epoch=0,
                withdrawable_epoch=spec.FAR_FUTURE_EPOCH,
            )
        )
    state.execution_payload_availability = spec.ExecutionPayloadAvailability(
        data=[True] * spec.SLOTS_PER_HISTORICAL_ROOT
    )

    # The first height, with its root filled in by the first `process_slot`
    state.target_checkpoint = spec.HeightCheckpoint(height=1, root=spec.Root())

    lookahead = []
    for epoch in range(spec.MIN_SEED_LOOKAHEAD + 1):
        lookahead.extend(spec.get_beacon_proposer_indices(state, spec.Epoch(epoch)))
    state.proposer_lookahead = type(state.proposer_lookahead)(data=lookahead)
    state.ptc_window = spec.initialize_ptc_window(state)
    state.head_vote_committee_window = spec.initialize_head_vote_committee_window(state)
    return state


def genesis_block_body(state):
    body = spec.BeaconBlockBody()
    body.signed_execution_payload_bid.message = state.latest_execution_payload_bid
    return body


def genesis_block(state):
    return spec.BeaconBlock(state_root=root_of(state), body=genesis_block_body(state))


################################################################################
# Blocks
################################################################################


def sign_block(block):
    leaf_index = spec.compute_xmss_leaf_index(block.slot, spec.LEAF_OFFSET_BEACON_PROPOSER)
    return spec.SignedBeaconBlock(message=block, signature=stub_signature(leaf_index))


def el_block_hash(parent_hash, slot, salt=b""):
    data = b"el block" + bytes(parent_hash) + int(slot).to_bytes(8, "little") + salt
    return spec.Hash32(hashlib.sha256(data).digest())


def build_block(
    st,
    *,
    parent_full=False,
    parent_requests=None,
    requests=None,
    attestations=(),
    head_votes=(),
    head_vote_support=(),
    proposer_slashings=(),
    attester_slashings=(),
    builder_index=None,
    value=0,
    salt=b"",
    on_process=None,
):
    """
    Build and sign a block for the slot of ``st``, a state already advanced to
    that slot. Return the signed block and its post-state.

    ``requests`` are the execution requests that the block's bid commits to.
    """
    slot = st.slot
    proposer_index = spec.get_beacon_proposer_index(st)
    parent_root = root_of(st.latest_block_header)
    body = spec.BeaconBlockBody(
        randao_reveal=vrf_proof(key_of[bytes(st.validators[proposer_index].pubkey)]),
        eth1_data=st.eth1_data,
        graffiti=spec.Bytes32(hashlib.sha256(b"graffiti" + salt).digest()),
    )
    if parent_full:
        parent_block_hash = st.latest_execution_payload_bid.block_hash
        body.parent_execution_requests = parent_requests
    else:
        parent_block_hash = st.latest_block_hash

    bid = spec.ExecutionPayloadBid(
        parent_block_hash=parent_block_hash,
        parent_block_root=parent_root,
        block_hash=el_block_hash(parent_block_hash, slot, salt),
        prev_randao=spec.get_randao_mix(st, spec.get_current_epoch(st)),
        fee_recipient=address(b"fee", int(slot)),
        gas_limit=30_000_000,
        builder_index=spec.BUILDER_INDEX_SELF_BUILD if builder_index is None else builder_index,
        slot=slot,
        value=value,
        execution_requests_root=root_of(requests or spec.ExecutionRequests()),
    )
    signature = spec.XMSSSignature()
    if builder_index is not None:
        # A bid is signed at a leaf of the builder's choosing in the bid range
        bid_leaf = spec.XMSS_RESERVED_LEAVES + spec.XMSS_ATTESTATION_LEAVES + int(slot)
        signature = stub_signature(bid_leaf)
    body.signed_execution_payload_bid = spec.SignedExecutionPayloadBid(
        message=bid, signature=signature
    )

    for item in proposer_slashings:
        body.proposer_slashings.append(item)
    for item in attester_slashings:
        body.attester_slashings.append(item)
    for item in attestations:
        body.attestations.append(item)
    for vote, support in zip(head_votes, head_vote_support, strict=True):
        body.head_votes.append(vote)
        body.head_vote_support.append(support)

    block = spec.BeaconBlock(
        slot=slot, proposer_index=proposer_index, parent_root=parent_root, body=body
    )
    post = st.copy()
    if on_process is None:
        spec.process_block(post, block)
    else:
        on_process(post, block)
    block.state_root = root_of(post)
    return sign_block(block), post


def build_envelope(state, block, requests=None):
    """
    The signed execution payload envelope of ``block``, whose post-state is
    ``state``.
    """
    bid = block.body.signed_execution_payload_bid.message
    payload = spec.ExecutionPayload(
        parent_hash=state.latest_block_hash,
        fee_recipient=bid.fee_recipient,
        prev_randao=bid.prev_randao,
        gas_limit=bid.gas_limit,
        timestamp=spec.compute_time_at_slot(state.genesis_time, state.slot),
        block_hash=bid.block_hash,
        withdrawals=state.payload_expected_withdrawals,
        slot_number=state.slot,
    )
    envelope = spec.ExecutionPayloadEnvelope(
        payload=payload,
        execution_requests=requests or spec.ExecutionRequests(),
        builder_index=bid.builder_index,
        beacon_block_root=root_of(block),
        parent_beacon_block_root=block.parent_root,
    )
    leaf_index = spec.compute_xmss_leaf_index(
        block.slot, spec.LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE
    )
    return spec.SignedExecutionPayloadEnvelope(
        message=envelope, signature=stub_signature(leaf_index)
    )


################################################################################
# Duties
################################################################################

EMPTY_CHECKPOINT = spec.HeightCheckpoint()


def make_attestation(st, data, round, committee_indices, is_participant):
    """
    An aggregate for ``data`` by the members of ``committee_indices`` that
    ``is_participant`` selects.
    """
    committee_bits = spec.AttestationCommitteeBits()
    for index in committee_indices:
        committee_bits[index] = True
    epoch = spec.compute_epoch_at_round(round)
    aggregation_bits = spec.AggregationBits()
    for index in sorted(committee_indices):
        for validator_index in spec.get_attestation_committee(st, epoch, spec.CommitteeIndex(index)):
            aggregation_bits.append(spec.Boolean(is_participant(validator_index)))
    return spec.Attestation(
        aggregation_bits=aggregation_bits, data=data, committee_bits=committee_bits, round=round
    )


def make_head_vote(voters, slot, block_root, payload_status):
    return spec.HeadVote(
        voter_indices=spec.HeadVoteCommitteeIndices(data=sorted(voters)),
        data=spec.HeadVoteData(
            slot=slot, beacon_block_root=block_root, payload_status=payload_status
        ),
    )


def make_support_bits(bits):
    support = spec.HeadVoteSupportBits()
    for bit in bits:
        support.append(spec.Boolean(bit))
    return support
