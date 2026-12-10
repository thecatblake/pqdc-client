"""
State transition vectors: randomized chains of blocks, with every operation
and epoch step captured on the way, mutated operations, and perturbed states.
"""

import hashlib
import random
import traceback

from lib import (
    BUILDER_KEY_BASE,
    EMPTY_CHECKPOINT,
    address,
    build_block,
    builder_credentials,
    compounding_credentials,
    create_genesis_state,
    eth1_credentials,
    key_of,
    make_attestation,
    make_head_vote,
    make_support_bits,
    pubkey,
    register_key,
    request_pubkey,
    root_of,
    set_config,
    sign_block,
    spec,
    stub_signature,
    vrf_root,
    write_case,
)

################################################################################
# Capturing the steps of the spec
################################################################################

# Spec functions that take the state and one operation
OPERATIONS = {
    "process_block_header": "block_header",
    "process_parent_execution_payload": "parent_execution_payload",
    "process_execution_payload_bid": "execution_payload_bid",
    "process_randao": "randao",
    "process_eth1_data": "eth1_data",
    "process_proposer_slashing": "proposer_slashing",
    "process_attester_slashing": "attester_slashing",
    "process_attestation": "attestation",
    "process_stark": "stark",
    "process_deposit_request": "deposit_request",
    "process_withdrawal_request": "withdrawal_request",
    "process_consolidation_request": "consolidation_request",
    "process_builder_deposit_request": "builder_deposit_request",
    "process_builder_exit_request": "builder_exit_request",
    "process_validator_preregistration_request": "validator_preregistration_request",
    "process_builder_preregistration_request": "builder_preregistration_request",
    "process_voluntary_exit_request": "voluntary_exit_request",
    # Two operands: the vote and its support bits
    "process_head_vote": "head_vote",
}
# Spec functions of the state alone, by runner
STATE_STEPS = {
    "operations": ["process_withdrawals", "process_height_events"],
    "round_processing": [
        "process_inactivity_updates",
        "process_rewards",
        "process_participation_flag_updates",
    ],
    "epoch_processing": [
        "process_registry_updates",
        "process_slashings",
        "process_eth1_data_reset",
        "process_pending_deposits",
        "process_pending_consolidations",
        "process_builder_pending_payments",
        "process_effective_balance_updates",
        "process_slashings_reset",
        "process_randao_mixes_reset",
        "process_historical_summaries_update",
        "process_proposer_lookahead",
        "process_ptc_window",
        "process_head_vote_committee_window",
        "process_preregistration_expiry",
    ],
}
ORIGINALS = {
    name: getattr(spec, name)
    for name in [*OPERATIONS, *(n for names in STATE_STEPS.values() for n in names)]
}

# Per-handler budget of captured cases for each chain
CAPTURE_LIMIT = 12
MUTATION_LIMIT = 24


class Capture:
    """
    While active, records a sample of the spec's steps as cases.
    """

    def __init__(self, tag, rng):
        self.tag = tag
        self.rng = rng
        self.active = False
        self.taken = {}
        self.mutated = {}
        self.serial = 0

    def want(self, handler, budget, book):
        if not self.active or book.get(handler, 0) >= budget:
            return False
        # Take the first few, then sample, so that late states are covered too
        if book.get(handler, 0) >= budget // 2 and self.rng.random() > 0.15:
            return False
        book[handler] = book.get(handler, 0) + 1
        return True

    def name(self, kind):
        self.serial += 1
        return f"{self.tag}_{self.serial:05d}_{kind}"

    def install(self):
        for spec_name, handler in OPERATIONS.items():
            setattr(spec, spec_name, self.wrap_operation(spec_name, handler))
        for runner, names in STATE_STEPS.items():
            for spec_name in names:
                setattr(spec, spec_name, self.wrap_state_step(runner, spec_name))

    @staticmethod
    def uninstall():
        for name, fn in ORIGINALS.items():
            setattr(spec, name, fn)

    def wrap_operation(self, spec_name, handler):
        original = ORIGINALS[spec_name]

        def wrapper(state, *operands):
            take = self.want(handler, CAPTURE_LIMIT, self.taken)
            mutate = self.want(handler, MUTATION_LIMIT, self.mutated) and handler in MUTATORS
            pre = state.copy() if (take or mutate) else None
            operands_copy = [op.copy() for op in operands] if (take or mutate) else None
            original(state, *operands)
            if take:
                write_case("operations", handler, self.name("valid"), case_parts(pre, operands_copy, state))
            if mutate:
                self.write_mutations(handler, original, pre, operands_copy)

        return wrapper

    def write_mutations(self, handler, original, pre, operands):
        for _ in range(2):
            mutated = [op.copy() for op in operands]
            try:
                self.rng.choice(MUTATORS[handler])(self.rng, pre, *mutated)
            except Exception:
                # The mutation does not fit the type: not a case
                continue
            if all(a == b for a, b in zip(mutated, operands, strict=True)):
                continue
            post = run_or_none(original, pre, *mutated)
            kind = "mutated_invalid" if post is None else "mutated_valid"
            write_case("operations", handler, self.name(kind), case_parts(pre, mutated, post))

    def wrap_state_step(self, runner, spec_name):
        original = ORIGINALS[spec_name]
        handler = spec_name.removeprefix("process_")

        def wrapper(state):
            take = self.want(handler, CAPTURE_LIMIT, self.taken)
            pre = state.copy() if take else None
            original(state)
            if take:
                write_case(runner, handler, self.name("valid"), {"pre": pre, "post": state})

        return wrapper


def case_parts(pre, operands, post):
    parts = {"pre": pre}
    for position, operand in enumerate(operands):
        parts["op" if position == 0 else f"op{position + 1}"] = operand
    parts["post"] = post
    return parts


def run_or_none(fn, pre, *operands):
    """
    The post-state of ``fn``, or ``None`` if the spec rejects the input.
    """
    post = pre.copy()
    try:
        fn(post, *[op.copy() for op in operands])
    except Exception:
        return None
    return post


################################################################################
# Mutations
################################################################################


def flip(value):
    data = bytearray(bytes(value))
    data[len(data) // 2] ^= 0x01
    return type(value)(bytes(data))


def other_uint(rng, value):
    choices = [0, 1, int(value) + 1, int(value) + 7, 2**64 - 1, 2**40]
    if int(value) > 0:
        choices.append(int(value) - 1)
    return rng.choice([c for c in choices if c != int(value) and c < 2**64])


def mutate_fields(rng, container):
    """
    Change one randomly chosen basic field of ``container``.
    """
    names = list(type(container).model_fields)
    rng.shuffle(names)
    for name in names:
        value = getattr(container, name)
        if isinstance(value, spec.Boolean) or isinstance(value, bool):
            setattr(container, name, not bool(value))
        elif isinstance(value, bytes):
            setattr(container, name, flip(value))
        elif isinstance(value, int):
            setattr(container, name, other_uint(rng, value))
        else:
            continue
        return
    raise ValueError("no basic field")


def m_fields(rng, state, op, *rest):
    mutate_fields(rng, op)


def m_registry_pubkey(field, registry):
    def mutator(rng, state, op, *rest):
        items = getattr(state, registry)
        key = items[rng.randrange(len(items))].pubkey
        setattr(op, field, spec.Bytes48(bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(key)))

    return mutator


def m_attestation(rng, state, attestation):
    data = attestation.data
    choice = rng.randrange(11)
    if choice == 0:
        attestation.round = attestation.round + 1
    elif choice == 1:
        attestation.round = attestation.round - 1
    elif choice == 2:
        data.target.height = data.target.height + rng.choice([1, 2])
    elif choice == 3:
        data.target.height = data.target.height - 1
    elif choice == 4:
        data.target.root = flip(data.target.root)
    elif choice == 5:
        data.timeout = not bool(data.timeout)
    elif choice == 6:
        data.finality = spec.HeightCheckpoint(
            height=rng.choice([0, 1, int(data.target.height), int(data.target.height) + 1]),
            root=rng.choice([spec.Root(), spec.Root(b"\x05" * 32)]),
        )
    elif choice == 7:
        attestation.aggregation_bits.append(spec.Boolean(True))
    elif choice == 8:
        bits = [bool(b) for b in attestation.aggregation_bits][:-1]
        attestation.aggregation_bits = spec.AggregationBits(data=bits)
    elif choice == 9:
        index = rng.randrange(spec.ATTESTATION_COMMITTEES_PER_ROUND)
        attestation.committee_bits[index] = not bool(attestation.committee_bits[index])
    else:
        data.finality = EMPTY_CHECKPOINT.copy()


def m_head_vote(rng, state, vote, support):
    data = vote.data
    voters = [int(v) for v in vote.voter_indices]
    choice = rng.randrange(10)
    if choice == 0:
        data.slot = data.slot + 1
    elif choice == 1:
        data.slot = data.slot - rng.choice([1, 8, 16])
    elif choice == 2:
        data.beacon_block_root = flip(data.beacon_block_root)
    elif choice == 3:
        data.payload_status = rng.choice([0, 1, 2, 3])
    elif choice == 4:
        vote.voter_indices = spec.HeadVoteCommitteeIndices(data=voters[::-1])
    elif choice == 5:
        vote.voter_indices = spec.HeadVoteCommitteeIndices(data=voters[1:])
    elif choice == 6:
        extra = rng.choice([len(state.validators) + 5, rng.randrange(len(state.validators))])
        vote.voter_indices = spec.HeadVoteCommitteeIndices(data=sorted({*voters, extra}))
    elif choice == 7:
        support.append(spec.Boolean(True))
    elif choice == 8:
        vote.voter_indices = spec.HeadVoteCommitteeIndices(data=[*voters, voters[-1]])
        support.append(spec.Boolean(False))
    else:
        vote.voter_indices = spec.HeadVoteCommitteeIndices(data=[])


def m_bid(rng, state, signed_bid):
    bid = signed_bid.message
    choice = rng.randrange(10)
    if choice == 0:
        bid.value = bid.value + 1
    elif choice == 1:
        bid.slot = bid.slot + 1
    elif choice == 2:
        bid.parent_block_hash = flip(bid.parent_block_hash)
    elif choice == 3:
        bid.parent_block_root = flip(bid.parent_block_root)
    elif choice == 4:
        bid.prev_randao = flip(bid.prev_randao)
    elif choice == 5:
        bid.builder_index = rng.choice([0, 1, len(state.builders), 10**6])
    elif choice == 6:
        signed_bid.signature = stub_signature(rng.choice([0, 5, spec.XMSS_RESERVED_LEAVES]))
    elif choice == 7:
        bid.block_hash = bid.parent_block_hash
    elif choice == 8:
        bid.builder_index = rng.randrange(len(state.builders))
        bid.value = rng.choice([1, 10**9, 9 * 10**9, 10**12])
        leaf = spec.XMSS_RESERVED_LEAVES + spec.XMSS_ATTESTATION_LEAVES + rng.randrange(100)
        signed_bid.signature = stub_signature(rng.choice([leaf, leaf, 7]))
    else:
        for _ in range(8):
            bid.blob_kzg_commitments.append(spec.KZGCommitment())


def m_block_header(rng, state, block):
    choice = rng.randrange(4)
    if choice == 0:
        block.slot = block.slot + rng.choice([1, -1])
    elif choice == 1:
        block.proposer_index = rng.choice([0, 1, len(state.validators), 2**40])
    elif choice == 2:
        block.parent_root = flip(block.parent_root)
    else:
        block.body.graffiti = flip(block.body.graffiti)


def m_parent_payload(rng, state, block):
    choice = rng.randrange(3)
    if choice == 0:
        bid = block.body.signed_execution_payload_bid.message
        bid.parent_block_hash = rng.choice(
            [flip(bid.parent_block_hash), state.latest_execution_payload_bid.block_hash]
        )
    elif choice == 1:
        block.body.parent_execution_requests.voluntary_exits.append(
            spec.VoluntaryExitRequest(pubkey=state.validators[0].pubkey)
        )
    else:
        block.body.parent_execution_requests = spec.ExecutionRequests()


def m_randao(rng, state, body):
    index = rng.randrange(len(body.randao_reveal))
    body.randao_reveal[index] = flip(body.randao_reveal[index])


def m_proposer_slashing(rng, state, slashing):
    choice = rng.randrange(4)
    if choice == 0:
        slashing.signed_header_2 = slashing.signed_header_1.copy()
    elif choice == 1:
        slashing.signed_header_2.message.slot = slashing.signed_header_2.message.slot + 1
    elif choice == 2:
        index = rng.choice([len(state.validators), rng.randrange(len(state.validators))])
        slashing.signed_header_1.message.proposer_index = index
        slashing.signed_header_2.message.proposer_index = index
    else:
        slashing.signed_header_1.message.proposer_index = 2**40


def m_attester_slashing(rng, state, slashing):
    choice = rng.randrange(5)
    target = rng.choice([slashing.attestation_1, slashing.attestation_2])
    indices = [int(i) for i in target.attesting_indices]
    if choice == 0:
        target.attesting_indices = type(target.attesting_indices)(data=indices[::-1])
    elif choice == 1:
        target.attesting_indices = type(target.attesting_indices)(data=[])
    elif choice == 2:
        slashing.attestation_2.data = slashing.attestation_1.data.copy()
    elif choice == 3:
        target.attesting_indices = type(target.attesting_indices)(
            data=sorted({*indices, len(state.validators) + 3})
        )
    else:
        target.data.timeout = not bool(target.data.timeout)


MUTATORS = {
    "attestation": [m_attestation],
    "head_vote": [m_head_vote],
    "execution_payload_bid": [m_bid],
    "block_header": [m_block_header],
    "parent_execution_payload": [m_parent_payload],
    "randao": [m_randao],
    "proposer_slashing": [m_proposer_slashing],
    "attester_slashing": [m_attester_slashing],
    "deposit_request": [m_fields],
    "withdrawal_request": [m_fields, m_registry_pubkey("validator_pubkey", "validators")],
    "consolidation_request": [
        m_fields,
        m_registry_pubkey("source_pubkey", "validators"),
        m_registry_pubkey("target_pubkey", "validators"),
    ],
    "builder_deposit_request": [m_fields, m_registry_pubkey("pubkey", "builders")],
    "builder_exit_request": [m_fields, m_registry_pubkey("pubkey", "builders")],
    "validator_preregistration_request": [m_fields],
    "builder_preregistration_request": [m_fields],
    "voluntary_exit_request": [m_fields],
}

################################################################################
# Random block contents
################################################################################


class Chain:
    def __init__(self, seed, validator_count=64):
        self.rng = random.Random(seed)
        self.state = create_genesis_state(validator_count)
        self.next_key = 10_000 + 1000 * seed
        self.next_builder_key = BUILDER_KEY_BASE + 100 + 1000 * seed
        # Execution requests by the block hash of the bid that commits to them
        self.requests_of = {}
        self.preregistered = []
        self.builder_preregistered = []
        self.participation = 1.0
        self.timeouts = 0.0

    def new_key(self):
        self.next_key += 1
        return register_key(self.next_key)

    def validator_address(self, state, index):
        return spec.ExecutionAddress(bytes(state.validators[index].withdrawal_credentials)[12:])

    def random_requests(self, st):
        rng = self.rng
        requests = spec.ExecutionRequests()
        validator_count = len(st.validators)

        def some(probability, limit=2):
            return range(rng.randint(1, limit)) if rng.random() < probability else range(0)

        for _ in some(0.25):
            kind = rng.random()
            if kind < 0.45 or not self.preregistered:
                key = self.new_key()
                credentials = rng.choice([eth1_credentials, compounding_credentials])(
                    address(b"deposit", key)
                )
                name, signature = request_pubkey(key), bytes(vrf_root(key)) + b"\x00" * 64
                if rng.random() < 0.15:
                    # A BLS key: the validator is created exited
                    name = hashlib.sha256(b"bls" + key.to_bytes(8, "little")).digest() * 2
                    name = b"\x99" + name[1:48]
            else:
                # A deposit for a preregistered key, not always the bound one
                key, credentials, root = rng.choice(self.preregistered)
                name = request_pubkey(key)
                if rng.random() < 0.25:
                    credentials = eth1_credentials(address(b"other", key))
                signature = bytes(root if rng.random() < 0.8 else vrf_root(key + 1)) + b"\x00" * 64
            amount = rng.choice([1, 31, 32, 33, 40, 100]) * 10**9
            if kind > 0.8:
                # Top up an existing validator
                name = bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(
                    st.validators[rng.randrange(validator_count)].pubkey
                )
            requests.deposits.append(
                spec.DepositRequest(
                    pubkey=name,
                    withdrawal_credentials=credentials,
                    amount=amount,
                    signature=signature,
                    index=0,
                )
            )
        for _ in some(0.25):
            index = rng.randrange(validator_count)
            source = self.validator_address(st, index)
            if rng.random() < 0.15:
                source = address(b"wrong", index)
            requests.withdrawals.append(
                spec.WithdrawalRequest(
                    source_address=source,
                    validator_pubkey=bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(st.validators[index].pubkey),
                    amount=rng.choice([0, 0, 10**9, 5 * 10**9, 40 * 10**9]),
                )
            )
        for _ in some(0.2):
            source = rng.randrange(validator_count)
            target = source if rng.random() < 0.4 else rng.randrange(validator_count)
            if rng.random() < 0.5:
                # Prefer a compounding target, as a consolidation requires
                compounding = [
                    i
                    for i, v in enumerate(st.validators)
                    if spec.has_compounding_withdrawal_credential(v)
                ]
                target = rng.choice(compounding)
            requests.consolidations.append(
                spec.ConsolidationRequest(
                    source_address=self.validator_address(st, source),
                    source_pubkey=bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(st.validators[source].pubkey),
                    target_pubkey=bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(st.validators[target].pubkey),
                )
            )
        for _ in some(0.15):
            kind = rng.random()
            if kind < 0.5 or len(st.builders) == 0:
                self.next_builder_key += 1
                key = self.next_builder_key
                name = request_pubkey(key)
                credentials = builder_credentials(address(b"builder", key))
                if self.builder_preregistered and rng.random() < 0.5:
                    key, bound = rng.choice(self.builder_preregistered)
                    name = request_pubkey(key)
                    credentials = bound if rng.random() < 0.8 else credentials
                if rng.random() < 0.1:
                    name = b"\x98" + bytes(name)[1:]
                if rng.random() < 0.1:
                    credentials = eth1_credentials(address(b"builder", key))
            else:
                builder = st.builders[rng.randrange(len(st.builders))]
                name = bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(builder.pubkey)
                credentials = builder_credentials(builder.execution_address)
            requests.builder_deposits.append(
                spec.BuilderDepositRequest(
                    pubkey=name,
                    withdrawal_credentials=credentials,
                    amount=rng.choice([1, 2, 5]) * 10**9,
                    signature=b"\x00" * 96,
                )
            )
        for _ in some(0.1, 1):
            if len(st.builders) == 0:
                break
            builder = st.builders[rng.randrange(len(st.builders))]
            source = builder.execution_address
            if rng.random() < 0.2:
                source = address(b"wrong", 1)
            requests.builder_exits.append(
                spec.BuilderExitRequest(
                    source_address=source,
                    pubkey=bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(builder.pubkey),
                )
            )
        for _ in some(0.15):
            key = self.new_key()
            credentials = eth1_credentials(address(b"deposit", key))
            root = vrf_root(key)
            name = pubkey(key)
            if rng.random() < 0.15:
                name = st.validators[rng.randrange(validator_count)].pubkey
            else:
                self.preregistered.append((key, credentials, root))
            requests.validator_preregistrations.append(
                spec.ValidatorPreregistrationRequest(
                    pubkey=name, withdrawal_credentials=credentials, vrf_root=root
                )
            )
        for _ in some(0.1):
            self.next_builder_key += 1
            key = self.next_builder_key
            credentials = builder_credentials(address(b"builder", key))
            self.builder_preregistered.append((key, credentials))
            requests.builder_preregistrations.append(
                spec.BuilderPreregistrationRequest(
                    pubkey=pubkey(key), withdrawal_credentials=credentials
                )
            )
        for _ in some(0.15):
            requests.voluntary_exits.append(
                spec.VoluntaryExitRequest(pubkey=st.validators[rng.randrange(validator_count)].pubkey)
            )
        return requests

    def random_attestations(self, st):
        rng = self.rng
        current_round = spec.get_current_round(st)
        pending = [p.checkpoint for p in st.pending_finality]
        attestations = []

        def participants():
            rate = self.participation
            return lambda index: rng.random() < rate

        committees = [i for i in range(spec.ATTESTATION_COMMITTEES_PER_ROUND) if rng.random() < 0.9]
        if committees:
            finality = EMPTY_CHECKPOINT
            if pending and rng.random() < 0.85:
                finality = rng.choice(pending[-2:])
            data = spec.AttestationData(
                target=st.target_checkpoint,
                timeout=rng.random() < self.timeouts,
                finality=finality,
            )
            attestations.append(make_attestation(st, data, current_round, committees, participants()))
        if pending and rng.random() < 0.3:
            # A late vote below the current height: only its finality vote counts
            finality = rng.choice(pending)
            height = rng.randint(int(finality.height) + 1, int(st.target_checkpoint.height))
            if height < st.target_checkpoint.height:
                data = spec.AttestationData(
                    target=spec.HeightCheckpoint(height=height, root=b"\x0a" * 32),
                    timeout=rng.random() < 0.3,
                    finality=finality,
                )
                round = current_round - 1 if current_round > 0 and rng.random() < 0.5 else current_round
                if spec.compute_epoch_at_round(round) >= spec.compute_epoch_at_slot(st.finalized_slot):
                    committees = rng.sample(range(spec.ATTESTATION_COMMITTEES_PER_ROUND), 3)
                    attestations.append(make_attestation(st, data, round, committees, participants()))
        return attestations

    def random_head_votes(self, st):
        rng = self.rng
        votes, supports = [], []
        slot = int(st.slot)
        for vote_slot in [slot - 1, slot - 2, slot - 5]:
            if vote_slot < 0 or rng.random() < 0.2:
                continue
            if spec.compute_epoch_at_slot(vote_slot) + 1 < spec.get_current_epoch(st):
                continue
            committee = sorted(set(spec.get_head_vote_committee(st, spec.Slot(vote_slot))))
            voters = [v for v in committee if rng.random() < 0.8] or committee[:1]
            block_root = spec.get_block_root_at_slot(st, spec.Slot(vote_slot))
            data = spec.HeadVoteData(
                slot=vote_slot, beacon_block_root=block_root, payload_status=spec.PAYLOAD_STATUS_PENDING
            )
            if not spec.is_head_vote_same_slot(st, data):
                data.payload_status = rng.choice([spec.PAYLOAD_STATUS_EMPTY, spec.PAYLOAD_STATUS_FULL])
            elif rng.random() < 0.1:
                # Vote for something else than the block of the slot
                block_root = spec.Root(b"\x0b" * 32)
            if rng.random() < 0.5 and len(voters) > 1:
                # Split the voters between two votes
                half = len(voters) // 2
                groups = [(voters[:half], block_root, data.payload_status)]
                # Every vote of the genesis slot counts as one for its block
                other_status = spec.PAYLOAD_STATUS_PENDING if vote_slot == 0 else spec.PAYLOAD_STATUS_EMPTY
                groups.append((voters[half:], spec.Root(b"\x0c" * 32), other_status))
            else:
                groups = [(voters, block_root, data.payload_status)]
            for group, root, status in groups:
                votes.append(make_head_vote(group, vote_slot, root, status))
                is_supportable = vote_slot == slot - 1
                supports.append(
                    make_support_bits([is_supportable and rng.random() < 0.8 for _ in group])
                )
        limit = spec.MAX_HEAD_VOTES
        return votes[:limit], supports[:limit]

    def random_slashings(self, st):
        rng = self.rng
        proposer_slashings, attester_slashings = [], []
        epoch = spec.get_current_epoch(st)
        slashable = [
            i for i, v in enumerate(st.validators) if spec.is_slashable_validator(v, epoch)
        ]
        if rng.random() < 0.06 and len(slashable) > 40:
            index = rng.choice(slashable)
            slashable.remove(index)
            headers = []
            for salt in (b"\x01", b"\x02"):
                header = spec.BeaconBlockHeader(
                    slot=st.slot, proposer_index=index, body_root=salt * 32
                )
                leaf = spec.compute_xmss_leaf_index(header.slot, spec.LEAF_OFFSET_BEACON_PROPOSER)
                headers.append(
                    spec.SignedBeaconBlockHeader(message=header, signature=stub_signature(leaf))
                )
            proposer_slashings.append(
                spec.ProposerSlashing(signed_header_1=headers[0], signed_header_2=headers[1])
            )
        if rng.random() < 0.06 and len(slashable) > 40:
            indices = sorted(rng.sample(slashable, 3))
            height = int(st.target_checkpoint.height)
            data_1 = spec.AttestationData(
                target=spec.HeightCheckpoint(height=height, root=b"\x01" * 32), timeout=False
            )
            if rng.random() < 0.5:
                # Two targets at one height
                data_2 = spec.AttestationData(
                    target=spec.HeightCheckpoint(height=height, root=b"\x02" * 32), timeout=False
                )
            else:
                # A finality vote that the other vote's height contradicts
                data_2 = spec.AttestationData(
                    target=spec.HeightCheckpoint(height=height + 1, root=b"\x03" * 32),
                    timeout=False,
                    finality=spec.HeightCheckpoint(height=height, root=b"\x04" * 32),
                )
            round = spec.get_current_round(st)
            attestations = [
                spec.IndexedAttestation(
                    attesting_indices=type(spec.IndexedAttestation().attesting_indices)(data=indices),
                    data=data,
                    round=round,
                )
                for data in (data_1, data_2)
            ]
            attester_slashings.append(
                spec.AttesterSlashing(attestation_1=attestations[0], attestation_2=attestations[1])
            )
        return proposer_slashings, attester_slashings

    def random_builder(self, st):
        """
        An active builder and a bid value it can cover, or nothing.
        """
        if self.rng.random() > 0.3:
            return None, 0
        for index in self.rng.sample(range(len(st.builders)), len(st.builders)):
            try:
                value = self.rng.choice([0, 10**8, 10**9])
                if (
                    spec.is_active_builder(st, index)
                    and st.builders[index].version == spec.PAYLOAD_BUILDER_VERSION
                    and spec.can_builder_cover_bid(st, index, value)
                ):
                    return index, value
            except Exception:
                continue
        return None, 0

    def next_block(self, slot, capture):
        """
        Advance the chain with a block at ``slot``. Return the signed block.
        """
        rng = self.rng
        capture.active = True
        st = self.state.copy()
        spec.process_slots(st, spec.Slot(slot))
        capture.active = False

        if st.validators[spec.get_beacon_proposer_index(st)].slashed:
            # A slashed proposer cannot propose: the slot stays empty
            return None

        parent_bid = st.latest_execution_payload_bid
        parent_requests = self.requests_of.get(bytes(parent_bid.block_hash))
        parent_full = parent_requests is not None and rng.random() < 0.8
        requests = self.random_requests(st)
        attestations = self.random_attestations(st)
        head_votes, supports = self.random_head_votes(st)
        proposer_slashings, attester_slashings = self.random_slashings(st)
        builder_index, value = self.random_builder(st)
        salt = slot.to_bytes(8, "little") + rng.randbytes(4)

        def process(post, block):
            capture.active = True
            try:
                spec.process_block(post, block)
            finally:
                capture.active = False

        attempts = [
            dict(
                attestations=attestations,
                head_votes=head_votes,
                head_vote_support=supports,
                proposer_slashings=proposer_slashings,
                attester_slashings=attester_slashings,
                builder_index=builder_index,
                value=value,
            ),
            # A plain block, if the random contents do not fit together
            dict(),
        ]
        for attempt, contents in enumerate(attempts):
            try:
                signed, post = build_block(
                    st,
                    parent_full=parent_full,
                    parent_requests=parent_requests,
                    requests=requests,
                    salt=salt,
                    on_process=process if attempt == 0 else None,
                    **contents,
                )
                break
            except Exception as error:
                if attempt == len(attempts) - 1:
                    raise
                where = traceback.extract_tb(error.__traceback__)[-1]
                print(f"    slot {slot}: random block rejected in {where.name}: {where.line}")
        bid = signed.message.body.signed_execution_payload_bid.message
        self.requests_of[bytes(bid.block_hash)] = requests
        self.state = post
        return signed


################################################################################
# Perturbed states
################################################################################


def perturb(rng, state):
    """
    Push ``state`` into corners a short honest chain does not reach.
    """
    state = state.copy()
    epoch = int(spec.get_current_epoch(state))
    count = len(state.validators)
    for index in rng.sample(range(count), count // 3):
        validator = state.validators[index]
        choice = rng.randrange(9)
        if choice == 0:
            state.balances[index] = rng.choice([0, 10**9, 15 * 10**9, 31 * 10**9, 33 * 10**9, 70 * 10**9])
        elif choice == 1:
            validator.slashed = True
            validator.exit_epoch = epoch
            validator.withdrawable_epoch = epoch + rng.choice(
                [0, 1, spec.EPOCHS_PER_SLASHINGS_VECTOR // 2, spec.EPOCHS_PER_SLASHINGS_VECTOR]
            )
            slot = rng.randrange(spec.EPOCHS_PER_SLASHINGS_VECTOR)
            state.slashings[slot] = state.slashings[slot] + validator.effective_balance
        elif choice == 2:
            state.inactivity_scores[index] = rng.choice(
                [1, 20, spec.EJECTION_INACTIVITY_SCORE - 2, spec.EJECTION_INACTIVITY_SCORE, 10**6]
            )
        elif choice == 3:
            validator.effective_balance = rng.choice([0, 16, 17, 31, 32, 64, 2048]) * 10**9
        elif choice == 4:
            validator.exit_epoch = epoch + rng.choice([0, 1, 3])
            validator.withdrawable_epoch = validator.exit_epoch + rng.choice([0, 1, 2])
        elif choice == 5:
            validator.activation_epoch = spec.FAR_FUTURE_EPOCH
            validator.activation_eligibility_epoch = rng.choice([0, epoch, spec.FAR_FUTURE_EPOCH])
        elif choice == 6:
            validator.withdrawal_credentials = rng.choice(
                [eth1_credentials, compounding_credentials]
            )(address(b"validator", index))
            state.balances[index] = state.balances[index] + rng.choice([0, 10**9, 3000 * 10**9])
        elif choice == 7:
            state.round_participation[index] = rng.randrange(4)
            state.progress_participation[index] = spec.Boolean(rng.random() < 0.5)
            state.target_participation[index] = spec.Boolean(rng.random() < 0.5)
        else:
            state.pending_partial_withdrawals.append(
                spec.PendingPartialWithdrawal(
                    validator_index=index,
                    amount=rng.choice([10**9, 5 * 10**9]),
                    withdrawable_epoch=epoch + rng.choice([0, 0, 1]),
                )
            )
    for _ in range(rng.randrange(4)):
        source, target = rng.sample(range(count), 2)
        state.validators[source].withdrawable_epoch = epoch + rng.choice([0, 1, 2])
        state.pending_consolidations.append(
            spec.PendingConsolidation(source_index=source, target_index=target)
        )
    for _ in range(rng.randrange(5)):
        key = 900_000 + rng.randrange(50)
        register_key(key)
        name = request_pubkey(key)
        if rng.random() < 0.4:
            name = bytes(spec.XMSS_DEPOSIT_PREFIX) + bytes(state.validators[rng.randrange(count)].pubkey)
        if rng.random() < 0.15:
            name = b"\x97" * 48
        state.pending_deposits.append(
            spec.PendingDeposit(
                pubkey=name,
                withdrawal_credentials=eth1_credentials(address(b"deposit", key)),
                amount=rng.choice([1, 32, 33, 300]) * 10**9,
                signature=bytes(vrf_root(key)) + b"\x00" * 64,
                slot=rng.choice([0, int(state.finalized_slot), int(state.slot)]),
            )
        )
    for index in range(len(state.builder_pending_payments)):
        if rng.random() < 0.3:
            state.builder_pending_payments[index] = spec.BuilderPendingPayment(
                withdrawal=spec.BuilderPendingWithdrawal(
                    fee_recipient=address(b"fee", index),
                    amount=rng.choice([0, 10**8, 10**9]),
                    builder_index=rng.randrange(len(state.builders)),
                ),
                proposer_index=rng.randrange(count),
            )
        for seat in range(spec.HEAD_VOTE_COMMITTEE_SIZE):
            state.head_vote_participation[index][seat] = rng.random() < rng.choice([0.2, 0.7, 1.0])
    for index in range(len(state.builders)):
        if rng.random() < 0.3:
            state.builders[index].withdrawable_epoch = epoch + rng.choice([0, 1])
        if rng.random() < 0.3:
            state.builder_pending_withdrawals.append(
                spec.BuilderPendingWithdrawal(
                    fee_recipient=address(b"fee", index), amount=10**8, builder_index=index
                )
            )
    for _ in range(rng.randrange(4)):
        key = 800_000 + rng.randrange(1000)
        state.validator_preregistrations.append(
            spec.ValidatorPreregistration(
                pubkey=pubkey(key),
                withdrawal_credentials=eth1_credentials(address(b"deposit", key)),
                vrf_root=vrf_root(key),
                expiry_slot=int(state.latest_execution_payload_bid.slot) + rng.choice([0, 1, 50]),
            )
        )
    if rng.random() < 0.3:
        state.finalized_slot = rng.choice([0, max(0, int(state.slot) - 70)])
    if rng.random() < 0.3:
        state.deposit_balance_to_consume = rng.choice([10**9, 100 * 10**9])
    return state


def write_perturbed_cases(tag, rng, state):
    perturbed = perturb(rng, state)
    for runner, names in STATE_STEPS.items():
        for spec_name in names:
            if rng.random() < 0.5:
                continue
            handler = spec_name.removeprefix("process_")
            post = run_or_none(ORIGINALS[spec_name], perturbed)
            kind = "perturbed_invalid" if post is None else "perturbed_valid"
            write_case(runner, handler, f"{tag}_{handler}_{kind}", {"pre": perturbed, "post": post})
    # ... and through whole slots, up to and past the next epoch boundary
    slots = int(rng.choice([1, spec.SLOTS_PER_ROUND, spec.SLOTS_PER_EPOCH, 2 * spec.SLOTS_PER_EPOCH + 1]))
    post = run_or_none(lambda s: spec.process_slots(s, s.slot + slots), perturbed)
    kind = "perturbed_invalid" if post is None else "perturbed_valid"
    write_case("sanity", "slots", f"{tag}_{kind}", {"pre": perturbed, "slots": slots, "post": post})


################################################################################
# Chains
################################################################################


def invalid_block_variants(rng, signed):
    """
    Copies of ``signed`` that the state transition must reject.
    """
    variants = []
    for kind in ["state_root", "proposer_index", "slot", "parent_root", "body"]:
        block = signed.message.copy()
        if kind == "state_root":
            block.state_root = flip(block.state_root)
        elif kind == "proposer_index":
            block.proposer_index = block.proposer_index + 1
        elif kind == "slot":
            block.slot = block.slot + 1
        elif kind == "parent_root":
            block.parent_root = flip(block.parent_root)
        else:
            block.body.graffiti = flip(block.body.graffiti)
        variants.append((kind, sign_block(block)))
    return variants


def write_blocks_case(name, pre, blocks, post):
    parts = {"pre": pre}
    for index, block in enumerate(blocks):
        parts[f"blocks_{index}"] = block
    parts["post"] = post
    write_case("sanity", "blocks", name, parts, meta={"blocks_count": len(blocks)})


def run_chain(seed, slots, phases, config=None):
    """
    A random chain of ``slots`` slots. ``phases`` are the attester behaviours
    to cycle through, one for each epoch: ``(participation, timeout rate)``.
    """
    set_config(**(config or {}))
    tag = f"chain{seed}"
    chain = Chain(seed)
    rng = chain.rng
    capture = Capture(tag, random.Random(seed + 1000))
    capture.install()
    try:
        genesis = chain.state.copy()
        blocks = []
        segment_pre, segment = genesis, []
        for slot in range(1, slots + 1):
            chain.participation, chain.timeouts = phases[(slot // spec.SLOTS_PER_EPOCH) % len(phases)]
            if rng.random() < 0.12:
                continue
            pre = chain.state
            signed = chain.next_block(slot, capture)
            if signed is None:
                continue
            blocks.append(signed)
            segment.append(signed)
            if rng.random() < 0.06:
                for kind, variant in invalid_block_variants(rng, signed)[: rng.randint(1, 5)]:
                    post = run_or_none(lambda s, b=variant: spec.state_transition(s, b), pre)
                    assert post is None, f"an invalid block variant ({kind}) was accepted"
                    write_blocks_case(f"{tag}_slot{slot}_invalid_{kind}", pre, [variant], None)
            if len(segment) == spec.SLOTS_PER_EPOCH:
                write_blocks_case(f"{tag}_slot{slot}_segment", segment_pre, segment, chain.state)
                segment_pre, segment = chain.state, []
            if rng.random() < 0.1:
                skip = int(rng.choice([1, 3, spec.SLOTS_PER_EPOCH, spec.SLOTS_PER_EPOCH + 3]))
                post = chain.state.copy()
                spec.process_slots(post, post.slot + skip)
                write_case(
                    "sanity",
                    "slots",
                    f"{tag}_slot{slot}_plus{skip}",
                    {"pre": chain.state, "slots": skip, "post": post},
                )
            if rng.random() < 0.15:
                write_perturbed_cases(f"{tag}_slot{slot}", rng, chain.state)
        write_blocks_case(f"{tag}_whole", genesis, blocks, chain.state)
        final = chain.state
        print(
            f"  {tag}: {len(blocks)} blocks, height {final.target_checkpoint.height}, "
            f"finalized height {final.finalized_checkpoint.height} (slot {final.finalized_slot}), "
            f"{len(final.validators)} validators, {len(final.builders)} builders"
        )
    finally:
        Capture.uninstall()
        set_config()
