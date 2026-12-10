"""
Fork choice vectors: a simulated network of proposers, head voters, builders
and the payload timeliness committee, with late, missing, conflicting and
invalid messages, checked against the store after every step.
"""

import random
from collections import defaultdict

from lib import (
    EMPTY_CHECKPOINT,
    build_block,
    build_envelope,
    create_genesis_state,
    genesis_block,
    hex_root,
    make_attestation,
    make_head_vote,
    make_support_bits,
    root_of,
    set_config,
    sign_block,
    spec,
    stub_signature,
    write_case,
)

HEAD_VOTE_DUE = 1500
PAYLOAD_REVEAL = 2250
SUPPORT_CUTOFF = 3000
PTC_DUE = 4500
OFFSETS = [0, HEAD_VOTE_DUE, PAYLOAD_REVEAL, SUPPORT_CUTOFF, PTC_DUE]


def node_text(node):
    return f"{hex_root(node.root)}:{int(node.payload_status)}"


def checkpoint_dict(checkpoint):
    return {"height": int(checkpoint.height), "root": hex_root(checkpoint.root)}


def attempt(fn):
    """
    The value of ``fn``, or ``None`` if the spec rejects the call.
    """
    try:
        return fn()
    except Exception:
        return None


class Simulation:
    def __init__(self, seed, profile):
        self.rng = random.Random(seed)
        self.profile = profile
        self.state = create_genesis_state()
        self.anchor = genesis_block(self.state)
        self.store = spec.get_forkchoice_store(self.state, self.anchor)
        self.slot_ms = int(spec.config.SLOT_DURATION_MS)
        self.parts = {"anchor_state": self.state, "anchor_block": self.anchor}
        self.steps = []
        self.serial = 0
        # Deliveries by time: (kind, part name)
        self.scheduled = defaultdict(list)
        self.objects = {}
        self.blocks_by_slot = defaultdict(list)
        self.invalid_steps = 0

    # -- recording ------------------------------------------------------------

    def add_part(self, kind, obj):
        self.serial += 1
        name = f"{kind}_{self.serial:04d}"
        self.parts[name] = obj
        self.objects[name] = obj
        return name

    def deliver(self, kind, name):
        handler = {
            "block": spec.on_block,
            "execution_payload": spec.on_execution_payload_envelope,
            "head_vote_message": spec.on_head_vote_message,
            "payload_attestation_message": spec.on_payload_attestation_message,
        }[kind]
        try:
            handler(self.store, self.objects[name])
            valid = True
        except Exception:
            valid = False
            self.invalid_steps += 1
        self.steps.append({kind: name, "valid": valid})
        return valid

    def tick(self, time_ms):
        spec.on_tick(self.store, spec.Uint64(time_ms))
        self.steps.append({"tick_ms": time_ms})

    def check(self, offset):
        store = self.store
        checks = {
            "time_ms": int(store.time_ms),
            "justified_checkpoint": checkpoint_dict(store.justified_checkpoint),
            "finalized_checkpoint": checkpoint_dict(store.finalized_checkpoint),
            "max_height": int(store.max_height),
            "blocks": len(store.blocks),
            "latest_confirmed": node_text(store.latest_confirmed),
            "fast_confirmed_path": sorted(node_text(n) for n in store.fast_confirmed_path),
            "saved_confirmations": {
                int(slot): node_text(node) for slot, node in sorted(store.saved_confirmations.items())
            },
            "locks": {int(deadline): node_text(node) for deadline, node in sorted(store.locks.items())},
        }
        head = attempt(lambda: spec.get_head(store))
        checks["head"] = None if head is None else node_text(head)
        confirmed = attempt(lambda: spec.get_confirmed_node(store))
        checks["confirmed_node"] = None if confirmed is None else node_text(confirmed)
        if offset == 0:
            proposal = attempt(lambda: spec.get_ac_proposal(store))
            checks["ac_proposal"] = None if proposal is None else {
                "head": node_text(proposal[0]),
                "messages": len(proposal[1]),
                "support_indices": [int(i) for i in proposal[2]],
            }
        if offset == HEAD_VOTE_DUE:
            vote_head = attempt(lambda: spec.get_ac_vote_head(store))
            checks["ac_vote_head"] = None if vote_head is None else node_text(vote_head)
        if offset >= SUPPORT_CUTOFF:
            frame = attempt(lambda: spec.get_ac_frame(store))
            checks["ac_frame"] = None if frame is None else {
                "confirmed": None if frame[0] is None else node_text(frame[0]),
                "head": node_text(frame[1]),
            }
        self.steps.append({"checks": checks})

    def schedule(self, time_ms, kind, name):
        self.scheduled[time_ms].append((kind, name))

    def later(self, now):
        """
        A later time on the grid, within the next slot and a half.
        """
        grid = [
            slot * self.slot_ms + offset
            for slot in range(now // self.slot_ms, now // self.slot_ms + 3)
            for offset in OFFSETS
        ]
        return self.rng.choice([t for t in grid if t > now][:6])

    # -- duties ---------------------------------------------------------------

    def attestations(self, st):
        pending = [p.checkpoint for p in st.pending_finality]
        finality = pending[-1] if pending else EMPTY_CHECKPOINT
        data = spec.AttestationData(target=st.target_checkpoint, timeout=False, finality=finality)
        rate = self.profile["attesting"]
        committees = range(spec.ATTESTATION_COMMITTEES_PER_ROUND)
        return [
            make_attestation(
                st, data, spec.get_current_round(st), committees, lambda _: self.rng.random() < rate
            )
        ]

    def head_votes_for_block(self, st, messages, support_indices):
        """
        The head votes of ``messages`` that a block on ``st`` can include.
        """
        groups = {}
        for index, message in enumerate(messages):
            data = message.data
            key = (int(data.slot), bytes(data.beacon_block_root), int(data.payload_status))
            groups.setdefault(key, {})[int(message.validator_index)] = index in support_indices
        votes, supports = [], []
        for (slot, block_root, status), voters in groups.items():
            if len(votes) == spec.MAX_HEAD_VOTES:
                break
            committee = attempt(lambda s=slot: set(spec.get_head_vote_committee(st, spec.Slot(s))))
            if committee is None:
                continue
            members = sorted(v for v in voters if v in committee)
            if not members:
                continue
            vote = make_head_vote(members, slot, block_root, status)
            support = make_support_bits([voters[v] and slot + 1 == st.slot for v in members])
            # Leave out what `process_head_vote` would reject
            if attempt(lambda: spec.process_head_vote(st.copy(), vote, support) or True):
                votes.append(vote)
                supports.append(support)
        return votes, supports

    def propose(self, slot, now):
        rng, store, profile = self.rng, self.store, self.profile
        if rng.random() < profile["missed_proposal"]:
            return
        head, messages, support_indices = spec.get_ac_proposal(store)
        parent = head
        is_fork = rng.random() < profile["fork"] and len(store.blocks) > 2
        if is_fork:
            # Build on another known block of the frame instead of the head
            candidates = [
                root
                for root in store.blocks
                if store.blocks[root].slot < slot
                and spec.is_ancestor_root(store, root, store.finalized_checkpoint.root)
            ]
            root = rng.choice(candidates[-4:])
            full = spec.is_payload_verified(store, root) and rng.random() < 0.5
            parent = spec.ForkChoiceNode(
                root=root,
                payload_status=spec.PAYLOAD_STATUS_FULL if full else spec.PAYLOAD_STATUS_EMPTY,
            )
            parent_full = full
        else:
            parent_full = spec.should_build_on_full(store, head, spec.Slot(slot))

        st = store.block_states[parent.root].copy()
        spec.process_slots(st, spec.Slot(slot))
        parent_block = store.blocks[parent.root]
        parent_requests = spec.ExecutionRequests() if parent_full else None
        votes, supports = self.head_votes_for_block(st, messages, support_indices)
        contents = dict(
            attestations=self.attestations(st), head_votes=votes, head_vote_support=supports
        )
        salt = slot.to_bytes(8, "little") + rng.randbytes(4)
        try:
            signed, post = build_block(
                st, parent_full=parent_full, parent_requests=parent_requests, salt=salt, **contents
            )
        except Exception as error:
            print(f"    slot {slot}: proposal contents rejected ({type(error).__name__}: {error})")
            signed, post = build_block(
                st, parent_full=parent_full, parent_requests=parent_requests, salt=salt
            )
        del parent_block
        name = self.add_part("block", signed)
        self.blocks_by_slot[slot].append((name, signed, post))
        if rng.random() < profile.get("double_proposal", 0.0):
            # The proposer equivocates: a second block on the same parent
            rival, rival_post = build_block(
                st,
                parent_full=parent_full,
                parent_requests=parent_requests,
                salt=salt + b"rival",
                **(contents if rng.random() < 0.5 else {}),
            )
            rival_name = self.add_part("block", rival)
            self.blocks_by_slot[slot].append((rival_name, rival, rival_post))
            if rng.random() < 0.8:
                self.deliver("block", rival_name)
            else:
                self.schedule(self.later(now), "block", rival_name)
            if rng.random() < 0.7:
                envelope = self.add_part("execution_payload", build_envelope(rival_post, rival.message))
                self.schedule(slot * self.slot_ms + PAYLOAD_REVEAL, "execution_payload", envelope)

        roll = rng.random()
        if roll < profile["late_block"]:
            delivery = self.later(now)
            self.schedule(delivery, "block", name)
        elif roll < profile["late_block"] + profile["withheld_block"]:
            delivery = None
        else:
            delivery = now
            self.deliver("block", name)
        if rng.random() < 0.08:
            # The same block again, and one with a wrong state root
            self.schedule(self.later(now), "block", name)
            bad = signed.message.copy()
            bad.state_root = spec.Root(b"\x66" * 32)
            self.schedule(now + HEAD_VOTE_DUE, "block", self.add_part("block", sign_block(bad)))

        if delivery is not None and rng.random() >= profile["withheld_payload"]:
            envelope = self.add_part("execution_payload", build_envelope(post, signed.message))
            reveal = max(delivery, slot * self.slot_ms + PAYLOAD_REVEAL)
            if rng.random() < profile["late_payload"]:
                reveal = self.later(reveal)
            self.schedule(reveal, "execution_payload", envelope)

    def vote(self, slot, now):
        rng, store, profile = self.rng, self.store, self.profile
        head = spec.get_ac_vote_head(store)
        state = spec.get_pulled_up_state(store, spec.get_head(store).root)
        committee = sorted(set(spec.get_head_vote_committee(state, spec.Slot(slot))))
        leaf = spec.compute_xmss_leaf_index(spec.Slot(slot), spec.LEAF_OFFSET_HEAD_VOTE)
        known = list(store.blocks)
        # A vote for the block of its own slot leaves the payload open
        head_status = head.payload_status
        if store.blocks[head.root].slot == slot:
            head_status = spec.PAYLOAD_STATUS_PENDING

        # A split: part of the committee votes for a rival of the head
        rival_voters = set()
        rivals = [
            root
            for root in known
            if root != head.root and store.blocks[root].slot in (slot, slot - 1)
        ]
        rival = None
        if rivals and rng.random() < profile.get("split", 0.0):
            rival_root = rng.choice(rivals)
            rival_status = spec.PAYLOAD_STATUS_PENDING
            if store.blocks[rival_root].slot < slot:
                rival_status = rng.choice([spec.PAYLOAD_STATUS_EMPTY, spec.PAYLOAD_STATUS_FULL])
            rival = (rival_root, rival_status)
            seats = list(spec.get_head_vote_committee(state, spec.Slot(slot)))
            # Aim at exactly half of the seats, where the thresholds are
            wanted = rng.choice([len(seats) // 2, len(seats) // 2, len(seats) // 2 + 1, rng.randrange(len(seats))])
            order = rng.sample(committee, len(committee))
            taken = 0
            for validator_index in order:
                count = seats.count(validator_index)
                if taken + count <= wanted:
                    rival_voters.add(validator_index)
                    taken += count
        split_everyone = rival is not None and rng.random() < 0.6

        for validator_index in committee:
            if not split_everyone and rng.random() < profile["missed_vote"]:
                continue
            targets = [(head.root, head_status)]
            if validator_index in rival_voters:
                targets = [rival]
            elif rng.random() < profile["stray_vote"]:
                root = rng.choice(known[-5:])
                status = rng.choice(
                    [spec.PAYLOAD_STATUS_EMPTY, spec.PAYLOAD_STATUS_FULL, spec.PAYLOAD_STATUS_PENDING]
                )
                if rng.random() < 0.5:
                    # An equivocation: both votes
                    targets.append((root, status))
                else:
                    targets = [(root, status)]
            for root, status in targets:
                message = spec.HeadVoteMessage(
                    validator_index=validator_index,
                    data=spec.HeadVoteData(slot=slot, beacon_block_root=root, payload_status=status),
                    signature=stub_signature(leaf),
                )
                name = self.add_part("head_vote_message", message)
                if rng.random() < profile["late_vote"]:
                    self.schedule(self.later(now), "head_vote_message", name)
                else:
                    self.deliver("head_vote_message", name)
                    if rng.random() < 0.03:
                        # A duplicate
                        self.schedule(self.later(now), "head_vote_message", name)

    def attest_payload(self, slot, now):
        rng, store = self.rng, self.store
        for name, signed, post in self.blocks_by_slot[slot]:
            block_root = root_of(signed.message)
            if block_root not in store.blocks:
                continue
            is_present = spec.is_payload_verified(store, block_root)
            leaf = spec.compute_xmss_leaf_index(spec.Slot(slot), spec.LEAF_OFFSET_PTC_ATTESTER)
            for validator_index in sorted(set(spec.get_ptc(post, spec.Slot(slot)))):
                if rng.random() < self.profile["missed_vote"]:
                    continue
                message = spec.PayloadAttestationMessage(
                    validator_index=validator_index,
                    data=spec.PayloadAttestationData(
                        beacon_block_root=block_root,
                        slot=slot,
                        payload_present=is_present,
                        blob_data_available=is_present and rng.random() < 0.95,
                    ),
                    signature=stub_signature(leaf),
                )
                part = self.add_part("payload_attestation_message", message)
                if rng.random() < 0.05:
                    self.schedule(self.later(now), "payload_attestation_message", part)
                else:
                    self.deliver("payload_attestation_message", part)

    # -- the loop -------------------------------------------------------------

    def run(self, slots):
        for slot in range(0, slots + 1):
            for offset in OFFSETS:
                now = slot * self.slot_ms + offset
                if now > 0:
                    self.tick(now)
                for kind, name in self.scheduled.pop(now, []):
                    self.deliver(kind, name)
                if offset == 0 and slot > 0:
                    self.propose(slot, now)
                elif offset == HEAD_VOTE_DUE:
                    self.vote(slot, now)
                elif offset == PTC_DUE:
                    self.attest_payload(slot, now)
                self.check(offset)


PROFILES = {
    "honest": dict(
        attesting=1.0, missed_proposal=0.0, fork=0.0, late_block=0.0, withheld_block=0.0,
        withheld_payload=0.0, late_payload=0.0, missed_vote=0.0, stray_vote=0.0, late_vote=0.0,
    ),
    "lossy": dict(
        attesting=0.9, missed_proposal=0.1, fork=0.0, late_block=0.15, withheld_block=0.03,
        withheld_payload=0.15, late_payload=0.2, missed_vote=0.15, stray_vote=0.0, late_vote=0.15,
    ),
    "forking": dict(
        attesting=0.85, missed_proposal=0.05, fork=0.3, late_block=0.15, withheld_block=0.03,
        withheld_payload=0.1, late_payload=0.15, missed_vote=0.1, stray_vote=0.15, late_vote=0.15,
    ),
    "split": dict(
        attesting=0.9, missed_proposal=0.03, fork=0.15, late_block=0.1, withheld_block=0.02,
        withheld_payload=0.1, late_payload=0.15, missed_vote=0.1, stray_vote=0.05, late_vote=0.1,
        double_proposal=0.45, split=0.6,
    ),
    "stalled": dict(
        attesting=0.5, missed_proposal=0.1, fork=0.15, late_block=0.1, withheld_block=0.05,
        withheld_payload=0.3, late_payload=0.2, missed_vote=0.3, stray_vote=0.25, late_vote=0.2,
    ),
}


def run_fork_choice(seed, profile_name, slots):
    set_config()
    simulation = Simulation(seed, PROFILES[profile_name])
    simulation.run(slots)
    parts = dict(simulation.parts)
    parts["steps"] = simulation.steps
    write_case("fork_choice", profile_name, f"sim{seed}", parts)
    store = simulation.store
    print(
        f"  {profile_name} sim{seed}: {len(store.blocks)} blocks, {len(simulation.steps)} steps "
        f"({simulation.invalid_steps} rejected), finalized height "
        f"{store.finalized_checkpoint.height}, max height {store.max_height}, "
        f"{len(store.locks)} locks"
    )
