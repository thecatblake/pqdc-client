"""
Generate the pq-dc test vectors from the executable Python spec.

Run from a `consensus-specs` checkout on the `pq-dc` branch, with its
environment set up and the specs generated:

    uv run python ../pqdc-client/vectors/generate.py [ssz_static|chains|fork_choice ...]

The cases land in `vectors/out/<preset>/<fork>/<runner>/<handler>/<case>/`,
in the layout of the official reference tests.
"""

import sys
import time
from random import Random

sys.setrecursionlimit(20_000)

from lib import counts, reset_output, root_of, spec, write_case, hex_root  # noqa: E402

CONTAINERS = """
Fork ForkData SigningData Eth1Data HistoricalSummary BeaconBlockHeader SignedBeaconBlockHeader
Validator Builder HeightCheckpoint AttestationData IndexedAttestation AttesterSlashing
ProposerSlashing Attestation SingleAttestation HeadVoteData HeadVote HeadVoteMessage
PayloadAttestationData PayloadAttestationMessage PendingFinality DepositData Deposit PendingDeposit
PendingPartialWithdrawal PendingConsolidation DepositRequest WithdrawalRequest ConsolidationRequest
BuilderDepositRequest BuilderExitRequest ValidatorPreregistrationRequest
BuilderPreregistrationRequest VoluntaryExitRequest ValidatorPreregistration BuilderPreregistration
ExecutionRequests Withdrawal BuilderPendingWithdrawal BuilderPendingPayment ExecutionPayloadBid
SignedExecutionPayloadBid ExecutionPayload ExecutionPayloadEnvelope SignedExecutionPayloadEnvelope
NewPayloadRequest BeaconBlockBody BeaconBlock SignedBeaconBlock BeaconState
""".split()


def generate_ssz_static():
    from eth_consensus_specs.debug.random_value import RandomizationMode, get_random_ssz_object

    rng = Random(8453)
    for name in CONTAINERS:
        typ = getattr(spec, name)
        for mode in RandomizationMode:
            for index in range(3 if mode.is_changing() else 1):
                value = get_random_ssz_object(
                    rng, typ, max_bytes_length=200, max_list_length=6, mode=mode, chaos=False
                )
                write_case(
                    "ssz_static",
                    name,
                    f"{mode.to_name()}_{index}",
                    {"serialized": value, "roots": {"root": hex_root(root_of(value))}},
                )
        for index in range(3):
            value = get_random_ssz_object(
                rng,
                typ,
                max_bytes_length=200,
                max_list_length=6,
                mode=RandomizationMode.mode_random,
                chaos=True,
            )
            write_case(
                "ssz_static",
                name,
                f"chaos_{index}",
                {"serialized": value, "roots": {"root": hex_root(root_of(value))}},
            )


def generate_chains():
    from chain import run_chain

    healthy = [(1.0, 0.0), (0.95, 0.0)]
    # Exits and withdrawals within a few epochs
    fast = {"SHARD_COMMITTEE_PERIOD": 1, "MIN_VALIDATOR_WITHDRAWABILITY_DELAY": 2}
    run_chain(1, 12 * spec.SLOTS_PER_EPOCH, healthy)
    run_chain(2, 14 * spec.SLOTS_PER_EPOCH, healthy, fast)
    run_chain(3, 14 * spec.SLOTS_PER_EPOCH, [(0.95, 0.0), (0.75, 0.5), (0.5, 0.2), (1.0, 0.0)], fast)
    # A long stall: timeouts, then the inactivity leak
    run_chain(4, 16 * spec.SLOTS_PER_EPOCH, [(1.0, 0.0), (0.6, 0.9), (0.4, 0.1), (0.5, 0.0), (0.3, 0.0), (0.6, 0.0)], fast)
    run_chain(5, 20 * spec.SLOTS_PER_EPOCH, [(1.0, 0.0), (0.9, 0.1), (0.7, 0.3)], fast)


def generate_fork_choice():
    from forkchoice import run_fork_choice

    run_fork_choice(1, "honest", 32)
    for seed in range(2, 6):
        run_fork_choice(seed, "lossy", 40)
    for seed in range(6, 12):
        run_fork_choice(seed, "forking", 40)
    for seed in range(12, 16):
        run_fork_choice(seed, "stalled", 40)
    for seed in range(16, 26):
        run_fork_choice(seed, "split", 36)


# Generators, with the runners whose cases they write
GENERATORS = {
    "ssz_static": (generate_ssz_static, ["ssz_static"]),
    "chains": (
        generate_chains,
        ["operations", "round_processing", "epoch_processing", "sanity"],
    ),
    "fork_choice": (generate_fork_choice, ["fork_choice"]),
}

if __name__ == "__main__":
    selected = sys.argv[1:] or list(GENERATORS)
    for name in selected:
        start = time.time()
        print(f"{name} ...")
        generate, runners = GENERATORS[name]
        reset_output(runners)
        generate()
        print(f"{name}: {time.time() - start:.1f}s")
    for (runner, handler), count in sorted(counts.items()):
        print(f"  {runner}/{handler}: {count}")
    print(f"{sum(counts.values())} cases")
