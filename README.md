# pq-dc client

**Work in progress...** We are setting **2027/01/01** as a deadline. The goal is to create a working client for **pq-dc**.

A consensus client for Ethereum's post-quantum devnets running **pq-dc**: post-quantum signatures (leanXMSS + leanVM aggregation) with decoupled consensus (EIP-8453, Goldilocks fork choice).

## Vision

1. **Start in Rust.** First, ship a client that works.
2. **Become minimal, fast, and secure with assembly + Lean.** Replace components step by step with assembly that is formally verified in Lean, so the client becomes smaller, faster and provably correct.

Every component sits behind a Rust trait. A replacement is swapped in only after it passes differential tests against the implementation it replaces.

## Principles
We don't reinvent wheels now, but we keep our own insight where it matters. Speed is the top priority now. If there are foundations on which we can build fast we use it. Here is what we intended to build upon, the tools and knowledge.

- **Rust** for the client body.
- **EthLib** for cryptography and other primitives wherever possible.
- **Verity** as a source of inspiration where the spec doesn't cover.
- **pq-dc** is the spec baseline. When sources disagree: **pq-dc spec > EthLib > Verity**.
- Components written in Lean-verified assembly **must support x86-64**.
- **leanVM** is an upstream dependency pinned to a commit. We never vendor or fork it.

## Spec and dependency pins

| What | Source | Pinned at |
|---|---|---|
| pq-dc spec | `ethereum/consensus-specs`, branch `pq-dc`, `specs/_features/pq/` | `bde2349e` |
| leanVM | `leanEthereum/leanVM` | `f7ba4999` (`lean_xmss`, in `crates/leanxmss/Cargo.toml`) |
| EthLib | `ethereum/EthLib`, branch `master` | `86c7b501` (checkout next to this repo; see [EthLib](#ethlib)) |

## Roadmap

### Deadline scope: by 2027-01-01

#### Phase 0 - Foundations (Dec 9 - Dec 13)
- [x] Check that reference tests can be generated from `pq-dc`; otherwise generate vectors from the Python spec (upstream generation fails at the pin, so vectors come from the Python spec: see [Test vectors](#test-vectors))
- [x] Crate skeleton and traits (`SszHasher`, `Hash`, `Xmss`, `Vrf`, `Kzg`, `ForkChoice`, `Network`)
- [x] Spike: call EthLib (SHA-256, XMSS verify) from Rust over FFI; measure speed and thread handling (SHA-256 over FFI; XMSS verification comes from leanVM instead: see [EthLib](#ethlib))
- [x] one-page asm function contract (ABI, callee-saved registers, memory regions, x86): [docs/asm-contract.md](docs/asm-contract.md)
- [x] first `Network` trait (`crates/network`, with an in-memory backend)

**Exit:** the skeleton builds; EthLib is callable from Rust.

#### Phase 1 - Spec core (Dec 14 - Dec 20)
- [x] pq-dc SSZ containers
- [x] State transition: operations
- [x] State transition: epoch processing
- [x] Goldilocks fork choice
- [x] Finality round processing

**Exit:** passes the pq-dc reference tests (L0).

Status: all five parts are implemented and pass every vector we generate from the Python spec at the pin. These are our own vectors, not the official reference tests (those cannot be generated at the pin), and signatures and aggregate proofs are stubbed on both sides: the node runs with real leanXMSS and leanVM verification behind the `Xmss` and `AggregateVerifier` traits (Phase 3), but no vector exercises them.

#### Phase 2 - Running node (Dec 21 - Dec 27)
- [x] Store (`crates/store`: blocks and payload envelopes in redb; a restarted node replays them)
- [x] Sync (`crates/node`: range requests for blocks with their envelopes, on connecting and on an unknown parent)
- [x] Engine API (Geth) (`crates/engine`: `engine_forkchoiceUpdatedV4`, `engine_getPayloadV6`, `engine_newPayloadV5` against stock Geth with Amsterdam at genesis)
- [x] Interim P2P (rust-libp2p) (`crates/p2p`: gossipsub and request-response; not wire-compatible with the p2p spec)
- [x] pq-dc enabled from genesis (`crates/node/src/genesis.rs`, equal to the Python spec's genesis byte for byte)
- [x] Local Kurtosis network of our own client (`kurtosis/`: see [Local network](#local-network))

**Exit:** a multi-node network of our client runs on local Kurtosis and blocks advance.

Status: four `pqdc` nodes, each with its own Geth, run on local Kurtosis; blocks advance, the nodes agree on the head and the four Geth instances import the same blocks. What is interim:

- A node that starts with blocks but without head votes (after a restart or a sync) sees the root of the fork choice (the last justified or finalized block) as its head until the next block arrives; it stands by until then instead of acting on that (`Node::is_catching_up`). If the whole network stops at once, nothing brings the head back.
- The store keeps every state in memory and never prunes; a restart replays the chain from genesis.
- Payloads are empty unless transactions reach Geth; blocks with blob transactions are not supported (no data availability checks).

#### Phase 3 - Validator and aggregation (Dec 28 - Dec 31)
- [x] Head votes and finality votes (`crates/node`: finality attestations by the rules of `validator.md`, with a persistent `FinalitySigningRecord` per key in `crates/node/src/finality.rs`)
- [x] Block proposals with `body.proof` (aggregated finality attestations and head votes, proved)
- [x] XMSS leaf schedule and slashing protection (no leaf reuse) (`crates/keys`: `LeanSigner` records the message of a leaf before it signs and refuses another one, also after a restart)
- [x] ERC-8517 key derivation and ERC-8519 keystores (`crates/keys`; `pqdc keygen`; the test cases of both ERCs pass, and the keystore vector's public key is the one leanVM generates)
- [x] Aggregate-proof planning and proving (`crates/leanvm`: leanVM STARKs behind the `Aggregator` and `AggregateVerifier` traits; `--proof leanvm`)
- [ ] Open spec parts are configurable (aggregation, aggregator selection, committee size): partly, see below

**Exit (deadline goal):** a local pq-dc network keeps finalizing.

Status: the exit is met. Four `pqdc` nodes with their Geth instances on local Kurtosis, 64 validators with leanXMSS keys from ERC-8519 keystores, every signature verified and `body.proof` a leanVM STARK: watched to slot 60, the finalized height rose from 1 to 13 with all nodes on one head, the Geth instances reported the same finalized block, and a node stopped and started again rejoined and proposed. Proposals went out 0.2 to 0.4 s into the slot. What is open or interim:

- **leanVM proofs do not bind the leaf index.** A leanVM claim is `(public key, message)`; the spec's statement is `(public keys, leaf index, message)`. With `--proof leanvm` a proof made from a signature at another leaf verifies. The prover refuses such signatures, and gossip verification checks the leaf, but a block's proof does not show it. `--proof signatures`, the spec's reference stand-in (the signatures themselves), does bind it and is the default. See `crates/leanvm/src/lib.rs`.
- **Aggregation**: the spec does not select aggregators or define aggregate gossip yet. The proposer aggregates what it saw on the `attestation_{subnet}` and `head_vote` topics and proves all statements of its block in one proof, without recursion. Merging ready-made proofs (`Aggregator::merge`, recursion of up to 16 children) is implemented and tested in `crates/leanvm`, but nothing in the node sends or receives such proofs. What is configurable is the backend behind the traits (`signatures`, `leanvm`, or none); there is no choice of aggregator-selection rule.
- **Committee sizes** are constants of the preset, fixed at compile time by the SSZ types. They are not run-time options.
- **The deadline of finality attestations** is open in the spec. The node attests at the payload attestation deadline, the first grid time after the support cutoff.
- **VRF trees are placeholders**: every slot of a validator's tree opens to the same leaf, so the RANDAO contribution of a proposer is public in advance. How the tree comes from the ERC-8517 VRF seed is not specified.
- **Leaf protection is only as good as its database** (`signer.redb` in the data directory). A key restored without it, or run by two nodes, can reuse a leaf. The first signature in a new part of a key (every 8192 slots for slot duties) takes a few seconds; only the parts in use at start are prepared.
- Loading a keystore generates the key: a few seconds of CPU time per validator at every start.
- The reference vectors still run with stub signatures on both sides; the real-signature path is tested by `crates/node/tests/network.rs` and the runs above.

### After the deadline: 2027

#### Phase 4 - Swap in components
- [ ] ssz-asm (x86)
- [ ] goldilocks-asm
- [ ] PQ-ready P2P

**Exit:** with the main components swapped, the network still finalizes.

#### Phase 5 - Extend asm and formal verification
- [ ] Profile and choose hot paths by data
- [ ] Move hot paths to asm-lean (x86 required, Kraken proofs)
- [ ] Prove the Lean specs match EthLib / the Lean version of the spec (L3)

### Parallel tracks
[ ] Follow updates to the open parts of pq-dc
[ ] Coordinate in PQ-CL Breakout / EIP-8453: pq-dc devnet plans, canonical branch, how a new client joins
[ ] PQ libp2p
[ ] goldilocks-asm
[ ] ssz-asm (x86)

## Component status

Assurance levels:
- **L0** passes the spec test vectors
- **L1** passes differential tests against the reference implementation
- **L2** the asm is proven correct against a Lean spec
- **L3** that Lean spec is proven to match EthLib / the Lean version of the spec

| Component | Current backend | Target backend | Level |
|---|---|---|---|
| SSZ hashing | Rust crate (`pqdc-ssz`); [ssz-asm](https://github.com/thecatblake/ssz-asm) behind feature `asm` | ssz-asm (x86) | L0 |
| Hash | `sha2` crate; EthLib SHA-256 available behind `pqdc-ethlib` | EthLib | - |
| XMSS | leanVM `lean_xmss` (`pqdc-leanxmss`) for verifying and signing; the vectors still run with the accept-all stub | EthLib | - |
| VRF | Rust (`MerkleVrf`) | EthLib | L0 |
| KZG | trait only | EthLib | - |
| leanVM verify | leanVM `rec_aggregation` (`pqdc-leanvm`); the spec's stand-in by default | Rust verifier | - |
| leanVM prove | leanVM `rec_aggregation` (`pqdc-leanvm`) | Rust prover | - |
| Keys | ERC-8517 and ERC-8519 with RustCrypto crates (`pqdc-keys`) | same | - |
| Fork choice | Rust (`pqdc-fork-choice`) | goldilocks-asm | L0 |
| State transition | Rust (`pqdc-state-transition`) | Rust | L0 |
| Network | rust-libp2p (`pqdc-p2p`, interim wire format); in-memory for tests (`pqdc-network`) | rust-libp2p, then PQ-ready P2P | - |
| Execution engine | Geth over the Engine API (`pqdc-engine`); in-memory mock for tests | Geth | - |
| Database | redb (`pqdc-store`); in-memory for tests | redb | - |
## Layout

| Crate | Contents |
|---|---|
| `crates/ssz` | SSZ encoding and merkleization, including progressive types; `SszHasher` |
| `crates/crypto` | `Hash`, `Xmss`, `Vrf`, `Kzg`, `AggregateVerifier`, `Aggregator`, `Signer` traits and test-mode stand-ins |
| `crates/leanxmss` | leanXMSS verification from leanVM, as an `Xmss` backend |
| `crates/leanvm` | leanVM aggregate proofs, as `Aggregator` and `AggregateVerifier` backends |
| `crates/keys` | ERC-8517 derivation, ERC-8519 keystores, the leanXMSS signer with leaf protection |
| `crates/ethlib` | EthLib's SHA-256 called over the Lean C ABI (feature `link`) |
| `crates/network` | the `Network` trait and an in-memory network |
| `crates/types` | presets, config, constants and all pq-dc containers |
| `crates/state-transition` | slots, blocks, operations, round and epoch processing |
| `crates/fork-choice` | Goldilocks fork choice: store, views, handlers, confirmation |
| `crates/spec-tests` | runner for the vectors |
| `crates/engine` | the `Engine` trait, the Engine API client (JSON-RPC, JWT) and a mock engine |
| `crates/store` | the `Database` trait, with redb and in-memory backends |
| `crates/p2p` | the `Network` backend on rust-libp2p |
| `crates/node` | the node: genesis, duties (proposals with proofs, payload reveals, head votes, payload attestations, finality attestations), gossip, sync |
| `crates/pqdc` | the `pqdc` binary |
| `kurtosis/` | Kurtosis package for a local network |

### ssz-asm

`pqdc-ssz` hashes with the `sha2` crate by default. With feature `asm` it uses [ssz-asm](https://github.com/thecatblake/ssz-asm) (pinned by commit in `crates/ssz/Cargo.toml`): x86-64 assembly whose routines are proved in Lean against Kraken's ISA semantics, with a portable fallback on other CPUs.

```sh
cargo test -p pqdc-ssz --features asm                             # differential test against sha2
cargo test -p pqdc-spec-tests --features minimal,pqdc-ssz/asm     # all vectors on ssz-asm
```

Both pass on the development machine, which is Apple Silicon: there ssz-asm runs its portable fallback, under Rosetta too (no SHA extensions). The SHA-NI assembly itself has run only in ssz-asm's own CI on x86-64, not yet under this client's tests.

## Local network

A network of `pqdc` nodes, each paired with its own Geth, on [Kurtosis](https://docs.kurtosis.com/). It needs Docker and the Kurtosis CLI.

```sh
docker build -t pqdc:local .
cd kurtosis && kurtosis run --enclave pqdc .        # 4 nodes, 64 validators
kurtosis run --enclave pqdc . '{"proof": "leanvm"}' # the same with leanVM STARKs as body.proof
kurtosis service logs pqdc cl-1 -f                  # one summary line per slot
kurtosis enclave rm -f pqdc                         # tear down
```

Run it from inside `kurtosis/`: with CLI 1.23.0, `kurtosis run ./kurtosis` from the repository root does not find `kurtosis.yml`. Arguments: `kurtosis run --enclave pqdc . '{"nodes": 2, "validators": 64, "proof": "signatures", "genesis_delay": 150}'`.

The image is built with `target-cpu=native`, as leanVM expects (without it key generation and proving were several times slower in the container and the network fell behind its slots), so it is for the machine that built it. The package derives the validator keys from a public test mnemonic with `pqdc keygen` and gives each node its ERC-8519 keystores. The nodes generate their keys from the keystores at start, which took about 80 s for 16 validators per node with four nodes starting together; `genesis_delay` (150 s by default) must cover that.

The network uses the minimal preset (8 slots per epoch, 6 s slots) with pq-dc from genesis. The execution genesis comes from `ethpandaops/ethereum-genesis-generator` with every fork including Amsterdam at genesis; each `pqdc` reads the execution genesis hash from its Geth. The Geth instances are not peered: each gets the chain from its consensus client.

Without Kurtosis, `pqdc --help` lists the options; `--mock-engine` runs a node without an execution client. Without `--validators` the node runs a development network with public stub keys and no signature verification.

```sh
pqdc keygen --mnemonic-file mnemonic.txt --chain-id 3151908 --count 16 \
    --password-file password.txt --out keys            # keystore-<account>.json, validators.json
pqdc --genesis-time <t> --validators keys/validators.json --keystores keys \
    --password-file password.txt --keys 0..8 --datadir data --mock-engine
```

## Test vectors

The reference-test generator of `consensus-specs` does not run at the pinned commit, so `vectors/generate.py` drives the executable Python spec directly and writes cases in the reference-test layout. Signature checks are switched off in the Python spec while generating, and the Rust side runs with the matching accept-all verifiers.

```sh
# with consensus-specs (branch pq-dc, bde2349e) checked out next to this repo and built once with `make build`
cd ../consensus-specs
uvx uv@0.13.6 run python ../pqdc-client/vectors/generate.py   # writes vectors/out (not in git)

cd ../pqdc-client
cargo test -p pqdc-spec-tests --features minimal
```

The suites are `ssz_static`, `operations`, `round_processing`, `epoch_processing`, `sanity` (slots and blocks, including invalid blocks) and `fork_choice` (simulated networks with lost messages, forks, double proposals, split votes and stalls, with the whole store compared after every step).

## EthLib

`crates/ethlib` calls EthLib's SHA-256 (`eth_sha256`, the Lean definition compiled by the Lean compiler) from Rust and offers it as a `Hash` backend. It is off by default so the workspace builds without a Lean toolchain.

```sh
# needs elan and an EthLib checkout at ../EthLib (or ETHLIB_DIR)
cargo test -p pqdc-ethlib --features link
cargo run --release -p pqdc-ethlib --features link --example sha256_bench
```

The build script compiles the three Lean modules behind the export with EthLib's pinned toolchain and links the shared Lean runtime. It does not run `lake build`, so it needs no Mathlib and writes nothing into the EthLib checkout. A full integration should link EthLib's `Exports` library as EthLib's own bindings do.

Measured on an Apple M-series laptop (10 cores), release build, 2026-12-10:

| Input | EthLib over FFI | `sha2` crate | Ratio |
|---|---|---|---|
| 64 bytes | 983 ns | 270 ns | 3.6x |
| 1 KiB | 4.1 us | 1.9 us | 2.2x |
| 1 MiB | 3.7 ms (269 MiB/s) | 1.8 ms (546 MiB/s) | 2.0x |

Threads: after one initialization the export can be called from any Rust thread at once with no lock; ten threads reach 1,430 MiB/s in total on 1 MiB inputs (5.3 times one thread, on a machine with mixed core types).

XMSS: EthLib `master` has no XMSS. Its `pq` branch does, as a wrapper over leanVM's Lean statement of leanXMSS, but at `b5deaf02` that is a 1556-byte signature while the spec pin uses 2404 bytes, and building it needs Mathlib and VCVio. So `crates/leanxmss` takes verification from leanVM's Rust crate `lean_xmss`, which matches the spec: three signatures made by the Python spec (which signs with EthLib 0.3.0) verify in `crates/leanxmss/tests/spec_vectors.rs`. Verification takes 29 us on one thread (34,000 per second) and reaches 193,000 per second on ten threads.
