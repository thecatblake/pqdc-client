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
- **Verity** as the reference for implementation decisions the spec does not cover.
- **pq-dc** is the spec baseline. When sources disagree: **pq-dc spec > EthLib > Verity**.
- Components written in Lean-verified assembly **must support x86-64**.
- **leanVM** is an upstream dependency pinned to a commit. We never vendor or fork it.

## Spec and dependency pins

| What | Source | Pinned at |
|---|---|---|
| pq-dc spec | `ethereum/consensus-specs`, branch `pq-dc`, `specs/_features/pq/` | `bde2349e` (to confirm) |
| Fork choice (Goldilocks) | `ethereum/consensus-specs`, branch `decoupled-consensus` | TBD |
| Formal reference (Lean) | `ethlabs-org/verified-consensus` | TBD |
| leanVM | `leanEthereum/leanVM` | TBD |
| EthLib | `ethereum/EthLib` | TBD |

## Roadmap

### Deadline scope: by 2027-01-01

#### Phase 0 - Foundations (Dec 9 - Dec 13)
- [ ] Check that reference tests can be generated from `pq-dc`; otherwise generate vectors from the Python spec
- [ ] Crate skeleton and traits (`SszHasher`, `Hash`, `Xmss`, `Vrf`, `Kzg`, `ForkChoice`, `Network`)
- [ ] Spike: call EthLib (SHA-256, XMSS verify) from Rust over FFI; measure speed and thread handling
- [ ] one-page asm function contract (ABI, callee-saved registers, memory regions, x86)
- [ ] first `Network` trait

**Exit:** the skeleton builds; EthLib is callable from Rust.

#### Phase 1 - Spec core (Dec 14 - Dec 20)
- [ ] pq-dc SSZ containers
- [ ] State transition: operations
- [ ] State transition: epoch processing
- [ ] Goldilocks fork choice
- [ ] Finality round processing

**Exit:** passes the pq-dc reference tests (L0).

#### Phase 2 - Running node (Dec 21 - Dec 27)
- [ ] Store
- [ ] Sync
- [ ] Engine API (Geth)
- [ ] Interim P2P (rust-libp2p)
- [ ] pq-dc enabled from genesis
- [ ] Local Kurtosis network of our own client

**Exit:** a multi-node network of our client runs on local Kurtosis and blocks advance.

#### Phase 3 - Validator and aggregation (Dec 28 - Dec 31)
- [ ] Head votes and finality votes
- [ ] Block proposals with `body.proof`
- [ ] XMSS leaf schedule and slashing protection (no leaf reuse)
- [ ] ERC-8517 key derivation and ERC-8519 keystores
- [ ] Aggregate-proof planning and proving
- [ ] Open spec parts are configurable (aggregation, aggregator selection, committee size)

**Exit (deadline goal):** a local pq-dc network keeps finalizing.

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
| SSZ hashing | Rust crate | ssz-asm (x86) | - |
| Hash / XMSS / VRF / KZG | - | EthLib | - |
| leanVM verify | Rust verifier | Rust verifier | - |
| leanVM prove | Rust prover | Rust prover | - |
| Fork choice | Rust | goldilocks-asm | - |
| Network | rust-libp2p | PQ-ready P2P | - |