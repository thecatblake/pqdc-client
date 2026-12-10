//! The pq-dc node: it keeps the fork choice store, performs the duties of the
//! validators it runs, gossips, syncs, drives the execution client and
//! persists what it accepts. Network, execution client and database are the
//! traits of their crates, so the node runs unchanged in one process with an
//! in-memory network or over libp2p against Geth.
//!
//! The node is single-threaded and does not read a clock: the caller passes
//! the time to [`Node::advance`].
//!
//! Signing goes through the [`Signer`] of [`Crypto`], verification through
//! its [`Xmss`] and [`AggregateVerifier`], and `body.proof` is built by its
//! [`Aggregator`]. **Interim:** VRF trees are the placeholders of
//! [`genesis`], and the proposer aggregates what it saw on gossip, since the
//! spec does not select aggregators yet.

pub mod finality;
pub mod genesis;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use std::rc::Rc;

use pqdc_crypto::{AggregateVerifier, Aggregator, InsecureAcceptAll, MerkleVrf, Signer, Xmss};
use pqdc_engine::{Engine, ForkchoiceState, PayloadAttributes};
use pqdc_fork_choice::{ForkChoiceNode, Store};
use pqdc_network::{Event, Network, PeerId, RequestId, Validation};
use pqdc_ssz::{ByteList, FixedBytes, List, ProgressiveBitList, ProgressiveList, Ssz, Vector};
use pqdc_state_transition::{
    block::process_block,
    helpers::*,
    operations::{get_attestation_statements, get_head_vote_statement, process_attestation, process_head_vote},
    process_slots, Context,
};
use pqdc_store::{Database, Table};
use pqdc_types::{constants::*, preset::*, *};

pub const TOPIC_BLOCK: &str = "beacon_block";
pub const TOPIC_ENVELOPE: &str = "execution_payload";
pub const TOPIC_HEAD_VOTE: &str = "head_vote";
pub const TOPIC_PTC: &str = "payload_attestation_message";
/// `ATTESTATION_SUBNET_COUNT_PQ`
pub const ATTESTATION_SUBNET_COUNT_PQ: u64 = 16;

/// The name under which a key's finality signing record is kept.
const FINALITY_RECORD: &str = "finality";

/// The topic of finality attestations of `compute_subnet_for_attestation`'s subnet.
pub fn attestation_topic(subnet: u64) -> String {
    format!("attestation_{subnet}")
}
/// Blocks and envelopes of a slot range, oldest first. Interim: not the
/// `BeaconBlocksByRange` of the spec, which serves blocks only.
pub const PROTOCOL_RANGE: &str = "/pqdc/blocks_and_envelopes_by_range/1";

const CHUNK_BLOCK: u8 = 0;
const CHUNK_ENVELOPE: u8 = 1;
/// Slots per range request.
const RANGE_SLOTS: u64 = 32;
/// Messages kept while the block they depend on is missing.
const MAX_PENDING: usize = 512;

pub type Error = Box<dyn std::error::Error>;
pub type Result<T = (), E = Error> = core::result::Result<T, E>;

/// What a node is told at start.
pub struct Options {
    pub config: Config,
    pub genesis: genesis::GenesisParams,
    /// Signature verification, proofs, and the keys of the validators this node runs.
    pub crypto: Crypto,
    pub fee_recipient: ExecutionAddress,
    pub target_gas_limit: u64,
    /// Print one line per block, payload and sync step.
    pub verbose: bool,
}

/// How signatures are made, proved and checked.
pub struct Crypto {
    pub xmss: Box<dyn Xmss>,
    pub aggregates: Box<dyn AggregateVerifier>,
    /// Builds `body.proof` from the signatures behind a block's aggregates.
    pub aggregator: Box<dyn Aggregator>,
    pub signer: Box<dyn Signer>,
}

impl Crypto {
    /// Stub signatures and no verification, with the keys `keys` of
    /// [`genesis::stub_validators`]: for tests of everything but cryptography.
    pub fn insecure(keys: impl IntoIterator<Item = u64>) -> Self {
        Self {
            xmss: Box::new(InsecureAcceptAll),
            aggregates: Box::new(InsecureAcceptAll),
            aggregator: Box::new(InsecureAcceptAll),
            signer: Box::new(genesis::StubSigner::new(keys)),
        }
    }
}

/// What does not change while the node runs.
struct Env {
    config: Config,
    crypto: Crypto,
}

impl Env {
    fn context(&self) -> Context<'_> {
        Context {
            config: &self.config,
            xmss: &*self.crypto.xmss,
            vrf: &MerkleVrf::SHA2,
            aggregates: &*self.crypto.aggregates,
        }
    }
}

/// Counters, for logs and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub blocks_proposed: u64,
    pub blocks_imported: u64,
    pub payloads_imported: u64,
    pub head_votes_sent: u64,
    pub attestations_sent: u64,
    /// Signatures of finality attestations in the blocks this node proposed.
    pub attestations_included: u64,
    pub ptc_messages_sent: u64,
    pub range_requests_sent: u64,
    pub rejected: u64,
    pub duty_errors: u64,
}

/// A range request in flight.
struct Sync {
    request: RequestId,
    peer: PeerId,
    start: Slot,
    /// A block of this request had no known parent.
    orphan: bool,
}

pub struct Node<N: Network, E: Engine> {
    env: Rc<Env>,
    store: Store,
    network: N,
    engine: E,
    db: Box<dyn Database>,
    /// Public key by validator index, for the validators this node runs.
    keys: HashMap<ValidatorIndex, [u8; 32]>,
    /// Finality attestations seen and not yet on chain, by attester and round.
    attestations: BTreeMap<(Round, ValidatorIndex), SingleAttestation>,
    fee_recipient: ExecutionAddress,
    target_gas_limit: u64,
    verbose: bool,
    /// The last time [`Node::advance`] reached.
    time_ms: u64,
    /// The envelope of the block this node proposed, until it is revealed.
    unrevealed: Option<SignedExecutionPayloadEnvelope>,
    /// Gossip and sync chunks whose block is not known yet.
    pending: VecDeque<(u8, Vec<u8>)>,
    /// What the execution client was last told.
    execution_forkchoice: ForkchoiceState,
    sync: Option<Sync>,
    /// The slot in which the node started.
    start_slot: Slot,
    /// Slots begun since the start with a peer connected and no sync in flight.
    settled_slots: u64,
    /// The highest slot of a block this node holds.
    latest_block_slot: Slot,
    stats: Stats,
}

/// For how many rounds after its own a finality attestation is kept for inclusion.
const ATTESTATION_INCLUSION_ROUNDS: u64 = 2;

/// The signatures behind the aggregates of a block: for each statement, the
/// signatures of its public keys in order.
type Signatures = Vec<Vec<Vec<u8>>>;

/// For how many slots with peers and nothing left to sync a node that sees
/// no head votes stands by instead of acting on the fork choice root.
const STARTUP_GRACE_SLOTS: u64 = 2;
/// The same for a node that finds no peer at all.
const STARTUP_GRACE_SLOTS_ALONE: u64 = 2 * SLOTS_PER_EPOCH;

fn slot_key(slot: Slot, root: &Root) -> Vec<u8> {
    [&slot.to_be_bytes()[..], &root.0].concat()
}

/// Whether a block or envelope may become valid once more of the chain is known.
fn is_early(error: &pqdc_state_transition::Error) -> bool {
    matches!(
        error,
        pqdc_state_transition::Error::Invalid(
            "on_block: unknown parent"
                | "on_block: parent payload not verified"
                | "on_block: block from the future"
                | "on_execution_payload_envelope: unknown block"
        )
    )
}

impl<N: Network, E: Engine> Node<N, E> {
    /// Start a node at `now_ms` (milliseconds since the Unix epoch), replaying
    /// the blocks and payloads that `db` holds.
    pub fn new(options: Options, mut network: N, engine: E, db: Box<dyn Database>, now_ms: u64) -> Result<Self> {
        let env = Rc::new(Env { config: options.config, crypto: options.crypto });
        let state = genesis::genesis_state(&env.config, &options.genesis)?;
        let anchor = genesis::genesis_block(&state);
        let mut store = pqdc_fork_choice::get_forkchoice_store(&env.context(), &state, &anchor)?;
        if now_ms > store.time_ms {
            store.on_tick(&env.context(), now_ms)?;
        }
        for topic in [TOPIC_BLOCK, TOPIC_ENVELOPE, TOPIC_HEAD_VOTE, TOPIC_PTC] {
            network.subscribe(topic);
        }
        for subnet in 0..ATTESTATION_SUBNET_COUNT_PQ {
            network.subscribe(&attestation_topic(subnet));
        }
        let held: std::collections::HashSet<[u8; 32]> = env.crypto.signer.public_keys().into_iter().collect();
        let keys = (0u64..)
            .zip(state.validators.iter())
            .filter(|(_, validator)| held.contains(&validator.pubkey.0))
            .map(|(index, validator)| (index, validator.pubkey.0))
            .collect();
        network.serve(PROTOCOL_RANGE);
        let mut node = Self {
            keys,
            attestations: BTreeMap::new(),
            // Grid times up to `now_ms` are in the past: no duties for them.
            time_ms: now_ms.max(store.genesis_time_ms.saturating_sub(1)),
            env,
            store,
            network,
            engine,
            db,
            fee_recipient: options.fee_recipient,
            target_gas_limit: options.target_gas_limit,
            verbose: options.verbose,
            unrevealed: None,
            pending: VecDeque::new(),
            execution_forkchoice: ForkchoiceState::default(),
            sync: None,
            start_slot: 0,
            settled_slots: 0,
            latest_block_slot: 0,
            stats: Stats::default(),
        };
        node.start_slot = node.store.get_current_slot(&node.env.context())?;
        node.replay()?;
        Ok(node)
    }

    /// Import what the database holds, in slot order.
    fn replay(&mut self) -> Result {
        let all = (vec![0u8; 40], vec![0xffu8; 40]);
        let blocks = self.db.range(Table::Blocks, &all.0, &all.1)?;
        let count = blocks.len();
        let before = self.stats.blocks_imported;
        for (key, block) in blocks {
            self.import(CHUNK_BLOCK, &block, false);
            if let Some(envelope) = self.db.get(Table::Envelopes, &key)? {
                self.import(CHUNK_ENVELOPE, &envelope, false);
            }
        }
        if count > 0 {
            let imported = self.stats.blocks_imported - before;
            self.log(format_args!("replayed {imported} of {count} blocks from the database"));
            self.update_execution_forkchoice();
        }
        Ok(())
    }

    fn log(&self, message: std::fmt::Arguments) {
        if self.verbose {
            let slot = self.store.get_current_slot(&self.env.context()).unwrap_or(0);
            eprintln!("[slot {slot}] {message}");
        }
    }

    // -----------------------------------------------------------------------
    // Queries
    // -----------------------------------------------------------------------

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn engine(&self) -> &E {
        &self.engine
    }

    pub fn network(&mut self) -> &mut N {
        &mut self.network
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The head of the fork choice, with the slot of its block.
    pub fn head(&self) -> Result<(ForkChoiceNode, Slot)> {
        let head = self.store.get_head(&self.env.context())?;
        Ok((head, self.store.block(&head.root)?.slot))
    }

    /// Whether the fork choice names its root as head only because this node
    /// has just started: it knows later blocks, but not yet the head votes
    /// that choose among them. The head walk of the spec starts from the
    /// deepest locked node or the fork choice root and follows votes, so a
    /// store filled by replay or sync reports the root until the votes of a
    /// slot arrive. Acting on that would propose and vote against the chain,
    /// and would move the execution client back. After a grace period (a few
    /// slots with peers and nothing left to sync, or two epochs alone) the node
    /// follows the fork choice whatever it says.
    fn is_catching_up(&self, head: ForkChoiceNode) -> bool {
        let current_slot = self.store.get_current_slot(&self.env.context()).unwrap_or(0);
        self.store.blocks.len() > 1
            && self.settled_slots <= STARTUP_GRACE_SLOTS
            && current_slot <= self.start_slot + STARTUP_GRACE_SLOTS_ALONE
            // The root of the head walk: the justified or the finalized block
            && self.store.get_fg_frame().is_ok_and(|frame| head.root == frame.forkchoice_root.root)
    }

    // -----------------------------------------------------------------------
    // Time and duties
    // -----------------------------------------------------------------------

    /// The offsets into a slot at which the store must be ticked, in order.
    fn grid(&self) -> Vec<u64> {
        let part = |basis_points: u64| self.env.config.slot_duration_ms * basis_points / 10_000;
        let head_vote_due = part(self.env.config.head_vote_due_bps);
        let payload_due = part(self.env.config.payload_due_bps);
        let offsets = BTreeSet::from([
            0,
            head_vote_due,
            self.reveal_offset(),
            payload_due,
            part(self.env.config.support_cutoff_bps),
            part(self.env.config.view_freeze_bps),
            part(self.env.config.payload_attestation_due_bps),
        ]);
        offsets.into_iter().collect()
    }

    /// When a proposer reveals its payload: halfway between the head vote
    /// deadline and the payload deadline.
    fn reveal_offset(&self) -> u64 {
        let part = |basis_points: u64| self.env.config.slot_duration_ms * basis_points / 10_000;
        (part(self.env.config.head_vote_due_bps) + part(self.env.config.payload_due_bps)) / 2
    }

    /// The first grid time after `time_ms`.
    pub fn next_grid_time(&self, time_ms: u64) -> u64 {
        let genesis = self.store.genesis_time_ms;
        if time_ms < genesis {
            return genesis;
        }
        let slot_ms = self.env.config.slot_duration_ms;
        let slot_start = genesis + (time_ms - genesis) / slot_ms * slot_ms;
        let into_slot = time_ms - slot_start;
        match self.grid().into_iter().find(|offset| *offset > into_slot) {
            Some(offset) => slot_start + offset,
            None => slot_start + slot_ms,
        }
    }

    /// Move to `now_ms`: tick the store through every grid time on the way,
    /// perform the duties that are due, and handle what the network delivered.
    pub fn advance(&mut self, now_ms: u64) {
        let env = self.env.clone();
        let ctx = env.context();
        // A duty this late is skipped: the node was not running at its time.
        let tolerance_ms = env.config.slot_duration_ms / 8;
        loop {
            let grid_time = self.next_grid_time(self.time_ms);
            if grid_time > now_ms {
                break;
            }
            self.time_ms = grid_time;
            if let Err(error) = self.store.on_tick(&ctx, grid_time) {
                self.log(format_args!("tick failed: {error}"));
                continue;
            }
            if grid_time + tolerance_ms >= now_ms {
                self.duties(grid_time);
            }
        }
        if now_ms > self.store.time_ms {
            let _ = self.store.on_tick(&ctx, now_ms);
            self.time_ms = now_ms;
        }
        self.handle_network();
    }

    fn duties(&mut self, grid_time: u64) {
        let slot_ms = self.env.config.slot_duration_ms;
        let elapsed = grid_time - self.store.genesis_time_ms;
        let (slot, offset) = (elapsed / slot_ms, elapsed % slot_ms);
        let part = |basis_points: u64| slot_ms * basis_points / 10_000;
        let mut results = Vec::new();
        if offset == 0 && slot > GENESIS_SLOT {
            if self.sync.is_none() && !self.network.peers().is_empty() {
                self.settled_slots += 1;
            }
            self.retry_pending();
            results.push(("propose", self.propose(slot)));
        }
        if offset == part(self.env.config.head_vote_due_bps) {
            results.push(("head vote", self.vote_head(slot)));
        }
        if offset == self.reveal_offset() {
            results.push(("reveal", self.reveal()));
        }
        if offset == part(self.env.config.payload_attestation_due_bps) {
            results.push(("payload attestation", self.attest_payload(slot)));
            // The spec leaves the deadline of finality attestations open. The
            // source is observed after the support cutoff: this is the next
            // time on the grid.
            results.push(("finality attestation", self.attest(slot)));
        }
        for (duty, result) in results {
            if let Err(error) = result {
                self.stats.duty_errors += 1;
                self.log(format_args!("{duty} failed: {error}"));
            }
        }
        self.update_execution_forkchoice();
    }

    /// The execution block that `node` stands for.
    fn execution_hash(&self, node: ForkChoiceNode) -> Result<Hash32> {
        let bid = &self.store.block(&node.root)?.body.signed_execution_payload_bid.message;
        Ok(if node.payload_status == PAYLOAD_STATUS_FULL { bid.block_hash } else { bid.parent_block_hash })
    }

    fn execution_forkchoice(&self) -> Result<ForkchoiceState> {
        let ctx = self.env.context();
        let finalized =
            ForkChoiceNode { root: self.store.finalized_checkpoint.root, payload_status: PAYLOAD_STATUS_EMPTY };
        Ok(ForkchoiceState {
            head_block_hash: self.execution_hash(self.store.get_head(&ctx)?)?,
            safe_block_hash: self.store.get_confirmed_execution_block_hash(&ctx)?,
            finalized_block_hash: self.execution_hash(finalized)?,
        })
    }

    /// Tell the execution client the head, if it changed.
    fn update_execution_forkchoice(&mut self) {
        let Ok(forkchoice) = self.execution_forkchoice() else { return };
        let is_catching_up = self.store.get_head(&self.env.context()).is_ok_and(|head| self.is_catching_up(head));
        if forkchoice == self.execution_forkchoice || is_catching_up {
            return;
        }
        match self.engine.forkchoice_updated(&forkchoice, None) {
            Ok(_) => self.execution_forkchoice = forkchoice,
            Err(error) => self.log(format_args!("execution head not updated: {error}")),
        }
    }

    /// The head votes among `messages` that a block on `state` can include,
    /// with their support bits.
    fn head_votes_for_block(
        &self,
        state: &BeaconState,
        messages: &[HeadVoteMessage],
        support_indices: &[usize],
    ) -> (Vec<HeadVote>, Vec<HeadVoteSupportBits>, Signatures) {
        let ctx = self.env.context();
        // Voters by vote, in order of first appearance; a voter supports if
        // its message does.
        let mut groups: Vec<(HeadVoteData, BTreeMap<ValidatorIndex, (bool, &HeadVoteMessage)>)> = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let position = match groups.iter().position(|(data, _)| *data == message.data) {
                Some(position) => position,
                None => {
                    groups.push((message.data.clone(), BTreeMap::new()));
                    groups.len() - 1
                }
            };
            groups[position].1.insert(message.validator_index, (support_indices.contains(&index), message));
        }
        let (mut votes, mut supports, mut signatures) = (Vec::new(), Vec::new(), Vec::new());
        for (data, voters) in groups {
            if votes.len() as u64 == MAX_HEAD_VOTES {
                break;
            }
            let Ok(committee) = get_head_vote_committee(&ctx, state, data.slot) else { continue };
            let members: Vec<ValidatorIndex> =
                voters.keys().copied().filter(|voter| committee.contains(voter)).collect();
            let Ok(voter_indices) = List::new(members.clone()) else { continue };
            if members.is_empty() {
                continue;
            }
            let is_previous_slot = data.slot + 1 == state.slot;
            let support =
                ProgressiveBitList::new(members.iter().map(|voter| voters[voter].0 && is_previous_slot).collect());
            let vote = HeadVote { voter_indices, data };
            // Leave out what `process_head_vote` would reject
            if process_head_vote(&ctx, &mut state.clone(), &vote, &support).is_ok() {
                votes.push(vote);
                supports.push(support);
                signatures.push(members.iter().map(|voter| voters[voter].1.signature.0.to_vec()).collect());
            }
        }
        (votes, supports, signatures)
    }

    /// Sign `signing_root` at `leaf_index` with the key of our validator
    /// `validator_index`.
    fn sign(&self, validator_index: ValidatorIndex, leaf_index: u64, signing_root: Root) -> Result<XMSSSignature> {
        let pubkey = self.keys.get(&validator_index).ok_or("not a validator of this node")?;
        let signature = self.env.crypto.signer.sign(pubkey, leaf_index, &signing_root.0)?;
        Ok(FixedBytes(signature.try_into().map_err(|_| "the signer returned a signature of the wrong size")?))
    }

    /// The finality attestations a block on `state`, whose parent is
    /// `parent_root`, can include: those seen and not yet on its chain,
    /// aggregated by round and data. The spec does not select aggregators
    /// yet, so the proposer aggregates.
    fn attestations_for_block(&self, state: &BeaconState, parent_root: Root) -> (Vec<Attestation>, Vec<Signatures>) {
        let current_round = get_current_round(state);
        let Some(first_round) = self.attestations.keys().map(|(round, _)| *round).next() else {
            return Default::default();
        };
        // What the chain of the parent already holds
        let mut included: BTreeSet<(Round, ValidatorIndex)> = BTreeSet::new();
        let mut root = parent_root;
        while let Ok(block) = self.store.block(&root) {
            if block.slot < compute_start_slot_at_round(first_round) || block.slot == GENESIS_SLOT {
                break;
            }
            for attestation in block.body.attestations.iter() {
                for index in get_attesting_indices(state, attestation).unwrap_or_default() {
                    included.insert((attestation.round, index));
                }
            }
            root = block.parent_root;
        }
        // Signatures by round and data, then by committee and attester
        type Group<'a> = BTreeMap<CommitteeIndex, BTreeMap<ValidatorIndex, &'a SingleAttestation>>;
        let mut groups: Vec<((Round, &AttestationData), Group)> = Vec::new();
        for (key, single) in &self.attestations {
            if included.contains(key) || single.round > current_round {
                continue;
            }
            let group = (single.round, &single.data);
            let position = match groups.iter().position(|(existing, _)| *existing == group) {
                Some(position) => position,
                None => {
                    groups.push((group, BTreeMap::new()));
                    groups.len() - 1
                }
            };
            groups[position].1.entry(single.committee_index).or_default().insert(single.attester_index, single);
        }
        let (mut attestations, mut signatures) = (Vec::new(), Vec::new());
        let mut draft = state.clone();
        for ((round, data), committees) in groups {
            if attestations.len() as u64 == MAX_ATTESTATIONS_PQ {
                break;
            }
            let epoch = compute_epoch_at_round(round);
            let mut committee_bits = vec![false; ATTESTATION_COMMITTEES_PER_ROUND as usize];
            let (mut aggregation_bits, mut by_committee) = (Vec::new(), Vec::new());
            for (committee_index, attesters) in &committees {
                let members = get_attestation_committee(state, epoch, *committee_index);
                if (aggregation_bits.len() + members.len()) as u64 > MAX_VALIDATORS_PER_AGGREGATE {
                    break;
                }
                let present: Vec<&SingleAttestation> =
                    members.iter().filter_map(|member| attesters.get(member).copied()).collect();
                if present.is_empty() {
                    continue;
                }
                committee_bits[*committee_index as usize] = true;
                aggregation_bits.extend(members.iter().map(|member| attesters.contains_key(member)));
                by_committee.push(present.iter().map(|single| single.signature.0.to_vec()).collect());
            }
            let Ok(committee_bits) = pqdc_ssz::BitVector::new(committee_bits) else { continue };
            let attestation = Attestation {
                aggregation_bits: ProgressiveBitList::new(aggregation_bits),
                data: data.clone(),
                committee_bits,
                round,
            };
            // Leave out what `process_attestation` would reject
            if !by_committee.is_empty() && process_attestation(&mut draft, &attestation).is_ok() {
                attestations.push(attestation);
                signatures.push(by_committee);
            }
        }
        (attestations, signatures)
    }

    /// `body.proof` for `attestations` and `head_votes`, in the order of the
    /// body. The proposer holds every signature, so it proves all statements
    /// at once instead of proving each aggregate and merging the proofs as a
    /// node would that received them ready-made: the proof says the same.
    fn prove_body(
        &self,
        state: &BeaconState,
        attestations: (&[Attestation], &[Signatures]),
        head_votes: (&[HeadVote], &Signatures),
    ) -> Result<AttestationProof> {
        let ctx = self.env.context();
        let (mut statements, mut signatures) = (Vec::new(), Vec::new());
        for (attestation, by_committee) in attestations.0.iter().zip(attestations.1) {
            statements.extend(get_attestation_statements(&ctx, state, attestation)?);
            signatures.extend(by_committee.iter().cloned());
        }
        for (vote, by_voter) in head_votes.0.iter().zip(head_votes.1) {
            statements.push(get_head_vote_statement(&ctx, state, vote)?);
            signatures.push(by_voter.clone());
        }
        Ok(ByteList::new(self.env.crypto.aggregator.prove(&statements, &signatures)?)?)
    }

    /// Propose the block of `slot`, if one of our validators is its proposer.
    fn propose(&mut self, slot: Slot) -> Result {
        let env = self.env.clone();
        let ctx = env.context();
        let (head, messages, support_indices) = self.store.get_ac_proposal(&ctx)?;
        if self.is_catching_up(head) {
            return Ok(());
        }
        let parent_full = self.store.should_build_on_full(head, slot)?;
        let mut state = self.store.block_state(&head.root)?.clone();
        if state.slot >= slot {
            // The block of this slot is already here: this node is a moment
            // late, and it is not the proposer.
            return Ok(());
        }
        process_slots(&ctx, &mut state, slot)?;
        let proposer_index = get_beacon_proposer_index(&state);
        let Some(key) = self.keys.get(&proposer_index).copied() else { return Ok(()) };

        let parent_root = state.latest_block_header.hash_tree_root();
        let (parent_block_hash, parent_execution_requests) = if parent_full {
            let envelope = self.store.payloads.get(&head.root).ok_or("the parent's payload is not known")?;
            (state.latest_execution_payload_bid.block_hash, envelope.execution_requests.clone())
        } else {
            (state.latest_block_hash, ExecutionRequests::default())
        };
        let prev_randao = get_randao_mix(&state, get_current_epoch(&state));
        let mut bid = ExecutionPayloadBid {
            parent_block_hash,
            parent_block_root: parent_root,
            prev_randao,
            fee_recipient: self.fee_recipient,
            gas_limit: self.target_gas_limit,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot,
            execution_requests_root: ExecutionRequests::default().hash_tree_root(),
            ..ExecutionPayloadBid::default()
        };
        let (head_votes, head_vote_support, head_vote_signatures) =
            self.head_votes_for_block(&state, &messages, &support_indices);
        let (attestations, attestation_signatures) = self.attestations_for_block(&state, head.root);
        let proof =
            self.prove_body(&state, (&attestations, &attestation_signatures), (&head_votes, &head_vote_signatures))?;
        let attestations_included: usize = attestation_signatures.iter().flatten().map(Vec::len).sum();
        let vrf_proof = env.crypto.signer.vrf_proof(&key, slot)?;
        let randao_reveal = Vector::new(vrf_proof.into_iter().map(FixedBytes).collect())?;
        let mut block = BeaconBlock {
            slot,
            proposer_index,
            parent_root,
            state_root: Root::ZERO,
            body: BeaconBlockBody {
                randao_reveal,
                eth1_data: state.eth1_data.clone(),
                parent_execution_requests,
                attestations: ProgressiveList::new(attestations),
                head_votes: ProgressiveList::new(head_votes),
                head_vote_support: ProgressiveList::new(head_vote_support),
                proof,
                ..BeaconBlockBody::default()
            },
        };

        // A first pass with a placeholder bid tells which withdrawals the
        // payload must carry. Votes that are valid one by one may not be
        // valid together: then the block goes without them.
        block.body.signed_execution_payload_bid.message = bid.clone();
        let mut draft = state.clone();
        let mut attestations_included = attestations_included;
        if let Err(error) = process_block(&ctx, &mut draft, &block) {
            self.log(format_args!("proposing without votes: {error}"));
            block.body.attestations = ProgressiveList::default();
            block.body.head_votes = ProgressiveList::default();
            block.body.head_vote_support = ProgressiveList::default();
            block.body.proof = self.prove_body(&state, (&[], &[]), (&[], &Vec::new()))?;
            attestations_included = 0;
            draft = state.clone();
            process_block(&ctx, &mut draft, &block)?;
        }

        // Have the execution client build the payload on the parent.
        let attributes = PayloadAttributes {
            timestamp: compute_time_at_slot(&ctx, state.genesis_time, slot),
            prev_randao,
            suggested_fee_recipient: self.fee_recipient,
            withdrawals: draft.payload_expected_withdrawals.to_vec(),
            parent_beacon_block_root: parent_root,
            slot_number: slot,
            target_gas_limit: self.target_gas_limit,
        };
        let mut forkchoice = self.execution_forkchoice()?;
        forkchoice.head_block_hash = parent_block_hash;
        let payload_id = self
            .engine
            .forkchoice_updated(&forkchoice, Some(&attributes))?
            .ok_or("the execution client did not start a payload")?;
        self.execution_forkchoice = forkchoice;
        let built = self.engine.get_payload(payload_id)?;

        bid.block_hash = built.payload.block_hash;
        bid.fee_recipient = built.payload.fee_recipient;
        bid.gas_limit = built.payload.gas_limit;
        bid.blob_kzg_commitments = ProgressiveList::new(built.blob_kzg_commitments);
        bid.execution_requests_root = built.execution_requests.hash_tree_root();
        block.body.signed_execution_payload_bid.message = bid;
        let mut post = state.clone();
        process_block(&ctx, &mut post, &block)?;
        block.state_root = post.hash_tree_root();
        let block_root = block.hash_tree_root();
        let signature = self.sign(
            proposer_index,
            compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER),
            compute_signing_root(&block, get_domain(&ctx, &state, DOMAIN_BEACON_PROPOSER, None)),
        )?;
        let signed_block = SignedBeaconBlock { message: block, signature };
        let envelope = ExecutionPayloadEnvelope {
            payload: built.payload,
            execution_requests: built.execution_requests,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: block_root,
            parent_beacon_block_root: parent_root,
        };
        let signature = self.sign(
            proposer_index,
            compute_xmss_leaf_index(slot, LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE),
            compute_signing_root(&envelope, get_domain(&ctx, &post, DOMAIN_BEACON_BUILDER, None)),
        )?;
        let envelope = SignedExecutionPayloadEnvelope { message: envelope, signature };

        self.store.on_block(&ctx, &signed_block)?;
        let bytes = signed_block.to_ssz_bytes();
        self.db.put(Table::Blocks, &slot_key(slot, &block_root), &bytes)?;
        self.stats.blocks_proposed += 1;
        self.stats.blocks_imported += 1;
        self.stats.attestations_included += attestations_included as u64;
        self.latest_block_slot = self.latest_block_slot.max(slot);
        self.log(format_args!(
            "proposed block {block_root} on {} parent, {attestations_included} finality votes, {} head votes",
            if parent_full { "full" } else { "empty" },
            signed_block.message.body.head_votes.iter().map(|vote| vote.voter_indices.len()).sum::<usize>(),
        ));
        self.unrevealed = Some(envelope);
        let _ = self.network.publish(TOPIC_BLOCK, bytes);
        Ok(())
    }

    /// Reveal the payload of the block this node proposed.
    fn reveal(&mut self) -> Result {
        let Some(envelope) = self.unrevealed.take() else { return Ok(()) };
        let bytes = envelope.to_ssz_bytes();
        match self.import_envelope(&envelope, &bytes) {
            Ok(_) => {
                let _ = self.network.publish(TOPIC_ENVELOPE, bytes);
                Ok(())
            }
            Err(error) => Err(format!("own payload not accepted: {error}").into()),
        }
    }

    /// Cast the head votes of our validators on the committee of `slot`.
    fn vote_head(&mut self, slot: Slot) -> Result {
        let env = self.env.clone();
        let ctx = env.context();
        let head = self.store.get_ac_vote_head(&ctx)?;
        if self.is_catching_up(head) {
            return Ok(());
        }
        let head_root = self.store.get_head(&ctx)?.root;
        let (committee, domain): (BTreeSet<ValidatorIndex>, _) = {
            let state = self.store.get_pulled_up_state(&ctx, &head_root)?;
            (
                get_head_vote_committee(&ctx, &state, slot)?.iter().copied().collect(),
                get_domain(&ctx, &state, DOMAIN_HEAD_VOTE, Some(compute_epoch_at_slot(slot))),
            )
        };
        // A vote for the block of its own slot leaves the payload open
        let payload_status =
            if self.store.block(&head.root)?.slot == slot { PAYLOAD_STATUS_PENDING } else { head.payload_status };
        let leaf_index = compute_xmss_leaf_index(slot, LEAF_OFFSET_HEAD_VOTE);
        let data = HeadVoteData { slot, beacon_block_root: head.root, payload_status };
        let signing_root = compute_signing_root(&data, domain);
        let mut result = Ok(());
        for validator_index in committee.into_iter().filter(|index| self.keys.contains_key(index)) {
            let signature = match self.sign(validator_index, leaf_index, signing_root) {
                Ok(signature) => signature,
                Err(error) => {
                    result = Err(error);
                    continue;
                }
            };
            let message = HeadVoteMessage { validator_index, data: data.clone(), signature };
            self.store.on_head_vote_message(&ctx, &message)?;
            self.stats.head_votes_sent += 1;
            let _ = self.network.publish(TOPIC_HEAD_VOTE, message.to_ssz_bytes());
        }
        result
    }

    /// Attest to the payload of the block of `slot`, for our validators on
    /// its payload timeliness committee.
    fn attest_payload(&mut self, slot: Slot) -> Result {
        let env = self.env.clone();
        let ctx = env.context();
        let block_root = self.store.get_head(&ctx)?.root;
        let state = self.store.block_state(&block_root)?;
        if state.slot != slot {
            return Ok(());
        }
        let committee: BTreeSet<ValidatorIndex> = get_ptc(&ctx, state, slot)?.iter().copied().collect();
        let domain = get_domain(&ctx, state, DOMAIN_PTC_ATTESTER, Some(compute_epoch_at_slot(slot)));
        let is_present = self.store.is_payload_verified(&block_root);
        let leaf_index = compute_xmss_leaf_index(slot, LEAF_OFFSET_PTC_ATTESTER);
        let data = PayloadAttestationData {
            beacon_block_root: block_root,
            slot,
            payload_present: is_present,
            blob_data_available: is_present,
        };
        let signing_root = compute_signing_root(&data, domain);
        let mut result = Ok(());
        for validator_index in committee.into_iter().filter(|index| self.keys.contains_key(index)) {
            let signature = match self.sign(validator_index, leaf_index, signing_root) {
                Ok(signature) => signature,
                Err(error) => {
                    result = Err(error);
                    continue;
                }
            };
            let message = PayloadAttestationMessage { validator_index, data: data.clone(), signature };
            self.store.on_payload_attestation_message(&ctx, &message)?;
            self.stats.ptc_messages_sent += 1;
            let _ = self.network.publish(TOPIC_PTC, message.to_ssz_bytes());
        }
        result
    }

    /// Cast the finality attestations of our validators on the attestation
    /// committees of `slot` (`validator.md`, "Attesting").
    fn attest(&mut self, slot: Slot) -> Result {
        let env = self.env.clone();
        let ctx = env.context();
        let round = compute_round_at_slot(slot);
        self.attestations.retain(|(attested, _), _| attested + ATTESTATION_INCLUSION_ROUNDS > round);
        // Source and head come from the same observation.
        let (source, head) = self.store.get_ac_frame(&ctx)?;
        let Some(source) = source else { return Ok(()) };
        if self.is_catching_up(head) {
            return Ok(());
        }
        let source_state = self.store.block_state(&source.root)?;
        let head_state = self.store.block_state(&head.root)?;
        let mut target = source_state.target_checkpoint.clone();
        if target.root.is_zero() {
            target.root = source.root;
        }
        let justified = head_state.justified_checkpoint.clone();
        let finalized_height = head_state.finalized_checkpoint.height;
        let epoch = compute_epoch_at_round(round);
        let domain = get_domain(&ctx, head_state, DOMAIN_FINALITY_ATTESTER, Some(epoch));
        let leaf_index = compute_xmss_attestation_leaf_index(round);
        let duties: Vec<(CommitteeIndex, ValidatorIndex)> = (0..ATTESTATION_COMMITTEES_PER_ROUND)
            .filter(|index| compute_attestation_committee_slot(round, *index) == slot)
            .flat_map(|index| {
                get_attestation_committee(head_state, epoch, index).into_iter().map(move |member| (index, member))
            })
            .filter(|(_, member)| self.keys.contains_key(member))
            .collect();

        let signer = &env.crypto.signer;
        let mut result = Ok(());
        for (committee_index, attester_index) in duties {
            let pubkey = self.keys[&attester_index];
            let attest = || -> Result<Option<SingleAttestation>> {
                let mut record = match signer.load_record(&pubkey, FINALITY_RECORD)? {
                    Some(bytes) => finality::FinalitySigningRecord::from_bytes(&bytes)
                        .ok_or("the finality signing record is damaged")?,
                    None => Default::default(),
                };
                let Some(data) =
                    finality::get_finality_attestation_data(&record, &target, &justified, finalized_height)
                else {
                    return Ok(None);
                };
                // The record is persisted before the data is signed.
                finality::record_finality_attestation(&mut record, &data);
                signer.store_record(&pubkey, FINALITY_RECORD, &record.to_bytes())?;
                let signature = self.sign(attester_index, leaf_index, compute_signing_root(&data, domain))?;
                Ok(Some(SingleAttestation { committee_index, attester_index, data, signature, round }))
            };
            match attest() {
                Ok(Some(attestation)) => {
                    let subnet = committee_index % ATTESTATION_SUBNET_COUNT_PQ;
                    let _ = self.network.publish(&attestation_topic(subnet), attestation.to_ssz_bytes());
                    self.attestations.entry((round, attester_index)).or_insert(attestation);
                    self.stats.attestations_sent += 1;
                }
                Ok(None) => {}
                Err(error) => result = Err(error),
            }
        }
        result
    }

    /// Take a finality attestation from gossip into the pool the proposer
    /// aggregates from.
    fn on_attestation(&mut self, topic: &str, attestation: SingleAttestation) -> Validation {
        let env = self.env.clone();
        let ctx = env.context();
        let Ok(head) = self.store.get_head(&ctx) else { return Validation::Ignore };
        if self.is_catching_up(head) {
            return Validation::Ignore;
        }
        let Ok(state) = self.store.block_state(&head.root) else { return Validation::Ignore };
        let (round, index) = (attestation.round, attestation.committee_index);
        if index >= ATTESTATION_COMMITTEES_PER_ROUND || topic != attestation_topic(index % ATTESTATION_SUBNET_COUNT_PQ) {
            return Validation::Reject;
        }
        let current_round = self.store.get_current_slot(&ctx).map(compute_round_at_slot).unwrap_or(0);
        if round > current_round
            || round + ATTESTATION_INCLUSION_ROUNDS <= current_round
            || self.attestations.contains_key(&(round, attestation.attester_index))
        {
            return Validation::Ignore;
        }
        let epoch = compute_epoch_at_round(round);
        // The committee is that of our head state: on another fork it may differ.
        if !get_attestation_committee(state, epoch, index).contains(&attestation.attester_index) {
            return Validation::Ignore;
        }
        let Some(validator) = state.validators.get(attestation.attester_index as usize) else {
            return Validation::Reject;
        };
        let domain = get_domain(&ctx, state, DOMAIN_FINALITY_ATTESTER, Some(epoch));
        let signing_root = compute_signing_root(&attestation.data, domain);
        let leaf_index = compute_xmss_attestation_leaf_index(round);
        if !ctx.xmss.verify(&validator.pubkey.0, leaf_index, &signing_root.0, &attestation.signature.0) {
            return Validation::Reject;
        }
        self.attestations.insert((round, attestation.attester_index), attestation);
        Validation::Accept
    }

    // -----------------------------------------------------------------------
    // Importing
    // -----------------------------------------------------------------------

    fn import_block(&mut self, signed_block: &SignedBeaconBlock, bytes: &[u8]) -> pqdc_state_transition::Result<bool> {
        let block_root = signed_block.message.hash_tree_root();
        if self.store.blocks.contains(&block_root) {
            return Ok(false);
        }
        self.store.on_block(&self.env.context(), signed_block)?;
        if let Err(error) = self.db.put(Table::Blocks, &slot_key(signed_block.message.slot, &block_root), bytes) {
            self.log(format_args!("block not persisted: {error}"));
        }
        self.stats.blocks_imported += 1;
        self.latest_block_slot = self.latest_block_slot.max(signed_block.message.slot);
        self.log(format_args!("imported block {block_root} of slot {}", signed_block.message.slot));
        Ok(true)
    }

    fn import_envelope(
        &mut self,
        signed_envelope: &SignedExecutionPayloadEnvelope,
        bytes: &[u8],
    ) -> pqdc_state_transition::Result<bool> {
        let block_root = signed_envelope.message.beacon_block_root;
        if self.store.payloads.contains_key(&block_root) {
            return Ok(false);
        }
        self.store.on_execution_payload_envelope(&self.env.context(), signed_envelope, &self.engine)?;
        let slot = signed_envelope.message.payload.slot_number;
        if let Err(error) = self.db.put(Table::Envelopes, &slot_key(slot, &block_root), bytes) {
            self.log(format_args!("payload not persisted: {error}"));
        }
        self.stats.payloads_imported += 1;
        self.log(format_args!(
            "imported payload {} (execution block {}) of slot {slot}",
            signed_envelope.message.payload.block_hash, signed_envelope.message.payload.block_number
        ));
        Ok(true)
    }

    /// Import a block or an envelope. The result is how gossip should treat
    /// it; `Ok(true)` means it is new. With `keep_early`, what cannot be
    /// judged yet waits for the block it depends on.
    fn import(&mut self, kind: u8, bytes: &[u8], keep_early: bool) -> (Validation, bool) {
        let result = match kind {
            CHUNK_BLOCK => match SignedBeaconBlock::from_ssz_bytes(bytes) {
                Ok(block) => self.import_block(&block, bytes),
                Err(_) => return (Validation::Reject, false),
            },
            _ => match SignedExecutionPayloadEnvelope::from_ssz_bytes(bytes) {
                Ok(envelope) => self.import_envelope(&envelope, bytes),
                Err(_) => return (Validation::Reject, false),
            },
        };
        match result {
            Ok(true) => (Validation::Accept, true),
            Ok(false) => (Validation::Ignore, false),
            Err(error) if is_early(&error) => {
                if keep_early && self.pending.len() < MAX_PENDING {
                    self.pending.push_back((kind, bytes.to_vec()));
                }
                (Validation::Ignore, false)
            }
            Err(error) => {
                self.stats.rejected += 1;
                self.log(format_args!("rejected a {}: {error}", if kind == CHUNK_BLOCK { "block" } else { "payload" }));
                (Validation::Reject, false)
            }
        }
    }

    /// Try again what waited for a block, until nothing more is accepted.
    fn retry_pending(&mut self) {
        loop {
            let mut progress = false;
            for (kind, bytes) in std::mem::take(&mut self.pending) {
                progress |= self.import(kind, &bytes, true).1;
            }
            if !progress {
                break;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Network
    // -----------------------------------------------------------------------

    fn handle_network(&mut self) {
        let mut imported = false;
        while let Some(event) = self.network.poll() {
            match event {
                Event::PeerConnected(peer) => self.start_sync(peer, false),
                Event::PeerDisconnected(peer) => {
                    if self.sync.as_ref().is_some_and(|sync| sync.peer == peer) {
                        self.sync = None;
                    }
                }
                Event::Gossip { id, source, topic, data } => {
                    let validation = self.on_gossip(source, &topic, &data, &mut imported);
                    let _ = self.network.validate(id, validation);
                }
                Event::Request { id, protocol, data, .. } => self.serve_range(id, &protocol, &data),
                Event::Response { id, data, .. } => {
                    if self.sync.as_ref().is_some_and(|sync| sync.request == id) {
                        if let Some((kind, bytes)) = data.split_first() {
                            let before = self.pending.len();
                            imported |= self.import(*kind, bytes, true).1;
                            if *kind == CHUNK_BLOCK && self.pending.len() > before {
                                if let Some(sync) = self.sync.as_mut() {
                                    sync.orphan = true;
                                }
                            }
                        }
                    }
                }
                Event::ResponseEnd { id, .. } => self.on_range_end(id),
            }
            if imported {
                self.retry_pending();
            }
        }
        if imported {
            self.update_execution_forkchoice();
        }
    }

    fn on_gossip(&mut self, source: PeerId, topic: &str, data: &[u8], imported: &mut bool) -> Validation {
        let env = self.env.clone();
        let ctx = env.context();
        match topic {
            TOPIC_BLOCK | TOPIC_ENVELOPE => {
                let kind = if topic == TOPIC_BLOCK { CHUNK_BLOCK } else { CHUNK_ENVELOPE };
                let before = self.pending.len();
                let (validation, new) = self.import(kind, data, true);
                *imported |= new;
                if kind == CHUNK_BLOCK && self.pending.len() > before {
                    // A block we cannot connect: the sender knows its chain.
                    self.start_sync(source, false);
                }
                validation
            }
            // A vote that the store does not take is not a reason to blame
            // the sender: it may be late, early, or for a block we lack.
            TOPIC_HEAD_VOTE => match HeadVoteMessage::from_ssz_bytes(data) {
                // The store checks a vote against the state of its head. While
                // that is the fork choice root of a node catching up, the
                // state is the wrong one: it would record committees that the
                // chain's blocks then contradict. The votes that move the head
                // off the root come with the next block instead.
                Ok(_) if self.store.get_head(&ctx).is_ok_and(|head| self.is_catching_up(head)) => {
                    Validation::Ignore
                }
                Ok(message) => match self.store.on_head_vote_message(&ctx, &message) {
                    Ok(()) => Validation::Accept,
                    Err(_) => Validation::Ignore,
                },
                Err(_) => Validation::Reject,
            },
            TOPIC_PTC => match PayloadAttestationMessage::from_ssz_bytes(data) {
                Ok(message) => match self.store.on_payload_attestation_message(&ctx, &message) {
                    Ok(()) => Validation::Accept,
                    Err(_) => Validation::Ignore,
                },
                Err(_) => Validation::Reject,
            },
            topic if topic.starts_with("attestation_") => match SingleAttestation::from_ssz_bytes(data) {
                Ok(attestation) => self.on_attestation(topic, attestation),
                Err(_) => Validation::Reject,
            },
            _ => Validation::Ignore,
        }
    }

    // -----------------------------------------------------------------------
    // Sync
    // -----------------------------------------------------------------------

    /// Ask `peer` for the chain after our head, or from the first slot.
    fn start_sync(&mut self, peer: PeerId, from_genesis: bool) {
        if self.sync.is_some() {
            return;
        }
        // Step back an epoch: the peer's chain may leave ours below our last block.
        let start = if from_genesis { 1 } else { self.latest_block_slot.saturating_sub(SLOTS_PER_EPOCH) + 1 };
        self.request_range(peer, start);
    }

    fn request_range(&mut self, peer: PeerId, start: Slot) {
        let request = [start.to_le_bytes(), RANGE_SLOTS.to_le_bytes()].concat();
        if let Ok(id) = self.network.request(peer, PROTOCOL_RANGE, request) {
            self.stats.range_requests_sent += 1;
            self.log(format_args!("requesting slots {start}..{} from {peer:?}", start + RANGE_SLOTS));
            self.sync = Some(Sync { request: id, peer, start, orphan: false });
        }
    }

    fn on_range_end(&mut self, id: RequestId) {
        let Some(sync) = self.sync.take_if(|sync| sync.request == id) else { return };
        self.retry_pending();
        let current_slot = self.store.get_current_slot(&self.env.context()).unwrap_or(0);
        let is_stuck = sync.orphan && !self.pending.is_empty();
        if is_stuck && sync.start > 1 {
            // The peer's chain forks from ours before the range: start over.
            self.request_range(sync.peer, 1);
        } else if sync.start + RANGE_SLOTS <= current_slot {
            self.request_range(sync.peer, sync.start + RANGE_SLOTS);
        } else {
            self.log(format_args!("sync with {:?} done", sync.peer));
            self.update_execution_forkchoice();
        }
    }

    /// Answer a range request from the database.
    fn serve_range(&mut self, id: RequestId, protocol: &str, data: &[u8]) {
        let request = (protocol == PROTOCOL_RANGE && data.len() == 16).then(|| {
            let number = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"));
            (number(0), number(8).min(RANGE_SLOTS))
        });
        let Some((start, count)) = request else {
            let _ = self.network.finish_response(id, Err(pqdc_network::Error::UnsupportedProtocol));
            return;
        };
        let end = start.saturating_add(count);
        let blocks = self
            .db
            .range(Table::Blocks, &slot_key(start, &Root::ZERO), &slot_key(end, &Root::ZERO))
            .unwrap_or_default();
        for (key, block) in blocks {
            let _ = self.network.respond(id, [&[CHUNK_BLOCK][..], &block].concat());
            if let Ok(Some(envelope)) = self.db.get(Table::Envelopes, &key) {
                let _ = self.network.respond(id, [&[CHUNK_ENVELOPE][..], &envelope].concat());
            }
        }
        let _ = self.network.finish_response(id, Ok(()));
    }
}

/// Parse `a..b` or a single number into key numbers.
pub fn parse_key_range(text: &str) -> Option<Vec<u64>> {
    match text.split_once("..") {
        Some((start, end)) => Some((start.parse().ok()?..end.parse().ok()?).collect()),
        None if text.is_empty() => Some(Vec::new()),
        None => Some(vec![text.parse().ok()?]),
    }
}

/// The zero address with a marker, for networks that do not care who is paid.
pub fn default_fee_recipient() -> ExecutionAddress {
    let mut address = [0u8; 20];
    address[19] = 0x01;
    FixedBytes(address)
}
