//! The Goldilocks fork choice of pq-dc (EIP-8453).
//!
//! A port of `specs/_features/pq/fork-choice.md` (and the Gloas fork choice
//! it builds on) at `consensus-specs@bde2349e`. Function names follow the
//! spec. Where the spec `assert`s or indexes a missing key, these functions
//! return an error and the message that caused it must be dropped or queued.
//!
//! Two deliberate differences from the Python reference, neither observable
//! where the reference is deterministic:
//!
//! * `is_fg_contest` is computed once per frame instead of once per block.
//! * `get_deepest_node` breaks ties between nodes of the same depth by root
//!   and payload status; the reference breaks them by `set` iteration order.

mod store;
mod views;

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};

use pqdc_state_transition::{
    self as st, compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
    compute_xmss_leaf_index, ensure, get_current_epoch, get_domain, get_head_vote_committee,
    get_ptc, seconds_to_milliseconds, validator, Context, Error, ExecutionEngine, Result,
};
use pqdc_types::constants::*;
use pqdc_types::preset::*;
use pqdc_types::*;

pub use store::{BlockTree, ForkChoiceNode, Store};
pub use views::{ACVote, View};

/// The fork choice as the rest of the client sees it.
pub trait ForkChoice {
    fn on_tick(&mut self, ctx: &Context, time_ms: u64) -> Result;
    fn on_block(&mut self, ctx: &Context, signed_block: &SignedBeaconBlock) -> Result;
    fn on_execution_payload_envelope(
        &mut self,
        ctx: &Context,
        signed_envelope: &SignedExecutionPayloadEnvelope,
        execution_engine: &dyn ExecutionEngine,
    ) -> Result;
    fn on_payload_attestation_message(
        &mut self,
        ctx: &Context,
        message: &PayloadAttestationMessage,
    ) -> Result;
    fn on_head_vote_message(&mut self, ctx: &Context, message: &HeadVoteMessage) -> Result;
    fn head(&self, ctx: &Context) -> Result<ForkChoiceNode>;
}

/// `FGFrame`: the part of the block tree the finality gadget leaves open.
#[derive(Clone, Debug)]
pub struct FGFrame {
    pub finalized_node: ForkChoiceNode,
    pub forkchoice_root: ForkChoiceNode,
    /// The subtree under the finalized node, parents before children.
    pub tree: Vec<ForkChoiceNode>,
    pub tree_set: HashSet<ForkChoiceNode>,
    pub viable_heads: HashSet<ForkChoiceNode>,
}

fn pending(root: Root) -> ForkChoiceNode {
    ForkChoiceNode { root, payload_status: PAYLOAD_STATUS_PENDING }
}

/// `get_slot_component_duration_ms`
pub fn get_slot_component_duration_ms(ctx: &Context, basis_points: u64) -> u64 {
    (basis_points * ctx.config.slot_duration_ms + BASIS_POINTS / 2) / BASIS_POINTS
}

pub fn get_head_vote_due_ms(ctx: &Context) -> u64 {
    get_slot_component_duration_ms(ctx, ctx.config.head_vote_due_bps)
}

pub fn get_support_cutoff_ms(ctx: &Context) -> u64 {
    get_slot_component_duration_ms(ctx, ctx.config.support_cutoff_bps)
}

pub fn get_view_freeze_ms(ctx: &Context) -> u64 {
    get_slot_component_duration_ms(ctx, ctx.config.view_freeze_bps)
}

/// `get_forkchoice_store`
pub fn get_forkchoice_store(
    ctx: &Context,
    anchor_state: &BeaconState,
    anchor_block: &BeaconBlock,
) -> Result<Store> {
    ensure!(
        anchor_block.state_root == anchor_state.hash_tree_root(),
        "anchor: block does not commit to the state"
    );
    let anchor_root = anchor_block.hash_tree_root();
    let mut advanced_anchor_state = anchor_state.clone();
    st::process_slot(&mut advanced_anchor_state);
    ensure!(
        advanced_anchor_state.target_checkpoint.root == anchor_root,
        "anchor: not the target of its own state"
    );
    let anchor_height = anchor_state.target_checkpoint.height;
    let checkpoint = HeightCheckpoint { height: anchor_height, root: anchor_root };
    let genesis_time_ms = seconds_to_milliseconds(anchor_state.genesis_time);
    let time_ms = genesis_time_ms + anchor_state.slot * ctx.config.slot_duration_ms;

    let mut store = Store {
        time_ms,
        genesis_time_ms,
        justified_checkpoint: checkpoint.clone(),
        finalized_checkpoint: checkpoint,
        proposer_boost_root: Root::ZERO,
        max_height: anchor_height,
        latest_confirmed: pending(anchor_root),
        ..Store::default()
    };
    store.blocks.insert(anchor_root, anchor_block.clone());
    store.block_states.insert(anchor_root, anchor_state.clone());
    store.payload_timeliness_vote.insert(anchor_root, vec![None; PTC_SIZE as usize]);
    store.payload_data_availability_vote.insert(anchor_root, vec![None; PTC_SIZE as usize]);
    store.block_receipt_times.insert(anchor_root, time_ms);
    Ok(store)
}

impl Store {
    // -----------------------------------------------------------------------
    // Time
    // -----------------------------------------------------------------------

    pub fn compute_time_at_slot_ms(&self, ctx: &Context, slot: Slot) -> u64 {
        self.genesis_time_ms + slot * ctx.config.slot_duration_ms
    }

    /// `get_current_slot`
    pub fn get_current_slot(&self, ctx: &Context) -> Result<Slot> {
        let elapsed = self
            .time_ms
            .checked_sub(self.genesis_time_ms)
            .ok_or(Error::Invalid("store time before genesis"))?;
        Ok(elapsed / ctx.config.slot_duration_ms)
    }

    pub fn get_time_into_slot_ms(&self, ctx: &Context) -> Result<u64> {
        Ok(self.time_ms - self.compute_time_at_slot_ms(ctx, self.get_current_slot(ctx)?))
    }

    pub fn get_current_store_epoch(&self, ctx: &Context) -> Result<Epoch> {
        Ok(compute_epoch_at_slot(self.get_current_slot(ctx)?))
    }

    // -----------------------------------------------------------------------
    // The block tree
    // -----------------------------------------------------------------------

    pub fn block(&self, root: &Root) -> Result<&BeaconBlock> {
        self.blocks.get(root).ok_or(Error::Invalid("unknown block"))
    }

    pub fn block_state(&self, root: &Root) -> Result<&BeaconState> {
        self.block_states.get(root).ok_or(Error::Invalid("unknown block state"))
    }

    /// `is_payload_verified`
    pub fn is_payload_verified(&self, root: &Root) -> bool {
        self.payloads.contains_key(root)
    }

    /// `get_parent_payload_status`
    pub fn get_parent_payload_status(&self, block: &BeaconBlock) -> Result<PayloadStatus> {
        let parent = self.block(&block.parent_root)?;
        let parent_block_hash = block.body.signed_execution_payload_bid.message.parent_block_hash;
        let message_block_hash = parent.body.signed_execution_payload_bid.message.block_hash;
        Ok(if parent_block_hash == message_block_hash {
            PAYLOAD_STATUS_FULL
        } else {
            PAYLOAD_STATUS_EMPTY
        })
    }

    pub fn is_parent_node_full(&self, block: &BeaconBlock) -> Result<bool> {
        Ok(self.get_parent_payload_status(block)? == PAYLOAD_STATUS_FULL)
    }

    /// `get_ancestor`
    pub fn get_ancestor(&self, mut node: ForkChoiceNode, slot: Slot) -> Result<ForkChoiceNode> {
        loop {
            let block = self.block(&node.root)?;
            if block.slot <= slot {
                return Ok(node);
            }
            node = ForkChoiceNode {
                root: block.parent_root,
                payload_status: self.get_parent_payload_status(block)?,
            };
        }
    }

    /// `is_ancestor`: `ancestor` is on the chain of `node`.
    pub fn is_ancestor(&self, node: ForkChoiceNode, ancestor: ForkChoiceNode) -> Result<bool> {
        let node_ancestor = self.get_ancestor(node, self.block(&ancestor.root)?.slot)?;
        if node_ancestor.root != ancestor.root {
            return Ok(false);
        }
        Ok(node_ancestor.payload_status == ancestor.payload_status
            || ancestor.payload_status == PAYLOAD_STATUS_PENDING)
    }

    /// `is_ancestor_root`: ancestry in the tree of beacon blocks, ignoring
    /// payload status.
    pub fn is_ancestor_root(&self, root: Root, ancestor: Root) -> Result<bool> {
        self.is_ancestor(pending(root), pending(ancestor))
    }

    pub fn is_strict_ancestor_root(&self, root: Root, ancestor: Root) -> Result<bool> {
        Ok(root != ancestor && self.is_ancestor_root(root, ancestor)?)
    }

    /// `get_node_children`
    pub fn get_node_children(&self, node: ForkChoiceNode) -> Result<Vec<ForkChoiceNode>> {
        if node.payload_status == PAYLOAD_STATUS_PENDING {
            let mut children =
                vec![ForkChoiceNode { root: node.root, payload_status: PAYLOAD_STATUS_EMPTY }];
            if self.is_payload_verified(&node.root) {
                children.push(ForkChoiceNode { root: node.root, payload_status: PAYLOAD_STATUS_FULL });
            }
            return Ok(children);
        }
        let mut children = Vec::new();
        for root in self.blocks.children(&node.root) {
            if node.payload_status == self.get_parent_payload_status(self.block(root)?)? {
                children.push(pending(*root));
            }
        }
        Ok(children)
    }

    /// `get_subtree`: the nodes under `subtree_root`, itself included,
    /// parents before children.
    pub fn get_subtree(&self, subtree_root: ForkChoiceNode) -> Result<Vec<ForkChoiceNode>> {
        let mut subtree = Vec::new();
        let mut stack = vec![subtree_root];
        while let Some(node) = stack.pop() {
            subtree.push(node);
            let children = self.get_node_children(node)?;
            stack.extend(children.into_iter().rev());
        }
        Ok(subtree)
    }

    /// The sort key of `get_deepest_node`.
    fn depth_key(&self, node: &ForkChoiceNode) -> Result<(Slot, u8, Root, PayloadStatus)> {
        let class = if node.payload_status == PAYLOAD_STATUS_PENDING { 0 } else { 1 };
        Ok((self.block(&node.root)?.slot, class, node.root, node.payload_status))
    }

    /// `get_deepest_node`: the node with the highest slot, full and empty
    /// taking precedence over pending.
    pub fn get_deepest_node<'a>(
        &self,
        nodes: impl IntoIterator<Item = &'a ForkChoiceNode>,
    ) -> Result<ForkChoiceNode> {
        let mut deepest = None;
        for node in nodes {
            let key = self.depth_key(node)?;
            if deepest.as_ref().map_or(true, |(best, _)| key > *best) {
                deepest = Some((key, *node));
            }
        }
        deepest.map(|(_, node)| node).ok_or(Error::Invalid("get_deepest_node: no nodes"))
    }

    /// `is_compatible`: the two nodes are on one chain.
    pub fn is_compatible(&self, node_1: ForkChoiceNode, node_2: ForkChoiceNode) -> Result<bool> {
        if self.get_deepest_node([&node_1, &node_2])? == node_1 {
            self.is_ancestor(node_1, node_2)
        } else {
            self.is_ancestor(node_2, node_1)
        }
    }

    /// `get_pulled_up_state`: the state of the block, advanced to the
    /// current epoch if it is behind.
    pub fn get_pulled_up_state(&self, ctx: &Context, block_root: &Root) -> Result<Cow<'_, BeaconState>> {
        let block_state = self.block_state(block_root)?;
        let store_epoch = self.get_current_store_epoch(ctx)?;
        if get_current_epoch(block_state) < store_epoch {
            let mut pulled_up_state = block_state.clone();
            st::process_slots(ctx, &mut pulled_up_state, compute_start_slot_at_epoch(store_epoch))?;
            Ok(Cow::Owned(pulled_up_state))
        } else {
            Ok(Cow::Borrowed(block_state))
        }
    }

    // -----------------------------------------------------------------------
    // The finality gadget frame
    // -----------------------------------------------------------------------

    /// `is_fg_contest`: a block at the maximal height conflicts with the
    /// justified checkpoint.
    pub fn is_fg_contest(&self) -> Result<bool> {
        if self.max_height > self.justified_checkpoint.height + 1 {
            return Ok(false);
        }
        for (root, _) in self.blocks.iter() {
            if self.block_state(root)?.target_checkpoint.height == self.max_height
                && self.is_ancestor_root(*root, self.finalized_checkpoint.root)?
                && !self.is_ancestor_root(*root, self.justified_checkpoint.root)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `is_fg_viable_block`, given `is_fg_contest`.
    fn is_fg_viable_block_in(&self, block_root: &Root, is_contest: bool) -> Result<bool> {
        let height = self.block_state(block_root)?.target_checkpoint.height;
        Ok(if is_contest { height >= self.max_height } else { height + 1 >= self.max_height })
    }

    /// `is_fg_viable_block`: the block passes the height floor check.
    pub fn is_fg_viable_block(&self, block_root: &Root) -> Result<bool> {
        self.is_fg_viable_block_in(block_root, self.is_fg_contest()?)
    }

    /// `has_viable_descendant`
    pub fn has_viable_descendant(&self, block_root: Root) -> Result<bool> {
        let mut is_contest = None;
        for (root, _) in self.blocks.iter() {
            if !self.is_ancestor_root(*root, block_root)? {
                continue;
            }
            let is_contest = match is_contest {
                Some(known) => known,
                None => *is_contest.insert(self.is_fg_contest()?),
            };
            if self.is_fg_viable_block_in(root, is_contest)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `get_fg_frame`
    pub fn get_fg_frame(&self) -> Result<FGFrame> {
        let finalized_node = pending(self.finalized_checkpoint.root);
        // Root the subtree at the finalized node
        let tree = self.get_subtree(finalized_node)?;
        let is_contest = self.is_fg_contest()?;
        let forkchoice_block_root =
            if self.max_height == self.justified_checkpoint.height + 1 && !is_contest {
                self.justified_checkpoint.root
            } else {
                self.finalized_checkpoint.root
            };
        let forkchoice_root = pending(forkchoice_block_root);
        // Viable nodes descend from forkchoice_root and pass the viability test
        let mut viable_heads = HashSet::new();
        for node in &tree {
            if self.is_ancestor(*node, forkchoice_root)?
                && self.is_fg_viable_block_in(&node.root, is_contest)?
            {
                viable_heads.insert(*node);
            }
        }
        let tree_set = tree.iter().copied().collect();
        Ok(FGFrame { finalized_node, forkchoice_root, tree, tree_set, viable_heads })
    }

    /// `get_viable_subtree`: the nodes of `tree` under the fork choice root
    /// that lead to a viable head in `tree`.
    pub fn get_viable_subtree(
        &self,
        fg_frame: &FGFrame,
        tree: &[ForkChoiceNode],
    ) -> Result<Vec<ForkChoiceNode>> {
        let viable_heads_in_tree: Vec<ForkChoiceNode> =
            tree.iter().filter(|node| fg_frame.viable_heads.contains(node)).copied().collect();
        let mut subtree = Vec::new();
        for node in tree {
            if !self.is_ancestor(*node, fg_frame.forkchoice_root)? {
                continue;
            }
            for viable_head in &viable_heads_in_tree {
                if self.is_ancestor(*viable_head, *node)? {
                    subtree.push(*node);
                    break;
                }
            }
        }
        Ok(subtree)
    }

    /// `get_live_locks`: the unexpired locks in the frame, with their
    /// deadlines.
    pub fn get_live_locks(&self, fg_frame: &FGFrame, time_ms: u64) -> Vec<(u64, ForkChoiceNode)> {
        self.locks
            .iter()
            .filter(|(deadline, lock)| **deadline > time_ms && fg_frame.tree_set.contains(lock))
            .map(|(deadline, lock)| (*deadline, *lock))
            .collect()
    }

    // -----------------------------------------------------------------------
    // Payload status
    // -----------------------------------------------------------------------

    fn payload_vote_count(
        &self,
        votes: Option<&Vec<Option<bool>>>,
        root: &Root,
        value: bool,
        threshold: u64,
    ) -> Result<bool> {
        // The beacon block root must be known
        let votes = votes.ok_or(Error::Invalid("payload votes: unknown block"))?;
        // Without the payload locally, the PTC vote does not matter
        if !self.is_payload_verified(root) {
            return Ok(!value);
        }
        let count = votes.iter().filter(|vote| **vote == Some(value)).count() as u64;
        Ok(count > threshold)
    }

    /// `payload_timeliness`
    pub fn payload_timeliness(&self, root: &Root, timely: bool) -> Result<bool> {
        let votes = self.payload_timeliness_vote.get(root);
        self.payload_vote_count(votes, root, timely, PAYLOAD_TIMELY_THRESHOLD)
    }

    /// `payload_data_availability`
    pub fn payload_data_availability(&self, root: &Root, available: bool) -> Result<bool> {
        let votes = self.payload_data_availability_vote.get(root);
        self.payload_vote_count(votes, root, available, DATA_AVAILABILITY_TIMELY_THRESHOLD)
    }

    /// `is_previous_slot_payload_decision`
    pub fn is_previous_slot_payload_decision(&self, ctx: &Context, node: ForkChoiceNode) -> Result<bool> {
        let is_previous_slot = self.block(&node.root)?.slot + 1 == self.get_current_slot(ctx)?;
        Ok(is_previous_slot && node.payload_status != PAYLOAD_STATUS_PENDING)
    }

    /// `should_build_on_full`
    pub fn should_build_on_full(&self, head: ForkChoiceNode, slot: Slot) -> Result<bool> {
        ensure!(head.payload_status != PAYLOAD_STATUS_PENDING, "should_build_on_full: pending head");
        if self.block(&head.root)?.slot + 1 != slot {
            return Ok(head.payload_status == PAYLOAD_STATUS_FULL);
        }
        if head.payload_status == PAYLOAD_STATUS_EMPTY {
            return Ok(false);
        }
        if self.payload_timeliness(&head.root, false)? {
            return Ok(false);
        }
        Ok(!self.payload_data_availability(&head.root, false)?)
    }

    /// `should_extend_payload`
    pub fn should_extend_payload(&self, ctx: &Context, root: &Root) -> Result<bool> {
        ensure!(
            self.block(root)?.slot + 1 == self.get_current_slot(ctx)?,
            "should_extend_payload: not a block of the previous slot"
        );
        if !self.is_payload_verified(root) {
            return Ok(false);
        }
        let proposer_root = self.proposer_boost_root;
        let payload_is_timely = self.payload_timeliness(root, true)?;
        let payload_data_is_available = self.payload_data_availability(root, true)?;
        if (payload_is_timely && payload_data_is_available) || proposer_root.is_zero() {
            return Ok(true);
        }
        let proposer_block = self.block(&proposer_root)?;
        Ok(proposer_block.parent_root != *root || self.is_parent_node_full(proposer_block)?)
    }

    /// `get_payload_status_tiebreaker`
    pub fn get_payload_status_tiebreaker(&self, ctx: &Context, node: ForkChoiceNode) -> Result<u8> {
        if !self.is_previous_slot_payload_decision(ctx, node)? {
            return Ok(node.payload_status);
        }
        // Decide between the full and empty payload of the previous slot
        if node.payload_status == PAYLOAD_STATUS_EMPTY {
            Ok(1)
        } else if self.should_extend_payload(ctx, &node.root)? {
            Ok(2)
        } else {
            Ok(0)
        }
    }

    // -----------------------------------------------------------------------
    // Head walk
    // -----------------------------------------------------------------------

    /// `compute_ghost_head`: walk down from `anchor`, at each step into the
    /// eligible child in `tree` with the highest score.
    fn compute_ghost_head(
        &self,
        ctx: &Context,
        anchor: ForkChoiceNode,
        tree: &HashSet<ForkChoiceNode>,
        get_score: &dyn Fn(ForkChoiceNode) -> Result<u64>,
        is_eligible: &dyn Fn(ForkChoiceNode) -> Result<bool>,
    ) -> Result<ForkChoiceNode> {
        let mut head = anchor;
        loop {
            let mut best: Option<((u64, Root, u8), ForkChoiceNode)> = None;
            for child in self.get_node_children(head)? {
                if !tree.contains(&child) || !is_eligible(child)? {
                    continue;
                }
                let key =
                    (get_score(child)?, child.root, self.get_payload_status_tiebreaker(ctx, child)?);
                if best.as_ref().map_or(true, |(best_key, _)| key > *best_key) {
                    best = Some((key, child));
                }
            }
            match best {
                Some((_, child)) => head = child,
                None => return Ok(head),
            }
        }
    }

    /// `get_validator_seats_count`, summed over `indices`.
    fn seats_count<'a>(
        &self,
        slot: Slot,
        indices: impl IntoIterator<Item = &'a ValidatorIndex>,
    ) -> Result<u64> {
        let mut seats = 0;
        for validator_index in indices {
            let committee = self
                .head_vote_committees
                .get(&slot)
                .ok_or(Error::Invalid("head vote committee of the slot is unknown"))?;
            seats += committee.iter().filter(|member| *member == validator_index).count() as u64;
        }
        Ok(seats)
    }

    /// `compute_head_walk_score`: the seats of equivocators, which count for
    /// every node, plus the seats that support `node`.
    pub fn compute_head_walk_score(&self, view: &View, slot: Slot, node: ForkChoiceNode) -> Result<u64> {
        let mut supporting_indices = BTreeSet::new();
        for vote in &view.support_votes {
            if !view.equivocating_indices.contains(&vote.validator_index)
                && vote.slot == slot
                && self.is_ancestor(vote.supported_node, node)?
            {
                supporting_indices.insert(vote.validator_index);
            }
        }
        Ok(self.seats_count(slot, &view.equivocating_indices)?
            + self.seats_count(slot, &supporting_indices)?)
    }

    /// `compute_confirmation_score`
    pub fn compute_confirmation_score(&self, view: &View, slot: Slot, node: ForkChoiceNode) -> Result<u64> {
        let mut supporting_indices = BTreeSet::new();
        for vote in &view.support_votes {
            if !view.equivocating_indices.contains(&vote.validator_index)
                && self.is_ancestor(vote.supported_node, node)?
            {
                supporting_indices.insert(vote.validator_index);
            }
        }
        self.seats_count(slot, &supporting_indices)
    }

    /// `is_eligible_for_head_walk`
    pub fn is_eligible_for_head_walk(
        &self,
        ctx: &Context,
        fg_frame: &FGFrame,
        view: &View,
        slot: Slot,
        node: ForkChoiceNode,
    ) -> Result<bool> {
        let block = self.block(&node.root)?;
        // Full or empty nodes of the previous slot are always eligible
        if self.is_previous_slot_payload_decision(ctx, node)? {
            return Ok(true);
        }
        if !fg_frame.viable_heads.contains(&pending(block.parent_root)) {
            return Ok(true);
        }
        if block.slot == self.get_current_slot(ctx)? {
            return Ok(true);
        }
        let voting_seats_count = self.seats_count(slot, &view.voting_indices())?;
        let score = self.compute_head_walk_score(view, slot, node)?;
        // A strict majority of the participating committee seats
        Ok(2 * score > voting_seats_count)
    }

    /// `get_head_walk_anchor`: the deepest locked viable node, or the fork
    /// choice root.
    pub fn get_head_walk_anchor(&self, fg_frame: &FGFrame) -> Result<ForkChoiceNode> {
        let live_locks = self.get_live_locks(fg_frame, self.time_ms);
        let mut locked_viable_nodes = Vec::new();
        for node in self.get_viable_subtree(fg_frame, &fg_frame.tree)? {
            for (_, lock) in &live_locks {
                if self.is_ancestor(*lock, node)? {
                    locked_viable_nodes.push(node);
                    break;
                }
            }
        }
        if locked_viable_nodes.is_empty() {
            Ok(fg_frame.forkchoice_root)
        } else {
            self.get_deepest_node(&locked_viable_nodes)
        }
    }

    /// `get_head_in_tree`
    pub fn get_head_in_tree(
        &self,
        ctx: &Context,
        fg_frame: &FGFrame,
        tree: &[ForkChoiceNode],
        view: &View,
        slot: Slot,
    ) -> Result<ForkChoiceNode> {
        let anchor = self.get_head_walk_anchor(fg_frame)?;
        let viable_subtree: HashSet<ForkChoiceNode> =
            self.get_viable_subtree(fg_frame, tree)?.into_iter().collect();
        self.compute_ghost_head(
            ctx,
            anchor,
            &viable_subtree,
            &|node| self.compute_head_walk_score(view, slot, node),
            &|node| self.is_eligible_for_head_walk(ctx, fg_frame, view, slot, node),
        )
    }

    /// `get_voter_subtree`: the part of `tree` a voter of `slot` considers.
    pub fn get_voter_subtree(
        &self,
        ctx: &Context,
        tree: &[ForkChoiceNode],
        slot: Slot,
    ) -> Result<Vec<ForkChoiceNode>> {
        ensure!(slot > GENESIS_SLOT, "get_voter_subtree: genesis slot");
        let view_freeze_ms = self.compute_time_at_slot_ms(ctx, slot - 1) + get_view_freeze_ms(ctx);
        let mut slot_proposals = Vec::new();
        for node in tree {
            if self.block(&node.root)?.slot == slot {
                slot_proposals.push(*node);
            }
        }
        let mut subtree = Vec::new();
        for node in tree {
            let mut is_included = self.get_block_and_payload_receipt_time(*node)? < view_freeze_ms;
            if !is_included {
                for proposal in &slot_proposals {
                    if self.is_ancestor(*proposal, *node)? {
                        is_included = true;
                        break;
                    }
                }
            }
            if is_included {
                subtree.push(*node);
            }
        }
        Ok(subtree)
    }

    /// `get_head`
    pub fn get_head(&self, ctx: &Context) -> Result<ForkChoiceNode> {
        let current_slot = self.get_current_slot(ctx)?;
        if current_slot == GENESIS_SLOT {
            return Ok(ForkChoiceNode {
                root: self.finalized_checkpoint.root,
                payload_status: PAYLOAD_STATUS_EMPTY,
            });
        }
        let slot = if self.get_time_into_slot_ms(ctx)? >= get_support_cutoff_ms(ctx) {
            current_slot
        } else {
            current_slot - 1
        };
        let fg_frame = self.get_fg_frame()?;
        let view = self.get_combined_local_view(slot, INFINITE_TIME_MS, INFINITE_TIME_MS)?;
        let head = self.get_head_in_tree(ctx, &fg_frame, &fg_frame.tree, &view, slot)?;
        // Never return pending
        Ok(as_empty_if_pending(head))
    }

    // -----------------------------------------------------------------------
    // Confirmation and locks
    // -----------------------------------------------------------------------

    /// `get_confirmed_head`: the confirmation candidate, if any node has a
    /// majority of the voting seats.
    pub fn get_confirmed_head(
        &self,
        ctx: &Context,
        fg_frame: &FGFrame,
        view: &View,
        slot: Slot,
    ) -> Result<Option<ForkChoiceNode>> {
        let voting_seats_count = self.seats_count(slot, &view.voting_indices())?;
        let get_score = |node| self.compute_confirmation_score(view, slot, node);
        let is_eligible = |node| Ok(2 * get_score(node)? > voting_seats_count);
        let head = self.compute_ghost_head(
            ctx,
            fg_frame.finalized_node,
            &fg_frame.tree_set,
            &get_score,
            &is_eligible,
        )?;
        Ok(if is_eligible(head)? { Some(head) } else { None })
    }

    /// `compute_confirmed_path_and_lock`: the ancestors of `confirmed` that
    /// pass the test, and the deepest of them.
    fn compute_confirmed_path_and_lock(
        &self,
        fg_frame: &FGFrame,
        confirmed: ForkChoiceNode,
        test_predicate: &dyn Fn(ForkChoiceNode) -> Result<bool>,
    ) -> Result<(HashSet<ForkChoiceNode>, Option<ForkChoiceNode>)> {
        let mut path = HashSet::new();
        for node in &fg_frame.tree {
            if self.is_ancestor(confirmed, *node)?
                && self.block(&node.root)?.slot > GENESIS_SLOT
                && test_predicate(*node)?
            {
                path.insert(*node);
            }
        }
        if path.is_empty() {
            return Ok((path, None));
        }
        let lock = self.get_deepest_node(&path)?;
        Ok((path, Some(lock)))
    }

    /// `compute_slow_lock`: the deepest node all confirmations of the window
    /// agree on.
    fn compute_slow_lock(
        &self,
        fg_frame: &FGFrame,
        slot: Slot,
        confirmed: ForkChoiceNode,
    ) -> Result<Option<ForkChoiceNode>> {
        if slot + 1 < SLOW_LOCK_WINDOW {
            return Ok(None);
        }
        let mut previous_confirmations = Vec::new();
        for previous_slot in slot + 1 - SLOW_LOCK_WINDOW..slot {
            match self.saved_confirmations.get(&previous_slot) {
                Some(node) if fg_frame.tree_set.contains(node) => previous_confirmations.push(*node),
                _ => return Ok(None),
            }
        }
        let (_, slow_lock) = self.compute_confirmed_path_and_lock(fg_frame, confirmed, &|node| {
            for previous in &previous_confirmations {
                if !self.is_ancestor(*previous, node)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        Ok(slow_lock)
    }

    /// `update_confirmation`
    pub fn update_confirmation(&mut self, ctx: &Context, slot: Slot) -> Result {
        let fg_frame = self.get_fg_frame()?;
        let support_cutoff_ms = self.compute_time_at_slot_ms(ctx, slot) + get_support_cutoff_ms(ctx);
        let view = self.get_combined_local_view(slot, INFINITE_TIME_MS, support_cutoff_ms)?;
        let Some(confirmed) = self.get_confirmed_head(ctx, &fg_frame, &view, slot)? else {
            self.fast_confirmed_path.clear();
            return Ok(());
        };
        // A live lock that conflicts with the candidate vetoes it
        for (_, lock) in self.get_live_locks(&fg_frame, self.time_ms) {
            if !self.is_compatible(lock, confirmed)? {
                self.saved_confirmations.insert(slot, confirmed);
                self.fast_confirmed_path.clear();
                return Ok(());
            }
        }
        // `compute_fast_path_and_lock`
        let (fast_confirmed_path, fast_lock) =
            self.compute_confirmed_path_and_lock(&fg_frame, confirmed, &|node| {
                Ok(2 * self.compute_confirmation_score(&view, slot, node)? >= HEAD_VOTE_COMMITTEE_SIZE)
            })?;
        let slow_lock = self.compute_slow_lock(&fg_frame, slot, confirmed)?;

        // `update_locks_and_confirmation`
        let lock = match (fast_lock, slow_lock) {
            (Some(fast), Some(slow)) => Some(self.get_deepest_node([&fast, &slow])?),
            (fast, slow) => fast.or(slow),
        };
        let keeps_latest_confirmed = fg_frame.tree_set.contains(&self.latest_confirmed)
            && self.is_ancestor(self.latest_confirmed, confirmed)?;
        self.fast_confirmed_path = fast_confirmed_path;
        self.saved_confirmations.insert(slot, confirmed);
        if let Some(lock) = lock {
            let deadline = self.compute_time_at_slot_ms(ctx, slot + SLOW_LOCK_WINDOW + 1)
                + get_head_vote_due_ms(ctx);
            self.locks.insert(deadline, lock);
        }
        // Keep latest_confirmed while it is in the frame and extends or equals confirmed
        if !keeps_latest_confirmed {
            self.latest_confirmed = confirmed;
        }
        Ok(())
    }

    /// `unlock`: move live locks that half of the committee opposes to
    /// their deepest ancestor that it does not.
    pub fn unlock(&mut self, slot: Slot, time_ms: u64) -> Result {
        let fg_frame = self.get_fg_frame()?;
        let view = self.get_combined_local_view(slot, INFINITE_TIME_MS, INFINITE_TIME_MS)?;
        let is_opposed_by_majority = |store: &Store, node: ForkChoiceNode| -> Result<bool> {
            let mut opposing_voters = BTreeSet::new();
            for vote in &view.support_votes {
                if !view.equivocating_indices.contains(&vote.validator_index)
                    && !store.is_compatible(vote.supported_node, node)?
                {
                    opposing_voters.insert(vote.validator_index);
                }
            }
            let opposing_score = store.seats_count(slot, &opposing_voters)?;
            Ok(2 * opposing_score >= HEAD_VOTE_COMMITTEE_SIZE)
        };
        for (deadline, lock) in self.get_live_locks(&fg_frame, time_ms) {
            if !is_opposed_by_majority(self, lock)? {
                continue;
            }
            let mut fallback_path = Vec::new();
            for node in &fg_frame.tree {
                if self.is_ancestor(lock, *node)? && !is_opposed_by_majority(self, *node)? {
                    fallback_path.push(*node);
                }
            }
            let fallback = self.get_deepest_node(&fallback_path)?;
            self.locks.insert(deadline, fallback);
        }
        Ok(())
    }

    /// `update_finality`
    pub fn update_finality(&mut self, state: &BeaconState) -> Result {
        self.max_height = self.max_height.max(state.target_checkpoint.height);
        // Update justification
        let store_justification = (self.justified_checkpoint.height, self.justified_checkpoint.root);
        let state_justification = (state.justified_checkpoint.height, state.justified_checkpoint.root);
        if state_justification > store_justification
            && self.is_ancestor_root(state.justified_checkpoint.root, self.finalized_checkpoint.root)?
        {
            self.justified_checkpoint = state.justified_checkpoint.clone();
        }
        // Update finality
        if state.finalized_checkpoint.height > self.finalized_checkpoint.height
            && self.is_strict_ancestor_root(
                state.finalized_checkpoint.root,
                self.finalized_checkpoint.root,
            )?
            && self.is_ancestor_root(self.justified_checkpoint.root, state.finalized_checkpoint.root)?
            && self.has_viable_descendant(state.finalized_checkpoint.root)?
        {
            self.finalized_checkpoint = state.finalized_checkpoint.clone();
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Handlers
    // -----------------------------------------------------------------------

    /// `record_head_vote_committee`
    fn record_head_vote_committee(
        &mut self,
        ctx: &Context,
        state: &BeaconState,
        data: &HeadVoteData,
    ) -> Result {
        if data.slot.saturating_add(1) < self.get_current_slot(ctx)? {
            return Ok(());
        }
        let committee = get_head_vote_committee(ctx, state, data.slot)?;
        match self.head_vote_committees.get(&data.slot) {
            Some(known) => ensure!(known[..] == committee[..], "head vote committee differs between states"),
            None => {
                self.head_vote_committees.insert(data.slot, committee.to_vec());
            }
        }
        Ok(())
    }

    /// `on_tick`
    pub fn on_tick(&mut self, ctx: &Context, time_ms: u64) -> Result {
        let elapsed = time_ms
            .checked_sub(self.genesis_time_ms)
            .ok_or(Error::Invalid("on_tick: time before genesis"))?;
        let time_into_slot_ms = elapsed % ctx.config.slot_duration_ms;
        let slot = elapsed / ctx.config.slot_duration_ms;
        if slot > GENESIS_SLOT && time_into_slot_ms == get_head_vote_due_ms(ctx) {
            self.unlock(slot - 1, time_ms)?;
        }
        if slot > GENESIS_SLOT && time_into_slot_ms == get_support_cutoff_ms(ctx) {
            self.update_confirmation(ctx, slot - 1)?;
        }
        self.time_ms = time_ms;
        Ok(())
    }

    /// `on_block`
    pub fn on_block(&mut self, ctx: &Context, signed_block: &SignedBeaconBlock) -> Result {
        let block = &signed_block.message;
        let block_root = block.hash_tree_root();
        // Return early if the block is already known
        if self.blocks.contains(&block_root) {
            return Ok(());
        }
        // Parent block must be known
        let parent_state =
            self.block_states.get(&block.parent_root).ok_or(Error::Invalid("on_block: unknown parent"))?;
        // A block on the parent's full payload needs that payload verified
        if self.is_parent_node_full(block)? {
            ensure!(self.is_payload_verified(&block.parent_root), "on_block: parent payload not verified");
        }
        // Blocks cannot be in the future
        ensure!(self.get_current_slot(ctx)? >= block.slot, "on_block: block from the future");
        // The parent must descend from the finalized block
        ensure!(
            self.is_ancestor_root(block.parent_root, self.finalized_checkpoint.root)?,
            "on_block: parent does not descend from the finalized block"
        );
        // Check the block is valid and compute the post-state
        let mut state = parent_state.clone();
        st::state_transition(ctx, &mut state, signed_block, true)?;

        self.blocks.insert(block_root, block.clone());
        self.payload_timeliness_vote.insert(block_root, vec![None; PTC_SIZE as usize]);
        self.payload_data_availability_vote.insert(block_root, vec![None; PTC_SIZE as usize]);
        self.block_states.insert(block_root, state);
        let state = self.block_states[&block_root].clone();
        self.update_finality(&state)?;
        // `record_block_receipt_time`
        self.block_receipt_times.insert(block_root, self.time_ms);
        for vote in block.body.head_votes.iter() {
            self.record_head_vote_committee(ctx, &state, &vote.data)?;
        }
        Ok(())
    }

    /// `on_execution_payload_envelope`. Blob data availability is the
    /// caller's to check before delivering the envelope.
    pub fn on_execution_payload_envelope(
        &mut self,
        ctx: &Context,
        signed_envelope: &SignedExecutionPayloadEnvelope,
        execution_engine: &dyn ExecutionEngine,
    ) -> Result {
        let envelope = &signed_envelope.message;
        // The corresponding beacon block needs to be known
        let state = self
            .block_states
            .get(&envelope.beacon_block_root)
            .ok_or(Error::Invalid("on_execution_payload_envelope: unknown block"))?;
        st::block::verify_execution_payload_envelope(ctx, state, signed_envelope, execution_engine)?;
        // `record_payload_receipt_time`
        self.payload_receipt_times.insert(envelope.beacon_block_root, self.time_ms);
        self.payloads.insert(envelope.beacon_block_root, envelope.clone());
        Ok(())
    }

    /// `on_payload_attestation_message`
    pub fn on_payload_attestation_message(
        &mut self,
        ctx: &Context,
        ptc_message: &PayloadAttestationMessage,
    ) -> Result {
        let data = &ptc_message.data;
        // The attestation must be for a known block
        let state = self
            .block_states
            .get(&data.beacon_block_root)
            .ok_or(Error::Invalid("on_payload_attestation_message: unknown block"))?;
        // PTC votes only count for the block of their slot
        if data.slot != state.slot {
            return Ok(());
        }
        // All positions of the attester in the PTC
        let ptc_indices: Vec<usize> = get_ptc(ctx, state, data.slot)?
            .iter()
            .enumerate()
            .filter(|(_, validator_index)| **validator_index == ptc_message.validator_index)
            .map(|(ptc_index, _)| ptc_index)
            .collect();
        ensure!(!ptc_indices.is_empty(), "on_payload_attestation_message: attester not in the PTC");
        ensure!(
            data.slot == self.get_current_slot(ctx)?,
            "on_payload_attestation_message: not for the current slot"
        );
        // Verify the signature
        let domain = get_domain(ctx, state, DOMAIN_PTC_ATTESTER, Some(compute_epoch_at_slot(data.slot)));
        let signing_root = compute_signing_root(data, domain);
        let leaf_index = compute_xmss_leaf_index(data.slot, LEAF_OFFSET_PTC_ATTESTER);
        let pubkey = validator(state, ptc_message.validator_index)?.pubkey;
        ensure!(
            ctx.xmss.verify(&pubkey.0, leaf_index, &signing_root.0, &ptc_message.signature.0),
            "on_payload_attestation_message: signature"
        );
        // Update the votes for the block
        let timeliness = self
            .payload_timeliness_vote
            .get_mut(&data.beacon_block_root)
            .ok_or(Error::Invalid("on_payload_attestation_message: no vote record"))?;
        for ptc_index in &ptc_indices {
            timeliness[*ptc_index] = Some(data.payload_present);
        }
        let availability = self
            .payload_data_availability_vote
            .get_mut(&data.beacon_block_root)
            .ok_or(Error::Invalid("on_payload_attestation_message: no vote record"))?;
        for ptc_index in &ptc_indices {
            availability[*ptc_index] = Some(data.blob_data_available);
        }
        Ok(())
    }

    /// `is_valid_head_vote_message`
    pub fn is_valid_head_vote_message(
        ctx: &Context,
        state: &BeaconState,
        message: &HeadVoteMessage,
    ) -> Result<bool> {
        let data = &message.data;
        if !matches!(
            data.payload_status,
            PAYLOAD_STATUS_EMPTY | PAYLOAD_STATUS_FULL | PAYLOAD_STATUS_PENDING
        ) {
            return Ok(false);
        }
        // The validator must sit on the committee of the slot
        if !get_head_vote_committee(ctx, state, data.slot)?.contains(&message.validator_index) {
            return Ok(false);
        }
        let domain = get_domain(ctx, state, DOMAIN_HEAD_VOTE, Some(compute_epoch_at_slot(data.slot)));
        let signing_root = compute_signing_root(data, domain);
        let leaf_index = compute_xmss_leaf_index(data.slot, LEAF_OFFSET_HEAD_VOTE);
        let pubkey = validator(state, message.validator_index)?.pubkey;
        Ok(ctx.xmss.verify(&pubkey.0, leaf_index, &signing_root.0, &message.signature.0))
    }

    /// `on_head_vote_message`
    pub fn on_head_vote_message(&mut self, ctx: &Context, message: &HeadVoteMessage) -> Result {
        let current_slot = self.get_current_slot(ctx)?;
        let previous_slot = current_slot.saturating_sub(1);
        let slot = message.data.slot;
        // The message must not have been seen
        let is_known = self
            .head_vote_messages
            .get(&slot)
            .is_some_and(|pool| pool.iter().any(|(known, _)| known == message));
        ensure!(!is_known, "on_head_vote_message: already seen");
        // The vote must be from the previous or current slot
        ensure!(
            slot == previous_slot || slot == current_slot,
            "on_head_vote_message: not from the previous or current slot"
        );
        // Use the pulled up head state
        let head_root = self.get_head(ctx)?.root;
        let state = self.get_pulled_up_state(ctx, &head_root)?.into_owned();
        ensure!(
            Self::is_valid_head_vote_message(ctx, &state, message)?,
            "on_head_vote_message: invalid message"
        );
        // `record_head_vote_message`
        self.head_vote_messages.entry(slot).or_default().push((message.clone(), self.time_ms));
        self.record_head_vote_committee(ctx, &state, &message.data)
    }

    // -----------------------------------------------------------------------
    // Validator-facing queries
    // -----------------------------------------------------------------------

    /// `get_ac_proposal`: the node to propose on at the start of a slot, with
    /// the head vote messages of the previous slot and the indices of those
    /// that support it.
    pub fn get_ac_proposal(
        &self,
        ctx: &Context,
    ) -> Result<(ForkChoiceNode, Vec<HeadVoteMessage>, Vec<usize>)> {
        ensure!(self.get_time_into_slot_ms(ctx)? == 0, "get_ac_proposal: not the start of a slot");
        let current_slot = self.get_current_slot(ctx)?;
        ensure!(current_slot > GENESIS_SLOT, "get_ac_proposal: genesis slot");
        let fg_frame = self.get_fg_frame()?;
        let messages_view = self.get_local_view_from_p2p_messages(
            current_slot - 1,
            INFINITE_TIME_MS,
            INFINITE_TIME_MS,
        )?;
        // Build the view from P2P messages only
        let view = views::compute_merged_view(&messages_view, &(Vec::new(), Vec::new()));
        let head = self.get_head_in_tree(ctx, &fg_frame, &fg_frame.tree, &view, current_slot - 1)?;
        Ok((as_empty_if_pending(head), messages_view.0, messages_view.1))
    }

    /// `get_ac_vote_head`: the node to vote for at the head vote deadline.
    pub fn get_ac_vote_head(&self, ctx: &Context) -> Result<ForkChoiceNode> {
        ensure!(
            self.get_time_into_slot_ms(ctx)? == get_head_vote_due_ms(ctx),
            "get_ac_vote_head: not the head vote deadline"
        );
        let current_slot = self.get_current_slot(ctx)?;
        if current_slot == GENESIS_SLOT {
            return Ok(ForkChoiceNode {
                root: self.finalized_checkpoint.root,
                payload_status: PAYLOAD_STATUS_EMPTY,
            });
        }
        let fg_frame = self.get_fg_frame()?;
        let view_freeze_ms =
            self.compute_time_at_slot_ms(ctx, current_slot - 1) + get_view_freeze_ms(ctx);
        let local_view =
            self.get_local_view_from_p2p_messages(current_slot - 1, view_freeze_ms, view_freeze_ms)?;
        let proposer_view = self.get_proposer_view(current_slot, current_slot - 1)?;
        let view = views::compute_merged_view(&local_view, &proposer_view);
        let voter_subtree = self.get_voter_subtree(ctx, &fg_frame.tree, current_slot)?;
        let head = self.get_head_in_tree(ctx, &fg_frame, &voter_subtree, &view, current_slot - 1)?;
        // Never return pending nodes for previous slots
        if self.block(&head.root)?.slot < current_slot {
            Ok(as_empty_if_pending(head))
        } else {
            Ok(head)
        }
    }

    /// `get_ac_frame`: the deepest viable fast-confirmed node, if any, and
    /// the head.
    pub fn get_ac_frame(&self, ctx: &Context) -> Result<(Option<ForkChoiceNode>, ForkChoiceNode)> {
        ensure!(
            self.get_time_into_slot_ms(ctx)? >= get_support_cutoff_ms(ctx),
            "get_ac_frame: before the support cutoff"
        );
        let current_slot = self.get_current_slot(ctx)?;
        let fg_frame = self.get_fg_frame()?;
        let view = self.get_combined_local_view(current_slot, INFINITE_TIME_MS, INFINITE_TIME_MS)?;
        let head = self.get_head_in_tree(ctx, &fg_frame, &fg_frame.tree, &view, current_slot)?;
        let fast_confirmed_viable_nodes: Vec<ForkChoiceNode> = self
            .get_viable_subtree(&fg_frame, &fg_frame.tree)?
            .into_iter()
            .filter(|node| self.fast_confirmed_path.contains(node))
            .collect();
        if fast_confirmed_viable_nodes.is_empty() {
            Ok((None, head))
        } else {
            Ok((Some(self.get_deepest_node(&fast_confirmed_viable_nodes)?), head))
        }
    }

    /// `get_confirmed_node`
    pub fn get_confirmed_node(&self, ctx: &Context) -> Result<ForkChoiceNode> {
        let fg_frame = self.get_fg_frame()?;
        // Fall back to finality if the latest confirmed node left the frame
        if !fg_frame.tree_set.contains(&self.latest_confirmed)
            || self.latest_confirmed == fg_frame.finalized_node
        {
            return Ok(fg_frame.finalized_node);
        }
        // ... or conflicts with the current head
        let head = self.get_head(ctx)?;
        if !self.is_compatible(head, self.latest_confirmed)? {
            return Ok(fg_frame.finalized_node);
        }
        Ok(self.latest_confirmed)
    }

    /// `get_confirmed_execution_block_hash`
    pub fn get_confirmed_execution_block_hash(&self, ctx: &Context) -> Result<Hash32> {
        let confirmed_node = self.get_confirmed_node(ctx)?;
        let bid = &self.block(&confirmed_node.root)?.body.signed_execution_payload_bid.message;
        Ok(if confirmed_node.payload_status == PAYLOAD_STATUS_FULL {
            bid.block_hash
        } else {
            bid.parent_block_hash
        })
    }
}

fn as_empty_if_pending(node: ForkChoiceNode) -> ForkChoiceNode {
    if node.payload_status == PAYLOAD_STATUS_PENDING {
        ForkChoiceNode { root: node.root, payload_status: PAYLOAD_STATUS_EMPTY }
    } else {
        node
    }
}

impl ForkChoice for Store {
    fn on_tick(&mut self, ctx: &Context, time_ms: u64) -> Result {
        Store::on_tick(self, ctx, time_ms)
    }

    fn on_block(&mut self, ctx: &Context, signed_block: &SignedBeaconBlock) -> Result {
        Store::on_block(self, ctx, signed_block)
    }

    fn on_execution_payload_envelope(
        &mut self,
        ctx: &Context,
        signed_envelope: &SignedExecutionPayloadEnvelope,
        execution_engine: &dyn ExecutionEngine,
    ) -> Result {
        Store::on_execution_payload_envelope(self, ctx, signed_envelope, execution_engine)
    }

    fn on_payload_attestation_message(
        &mut self,
        ctx: &Context,
        message: &PayloadAttestationMessage,
    ) -> Result {
        Store::on_payload_attestation_message(self, ctx, message)
    }

    fn on_head_vote_message(&mut self, ctx: &Context, message: &HeadVoteMessage) -> Result {
        Store::on_head_vote_message(self, ctx, message)
    }

    fn head(&self, ctx: &Context) -> Result<ForkChoiceNode> {
        self.get_head(ctx)
    }
}
