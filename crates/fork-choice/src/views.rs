//! Views: the head votes a node counts, and which of them count as support.

use std::collections::BTreeSet;

use pqdc_state_transition::{Error, Result};
use pqdc_types::constants::*;
use pqdc_types::*;

use crate::store::{ForkChoiceNode, Store};

/// `ACVote`: one validator's head vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ACVote {
    pub slot: Slot,
    pub validator_index: ValidatorIndex,
    pub supported_node: ForkChoiceNode,
}

/// `get_ac_vote`
pub fn get_ac_vote(validator_index: ValidatorIndex, data: &HeadVoteData) -> ACVote {
    ACVote {
        slot: data.slot,
        validator_index,
        supported_node: ForkChoiceNode {
            root: data.beacon_block_root,
            payload_status: data.payload_status,
        },
    }
}

/// A merged vote set, its supporting subset, and the validators with more
/// than one distinct vote in it.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub votes: BTreeSet<ACVote>,
    pub support_votes: BTreeSet<ACVote>,
    pub equivocating_indices: BTreeSet<ValidatorIndex>,
}

impl View {
    pub fn voting_indices(&self) -> BTreeSet<ValidatorIndex> {
        self.votes.iter().map(|vote| vote.validator_index).collect()
    }
}

/// Head vote messages, and the indices of those that support.
pub type MessagesView = (Vec<HeadVoteMessage>, Vec<usize>);
/// Head votes from blocks, and for each the positions of supporting voters.
pub type BlocksView = (Vec<HeadVote>, Vec<BTreeSet<usize>>);

/// `get_equivocating_indices`
pub fn get_equivocating_indices(votes: &BTreeSet<ACVote>) -> BTreeSet<ValidatorIndex> {
    let mut seen = BTreeSet::new();
    let mut equivocating_indices = BTreeSet::new();
    for vote in votes {
        if !seen.insert(vote.validator_index) {
            equivocating_indices.insert(vote.validator_index);
        }
    }
    equivocating_indices
}

/// `compute_merged_view`
pub fn compute_merged_view(votes_from_messages: &MessagesView, votes_from_blocks: &BlocksView) -> View {
    let mut votes = BTreeSet::new();
    let mut support_votes = BTreeSet::new();
    for (index, message) in votes_from_messages.0.iter().enumerate() {
        let vote = get_ac_vote(message.validator_index, &message.data);
        votes.insert(vote);
        // As in the spec, the position among the included messages is looked
        // up among the recorded support indices.
        if votes_from_messages.1.contains(&index) {
            support_votes.insert(vote);
        }
    }
    for (block_vote, support_positions) in votes_from_blocks.0.iter().zip(&votes_from_blocks.1) {
        for (position, voter_index) in block_vote.voter_indices.iter().enumerate() {
            let vote = get_ac_vote(*voter_index, &block_vote.data);
            votes.insert(vote);
            if support_positions.contains(&position) {
                support_votes.insert(vote);
            }
        }
    }
    let equivocating_indices = get_equivocating_indices(&votes);
    View { votes, support_votes, equivocating_indices }
}

impl Store {
    /// `get_block_and_payload_receipt_time`
    pub fn get_block_and_payload_receipt_time(&self, node: ForkChoiceNode) -> Result<u64> {
        let block_time = *self
            .block_receipt_times
            .get(&node.root)
            .ok_or(Error::Invalid("unknown block receipt time"))?;
        if node.payload_status != PAYLOAD_STATUS_FULL {
            return Ok(block_time);
        }
        let payload_time = *self
            .payload_receipt_times
            .get(&node.root)
            .ok_or(Error::Invalid("unknown payload receipt time"))?;
        Ok(block_time.max(payload_time))
    }

    /// `get_vote_resolution_time`: when the vote became countable, or
    /// `INFINITE_TIME_MS` if it is not.
    pub fn get_vote_resolution_time(
        &self,
        supported_node: ForkChoiceNode,
        vote_slot: Slot,
        vote_receipt_time: u64,
    ) -> Result<u64> {
        let block_root = supported_node.root;
        let payload_status = supported_node.payload_status;
        // Votes must be for a known block
        let Some(block) = self.blocks.get(&block_root) else {
            return Ok(INFINITE_TIME_MS);
        };
        // ... that is not later than the vote's slot
        if block.slot > vote_slot {
            return Ok(INFINITE_TIME_MS);
        }
        // Votes for a block of the vote's own slot must support PENDING
        if block.slot == vote_slot && payload_status != PAYLOAD_STATUS_PENDING {
            return Ok(INFINITE_TIME_MS);
        }
        // Full votes require a verified payload
        if payload_status == PAYLOAD_STATUS_FULL && !self.is_payload_verified(&block_root) {
            return Ok(INFINITE_TIME_MS);
        }
        // Votes must support blocks of the FG frame
        if !self.is_ancestor_root(block_root, self.finalized_checkpoint.root)? {
            return Ok(INFINITE_TIME_MS);
        }
        Ok(vote_receipt_time.max(self.get_block_and_payload_receipt_time(supported_node)?))
    }

    /// `get_local_view_from_p2p_messages`
    pub fn get_local_view_from_p2p_messages(
        &self,
        vote_slot: Slot,
        receipt_threshold_ms: u64,
        resolution_threshold_ms: u64,
    ) -> Result<MessagesView> {
        let mut vote_messages = Vec::new();
        let mut support_indices = Vec::new();
        let Some(pool) = self.head_vote_messages.get(&vote_slot) else {
            return Ok((vote_messages, support_indices));
        };
        for (index, (message, message_receipt_ms)) in pool.iter().enumerate() {
            if *message_receipt_ms >= receipt_threshold_ms {
                continue;
            }
            vote_messages.push(message.clone());
            let data = &message.data;
            let supported_node =
                ForkChoiceNode { root: data.beacon_block_root, payload_status: data.payload_status };
            if self.get_vote_resolution_time(supported_node, data.slot, *message_receipt_ms)?
                < resolution_threshold_ms
            {
                support_indices.push(index);
            }
        }
        Ok((vote_messages, support_indices))
    }

    /// `get_local_view_from_blocks`: the votes for `vote_slot` in blocks of
    /// the next slot received before the threshold.
    pub fn get_local_view_from_blocks(
        &self,
        vote_slot: Slot,
        receipt_threshold_ms: u64,
        resolution_threshold_ms: u64,
    ) -> Result<BlocksView> {
        let mut votes = Vec::new();
        let mut support_positions = Vec::new();
        for (block_root, block) in self.blocks.iter() {
            if block.slot != vote_slot + 1 {
                continue;
            }
            let block_receipt_time = *self
                .block_receipt_times
                .get(block_root)
                .ok_or(Error::Invalid("unknown block receipt time"))?;
            if block_receipt_time >= receipt_threshold_ms {
                continue;
            }
            for head_vote in block.body.head_votes.iter() {
                let data = &head_vote.data;
                if data.slot != vote_slot {
                    continue;
                }
                let supported_node = ForkChoiceNode {
                    root: data.beacon_block_root,
                    payload_status: data.payload_status,
                };
                let is_resolved = self
                    .get_vote_resolution_time(supported_node, data.slot, block_receipt_time)?
                    < resolution_threshold_ms;
                // All voters of a locally resolved vote support
                let positions = if is_resolved {
                    (0..head_vote.voter_indices.len()).collect()
                } else {
                    BTreeSet::new()
                };
                votes.push(head_vote.clone());
                support_positions.push(positions);
            }
        }
        Ok((votes, support_positions))
    }

    /// `get_proposer_view`: the votes for `vote_slot` in the proposals of
    /// `block_slot`, with the support their proposers claim.
    pub fn get_proposer_view(&self, block_slot: Slot, vote_slot: Slot) -> Result<BlocksView> {
        let mut votes = Vec::new();
        let mut support_positions = Vec::new();
        for (block_root, block) in self.blocks.iter() {
            if block.slot != block_slot
                || !self.is_ancestor_root(*block_root, self.finalized_checkpoint.root)?
            {
                continue;
            }
            for (vote_index, head_vote) in block.body.head_votes.iter().enumerate() {
                let data = &head_vote.data;
                if data.slot != vote_slot {
                    continue;
                }
                let support_bits = block
                    .body
                    .head_vote_support
                    .get(vote_index)
                    .ok_or(Error::Invalid("head vote without support bits"))?;
                // Support must be for a known block of a fitting slot and payload status
                let is_supportable = self.blocks.get(&data.beacon_block_root).is_some_and(|supported| {
                    (supported.slot < vote_slot || data.payload_status == PAYLOAD_STATUS_PENDING)
                        && supported.slot <= vote_slot
                        && (data.payload_status != PAYLOAD_STATUS_FULL
                            || self.is_payload_verified(&data.beacon_block_root))
                });
                let positions = if is_supportable {
                    support_bits
                        .iter()
                        .enumerate()
                        .filter(|(_, is_support)| **is_support)
                        .map(|(position, _)| position)
                        .collect()
                } else {
                    BTreeSet::new()
                };
                votes.push(head_vote.clone());
                support_positions.push(positions);
            }
        }
        Ok((votes, support_positions))
    }

    /// `get_combined_local_view`
    pub fn get_combined_local_view(
        &self,
        slot: Slot,
        receipt_threshold_ms: u64,
        resolution_threshold_ms: u64,
    ) -> Result<View> {
        let votes_from_messages =
            self.get_local_view_from_p2p_messages(slot, receipt_threshold_ms, resolution_threshold_ms)?;
        let votes_from_blocks =
            self.get_local_view_from_blocks(slot, receipt_threshold_ms, resolution_threshold_ms)?;
        Ok(compute_merged_view(&votes_from_messages, &votes_from_blocks))
    }
}
