//! The fork choice store.

use std::collections::{BTreeMap, HashMap, HashSet};

use pqdc_types::*;

/// `ForkChoiceNode`: a beacon block together with a status of its payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForkChoiceNode {
    pub root: Root,
    pub payload_status: PayloadStatus,
}

/// The known blocks, in the order they were added, with their children.
#[derive(Clone, Debug, Default)]
pub struct BlockTree {
    order: Vec<Root>,
    blocks: HashMap<Root, BeaconBlock>,
    children: HashMap<Root, Vec<Root>>,
}

impl BlockTree {
    pub fn insert(&mut self, root: Root, block: BeaconBlock) {
        if self.blocks.contains_key(&root) {
            return;
        }
        self.order.push(root);
        self.children.entry(block.parent_root).or_default().push(root);
        self.blocks.insert(root, block);
    }

    pub fn get(&self, root: &Root) -> Option<&BeaconBlock> {
        self.blocks.get(root)
    }

    pub fn contains(&self, root: &Root) -> bool {
        self.blocks.contains_key(root)
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// The blocks in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&Root, &BeaconBlock)> {
        self.order.iter().map(|root| (root, &self.blocks[root]))
    }

    /// The roots of the blocks whose parent is `root`, in insertion order.
    pub fn children(&self, root: &Root) -> &[Root] {
        self.children.get(root).map_or(&[], Vec::as_slice)
    }
}

/// `Store`
#[derive(Clone, Debug, Default)]
pub struct Store {
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    pub justified_checkpoint: HeightCheckpoint,
    pub finalized_checkpoint: HeightCheckpoint,
    pub proposer_boost_root: Root,
    pub blocks: BlockTree,
    pub block_states: HashMap<Root, BeaconState>,
    pub payloads: HashMap<Root, ExecutionPayloadEnvelope>,
    pub payload_timeliness_vote: HashMap<Root, Vec<Option<bool>>>,
    pub payload_data_availability_vote: HashMap<Root, Vec<Option<bool>>>,
    pub max_height: Height,
    pub block_receipt_times: HashMap<Root, u64>,
    pub payload_receipt_times: HashMap<Root, u64>,
    pub fast_confirmed_path: HashSet<ForkChoiceNode>,
    pub latest_confirmed: ForkChoiceNode,
    pub saved_confirmations: BTreeMap<Slot, ForkChoiceNode>,
    /// Locks by deadline.
    pub locks: BTreeMap<u64, ForkChoiceNode>,
    /// Head vote messages by slot, in order of receipt, with receipt times.
    pub head_vote_messages: BTreeMap<Slot, Vec<(HeadVoteMessage, u64)>>,
    pub head_vote_committees: BTreeMap<Slot, Vec<ValidatorIndex>>,
}
