//! Nodes in one process: an in-memory network, one mock execution client per
//! node, and simulated time.

#![cfg(feature = "minimal")]

use std::{path::PathBuf, sync::Arc};

use pqdc_engine::MockEngine;
use pqdc_network::{
    local::{Hub, LocalNetwork},
    Network,
};
use pqdc_node::{genesis, Crypto, Node, Options};
use pqdc_ssz::{FixedBytes, Ssz};
use pqdc_store::{Database, MemoryDb, Table};
use pqdc_state_transition::helpers::{compute_xmss_attestation_leaf_index, compute_xmss_leaf_index};
use pqdc_types::{constants::*, *};

const GENESIS_TIME: u64 = 1_800_000_000;
const EL_GENESIS: Hash32 = FixedBytes([0x77; 32]);
const VALIDATORS: u64 = 64;

fn config() -> Config {
    Config { pq_fork_epoch: 0, gloas_fork_epoch: 0, ..Config::minimal() }
}

fn params() -> genesis::GenesisParams {
    genesis::GenesisParams {
        genesis_time: GENESIS_TIME,
        execution_block_hash: EL_GENESIS,
        validators: genesis::stub_validators(VALIDATORS),
        builder_count: 0,
    }
}

/// A database handle that tests keep after giving the node its own.
#[derive(Clone, Default)]
struct SharedDb(Arc<MemoryDb>);

impl Database for SharedDb {
    fn put(&self, table: Table, key: &[u8], value: &[u8]) -> pqdc_store::Result<()> {
        self.0.put(table, key, value)
    }
    fn get(&self, table: Table, key: &[u8]) -> pqdc_store::Result<Option<Vec<u8>>> {
        self.0.get(table, key)
    }
    fn range(&self, table: Table, start: &[u8], end: &[u8]) -> pqdc_store::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.0.range(table, start, end)
    }
}

type TestNode = Node<LocalNetwork, MockEngine>;

fn node(hub: &Hub, keys: std::ops::Range<u64>, db: SharedDb, now_ms: u64) -> TestNode {
    let options = Options {
        config: config(),
        genesis: params(),
        crypto: Crypto::insecure(keys),
        fee_recipient: pqdc_node::default_fee_recipient(),
        target_gas_limit: 30_000_000,
        verbose: std::env::var_os("PQDC_TEST_VERBOSE").is_some(),
    };
    Node::new(options, hub.node(), MockEngine::new(EL_GENESIS), Box::new(db), now_ms).unwrap()
}

fn connect_all(hub: &Hub, nodes: &mut [TestNode]) {
    let ids: Vec<_> = nodes.iter_mut().map(|node| node.network().local_peer_id()).collect();
    for (i, a) in ids.iter().enumerate() {
        for b in &ids[i + 1..] {
            hub.connect(*a, *b);
        }
    }
}

/// Run `nodes` from `from_ms` to the end of slot `until_slot`: at every grid
/// time each node performs its duties, then messages are exchanged until the
/// network is quiet.
fn run(nodes: &mut [TestNode], from_ms: u64, until_slot: u64) -> u64 {
    let end_ms = GENESIS_TIME * 1000 + (until_slot + 1) * config().slot_duration_ms - 1;
    let mut now_ms = from_ms;
    while now_ms <= end_ms {
        for _ in 0..8 {
            for node in nodes.iter_mut() {
                node.advance(now_ms);
            }
        }
        now_ms = nodes[0].next_grid_time(now_ms);
    }
    end_ms
}

fn assert_agreement(nodes: &[TestNode], min_slot: u64) {
    let heads: Vec<_> = nodes.iter().map(|node| node.head().unwrap()).collect();
    for head in &heads {
        assert_eq!(*head, heads[0], "nodes disagree on the head");
    }
    assert!(heads[0].1 >= min_slot, "head at slot {} is behind slot {min_slot}", heads[0].1);
    for node in nodes {
        // The execution client follows: its head is the payload the beacon head stands for.
        let (execution_head, number) = node.engine().head();
        let block = node.store().block(&heads[0].0.root).unwrap();
        let bid = &block.body.signed_execution_payload_bid.message;
        let expected = if heads[0].0.payload_status == PAYLOAD_STATUS_FULL { bid.block_hash } else { bid.parent_block_hash };
        assert_eq!(execution_head, expected);
        assert!(number + 2 >= heads[0].1, "execution block {number} is far behind slot {}", heads[0].1);
    }
}

#[test]
fn genesis_matches_the_python_spec() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/out/minimal/pq/fork_choice");
    let Some(case) = std::fs::read_dir(&dir).ok().and_then(|mut handlers| {
        let handler = handlers.next()?.ok()?.path();
        Some(std::fs::read_dir(handler).ok()?.next()?.ok()?.path())
    }) else {
        eprintln!("skipped: no vectors in {} (see README, Test vectors)", dir.display());
        return;
    };
    let load = |name: &str| {
        let compressed = std::fs::read(case.join(name)).unwrap();
        snap::raw::Decoder::new().decompress_vec(&compressed).unwrap()
    };
    let expected = BeaconState::from_ssz_bytes(&load("anchor_state.ssz_snappy")).unwrap();
    let python = genesis::GenesisParams {
        genesis_time: 0,
        execution_block_hash: EL_GENESIS,
        validators: genesis::stub_validators(64),
        builder_count: 4,
    };
    let state = genesis::genesis_state(&config(), &python).unwrap();
    assert_eq!(state.hash_tree_root(), expected.hash_tree_root());
    assert_eq!(state.to_ssz_bytes(), expected.to_ssz_bytes());
    let block = BeaconBlock::from_ssz_bytes(&load("anchor_block.ssz_snappy")).unwrap();
    assert_eq!(genesis::genesis_block(&state).hash_tree_root(), block.hash_tree_root());
}

#[test]
fn four_nodes_advance_the_chain_together() {
    let hub = Hub::new();
    let start_ms = GENESIS_TIME * 1000 - 500;
    let mut nodes: Vec<TestNode> =
        (0..4).map(|i| node(&hub, i * 16..(i + 1) * 16, SharedDb::default(), start_ms)).collect();
    connect_all(&hub, &mut nodes);
    let slots = 3 * 8;
    run(&mut nodes, start_ms, slots);

    assert_agreement(&nodes, slots);
    let proposed: u64 = nodes.iter().map(|node| node.stats().blocks_proposed).sum();
    assert_eq!(proposed, slots, "one block per slot");
    for node in &nodes {
        let stats = node.stats();
        assert_eq!(stats.blocks_imported, slots, "{stats:?}");
        assert_eq!(stats.payloads_imported, slots, "{stats:?}");
        assert_eq!((stats.rejected, stats.duty_errors), (0, 0), "{stats:?}");
        // Every payload reached this node's execution client, in order.
        assert_eq!(node.engine().block_count() as u64, slots + 1);
    }
    // Every block after the first builds on its parent's payload.
    let (head, _) = nodes[0].head().unwrap();
    let mut block = nodes[0].store().block(&head.root).unwrap();
    while block.slot > 1 {
        let parent = nodes[0].store().block(&block.parent_root).unwrap();
        assert_eq!(parent.slot + 1, block.slot);
        assert_eq!(
            block.body.signed_execution_payload_bid.message.parent_block_hash,
            parent.body.signed_execution_payload_bid.message.block_hash,
            "the block of slot {} does not build on a full parent",
            block.slot
        );
        assert!(!block.body.head_votes.is_empty(), "the block of slot {} carries no head votes", block.slot);
        block = parent;
    }
    let head_votes: u64 = nodes.iter().map(|node| node.stats().head_votes_sent).sum();
    let ptc: u64 = nodes.iter().map(|node| node.stats().ptc_messages_sent).sum();
    assert!(head_votes > slots && ptc > slots, "head votes {head_votes}, PTC messages {ptc}");
    // Finality attestations went into blocks, and the chain finalized.
    let finalized = nodes[0].store().finalized_checkpoint.clone();
    assert!(finalized.height >= 3, "finalized {finalized:?}");
    for node in &nodes {
        assert_eq!(node.store().finalized_checkpoint, finalized);
        assert!(node.stats().attestations_sent > 0, "{:?}", node.stats());
    }
    let included: u64 = nodes.iter().map(|node| node.stats().attestations_included).sum();
    assert!(included > slots, "finality attestations included: {included}");
    let mut block = nodes[0].store().block(&head.root).unwrap();
    let mut heights = Vec::new();
    while block.slot > 0 {
        heights.push(nodes[0].store().block_state(&block.hash_tree_root()).unwrap().finalized_checkpoint.height);
        block = nodes[0].store().block(&block.parent_root).unwrap();
    }
    // It keeps finalizing: the finalized height rises again and again along the chain.
    heights.dedup();
    assert!(heights.len() >= 4 && heights.is_sorted_by(|a, b| a > b), "finalized heights {heights:?}");
    // The fork choice confirmed blocks beyond genesis.
    assert_ne!(nodes[0].store().latest_confirmed.root, nodes[0].store().finalized_checkpoint.root);
}

#[test]
fn a_late_node_syncs_and_a_restarted_node_replays() {
    let hub = Hub::new();
    let start_ms = GENESIS_TIME * 1000 - 500;
    let db = SharedDb::default();
    let mut nodes = vec![
        node(&hub, 0..32, db.clone(), start_ms),
        node(&hub, 32..64, SharedDb::default(), start_ms),
    ];
    connect_all(&hub, &mut nodes);
    // More slots than one range request covers.
    let now_ms = run(&mut nodes, start_ms, 40);
    assert_agreement(&nodes, 40);

    // A node without validators joins late and syncs from one peer.
    let mut all = nodes;
    all.push(node(&hub, 0..0, SharedDb::default(), now_ms));
    let late = all[2].network().local_peer_id();
    let first = all[0].network().local_peer_id();
    hub.connect(late, first);
    let now_ms = run(&mut all, now_ms, 44);
    assert_agreement(&all, 44);
    let stats = all[2].stats();
    assert!(stats.range_requests_sent >= 2, "{stats:?}");
    assert_eq!((stats.blocks_proposed, stats.rejected), (0, 0), "{stats:?}");
    assert_eq!(all[2].engine().block_count(), all[0].engine().block_count());

    // The first node stops; a new node on its database knows the chain,
    // payloads included, before it hears from anyone.
    let before = all[0].head().unwrap();
    let stopped = all.remove(0);
    drop(stopped);
    let restarted = node(&hub, 0..32, db, now_ms);
    let stats = restarted.stats();
    assert_eq!((stats.blocks_imported, stats.payloads_imported, stats.rejected), (44, 44, 0), "{stats:?}");
    assert!(restarted.store().is_payload_verified(&before.0.root));
    assert_eq!(restarted.engine().block_count(), 45);
    // Its fork choice has blocks but no head votes yet, so it names its root,
    // the last justified block, as head; the node does not act on that.
    let (restarted_head, restarted_head_slot) = restarted.head().unwrap();
    assert_eq!(restarted_head.root, restarted.store().justified_checkpoint.root);
    assert!(restarted_head_slot > 0 && restarted_head_slot < before.1, "head at slot {restarted_head_slot}");

    // It rejoins and the chain goes on with all validators.
    all.insert(0, restarted);
    connect_all(&hub, &mut all);
    run(&mut all, now_ms, 52);
    assert_agreement(&all, 52);
    // No block was built on the fork choice root: the chain has one block per slot.
    assert_eq!(all[1].store().blocks.len(), 53);
    assert!(all[0].stats().blocks_proposed > 0, "{:?}", all[0].stats());
}

/// Real leanXMSS keys from ERC-8517 seeds, every signature verified, leaves
/// protected, and `body.proof` the spec's reference stand-in (the signatures
/// behind the aggregates): the chain finalizes.
#[test]
fn a_network_with_real_signatures_finalizes() {
    use pqdc_crypto::ConcatenatedSignatures;
    use pqdc_keys::{derivation, LeanSigner, ValidatorKey};
    use pqdc_leanxmss::LeanXmss;

    const COUNT: u32 = 8;
    let slots = 20;
    let seed = derivation::mnemonic_to_seed("test test test test test test test test test test test junk", "");
    let keys: Vec<ValidatorKey> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..COUNT)
            .map(|account| {
                scope.spawn(move || {
                    let account_seed =
                        derivation::derive_account_seed(&seed, 1, derivation::Role::Validator, account).unwrap();
                    let key = ValidatorKey::from_account_seed(&account_seed);
                    key.prepare(compute_xmss_attestation_leaf_index(0));
                    key.prepare(compute_xmss_leaf_index(0, 0));
                    key
                })
            })
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap()).collect()
    });
    let validators: Vec<genesis::GenesisValidator> = keys
        .iter()
        .map(|key| genesis::GenesisValidator {
            pubkey: FixedBytes(key.pubkey()),
            vrf_root: FixedBytes(key.vrf_root(VRF_TREE_DEPTH as usize)),
        })
        .collect();

    let hub = Hub::new();
    let start_ms = GENESIS_TIME * 1000 - 500;
    let mut keys = keys.into_iter();
    let signer_dbs = [SharedDb::default(), SharedDb::default()];
    let mut nodes: Vec<TestNode> = signer_dbs
        .iter()
        .map(|signer_db| {
            let proofs = || ConcatenatedSignatures { xmss: LeanXmss, signature_size: XMSS_SIGNATURE_SIZE };
            let node_keys: Vec<ValidatorKey> = keys.by_ref().take(COUNT as usize / 2).collect();
            let options = Options {
                config: config(),
                genesis: genesis::GenesisParams {
                    genesis_time: GENESIS_TIME,
                    execution_block_hash: EL_GENESIS,
                    validators: validators.clone(),
                    builder_count: 0,
                },
                crypto: Crypto {
                    xmss: Box::new(LeanXmss),
                    aggregates: Box::new(proofs()),
                    aggregator: Box::new(proofs()),
                    signer: Box::new(LeanSigner::new(node_keys, Box::new(signer_db.clone()), VRF_TREE_DEPTH as usize)),
                },
                fee_recipient: pqdc_node::default_fee_recipient(),
                target_gas_limit: 30_000_000,
                verbose: std::env::var_os("PQDC_TEST_VERBOSE").is_some(),
            };
            Node::new(options, hub.node(), MockEngine::new(EL_GENESIS), Box::new(SharedDb::default()), start_ms).unwrap()
        })
        .collect();
    connect_all(&hub, &mut nodes);
    run(&mut nodes, start_ms, slots);

    assert_agreement(&nodes, slots);
    let finalized = nodes[0].store().finalized_checkpoint.clone();
    assert!(finalized.height >= 2, "finalized {finalized:?}");
    let mut proof_bytes = 0;
    for node in &nodes {
        let stats = node.stats();
        assert_eq!(node.store().finalized_checkpoint, finalized);
        assert_eq!((stats.blocks_imported, stats.rejected, stats.duty_errors), (slots, 0, 0), "{stats:?}");
    }
    let (head, _) = nodes[0].head().unwrap();
    let mut block = nodes[0].store().block(&head.root).unwrap();
    while block.slot > 0 {
        proof_bytes += block.body.proof.as_slice().len();
        block = nodes[0].store().block(&block.parent_root).unwrap();
    }
    // Every aggregated vote is backed by a signature in a proof.
    assert!(proof_bytes >= 40 * XMSS_SIGNATURE_SIZE, "proofs hold {proof_bytes} bytes");

    // The signers recorded what they signed: a second message at a used leaf is refused.
    use pqdc_crypto::Signer;
    let key = ValidatorKey::from_account_seed(
        &derivation::derive_account_seed(&seed, 1, derivation::Role::Validator, 0).unwrap(),
    );
    let pubkey = key.pubkey();
    let signer = LeanSigner::new([key], Box::new(signer_dbs[0].clone()), VRF_TREE_DEPTH as usize);
    let used = signer_dbs[0].0.range(Table::Protection, &[&pubkey[..], &[0]].concat(), &[&pubkey[..], &[1]].concat()).unwrap();
    assert!(used.len() > 5, "{} leaves recorded", used.len());
    let leaf_index = u64::from_be_bytes(used[0].0[33..].try_into().unwrap());
    assert_eq!(signer.sign(&pubkey, leaf_index, &[0xee; 32]), Err(pqdc_crypto::SignError::LeafReuse { leaf_index }));
    assert!(signer.load_record(&pubkey, "finality").unwrap().is_some());
}
